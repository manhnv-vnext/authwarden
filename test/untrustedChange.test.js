import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runScan } from '../src/index.js';
import { parseYaml } from '../src/utils/miniYaml.js';

/** What a change may try, or do by accident, to get past `gate`, `routes --diff`, `scan --staged` and `mcp`. */

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'authwarden.js');
const APP = `const express = require('express');
const { requireAuth } = require('./auth');
const app = express();
app.get('/api/users', requireAuth, (req, res) => res.json(db.users.all()));
app.post('/api/refunds', requireAuth, (req, res) => { db.refunds.create(req.body); res.end(); });
app.listen(3000);
`;
const OPEN = APP.replaceAll('requireAuth, (', '(');
const AUTH = 'exports.requireAuth = (req, res, next) => {\n  if (!req.user) return res.status(401).end();\n  next();\n};\n';
const GIT = ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', '-c', 'protocol.file.allow=always'];

/** A repository with a guarded application in src/ on main, and the branch `work` checked out. */
async function repo(run, { files = { 'src/app.js': APP, 'src/auth.js': AUTH }, main = 'main' } = {}) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'aw-change-')));
  const dir = path.join(base, 'app');
  const gitIn = (cwd) => (...args) => execFileSync('git', [...GIT, ...args], { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  const git = gitIn(dir);
  const write = (name, text, root = dir) => {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), text);
  };
  const commit = (message = 'change') => { git('add', '-Af'); git('commit', '-qm', message); };
  const aw = (args, { env = {}, cwd = dir, input } = {}) => {
    const clean = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(?:GITHUB_|INPUT_|CI_|GIT_|AUTHWARDEN_)/.test(k)));
    const { status, stdout, stderr } = spawnSync(process.execPath, [BIN, ...args], { cwd, encoding: 'utf8', input, env: { ...clean, NO_COLOR: '1', ...env } });
    return { status, out: stdout + stderr };
  };
  const gate = (args = [], more) => aw(['gate', ...args], more);
  try {
    fs.mkdirSync(dir);
    git('init', '-q', '-b', main);
    write('package.json', '{"dependencies":{"express":"4.21.2"}}');
    for (const [name, text] of Object.entries(files)) write(name, text);
    commit('one');
    git('checkout', '-qb', 'work');
    await run({ base, dir, git, gitIn, write, commit, aw, gate });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}
const blocked = ({ status, out }, text) => { assert.equal(status, 1, out); if (text) assert.match(out, text); };
const stopped = ({ status, out }, text) => { assert.equal(status, 2, out); if (text) assert.match(out, text); };
const passed = ({ status, out }, text) => { assert.equal(status, 0, out); if (text) assert.match(out, text); };

const MONO = { files: { 'packages/api/app.js': APP, 'packages/api/auth.js': AUTH } };

test('files that look like a repository are no repository: their config starts no program', () => repo(({ base, dir, git, gitIn, write, commit, aw, gate }) => {
  const mark = path.join(base, 'started');
  write('packages/api/app.js', OPEN);
  const inner = path.join(base, 'inner');
  fs.mkdirSync(inner);
  const g = gitIn(inner);
  g('init', '-q', '-b', 'main');
  write('app.js', OPEN, inner);
  g('add', '.');
  g('commit', '-qm', 'i');
  g('update-ref', 'refs/remotes/origin/main', 'HEAD');
  for (const f of ['HEAD', 'objects', 'refs']) fs.cpSync(path.join(inner, '.git', f), path.join(dir, 'packages/api', f), { recursive: true });
  write('packages/api/config', `[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n\tfsmonitor = "echo > ${mark}; false"\n[filter "x"]\n\tsmudge = "echo > ${mark}; cat"\n\tclean = "echo > ${mark}; cat"\n`);
  write('packages/api/.gitattributes', '* filter=x\n');
  commit();
  const copy = path.join(base, 'copy');
  git('clone', '-q', dir, copy);
  const at = { cwd: copy };
  blocked(gate(['packages/api', '--untrusted'], { ...at, env: { GITHUB_BASE_REF: 'main' } }), /lost its check/);
  blocked(aw(['routes', 'packages/api', '--diff', 'origin/main', '--untrusted'], at));
  passed(aw(['scan', 'packages/api', '--staged', '--untrusted'], at), /No staged/);
  passed(gate(['packages/api', '--staged'], at), /nothing is staged/);
  const call = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'diff_routes', arguments: { path: 'packages/api', ref: 'origin/main' } } });
  assert.match(aw(['mcp', '.', '--untrusted'], { ...at, input: call + '\n' }).out, /auth-removed/);
  assert.equal(fs.existsSync(mark), false, 'a program of the change was started');
}, MONO));

test('a subdirectory, a linked worktree and a submodule are compared as before', () => repo(({ base, dir, git, gitIn, write, commit, aw, gate }) => {
  write('packages/api/app.js', OPEN);
  write('packages/web/other.js', 'x');
  blocked(gate(['packages/api']), /\n\s+app\.js:5/);
  blocked(gate([], { cwd: path.join(dir, 'packages/api') }), /BLOCKED, 2 problems/);
  passed(gate(['packages/web']));
  git('add', '.');
  blocked(gate(['packages/api', '--staged']));
  blocked(aw(['scan', 'packages/api', '--staged']), /AUTH-002/);
  commit();

  const linked = path.join(base, 'linked');
  git('worktree', 'add', '-q', linked, 'work', '-f');
  assert.ok(fs.statSync(path.join(linked, '.git')).isFile());
  blocked(gate(['packages/api'], { cwd: linked }), /compared with main/);
  blocked(aw(['routes', '--diff', 'main'], { cwd: linked }));

  const outer = path.join(base, 'outer');
  fs.mkdirSync(outer);
  const g = gitIn(outer);
  g('init', '-q', '-b', 'main');
  g('submodule', '--quiet', 'add', '-b', 'main', dir, 'sub');
  g('commit', '-qm', 'one');
  const sub = path.join(outer, 'sub');
  assert.ok(fs.statSync(path.join(sub, '.git')).isFile());
  write('packages/api/app.js', OPEN, sub);
  blocked(gate([], { cwd: sub }), /lost its check/);

  // The module is another repository: what is open in it is no news in this one
  g('-C', 'sub', 'commit', '-qam', 'open');
  g('commit', '-qam', 'two');
  g('checkout', '-qb', 'work');
  write('README', 'x', outer);
  passed(gate([], { cwd: outer }));
}, MONO));

test('hooks: git hands its own index over, also in a worktree and for a subdirectory', () => repo(({ base, dir, git, write }) => {
  const linked = path.join(base, 'linked');
  git('worktree', 'add', '-q', '-b', 'more', linked);
  write('.git/hooks/pre-commit', `#!/bin/sh\ncd packages && "${process.execPath}" "${BIN}" gate api --staged > "${base}/out" 2>&1\necho "exit=$?" >> "${base}/out"\nexit 1\n`);
  fs.chmodSync(path.join(dir, '.git/hooks/pre-commit'), 0o755);
  for (const cwd of [dir, linked]) {
    write('packages/api/app.js', OPEN, cwd);
    spawnSync('git', [...GIT, 'commit', '-qam', 'z'], { cwd });
    assert.match(fs.readFileSync(path.join(base, 'out'), 'utf8'), /BLOCKED, 2 problems[^]*exit=1/);
    fs.rmSync(path.join(base, 'out'));
  }
}, MONO));

test('gate --staged: taking a guard away by deleting its file', () => repo(({ git, gate }) => {
  git('rm', '-q', 'middleware.ts');
  blocked(gate(['--staged']), /POST \/api\/a lost its check/);
}, { files: {
  'package.json': '{"dependencies":{"next":"15.0.0"}}',
  'app/api/a/route.ts': 'export async function POST(req) { await db.x.create(await req.json()); return Response.json({}) }\n',
  'middleware.ts': "import { NextResponse } from 'next/server'\nimport { getToken } from 'next-auth/jwt'\nexport async function middleware(req) { const t = await getToken({ req }); if (!t) return NextResponse.json({}, { status: 401 }); return NextResponse.next() }\nexport const config = { matcher: ['/api/:path*'] }\n"
} }));

test('gate: routes that are hidden from the scanner are not gone', async () => {
  const hide = {
    'too large': ({ write }) => write('src/app.js', `${OPEN}//${'x'.repeat(4.1 * 1024 * 1024)}`),
    'build output': ({ git, write }) => { write('src/app.js', OPEN); write('build/.keep', ''); git('mv', 'src/app.js', 'build/app.js'); },
    'minified by name': ({ git, write }) => { write('src/app.js', OPEN); git('mv', 'src/app.js', 'src/app.min.js'); },
    'a link': ({ dir, write }) => { write('src/app.txt', OPEN); fs.rmSync(path.join(dir, 'src/app.js')); fs.symlinkSync('app.txt', path.join(dir, 'src/app.js')); },
    'packed code': ({ write }) => write('src/app.js', `${OPEN}var a=${'f(1),'.repeat(20000)}1;\n`)
  };
  for (const [name, change] of Object.entries(hide)) {
    await repo((r) => {
      change(r);
      r.commit(name);
      stopped(r.gate(), /had routes, and the scanner leaves it out now/);
      stopped(r.aw(['routes', '--diff', 'main']), /had routes/);
    });
  }
  await repo(({ dir, gate }) => {
    fs.rmSync(path.join(dir, 'src/app.js'));
    passed(gate(), /2 routes are no longer there/);
  });
});

test('a long line of data does not make a file the output of a bundler', () => repo(async ({ dir, write, aw, gate }) => {
  for (const size of [4000, 9000]) {
    for (const line of [`const LOGO = "${'iVBORw0KGgoAAAAN'.repeat(size)}";`, `// ${'x'.repeat(16 * size)}`, `const POINTS = [${'[1.25,-3.5],'.repeat(size)}];`]) {
      write('src/app.js', `${OPEN}${line}\n`);
      assert.equal((await runScan(dir)).routes.length, 2, line.slice(0, 30));
      blocked(gate(), /BLOCKED, 2 problems/);
    }
  }
  write('src/app.js', `${OPEN}var a=${'f(1),'.repeat(20000)}1;\n`);
  assert.match(aw(['routes']).out, /src\/app\.js looks like the output of a bundler/);
}));

test('a route for all methods in place of a guarded one', () => repo(({ write, gate }) => {
  write('src/app.js', APP.replace("app.post('/api/refunds', requireAuth", "app.all('/api/refunds'"));
  blocked(gate(), /ANY \/api\/refunds lost its check/);
  write('src/app.js', APP.replace("app.get('/api/users', requireAuth", "app.all('/api/users'"));
  blocked(gate(), /ANY \/api\/users lost its check/);
  write('src/app.js', APP.replace('app.get(', 'app.all('));
  passed(gate());
  // The usual answer to other methods stands behind the routes
  write('src/app.js', APP.replace('app.listen', "app.all('/api/users', (req, res) => res.status(405).end());\napp.listen"));
  passed(gate());
}));

test('an open route in front of a guarded one of the same application', () => repo(({ write, gate }) => {
  const pub = "module.exports = (app) => { app.get('/api/users', (req, res) => res.json(db.users.all())); };\n";
  write('src/pub.js', pub);
  write('src/app.js', APP.replace("express();\n", "express();\nrequire('./pub')(app);\n"));
  blocked(gate(), /GET \/api\/users lost its check\n\s+src\/pub\.js/);
}));

test('the same path in another application is another route', () => repo(({ write, gate }) => {
  write('apps/two/server.js', OPEN.split('\n').filter(l => !/post|auth/.test(l)).join('\n'));
  passed(gate());
}, { files: { 'apps/one/app.js': APP, 'apps/one/auth.js': AUTH } }));

test('gate: the commit to compare with is the right one, or there is no answer', () => repo(({ base, dir, git, gitIn, write, commit, gate }) => {
  const first = git('rev-parse', 'HEAD').trim();
  write('src/app.js', OPEN);
  commit('open');
  write('note', 'x');
  commit('note');
  git('checkout', '-q', 'main');
  git('merge', '-q', 'work');
  git('update-ref', 'refs/remotes/origin/main', 'HEAD');
  // pull_request_target checks the base out
  stopped(gate([], { env: { GITHUB_BASE_REF: 'main' } }), /not checked out/);
  // a push of two commits
  const event = path.join(base, 'event.json');
  fs.writeFileSync(event, JSON.stringify({ before: first }));
  blocked(gate([], { env: { GITHUB_EVENT_PATH: event } }));
  const shallow = path.join(base, 'shallow');
  gitIn(base)('clone', '-q', '--depth', '2', '-b', 'main', `file://${dir}`, shallow);
  stopped(gate([], { cwd: shallow, env: { GITHUB_EVENT_PATH: event } }), /before this push/);
  // a forced push: what came after the last common commit counts
  git('checkout', '-q', '-b', 'old', first);
  write('other', 'x');
  commit('other');
  fs.writeFileSync(event, JSON.stringify({ before: git('rev-parse', 'HEAD').trim() }));
  git('checkout', '-q', 'main');
  blocked(gate([], { env: { GITHUB_EVENT_PATH: event } }));
  // a new branch has zeros there
  fs.writeFileSync(event, JSON.stringify({ before: '0'.repeat(40) }));
  passed(gate([], { env: { GITHUB_EVENT_PATH: event } }), /HEAD\^/);
}));

test('gate: a main branch with another name', async () => {
  const twoCommits = (name) => ({ base, git, write, commit, gate }) => {
    write('src/app.js', OPEN);
    commit('open');
    write('note', 'x');
    commit('note');
    if (name === 'develop') return blocked(gate(), /compared with develop/);
    stopped(gate(), /Name it with --base/);
    blocked(gate(['--base', name]));
    const event = path.join(base, 'event.json');
    fs.writeFileSync(event, JSON.stringify({ repository: { default_branch: name } }));
    blocked(gate([], { env: { GITHUB_EVENT_PATH: event } }));
    git('checkout', '-q', name);
    git('branch', '-qD', 'work');
    write('src/app.js', OPEN);
    blocked(gate(), /compared with HEAD/);
  };
  for (const main of ['develop', 'stable']) await repo(twoCommits(main), { main });
});

test('routes --diff: the settings are those of the base', () => repo(({ dir, base, write, commit, aw }) => {
  write('src/app.js', OPEN);
  write('.authwardenrc.json', '{"ignorePaths":["src"]}');
  const { status, out } = aw(['routes', '--diff', 'main']);
  assert.equal(status, 1, out);
  assert.doesNotMatch(out, /sets ignorePaths/);
  fs.rmSync(path.join(dir, '.authwardenrc.json'));
  write('.gitignore', 'src/\n');
  commit();
  blocked(aw(['routes', '--diff', 'main']));
  const own = path.join(base, 'own.json');
  fs.writeFileSync(own, '{"ignorePaths":["src"]}');
  passed(aw(['routes', '--diff', 'main', '--config', own]));
}));

test('gate: rules of the project are those of the base, and block', () => repo(({ write, gate }) => {
  write('src/app.js', APP + 'dangerThing(1);\n');
  blocked(gate(), /new: no danger/);
  write('rules/own.json', '[]');
  blocked(gate(), /new: no danger/);
  passed(gate(['--untrusted']));
  write('src/app.js', APP);
  write('rules/own.json', '[{"id":"X-1","pattern":"listen","severity":"CRITICAL","name":"new rule"}]');
  passed(gate());
}, { files: { 'src/app.js': APP, 'src/auth.js': AUTH, 'rules/own.json': '[{"id":"ORG-1","pattern":"dangerThing\\\\(","severity":"CRITICAL","name":"no danger"}]' } }));

test('gate: a guard that was emptied blocks once, one that was replaced is named', () => repo(({ write, gate }) => {
  write('src/auth.js', 'exports.requireAuth = (req, res, next) => {\n  next();\n};\n');
  const { status, out } = gate();
  assert.equal(status, 1, out);
  assert.match(out, /BLOCKED, 1 problem[^]*requireAuth turns nobody away any more\n\s+src\/auth\.js:1\n\s+it is in front of 2 routes/);
  write('src/auth.js', 'exports.requireAuth = (req, res, next) => next(); // authwarden-ignore: behind the VPN\n');
  passed(gate(), /accepted by a comment/);
  blocked(gate(['--untrusted']));
  write('src/auth.js', AUTH);
  write('src/app.js', APP.replace("users', requireAuth", "users', mystery"));
  const seen = gate([], { env: { GITHUB_ACTIONS: 'true' } });
  passed(seen, /LOOK AT THIS: 1 route had a check that can no longer be shown\n\s+GET \/api\/users[^]*::warning file=src\/app\.js,line=4/);
  assert.doesNotMatch(seen.out, /could not be judged/);
}));

test('gate: files that git ignores are no part of the change', () => repo(({ write, gate }) => {
  write('src/gen/local.js', OPEN.replaceAll('/api/', '/admin/'));
  passed(gate());
  write('src/other/local.js', OPEN.replaceAll('/api/', '/admin/'));
  blocked(gate());
}, { files: { 'src/app.js': APP, 'src/auth.js': AUTH, 'src/.gitignore': 'gen/\n' } }));

test('inputs of the action are read as they are meant, or refused', () => repo(({ dir, write, commit, aw, git }) => {
  write('src/app.js', APP.replace('app.listen', "app.get('/api/n', (req, res) => res.json(db.all()));\napp.listen"));
  commit();
  const diff = (failOn) => aw([], { env: { INPUT_DIFF: 'main', 'INPUT_FAIL-ON': failOn } });
  passed(diff('high'));
  blocked(diff('added-open'));
  stopped(diff('added-opn'), /Unknown --fail-on/);
  write('src/app.js', OPEN);
  blocked(diff('high'));
  passed(diff('none'));
  blocked(aw([], { env: { INPUT_GATE: 'True' } }), /gate: BLOCKED/);
  stopped(aw([], { env: { INPUT_GATE: 'yes' } }), /true or false/);
  git('checkout', '-q', '.');
  passed(aw([], { env: { INPUT_GATE: 'true', INPUT_STAGED: 'true' } }), /nothing is staged/);
  stopped(aw(['routes', '--diff', 'main', '--staged']), /gate --staged/);
  fs.writeFileSync(path.join(dir, 'x.zip'), 'x');
  stopped(aw(['scan', 'x.zip', '--staged']), /not an archive/);
}));

test('settings of a repository lead nowhere outside of it, and what is there is not quoted', () => repo(({ base, dir, write, aw }) => {
  fs.mkdirSync(path.join(base, 'outside'));
  fs.writeFileSync(path.join(base, 'outside/a.json'), 'PRIVATE-LINE x');
  fs.writeFileSync(path.join(base, 'outside/b.json'), '[{"id":"OUT-1","pattern":"listen","severity":"HIGH","name":"FROM OUTSIDE"}]');
  const call = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'scan_findings', arguments: {} } });
  const all = () => aw(['mcp', '.'], { input: call + '\n' }).out + aw(['scan', '.', '--format', 'json']).out;
  write('.authwardenrc.json', '{"rulesDir":"../outside"}');
  let out = all();
  assert.doesNotMatch(out, /OUT-1|PRIVATE/);
  assert.match(out, /outside the project/);
  assert.match(aw(['scan', '.', '--config', '.authwardenrc.json']).out, /OUT-1/, 'a file named on the command line may');
  fs.rmSync(path.join(dir, '.authwardenrc.json'));
  fs.symlinkSync('../outside/a.json', path.join(dir, '.authwardenrc.json'));
  fs.mkdirSync(path.join(dir, 'rules'));
  for (const f of ['a.json', 'b.json']) fs.symlinkSync(`../../outside/${f}`, path.join(dir, 'rules', f));
  out = all();
  assert.doesNotMatch(out, /OUT-1|PRIVATE/);
  fs.rmSync(path.join(dir, 'rules'), { recursive: true });
  fs.rmSync(path.join(dir, '.authwardenrc.json'));
  write('.authwardenrc.json', '{"rulesDir":"own"}');
  write('own/b.json', '[{"id":"OWN-1","pattern":"listen"}]');
  assert.match(aw(['scan', '.']).out, /OWN-1/);
  write('.authwardenrc.json', '{"ignorePaths":"src"}');
  passed(aw(['routes']), /0 route[^]*has to be a list/);
}));

test('names of files and routes start no command of GitHub and no escape sequence', { skip: process.platform === 'win32' }, () => repo(({ write, aw }) => {
  write('src/a\n::error title=FAKE::x/r.js', "const app = require('express')();\napp.post('/api/\u001b[2Jx', (q, r) => { db.x.create(q.body); r.end(); });\n");
  for (const args of [['routes'], ['routes', '--diff', 'main'], ['routes', '--diff', 'main', '--format', 'markdown'], ['routes', '--format', 'markdown'], ['scan'], ['gate']]) {
    const { out } = aw(args);
    assert.match(out, /FAKE/);
    assert.doesNotMatch(out, /^::|\u001b/m, args.join(' '));
  }
}));

test('YAML: anchors, aliases and merge keys', () => {
  const doc = parseYaml('base: &b { path: ^/api, security: false }\nf:\n  api:\n    <<: *b\n    path: ^/v1\n  two: { path: ^/x, <<: [*b, { n: 1 }] }\nlist: &l\n  - *b\nagain: *l\ntext: &t |\n  one\nsame: *t\nstar: "*"\n');
  const b = { path: '^/api', security: false };
  assert.deepEqual(doc, { base: b, f: { api: { ...b, path: '^/v1' }, two: { ...b, path: '^/x', n: '1' } }, list: [b], again: [b], text: '  one'.trim(), same: 'one', star: '*' });
  for (const bad of ['a: *nowhere', 'a: &a [*a]', 'a:\n  <<: text', '__proto__: { x: 1 }', 'a: [\n x,', `a0: &a0 [x,x,x,x,x,x,x,x,x,x]\n${Array.from({ length: 9 }, (_, i) => `a${i + 1}: &a${i + 1} [${Array(10).fill(`*a${i}`).join(',')}]`).join('\n')}`]) assert.throws(() => parseYaml(bad), undefined, bad.slice(0, 40));
});

test('YAML: a long file is read in reasonable time', () => {
  const start = Date.now();
  assert.throws(() => parseYaml(`a: [\n${'  x,\n'.repeat(100_000)}`));
  assert.throws(() => parseYaml(`a${' '.repeat(300_000)}x`));
  assert.ok(Date.now() - start < 5000);
});
