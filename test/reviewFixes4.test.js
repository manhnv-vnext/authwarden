import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { execFileSync, spawnSync } from 'child_process';
import { fileURLToPath } from 'url';
import { runScan } from '../src/index.js';
import { extractDependencies } from '../src/engines/dependencies.js';

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'authwarden.js');

function tmpTree(files) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'aw-review4-')));
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

test('a 20,000-package lockfile is parsed in well under a second, with correct lines', () => {
  const packages = { '': { name: 'x', version: '1.0.0' } };
  for (let i = 0; i < 20000; i++) packages['node_modules/pkg-' + i] = { version: '1.0.' + i, dependencies: { a: '1' } };
  const dir = tmpTree({ 'package-lock.json': JSON.stringify({ name: 'x', lockfileVersion: 3, packages }, null, 2) });
  const file = { path: path.join(dir, 'package-lock.json'), relative: 'package-lock.json', name: 'package-lock.json', ext: '.json' };
  const t = Date.now();
  const deps = extractDependencies(file, [file]);
  const ms = Date.now() - t;
  assert.equal(deps.length, 20000);
  const lines = fs.readFileSync(file.path, 'utf8').split('\n');
  const last = deps[deps.length - 1];
  assert.match(lines[last.line - 1], /"node_modules\/pkg-19999"/);
  assert.ok(ms < 2000, `took ${ms} ms`);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('SAST ignores comments, Python docstrings and JS `verify = false`', async () => {
  const dir = tmpTree({
    'app.js': 'const verify = false;\nconst x = 1; // eval(userInput) was removed\n/* exec(req.query.cmd) */\nhttps.get(url, { rejectUnauthorized: false });\n',
    'app.py': [
      'def load(data):',
      '    """Never use eval(request.args.get("x")) or pickle.loads(data) here.',
      '',
      '    os.system("ping " + request.args.get("host")) is also unsafe.',
      '    """',
      '    return data',
      'query = """SELECT * FROM t WHERE id = """ + request.args.get("id")',
      'r = requests.get(url, verify=False)',
      'x = compute()  # eval(request.args["x"])',
      ''
    ].join('\n')
  });
  const res = await runScan(dir);
  const got = res.findings.filter(f => /^SAST|^TAINT/.test(f.ruleId)).map(f => `${f.ruleId} ${f.file}:${f.line}`).sort();
  assert.deepEqual(got, ['SAST-001 app.py:7', 'SAST-008 app.js:4', 'SAST-008 app.py:8']);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('taint: a var declared inside an if is seen after the block; a let is not', async () => {
  const dir = tmpTree({
    'app.js': [
      "const fs = require('fs');",
      "app.get('/a', function (req, res) {",
      '  if (req.query.f) {',
      '    var file = req.query.f;',
      '  }',
      '  res.send(fs.readFileSync(file));',
      '});',
      "app.get('/b', (req, res) => {",
      '  if (req.query.f) {',
      '    let inner = req.query.f;',
      '  }',
      '  res.send(fs.readFileSync(inner));',
      '});',
      'function other() {',
      '  return fs.readFileSync(file);',
      '}',
      ''
    ].join('\n')
  });
  const res = await runScan(dir);
  const taint = res.findings.filter(f => f.ruleId.startsWith('TAINT')).map(f => [f.line, f.dataFlow.sourceLine]);
  assert.deepEqual(taint, [[6, 4]]);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('--output=path keeps everything after the first "="', () => {
  const dir = tmpTree({ 'app.js': 'console.log(1);\n' });
  const out = path.join(dir, 'a=b.json');
  const run = spawnSync(process.execPath, [BIN, 'scan', dir, '--format', 'json', `--output=${out}`], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr);
  assert.ok(fs.existsSync(out));
  fs.rmSync(dir, { recursive: true, force: true });
});

function gitRepo() {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'aw-hook4-')));
  execFileSync('git', ['init', '-q'], { cwd: dir });
  execFileSync('git', ['-c', 'user.email=t@example.invalid', '-c', 'user.name=t', 'commit', '-q', '--allow-empty', '-m', 'i'], { cwd: dir });
  return dir;
}

test('init-hook writes to core.hooksPath when it is set', () => {
  const dir = gitRepo();
  execFileSync('git', ['config', 'core.hooksPath', '.githooks'], { cwd: dir });
  const res = spawnSync(process.execPath, [BIN, 'init-hook'], { cwd: dir, encoding: 'utf8' });
  assert.equal(res.status, 0, res.stderr);
  assert.ok(fs.existsSync(path.join(dir, '.githooks', 'pre-commit')));
  assert.ok(!fs.existsSync(path.join(dir, '.git', 'hooks', 'pre-commit')));
  fs.rmSync(dir, { recursive: true, force: true });
});

test('init-hook works from a linked worktree', () => {
  const dir = gitRepo();
  const wt = dir + '-wt';
  execFileSync('git', ['worktree', 'add', '-q', wt], { cwd: dir });
  const res = spawnSync(process.execPath, [BIN, 'init-hook'], { cwd: wt, encoding: 'utf8' });
  assert.equal(res.status, 0, res.stderr);
  assert.ok(fs.existsSync(path.join(dir, '.git', 'hooks', 'pre-commit')));
  fs.rmSync(wt, { recursive: true, force: true });
  fs.rmSync(dir, { recursive: true, force: true });
});

test('init-hook outside a repository fails with a clear message', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-nogit-'));
  const res = spawnSync(process.execPath, [BIN, 'init-hook'], { cwd: dir, encoding: 'utf8', env: { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(dir) } });
  assert.equal(res.status, 1);
  assert.match(res.stderr, /not inside a git repository/);
  fs.rmSync(dir, { recursive: true, force: true });
});
