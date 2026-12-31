import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'authwarden.js');
const HEAD = `const express = require('express');
const app = express();
const requireAuth = (req, res, next) => { if (!req.user) return res.status(401).end(); next(); };
`;
const OLD_OPEN = "app.post('/old', (req, res) => { db.order.create({ data: req.body }); res.end(); });\n";
const USERS = "app.delete('/users/:id', requireAuth, (req, res) => { db.user.delete(req.params.id); res.end(); });\n";
const NEW_OPEN = "app.post('/new', (req, res) => { db.order.create({ data: req.body }); res.end(); });\n";
const CI = ['GITHUB_ACTIONS', 'GITHUB_BASE_REF', 'GITHUB_EVENT_PATH', 'GITHUB_STEP_SUMMARY', 'CI_COMMIT_BEFORE_SHA', 'CI_MERGE_REQUEST_TARGET_BRANCH_NAME', 'CI_MERGE_REQUEST_DIFF_BASE_SHA'];

/** A repository with one commit on main, and a branch checked out. */
function repo(run) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-gate-'));
  const dir = path.join(base, 'app');
  fs.mkdirSync(dir);
  const git = (...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...args], { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  const write = (name, text) => fs.writeFileSync(path.join(dir, name), text);
  const gate = (args = [], env = {}, cwd = dir) => {
    const clean = { ...process.env, NO_COLOR: '1' };
    for (const k of CI) delete clean[k];
    const { status, stdout, stderr } = spawnSync(process.execPath, [BIN, 'gate', ...args], { cwd, encoding: 'utf8', env: { ...clean, ...env } });
    return { status, out: stdout + stderr };
  };
  try {
    git('init', '-q', '-b', 'main');
    write('app.js', HEAD + OLD_OPEN + USERS);
    git('add', '.');
    git('commit', '-qm', 'one');
    git('checkout', '-qb', 'work');
    run({ base, dir, git, write, gate });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

test('gate: what was open before does not block, also after a rename', () => repo(({ dir, write, gate }) => {
  write('note.txt', 'x');
  assert.equal(gate().status, 0);
  fs.renameSync(path.join(dir, 'app.js'), path.join(dir, 'server.js'));
  const { status, out } = gate();
  assert.equal(status, 0, out);
  assert.match(out, /PASSED/);
}));

test('gate: a lost check and a new open route block', () => repo(({ write, gate }) => {
  write('app.js', HEAD + OLD_OPEN + USERS.replace('requireAuth, ', '') + NEW_OPEN);
  const { status, out } = gate();
  assert.equal(status, 1);
  assert.match(out, /BLOCKED, 2 problems/);
  assert.match(out, /DELETE \/users\/:id lost its check\n\s+app\.js:5/);
  assert.match(out, /POST \/new/);
  assert.doesNotMatch(out, /POST \/old/);
}));

test('gate: what could not be judged is named and does not block', () => repo(({ write, gate }) => {
  write('app.js', HEAD + OLD_OPEN + USERS + NEW_OPEN.replace("'/new', ", "'/new', mystery, "));
  const { status, out } = gate();
  assert.equal(status, 0, out);
  assert.match(out, /1 new or changed route could not be judged/);
}));

test('gate: a comment on the line accepts, unless the code is untrusted', () => repo(({ write, gate }) => {
  const note = ' // authwarden-ignore: public\n';
  write('app.js', HEAD + OLD_OPEN + USERS.replace('requireAuth, ', '').replace('\n', note) + NEW_OPEN.replace('\n', note));
  const { status, out } = gate();
  assert.equal(status, 0, out);
  assert.match(out, /1 accepted by a comment/);
  assert.equal(gate(['--untrusted']).status, 1);
}));

test('gate: a change cannot loosen its own gate', () => repo(({ write, gate }) => {
  write('app.js', HEAD + OLD_OPEN + USERS + NEW_OPEN);
  write('.authwardenrc.json', JSON.stringify({ ignoreRules: ['AUTH-002'], ignorePaths: ['app.js'], authIdentifiers: ['req'] }));
  write('.gitignore', 'app.js\n');
  const { status, out } = gate();
  assert.equal(status, 1, out);
}));

test('gate: a new live key blocks and is not printed', () => repo(({ write, gate }) => {
  const key = 'AKIA' + 'Q3EGSTVWXJ5MZ7KD';
  write('keys.js', `export const id = '${key}';\n`);
  const { status, out } = gate([], { GITHUB_ACTIONS: 'true' });
  assert.equal(status, 1, out);
  assert.ok(!out.includes(key));
  assert.match(out, /^::error file=keys\.js,line=1,title=AuthWarden::/m);
}));

test('gate: staged content counts, not the working tree', () => repo(({ write, git, gate }) => {
  assert.match(gate(['--staged']).out, /nothing is staged/);
  write('app.js', HEAD + OLD_OPEN + USERS + NEW_OPEN);
  git('add', '.');
  write('app.js', HEAD);
  assert.equal(gate(['--staged']).status, 1);
}));

test('gate: the base is found, on a branch and on main itself', () => repo(({ write, git, gate }) => {
  write('app.js', HEAD + OLD_OPEN + USERS + NEW_OPEN);
  git('add', '.');
  git('commit', '-qm', 'two');
  assert.match(gate().out, /BLOCKED[^]*compared with main \(/);
  git('checkout', '-q', 'main');
  git('merge', '-q', 'work');
  assert.match(gate().out, /BLOCKED[^]*compared with HEAD\^ \(/);
  assert.match(gate(['--base', 'HEAD^']).out, /BLOCKED/);
}));

test('gate: no comparison is no pass', () => repo(({ base, dir, write, git, gate }) => {
  assert.equal(gate(['--base', 'nope']).status, 2);
  assert.equal(gate(['--base']).status, 2);
  assert.equal(gate(['--bsae', 'main']).status, 2);
  assert.equal(gate([], { GITHUB_BASE_REF: 'gone' }).status, 2);
  assert.equal(gate(['missing']).status, 2);
  assert.equal(gate([], { GIT_CEILING_DIRECTORIES: base }, base).status, 2);
  write('b.js', '');
  git('add', '.');
  git('commit', '-qm', 'two');
  git('clone', '-q', '--depth', '1', `file://${dir}`, path.join(base, 'shallow'));
  const { status, out } = gate([], {}, path.join(base, 'shallow'));
  assert.equal(status, 2, out);
  assert.match(out, /fetch-depth: 0/);
}));

test('gate: the first commit passes and says why', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-gate-'));
  try {
    execFileSync('git', ['init', '-q'], { cwd: dir });
    const { status, stdout } = spawnSync(process.execPath, [BIN, 'gate'], { cwd: dir, encoding: 'utf8' });
    assert.equal(status, 0);
    assert.match(stdout, /first commit/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('gate: renaming a variable in a step of signing in does not block, removing its middleware does', () => repo(({ write, git, gate }) => {
  const step = (name, guard = '') => `${HEAD}app.post('/login/verify', ${guard}async (req, res) => {\n  const ${name} = await auth();\n  if (!${name}) return res.status(401).end();\n  await db.session.update({ data: { done: true } });\n  res.end();\n});\n`;
  write('app.js', step('session'));
  git('commit', '-qam', 'login');
  write('app.js', step('session').replace('await auth()', 'await find(req.body.pending)').replace(/\bsession\b(?!\.)/g, 'pending'));
  const { status, out } = gate(['--base', 'HEAD']);
  assert.equal(status, 0, out);
  write('app.js', step('session', 'requireAuth, '));
  git('commit', '-qam', 'guard');
  write('app.js', `${HEAD}app.post('/login/verify', (req, res) => { res.end(); });\n`);
  assert.equal(gate(['--base', 'HEAD']).status, 1);
}));

test('gate: TLS checks that only a setting turns off do not block', () => repo(({ write, gate }) => {
  write('db.js', "export const ssl = (v) => {\n  if (process.env.DB_ANY_CERT === 'true') {\n    return { rejectUnauthorized: false };\n  }\n  return v;\n};\n");
  assert.equal(gate().status, 0);
  write('db.js', 'export const ssl = { rejectUnauthorized: false };\n');
  assert.equal(gate().status, 1);
  write('db.js', "export const ssl = process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false;\n");
  assert.equal(gate().status, 1);
}));

test('gate: a decorator taken off a sign-in route blocks', () => repo(({ write, git, gate }) => {
  const view = "from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/oauth2/authorize', methods=['POST'])\n@login_required\ndef authorize():\n    db.session.add(Grant())\n    return ''\n";
  write('app.py', view);
  git('add', '.');
  git('commit', '-qm', 'view');
  write('app.py', view.replace('@login_required\n', ''));
  assert.equal(gate(['--base', 'HEAD']).status, 1);
}));

test('gate: a guard taken off the route blocks, also when its handler still looks at the user', () => repo(({ write, git, gate }) => {
  const api = "from fastapi import APIRouter, Depends\nfrom auth import get_verified_user\nrouter = APIRouter()\n\n@router.delete('/comments/{id}')\nasync def remove(id: str, user=Depends(get_verified_user)):\n    if user.role != 'admin' and not owns(user, id):\n        raise HTTPException(status_code=403)\n    Comments.delete(id)\n";
  write('api.py', api);
  write('auth.py', "from fastapi import HTTPException, Request\ndef get_verified_user(request: Request):\n    if not request.state.user:\n        raise HTTPException(status_code=401)\n    return request.state.user\n");
  git('add', '.');
  git('commit', '-qm', 'api');
  write('api.py', api.replace('Depends(get_verified_user)', 'None'));
  const { status, out } = gate(['--base', 'HEAD']);
  assert.equal(status, 1, out);
  assert.match(out, /DELETE \/comments\/\{id\}/);
}));

test('gate: a permission taken off one method of a view class blocks', () => repo(({ write, git, gate }) => {
  const view = "from flask import Flask\nfrom flask_restful import Api, Resource\napp = Flask(__name__)\napi = Api(app)\n\nclass Widget(Resource):\n    decorators = [login_required]\n\n    def get(self, id):\n        return find(id)\n\n    @require_permission('edit_dashboard')\n    def post(self, id):\n        db.session.add(id)\n\napi.add_resource(Widget, '/widgets/<int:id>')\n";
  write('app.py', view);
  git('add', '.');
  git('commit', '-qm', 'view');
  write('app.py', view.replace("    @require_permission('edit_dashboard')\n", ''));
  const { status, out } = gate(['--base', 'HEAD']);
  assert.equal(status, 1, out);
  assert.match(out, /POST \/widgets\/<int:id> no longer asks for permission:edit_dashboard/);
}));

test('gate: routes of a development server in a build configuration are no routes', () => repo(({ write, gate }) => {
  write('webpack.config.js', "module.exports = { devServer: { setupMiddlewares: (m, dev) => { dev.app.delete('/api/groups/:name', (req, res) => { groups.delete(req.params.name); res.end(); }); return m; } } };\n");
  const { status, out } = gate();
  assert.equal(status, 0, out);
}));

test('gate: vulnerable packages and keys made for tests are left to scan, the keys of a provider are not', () => repo(({ dir, write, gate }) => {
  write('package.json', JSON.stringify({ dependencies: { lodash: '4.17.10' } }));
  fs.mkdirSync(path.join(dir, 'tests'));
  const pem = '-----BEGIN RSA ' + 'PRIVATE KEY-----\n' + 'MIIEpAIBAAKCAQEA1c7+9z5Pad7OejecsQ0buSC2KJ5pTzqvJH8kLwXyZ0aBcDeF'.repeat(4) + '\n-----END RSA PRIVATE KEY-----\n';
  write('tests/key.pem', pem);
  let r = gate();
  assert.equal(r.status, 0, r.out);
  write('key.pem', pem);
  assert.equal(gate().status, 1);
  fs.rmSync(path.join(dir, 'key.pem'));
  write('tests/a.js', `const id = '${'AKIA' + 'Q3EGSTVWXJ5MZ7KD'}';\n`);
  assert.equal(gate().status, 1);
}));
