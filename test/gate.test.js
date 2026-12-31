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
