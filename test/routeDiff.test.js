import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { diffRoutes, diffMarkdown, lostRequirements } from '../src/routes/diff.js';
import { toOpenApi } from '../src/routes/openapi.js';

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'authwarden.js');
const r = (method, p, auth, more = {}) => ({ method, path: p, auth, evidence: 'e', file: 'a.js', line: 1, framework: 'Express', ...more });
const kinds = (a, b) => diffRoutes(a, b).map(d => `${d.change} ${d.method} ${d.path}`);

test('diff: every kind of change', () => {
  assert.deepEqual(kinds([r('GET', '/a', 'protected')], [r('GET', '/a', 'unprotected')]), ['auth-removed GET /a']);
  assert.deepEqual(kinds([r('GET', '/a', 'protected')], [r('GET', '/a', 'unknown')]), ['auth-unclear GET /a']);
  assert.deepEqual(kinds([r('GET', '/a', 'unprotected')], [r('GET', '/a', 'protected')]), ['auth-added GET /a']);
  assert.deepEqual(kinds([], [r('GET', '/a', 'protected'), r('GET', '/b', 'unknown')]), ['added-open GET /b', 'added GET /a']);
  assert.deepEqual(kinds([r('GET', '/a', 'protected')], []), ['removed GET /a']);
  assert.deepEqual(kinds([r('GET', '/a', 'protected')], [r('GET', '/a', 'protected', { proxyOnly: true })]), ['auth-unclear GET /a']);
});

test('diff: another line, file or parameter name is no change', () => {
  assert.deepEqual(kinds([r('GET', '/a/:id', 'protected')], [r('GET', '/a/{user_id}', 'protected', { file: 'b.py', line: 9 })]), []);
});

test('diff: two routes with one path are compared file by file', () => {
  const a = [r('GET', '/a', 'protected', { file: 'x.js' }), r('GET', '/a', 'unprotected', { file: 'y.js' })];
  assert.deepEqual(kinds(a, [a[1], a[0]]), []);
  assert.deepEqual(kinds(a, [a[1], { ...a[0], auth: 'unprotected' }]), ['auth-removed GET /a']);
  assert.deepEqual(kinds(a, [a[0]]), ['removed GET /a']);
});

test('diff: a requirement is lost, or only narrower', () => {
  assert.deepEqual(lostRequirements(['role:admin'], []), ['role:admin']);
  assert.deepEqual(lostRequirements(['role:admin'], ['role:admin|user']), ['role:admin']);
  assert.deepEqual(lostRequirements(['role:admin|user'], ['role:admin']), []);
  assert.deepEqual(lostRequirements(['role:admin'], ['permission:admin']), ['role:admin']);
  assert.deepEqual(lostRequirements(['scope:read', 'scope:write'], ['scope:read']), ['scope:write']);
});

test('diff: scanned code cannot break out of the Markdown table', () => {
  const text = diffMarkdown(diffRoutes([], [r('GET', '/a`|<img src=x>\n# x', 'unknown')]), 'main');
  assert.ok(!/^# x/m.test(text));
  assert.ok(text.includes("a'\\|<img"));
});

test('OpenAPI: parameters, doubled routes and routes without a URL', () => {
  const { document, left } = toOpenApi([
    r('GET', '/a/:id/b/<int:id>', 'protected', { requires: ['role:admin'] }), r('GET', '/f/[...path]', 'unknown'), r('ANY', '/w/*', 'unprotected'),
    r('POST', '/a', 'protected'), r('POST', '/a', 'unprotected'), r('QUERY', 'users', 'protected')
  ]);
  assert.deepEqual(Object.keys(document.paths).sort(), ['/a', '/a/{id}/b/{id2}', '/f/{path}', '/w/{wildcard}']);
  assert.deepEqual(document.paths['/a'].post.security, []);
  assert.deepEqual(document.paths['/a/{id}/b/{id2}'].get.security, [{ caller: [] }]);
  assert.equal(document.paths['/f/{path}'].get.security, undefined);
  assert.equal(left.length, 1);
});

const app = (guards, more = '') => `const express = require('express');
const app = express();
function requireAuth(req, res, next) { if (!req.session.user) return res.status(401).end(); next(); }
app.get('/reports', ${guards}(req, res) => res.json(all()));
${more}
`;

function repo(run) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-diff-'));
  const git = (...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', ...args], { cwd: dir, stdio: 'pipe', encoding: 'utf8' });
  const write = (text) => fs.writeFileSync(path.join(dir, 'app.js'), text);
  const env = { ...process.env, GITHUB_STEP_SUMMARY: '' };
  const aw = (...args) => spawnSync(process.execPath, [BIN, ...args], { cwd: dir, encoding: 'utf8', env });
  try {
    git('init', '-q', '-b', 'main');
    write(app("requireAuth, requireRole('admin'), "));
    git('add', '.');
    git('commit', '-qm', 'one');
    run({ dir, git, write, aw });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('routes --diff: a check that is taken away fails, also on GET', () => repo(({ write, aw, git }) => {
  assert.equal(aw('routes', '.', '--diff', 'main').status, 0);
  write(app(''));
  const out = aw('routes', '.', '--diff', 'main', '--format', 'json');
  assert.equal(out.status, 1);
  assert.equal(JSON.parse(out.stdout).changes[0].change, 'auth-removed');
  assert.equal(git('status', '--porcelain').trim(), 'M app.js', 'the index is not touched');
  write(app('requireAuth, '));
  const wider = JSON.parse(aw('routes', '--diff=main', '--format=json').stdout);
  assert.deepEqual(wider.changes.map(d => [d.change, d.lost]), [['access-widened', ['role:admin']]]);
  assert.equal(wider.failed, true);
}));

test('routes --diff: compared with where the branch began, not with what came to main later', () => repo(({ write, aw, git }) => {
  git('checkout', '-qb', 'work');
  git('checkout', '-q', 'main');
  write(app("requireAuth, requireRole('admin'), ", "app.get('/later', requireAuth, (req, res) => res.end());"));
  git('commit', '-qam', 'two');
  git('checkout', '-q', 'work');
  assert.deepEqual(JSON.parse(aw('routes', '--diff', 'main', '--format', 'json').stdout).changes, []);
}));

test('routes --diff: --fail-on, a saved inventory and what cannot be compared', () => repo(({ write, aw }) => {
  assert.equal(aw('routes', '--format', 'json', '--output', 'base.json').status, 0);
  write(app("requireAuth, requireRole('admin'), ", "app.post('/open', (req, res) => res.end());"));
  assert.equal(aw('routes', '--diff', 'base.json').status, 0);
  assert.equal(aw('routes', '--diff', 'base.json', '--fail-on', 'auth-removed,added-open').status, 1);
  assert.equal(aw('routes', '--diff', 'base.json', '--fail-on', 'high').status, 2);
  assert.equal(aw('routes', '--diff', 'no-such-ref').status, 2);
  assert.equal(aw('scan', '--diff', 'main').status, 2);
  assert.match(aw('routes', '--diff', 'main', '--format', 'markdown').stdout, /added-open/);
}));
