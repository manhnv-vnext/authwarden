import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { runScan } from '../src/index.js';
import { CASES } from './fixtures/labelReviewCases.mjs';

// Each case: [method, path suffix of the route it is about, expected label].
//   'not-protected' — no real auth; labelling it protected would be a silent miss
//   'protected'     — guarded; reporting it would be noise
const WANT = {
  'ex-auth-optional': ['GET', '/admin/stats', 'not-protected'],
  'ex-sessionMiddleware': ['DELETE', '/admin/users/:id', 'not-protected'],
  'ex-passport-session': ['DELETE', '/admin/users/:id', 'not-protected'],
  'ex-array-prefix': ['GET', '/billing/export', 'not-protected'],
  'ex-regex-prefix': ['GET', '/billing/export', 'not-protected'],
  'ex-two-routers-scoped': ['GET', '/admin/stats', 'not-protected'],
  'fastify-encapsulation': ['GET', '/admin/stats', 'not-protected'],
  'fastify-config-auth-false': ['DELETE', '/admin/cache', 'not-protected'],
  'ex-isJWT-validator': ['POST', '/admin/import', 'not-protected'],
  'ex-body-req-user-log': ['DELETE', '/admin/users/:id', 'not-protected'],
  'ex-imported-auth-default': ['DELETE', '/users/:id', 'protected'],
  'ex-auth-router-named-auth': ['GET', '/admin/stats', 'not-protected'],
  'next-sibling-const-bleed': ['GET', '/api/admin/users', 'not-protected'],
  'next-sibling-arrow-bleed': ['POST', '/api/admin/users', 'not-protected'],
  'next-supabase-admin': ['POST', '/api/admin/delete-user', 'not-protected'],
  'next-firebase-admin': ['POST', '/api/admin/users', 'not-protected'],
  'next-clerkMiddleware-default': ['POST', '/api/admin/users', 'not-protected'],
  'next-mw-internal-path-check': ['POST', '/api/admin/users', 'not-protected'],
  'next-matcher-exact': ['POST', '/api/admin/users', 'not-protected'],
  'next-matcher-group': ['POST', '/api/admin/users', 'not-protected'],
  'next-matcher-charclass': ['POST', '/api/admin/users', 'not-protected'],
  'next-mw-wrong-location': ['POST', '/api/admin/users', 'not-protected'],
  'next-nextauth-reexport': ['POST', '/api/admin/users', 'protected'],
  'next-server-action-authorUpdate': ['ACTION', 'deletePost()', 'not-protected'],
  'py-depends-author': ['DELETE', '/admin/posts/{id}', 'not-protected'],
  'py-depends-admin-settings': ['POST', '/admin/reindex', 'not-protected'],
  'py-optional-user': ['DELETE', '/admin/cache', 'not-protected'],
  'py-include-router-deps': ['DELETE', '/users/{id}', 'protected'],
  'cs-class-allowanon-method-authorize': ['DELETE', '/api/admin/users/{id}', 'not-protected'],
  'cs-group-name-reuse': ['DELETE', '/admin/cache', 'not-protected'],
  'cs-fallback-null-default': ['DELETE', '/api/admin/users/{id}', 'not-protected'],
  'cs-raw-string-fallback': ['DELETE', '/api/admin/users/{id}', 'not-protected'],
  'java-permitall-constant': ['DELETE', '/api/admin/users/{id}', 'not-protected'],
  'java-preauthorize-permitall': ['DELETE', '/api/admin/users/{id}', 'not-protected'],
  'java-monorepo-other-service': ['DELETE', '/api/admin/users/{id}', 'not-protected'],
  'java-securityMatcher': ['POST', '/admin/shutdown', 'not-protected'],
  'java-web-ignoring': ['DELETE', '/api/admin/users/{id}', 'not-protected'],
  'java-mid-wildcard': ['DELETE', '/api/v1/admin/users/{id}', 'not-protected'],
  'cs-inherited-authorize': ['DELETE', '/api/admin/users/{id}', 'protected'],
  'flask-login-required': ['POST', '/admin/users/delete', 'protected'],
  'cs-nested-group': ['DELETE', '/users/{id}', 'protected'],
  'ex-prefix-wildcard': ['DELETE', '/admin/users/:id', 'protected'],
  'ex-camelcase-identity-check': ['POST', '/admin/erase', 'protected']
};

test('every review case has an expectation', () => {
  assert.deepEqual(CASES.map(c => c.name).sort(), Object.keys(WANT).sort());
});

for (const c of CASES) {
  const [method, suffix, want] = WANT[c.name];
  test(`label review: ${c.name} -> ${want}`, async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-label-'));
    try {
      for (const [rel, content] of Object.entries(c.files)) {
        const full = path.join(dir, rel);
        fs.mkdirSync(path.dirname(full), { recursive: true });
        fs.writeFileSync(full, content);
      }
      const r = await runScan(dir, {});
      // A router that is mounted twice gives two entries: the least protected one counts
      const found = r.routes.filter(x => x.method === method && String(x.path).endsWith(suffix));
      const route = found.find(x => x.auth !== 'protected') || found[0];
      assert.ok(route, `route ${method} ${suffix} not inventoried; got ${r.routes.map(x => x.method + ' ' + x.path).join(', ')}`);
      if (want === 'protected') assert.equal(route.auth, 'protected', `${route.evidence}`);
      else assert.notEqual(route.auth, 'protected', `wrongly protected by: ${route.evidence}`);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
}

test('route labelling stays linear on a file with thousands of routes', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-label-'));
  try {
    const lines = [];
    for (let i = 0; i < 20000; i++) lines.push(`app.get('/r${i}', (req, res) => res.send('${i}'));`);
    fs.mkdirSync(path.join(dir, 'src'));
    fs.writeFileSync(path.join(dir, 'src', 'big.js'), lines.join('\n') + '\n');
    const started = Date.now();
    const r = await runScan(dir, {});
    assert.equal(r.routes.length, 20000);
    assert.ok(Date.now() - started < 4000, `took ${Date.now() - started} ms`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
