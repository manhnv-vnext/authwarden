import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runScan } from '../src/index.js';

async function scan(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-testsrc-'));
  try {
    for (const [name, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), content);
    }
    const { routes, findings } = await runScan(dir, {});
    return { routes: routes.map(r => `${r.method} ${r.path} ${r.auth} ${r.file}`).sort(), auth: findings.filter(f => /^AUTH-/.test(f.ruleId)) };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const ROUTER = "const express = require('express');\nconst router = express.Router();\nrouter.post('/orders', (req, res) => { save(req.body); res.end(); });\nmodule.exports = router;\n";
const mounted = (use) => `const express = require('express');\nconst orders = require('./orders');\nconst app = express();\n${use}\n`;

test('routes set up in *.spec / *.test files are not routes of the application', async () => {
  const demo = "const app = require('express')();\napp.post('/chat', (req, res) => { save(req.body); res.end(); });\n";
  for (const name of ['src/chat.spec.js', 'src/chat.test.ts', 'src/chat.spec.tsx', 'src/chat.test.mjs']) {
    assert.deepEqual(await scan({ [name]: demo }), { routes: [], auth: [] }, name);
  }
  assert.equal((await scan({ 'src/spec.js': demo, 'src/latest.js': demo })).routes.length, 2);
});

test('a Next.js page router file is a route whatever its name', async () => {
  const { routes } = await scan({ 'pages/api/speed.test.ts': 'export default async function handler(req, res) { await db.run.create({ data: req.body }); res.end(); }\n' });
  assert.equal(routes.length, 1);
});

test('a guard that only a test puts in front of a router does not protect it', async () => {
  for (const spec of ['src/orders.spec.js', 'src/orders.test.js']) {
    const { routes, auth } = await scan({ 'src/orders.js': ROUTER, [spec]: mounted("app.use('/api', requireAuth, orders);") });
    assert.deepEqual(routes, ['POST /api/orders unprotected src/orders.js'], spec);
    assert.equal(auth.length, 1);
  }
});

test('a test that mounts a router without its guard does not make it unprotected', async () => {
  const { routes, auth } = await scan({
    'src/orders.js': ROUTER,
    'src/index.js': mounted("app.use('/api', requireAuth, orders);"),
    'src/orders.spec.js': mounted("app.use('/', orders);")
  });
  assert.deepEqual(routes, ['POST /api/orders protected src/orders.js']);
  assert.deepEqual(auth, []);
});
