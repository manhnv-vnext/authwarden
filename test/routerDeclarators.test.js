import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runScan } from '../src/index.js';

async function routesOf(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-declarators-'));
  try {
    for (const [name, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), text);
    }
    return (await runScan(dir, {})).routes.map(r => `${r.method} ${r.path} ${r.auth}`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
const file = (declaration, head = "const express = require('express');\nconst { Router } = express;") =>
  ({ 'routes.js': `${head}\nmodule.exports = (ctx) => {\n  ${declaration}\n  r.post('/orders', (req, res) => { save(req.body); res.end(); });\n  return r;\n};\n` });

for (const [name, declaration] of Object.entries({
  'after a destructuring in the same const': 'const { db, tx } = ctx, r = Router();',
  'between two other declarations': 'const { db } = ctx, { level } = db, r = Router(), auth = ctx.requireAuth;',
  'on a line of its own': 'const db = ctx.db,\n    r = express.Router();',
  'assigned after let': 'let r;\n  r = express.Router();',
  'an express() app in a list': 'var db = ctx.db, r = express();'
})) {
  test(`routes are found when the router is declared ${name}`, async () => {
    assert.deepEqual(await routesOf(file(declaration)), ['POST /orders unprotected']);
  });
}

test('a guard on such a router counts', async () => {
  assert.deepEqual(await routesOf(file('const { db } = ctx, r = Router();\n  r.use(ctx.requireAuth);')), ['POST /orders protected']);
});

test("another library's Router and a router in a comment are not Express routers", async () => {
  assert.deepEqual(await routesOf(file('const { db } = ctx, r = Router();', "const { Router } = require('some-client-router');")), []);
  assert.deepEqual(await routesOf(file('// const a = 1, r = Router();\n  const r = ctx.api;')), []);
});

test('route files required in one var list keep their prefix and guard', async () => {
  assert.deepEqual(await routesOf({
    'app.js': "var express = require('express'),\n    users = require('./routes/users'),\n    app = express();\napp.use('/users', requireAuth, users);\n",
    'routes/users.js': "var express = require('express'), router = express.Router();\nrouter.post('/', (req, res) => { save(req.body); res.end(); });\nmodule.exports = router;\n"
  }), ['POST /users protected']);
});
