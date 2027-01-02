import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { runScan } from '../src/index.js';

const L = (...l) => l.join('\n') + '\n';

async function scan(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-review3-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const full = path.join(dir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content);
    }
    return await runScan(dir, {});
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
const route = (r, method, p) => r.routes.find(x => x.method === method && x.path === p);
const auth001 = (r) => r.findings.filter(f => f.ruleId === 'AUTH-001');

// ───────────── ASP.NET Core ─────────────

test('C# actions with nullable/array return types, extra modifiers and attribute lists are inventoried', async () => {
  const r = await scan({ 'Controllers/UsersController.cs': L(
    'using Microsoft.AspNetCore.Mvc;',
    '[ApiController]',
    '[Route("api/users")]',
    'public class UsersController : ControllerBase {',
    '  [HttpDelete("{id}")]',
    '  public async Task<ActionResult<UserDto?>> RemoveUser(int id) { return Ok(); }',
    '  [HttpPost("purge"), AllowAnonymous]',
    '  public IActionResult Purge() { return Ok(); }',
    '  [HttpPut("x")]',
    '  public virtual IActionResult Update() { return Ok(); }',
    '  [HttpGet("names")]',
    '  public ActionResult<string[]> Names() { return Ok(); }',
    '  [HttpGet("over")]',
    '  public override sealed IActionResult Over() { return Ok(); }',
    '}'
  ) });
  for (const [m, p] of [['DELETE', '/api/users/{id}'], ['POST', '/api/users/purge'], ['PUT', '/api/users/x'], ['GET', '/api/users/names'], ['GET', '/api/users/over']]) {
    const x = route(r, m, p);
    assert.ok(x, `${m} ${p} expected in ${JSON.stringify(r.routes.map(y => [y.method, y.path]))}`);
    assert.equal(x.auth, 'unprotected');
  }
  assert.equal(route(r, 'POST', '/api/users/purge').evidence, '[AllowAnonymous]');
});

test('C# AllowAnonymous in the same attribute list as the verb beats a controller [Authorize]', async () => {
  const r = await scan({ 'Controllers/AdminController.cs': L(
    '[ApiController]',
    '[Authorize]',
    '[Route("api/admin")]',
    'public class AdminController : ControllerBase {',
    '  [HttpPost("purge"), AllowAnonymous]',
    '  public IActionResult Purge() { return Ok(); }',
    '  [HttpGet("stats")]',
    '  public IActionResult Stats() { return Ok(); }',
    '  [AllowAnonymous, HttpDelete("wipe")]',
    '  public IActionResult Wipe() { return Ok(); }',
    '}'
  ) });
  assert.equal(route(r, 'POST', '/api/admin/purge')?.auth, 'unprotected');
  assert.equal(route(r, 'DELETE', '/api/admin/wipe')?.auth, 'unprotected');
  assert.equal(route(r, 'GET', '/api/admin/stats')?.auth, 'protected');
  assert.equal(auth001(r).length, 2);
});

test('C# [controller] and [action] route tokens are substituted', async () => {
  const r = await scan({ 'Controllers/AdminController.cs': L(
    '[ApiController]',
    '[Route("api/[controller]")]',
    'public class AdminController : ControllerBase {',
    '  [HttpGet("users")]',
    '  public IActionResult Users() { return Ok(); }',
    '}',
    '[ApiController]',
    '[Route("api/[Controller]/[action]")]',
    'public class ReportsController : ControllerBase {',
    '  [HttpGet]',
    '  public IActionResult Daily() { return Ok(); }',
    '}'
  ) });
  assert.ok(route(r, 'GET', '/api/Admin/users'), JSON.stringify(r.routes.map(y => y.path)));
  assert.ok(route(r, 'GET', '/api/Reports/Daily'), JSON.stringify(r.routes.map(y => y.path)));
  assert.equal(auth001(r).length, 1);
  assert.match(auth001(r)[0].title, /\/api\/Admin\/users/);
});

// ───────────── Express ─────────────

test('Express routes on a custom-named express.Router() variable are inventoried', async () => {
  const r = await scan({
    'routes/admin.js': L(
      "const express = require('express');",
      'const adminRouter = express.Router();',
      "adminRouter.delete('/admin/users/:id', (req, res) => res.end());",
      'module.exports = adminRouter;'
    ),
    'routes/secure.js': L(
      "const { Router } = require('express');",
      "const { requireAuth } = require('./auth');",
      'const api = Router();',
      'api.use(requireAuth);',
      "api.delete('/admin/items/:id', (req, res) => res.end());"
    ),
    'routes/auth.js': L('exports.requireAuth = (req, res, next) => { if (!req.user) return res.status(401).end(); next(); };'),
    'server.js': L(
      "const fastify = require('fastify');",
      'const server = fastify();',
      "server.post('/admin/reset', async () => ({}));"
    )
  });
  const a = route(r, 'DELETE', '/admin/users/:id');
  assert.ok(a, JSON.stringify(r.routes.map(y => [y.method, y.path])));
  assert.equal(a.auth, 'unprotected');
  assert.equal(route(r, 'DELETE', '/admin/items/:id')?.auth, 'protected');
  assert.equal(route(r, 'POST', '/admin/reset')?.auth, 'unprotected');
  assert.equal(route(r, 'POST', '/admin/reset')?.framework, 'Fastify');
  const files = auth001(r).map(f => f.file).sort();
  assert.deepEqual(files, ['routes/admin.js', 'server.js']);
});

test('router.route(p).all(auth) protects the verbs chained after it', async () => {
  const r = await scan({
    'routes/users.js': L(
      "const router = require('express').Router();",
      "const { requireAuth } = require('./auth');",
      "router.route('/admin/users/:id').all(requireAuth).get((req, res) => res.json({})).delete((req, res) => res.end());",
      "router.route('/admin/open').get((req, res) => res.end()).all(requireAuth).post((req, res) => res.end());",
      'module.exports = router;'
    ),
    'routes/auth.js': L('exports.requireAuth = (req, res, next) => (req.user ? next() : res.status(401).end());')
  });
  assert.equal(route(r, 'GET', '/admin/users/:id')?.auth, 'protected');
  assert.equal(route(r, 'DELETE', '/admin/users/:id')?.auth, 'protected');
  // .all() runs only for the verbs registered after it
  assert.equal(route(r, 'GET', '/admin/open')?.auth, 'unprotected');
  assert.equal(route(r, 'POST', '/admin/open')?.auth, 'protected');
  assert.equal(auth001(r).length, 1);
});

// ───────────── Flask ─────────────

test('Flask view check is found after a trailing comment on the def line and in CRLF files', async () => {
  const view = (eol) => [
    'from flask import Flask, abort',
    'from flask_login import current_user',
    'app = Flask(__name__)',
    "@app.route('/admin/stats')",
    'def stats():  # admins only',
    '    if not current_user.is_authenticated:',
    '        abort(401)',
    "    return 'ok'",
    "@app.route('/admin/typed')",
    'def typed(x: int = 1) -> str:',
    '    if not current_user.is_authenticated:',
    '        abort(401)',
    "    return 'ok'",
    ''
  ].join(eol);
  for (const eol of ['\n', '\r\n']) {
    const r = await scan({ 'app.py': view(eol) });
    assert.equal(route(r, 'GET', '/admin/stats')?.auth, 'protected', JSON.stringify(eol));
    assert.equal(route(r, 'GET', '/admin/typed')?.auth, 'protected', JSON.stringify(eol));
    assert.equal(auth001(r).length, 0);
  }
});

test('Flask before_request hook in a CRLF file guards its blueprint', async () => {
  const r = await scan({ 'admin.py': [
    'from flask import Blueprint, abort',
    'from flask_login import current_user',
    "bp = Blueprint('admin', __name__, url_prefix='/admin')",
    '@bp.before_request',
    'def check():  # every admin view',
    '    if not current_user.is_authenticated:',
    '        abort(401)',
    "@bp.route('/users')",
    'def users():',
    "    return 'ok'",
    ''
  ].join('\r\n') });
  assert.equal(route(r, 'GET', '/admin/users')?.auth, 'protected');
  assert.equal(auth001(r).length, 0);
});

// ───────────── Next.js App Router ─────────────

test('App Router handler with an object return-type annotation is judged by its body', async () => {
  const r = await scan({
    'app/api/admin/purge/route.ts': L(
      "import { getServerSession } from 'next-auth';",
      "import { authOptions } from '@/lib/auth';",
      'export async function POST(req: Request): Promise<{ ok: boolean }> {',
      '  const session = await getServerSession(authOptions);',
      "  if (!session) return new Response('no', { status: 401 });",
      '  return Response.json({ ok: true });',
      '}'
    ),
    'app/api/admin/wipe/route.ts': L(
      'export async function DELETE(req: Request): Promise<{ ok: boolean }> {',
      '  return Response.json({ ok: true });',
      '}'
    ),
    'app/api/admin/list/route.ts': L(
      "import { getServerSession } from 'next-auth';",
      'const handler = async function (req: Request): Promise<{ items: string[] }> {',
      '  const session = await getServerSession();',
      "  if (!session) return new Response('no', { status: 401 });",
      '  return Response.json({ items: [] });',
      '};',
      'export { handler as GET };'
    ),
    'app/api/admin/edit/route.ts': L(
      "import { getServerSession } from 'next-auth';",
      'const edit = async (req: Request): Promise<{ ok: boolean }> => {',
      '  const session = await getServerSession();',
      "  if (!session) return new Response('no', { status: 401 });",
      '  return Response.json({ ok: true });',
      '};',
      'export { edit as PUT };'
    )
  });
  assert.equal(route(r, 'PUT', '/api/admin/edit')?.auth, 'protected');
  assert.equal(route(r, 'POST', '/api/admin/purge')?.auth, 'protected');
  assert.equal(route(r, 'GET', '/api/admin/list')?.auth, 'protected');
  assert.equal(route(r, 'DELETE', '/api/admin/wipe')?.auth, 'unprotected');
  assert.deepEqual(auth001(r).map(f => f.file), ['app/api/admin/wipe/route.ts']);
});
