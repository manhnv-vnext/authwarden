import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'authwarden.js');
const clean = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(?:GITHUB_|INPUT_|CI$|CI_|GIT_|AUTHWARDEN_)/.test(k)));

/** A repository whose main has `before`, and a branch with the commits of `changes` on it; null deletes a file. */
function repo(before, changes, run) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-moves-'));
  const dir = path.join(base, 'app');
  fs.mkdirSync(dir);
  const git = (...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...args], { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
  const write = (files) => {
    for (const [name, text] of Object.entries(files)) {
      const full = path.join(dir, name);
      if (text === null) { fs.rmSync(full); continue; }
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, text);
    }
  };
  const commit = (files) => { write(files); git('add', '-Af'); git('commit', '-qm', 'c'); };
  const aw = (args = ['gate'], { env = {}, cwd = dir } = {}) => {
    const { status, stdout, stderr } = spawnSync(process.execPath, [BIN, ...args], { cwd, encoding: 'utf8', env: { ...clean, NO_COLOR: '1', ...env } });
    return { status, out: stdout + stderr };
  };
  try {
    git('init', '-q', '-b', 'main');
    commit(before);
    git('checkout', '-qb', 'work');
    for (const c of changes) commit(c);
    return run({ base, dir, git, write, commit, aw });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}
/** What the gate says about one change: [exit code, output]. */
const gate = (before, change, args = []) => repo(before, [change], ({ aw }) => { const { status, out } = aw(['gate', ...args]); return [status, out]; });
const passes = ([status, out]) => { assert.equal(status, 0, out); assert.doesNotMatch(out, /LOOK AT THIS/); };
const looks = ([status, out], text) => { assert.equal(status, 0, out); assert.match(out, /LOOK AT THIS/); assert.match(out, text); };
const blocks = ([status, out], text) => { assert.equal(status, 1, out); assert.match(out, text); };
const stops = ([status, out], text) => { assert.equal(status, 2, out); assert.match(out, text); };

const AUTH = `exports.requireAuth = (req, res, next) => { if (!req.user) return res.status(401).end(); next(); };
exports.requireRole = (role) => (req, res, next) => { if (req.user.role !== role) return res.status(403).end(); next(); };
`;
const USES_AUTH = "const { requireAuth, requireRole } = require('./auth');\n";
const lost = /DELETE \S+ no longer asks for role:admin/;

test('a role may stand at the route or at the mount of its router', () => {
  const app = (guards) => `const app = require('express')();\n${USES_AUTH}app.use('/admin', ${guards}require('./users'));\napp.listen(3);\n`;
  const users = (guards) => `const router = require('express').Router();\n${USES_AUTH}router.delete('/users/:id', ${guards}remove);\nmodule.exports = router;\n`;
  const all = "requireAuth, requireRole('admin'), ";
  const atRoute = { 'auth.js': AUTH, 'app.js': app(''), 'users.js': users(all) };
  const atMount = { 'auth.js': AUTH, 'app.js': app(all), 'users.js': users('') };
  passes(gate(atRoute, atMount));
  passes(gate(atMount, atRoute));
  blocks(gate(atMount, { 'app.js': app('requireAuth, ') }), lost);
  blocks(gate(atRoute, { 'users.js': users('requireAuth, ') }), lost);
});

test('a role in front of a path, of another path, and of one that cannot be read', () => {
  const app = (use, guards) => ({ 'auth.js': AUTH, 'app.js': `const app = require('express')();\n${USES_AUTH}${use}\napp.delete('/admin/users/:id', ${guards}remove);\n` });
  const before = app('', "requireAuth, requireRole('admin'), ");
  passes(gate(before, app("app.use('/admin', requireAuth, requireRole('admin'));", '')));
  blocks(gate(before, app("app.use('/other', requireRole('admin'));", 'requireAuth, ')), lost);
  looks(gate(before, app("app.use(config.adminPath, requireRole('admin'));", 'requireAuth, ')), /app\.js:3 asks for it now; whether that covers this route could not be told/);
});

test('a role given by a name that is not read', () => {
  const app = (guards) => ({ 'auth.js': AUTH, 'app.js': `const app = require('express')();\n${USES_AUTH}const { ADMIN } = require('./roles');\napp.delete('/x/:id', ${guards}, remove);\n` });
  const before = app("requireAuth, requireRole('admin')");
  looks(gate(before, app('requireAuth, requireRole(ADMIN)')), /asked for role:admin before; what requireRole\(\) asks for now could not be read/);
  blocks(gate(before, app('requireAuth, requireScope(ADMIN)')), lost);
  blocks(gate(before, app("requireAuth, requireRole('user')")), lost);
});

test('policies for browsers are not asked of a caller', () => {
  const app = (headers) => ({ 'auth.js': AUTH, 'app.js': `const app = require('express')();\nconst helmet = require('helmet');\n${USES_AUTH}app.use(helmet(${headers}));\napp.use('/admin', requireAuth, require('./users'));\n`, 'users.js': "const router = require('express').Router();\nrouter.delete('/users/:id', remove);\nmodule.exports = router;\n" });
  passes(gate(app("{ referrerPolicy: { policy: 'no-referrer' }, contentSecurityPolicy: { directives: { connectSrc: ['wss://*'] } } }"), app('')));
});

test('a role in FastAPI: at the route, its router and include_router', () => {
  const deps = `from fastapi import Header, HTTPException
def get_user(authorization: str = Header(None)):
    if not check(authorization):
        raise HTTPException(401)
def require_admin(authorization: str = Header(None)):
    if not check(authorization):
        raise HTTPException(403)
`;
  const project = (route, router, include) => ({
    'deps.py': deps,
    'items.py': `from fastapi import APIRouter, Depends\nfrom deps import get_user, require_admin\nrouter = APIRouter(prefix="/items"${router})\n@router.delete("/{id}"${route})\ndef remove(id: int):\n    return db.delete(id)\n`,
    'main.py': `from fastapi import Depends, FastAPI\nfrom items import router\nfrom deps import get_user, require_admin\napp = FastAPI()\napp.include_router(router${include})\n`
  });
  const admin = ', dependencies=[Depends(require_admin)]';
  const user = ', dependencies=[Depends(get_user)]';
  passes(gate(project(admin, '', ''), project('', '', admin)));
  passes(gate(project(admin, '', ''), project('', admin, '')));
  passes(gate(project('', '', admin), project(admin, '', '')));
  const at = (place, guard) => project(...[0, 1, 2].map(i => i === place ? guard : ''));
  for (const place of [0, 1, 2]) blocks(gate(at(place, admin), at(place, user)), lost);
});

test('a role in Laravel: at the route, in a group, and in a group of another file', () => {
  const route = "Route::delete('/users/{id}', [UserController::class, 'destroy'])";
  const own = { 'routes/api.php': `<?php\n${route}->middleware(['auth', 'role:admin']);\n` };
  const group = (list) => ({ 'routes/api.php': `<?php\nRoute::middleware([${list}])->group(function () {\n    ${route};\n});\n` });
  passes(gate(own, group("'auth', 'role:admin'")));
  passes(gate(group("'auth', 'role:admin'"), own));
  blocks(gate(group("'auth', 'role:admin'"), group("'auth'")), lost);
  const files = (list, guard) => ({ 'routes/web.php': `<?php\nRoute::middleware([${list}])->group(base_path('routes/admin.php'));\n`, 'routes/admin.php': `<?php\n${route}${guard};\n` });
  looks(gate(files("'auth'", "->middleware('role:admin')"), files("'auth', 'role:admin'", '')), /routes\/web\.php:2 asks for it now/);
  looks(gate(files("'auth', 'role:admin'", ''), files("'auth'", '')), /role:admin is not asked for any more/);
});

test('emptied guards block, whatever their labels say', () => {
  const app = { 'app.js': "const { requireAuth } = require('./auth');\nconst app = require('express')();\napp.delete('/x/:id', requireAuth, remove);\n" };
  const guard = (args, body) => ({ 'auth.js': `exports.requireAuth = (${args}) => {\n${body}};\n` });
  const good = { ...app, ...guard('req, res, next', '  if (!req.user) return res.status(401).end();\n  next();\n') };
  const says = /requireAuth turns nobody away any more\n\s+auth\.js:1\n\s+it is in front of 1 route, such as DELETE \/x\/:id/;
  blocks(gate(good, guard('req, res, next', '  next();\n')), says);
  blocks(gate(good, guard('req, res, done', '  done();\n')), says);
  blocks(gate(good, guard('req, res, done', '  req.user = { id: 1 };\n  done();\n')), says);
  passes(gate(good, guard('req, res, done', "  if (!req.user) return res.status(401).json({ error: 'sign in' });\n  done();\n")));
  // A check of the body that is gone says nothing about the caller
  const valid = (body) => ({ 'valid.js': `exports.validateBody = (req, res, next) => {\n${body}  next();\n};\n` });
  passes(gate({ ...good, ...valid('  if (!req.body.x) return res.status(400).end();\n'), 'app.js': app['app.js'].replace('requireAuth, remove', "requireAuth, require('./valid').validateBody, remove") }, valid('')));
});

test('emptied guards in Python', () => {
  const flask = (check) => ({
    'auth.py': `from functools import wraps\nfrom flask import abort, session\ndef login_required(f):\n    @wraps(f)\n    def inner(*args, **kwargs):\n${check}        return f(*args, **kwargs)\n    return inner\n`,
    'app.py': 'from flask import Flask\nfrom auth import login_required\napp = Flask(__name__)\n@app.route("/x/<int:id>", methods=["DELETE"])\n@login_required\ndef remove(id):\n    return db.delete(id)\n'
  });
  blocks(gate(flask('        if not session.get("user"):\n            abort(401)\n'), flask('')), /login_required turns nobody away/);
  passes(gate(flask('        if not session.get("user"):\n            abort(401)\n'), flask('        if "user" not in session:\n            abort(401)\n')));
  const fastapi = (body) => ({
    'deps.py': `from fastapi import Header, HTTPException\ndef get_current_user(authorization: str = Header(None)):\n${body}`,
    'main.py': 'from fastapi import Depends, FastAPI\nfrom deps import get_current_user\napp = FastAPI()\n@app.delete("/x/{id}")\ndef remove(id: int, user=Depends(get_current_user)):\n    return db.delete(id)\n'
  });
  const good = fastapi('    if not authorization:\n        raise HTTPException(401)\n    return decode(authorization)\n');
  blocks(gate(good, fastapi('    return {"id": 1}\n')), /DELETE \/x\/\{id\} lost its check|turns nobody away/);
  blocks(gate(good, fastapi('    return User(id=1)\n')), /get_current_user turns nobody away/);
  const proven = fastapi('    try:\n        return jwt.decode(authorization, KEY, algorithms=["HS256"])\n    except jwt.PyJWTError:\n        raise HTTPException(401)\n');
  blocks(gate(proven, fastapi('    return {"id": 1}\n')), /lost its check|turns nobody away/);
  blocks(gate(proven, fastapi('    pass\n')), /lost its check|turns nobody away/);
  blocks(gate(good, fastapi('    pass\n')), /lost its check|turns nobody away/);
  passes(gate(good, proven));
});

test('new routes in files that the scanner leaves out are named, guarded ones that vanish into them stop the gate', () => {
  const app = "const app = require('express')();\nconst { requireAuth } = require('./auth');\napp.get('/api/me', requireAuth, me);\n";
  const before = { 'auth.js': AUTH, 'app.js': app };
  const more = "module.exports = (app) => {\napp.post('/api/admin/export', (req, res) => res.json(db.all()));\n};\n";
  for (const args of [[], ['--untrusted']]) looks(gate(before, { 'build/x.js': more }, args), /1 new route not judged, such as POST \/api\/admin\/export\s+build\/x\.js:2/);
  looks(gate(before, { 'x.min.js': more }), /POST \/api\/admin\/export\s+x\.min\.js/);
  looks(gate(before, { 'x.js': more + 'a(b);'.repeat(12000) }), /POST \/api\/admin\/export\s+x\.js/);
  passes(gate(before, { 'dist/page.js': "fetch('/api/me');\n", 'dist/lib.min.js': 'a(b);'.repeat(12000) }));
  passes(gate({ ...before, 'dist/x.js': more }, { 'dist/x.js': more + '// built again\n' }));
  stops(gate(before, { 'app.js': null, 'build/server.js': app + '// other\n'.repeat(60) }), /build\/server\.js now, which the scanner leaves out/);
});

test('a router at "/" is not the router of another file', () => {
  const router = (name, guard, body) => `const router = require('express').Router();\nconst { requireAuth } = require('../auth');\nconst ${name} = require('../models/${name}');\n// ${name}\nrouter.get('/', ${guard}async (req, res) => {\n${body}\n});\nmodule.exports = router;\n`;
  const users = router('users', 'requireAuth, ', '  const page = Number(req.query.page || 1);\n  const rows = await users.find({}).skip(page * 20).limit(20);\n  res.json({ rows, total: await users.count(), page });');
  const health = router('db', '', '  try { await db.ping(); } catch (e) { return res.json({ ok: false }); }\n  const { rss } = process.memoryUsage();\n  res.json({ ok: true, rss, up: process.uptime() });');
  passes(gate({ 'auth.js': AUTH, 'routes/users.js': users }, { 'routes/users.js': null, 'routes/health.js': health }));
  passes(gate({ 'auth.js': AUTH, 'routes/a.js': users, 'routes/b.js': health }, { 'routes/a.js': null, 'routes/b.js': null, 'routes/users.js': users, 'routes/health.js': health }));
  blocks(gate({ 'auth.js': AUTH, 'routes/users.js': users }, { 'routes/users.js': null, 'routes/people.js': users.replace('requireAuth, async', 'async') }), /GET \/ lost its check/);
});

test('an open route in place of a guarded one', () => {
  const app = (route) => ({ 'auth.js': AUTH, 'app.js': `const app = require('express')();\n${USES_AUTH}${route}\n` });
  const before = app("app.get('/api/users', requireAuth, list);");
  blocks(gate(before, app("app.get('/api/Users', list);")), /GET \/api\/Users lost its check/);
  looks(gate(before, app("app.get('/api/users/all', list);")), /GET \/api\/users\/all\s+app\.js:3\n\s+it is new and has no check, and GET \/api\/users, which had one, is gone/);
  passes(gate(before, app("app.get('/api/Users', requireAuth, list);")));
  const [, out] = gate(before, app("app.get('/api/users', requireAuth, list);\napp.get('/api/news', news);"));
  assert.match(out, /Not blocking: 1 new route without a check that only reads/);
});

const PAY = { 'auth.js': AUTH, 'app.js': `const app = require('express')();\n${USES_AUTH}app.post('/api/pay', requireAuth, pay);\n` };
const OPEN = { 'app.js': PAY['app.js'].replace('requireAuth, pay', 'pay') };

test('a file that a step of CI has left does not change what is compared', () => repo(PAY, [OPEN], ({ base, git, write, aw }) => {
  git('checkout', '-q', 'main');
  const event = path.join(base, 'event.json');
  fs.writeFileSync(event, JSON.stringify({ before: git('rev-parse', 'HEAD') }));
  git('merge', '-q', 'work');
  write({ 'coverage.txt': 'x' });
  assert.equal(aw(['gate'], { env: { GITHUB_EVENT_PATH: event } }).status, 1);
  fs.writeFileSync(event, '{}');
  assert.equal(aw(['gate'], { env: { GITHUB_EVENT_PATH: event, GITHUB_ACTIONS: 'true' } }).status, 1);
  const local = aw();
  assert.equal(local.status, 0, local.out);
  assert.match(local.out, /only what is not committed yet/);
}));

test('a clone with one branch says how to go on', () => repo(PAY, [OPEN, { note: 'x' }], ({ base, dir, git, aw }) => {
  git('checkout', '-q', 'main');
  const cwd = path.join(base, 'clone');
  git('clone', '-q', '--single-branch', '-b', 'work', `file://${dir}`, cwd);
  const said = aw(['gate'], { cwd });
  assert.equal(said.status, 2, said.out);
  assert.match(said.out, /only the branch "work"[^]*git remote set-branches origin "\*" && git fetch/);
  assert.equal(aw(['gate', '--base', 'HEAD^'], { cwd }).status, 0);
  const event = path.join(base, 'event.json');
  fs.writeFileSync(event, JSON.stringify({ repository: { default_branch: 'main' } }));
  assert.match(aw(['gate'], { cwd, env: { GITHUB_EVENT_PATH: event } }).out, /The default branch "main" is not here/);
  execFileSync('git', ['remote', 'set-branches', 'origin', '*'], { cwd });
  execFileSync('git', ['fetch', '-q'], { cwd });
  assert.equal(aw(['gate'], { cwd }).status, 1);
}));

test('a clone of the only branch there is, whatever its name', () => repo(PAY, [], ({ base, dir, git, aw }) => {
  git('branch', '-qD', 'main');
  git('branch', '-qm', 'live');
  const cwd = path.join(base, 'clone');
  git('clone', '-q', `file://${dir}`, cwd);
  assert.equal(aw(['gate'], { cwd }).status, 0);
}));

test('inputs of the action: true and false in any case, anything else is refused', () => repo(PAY, [{ 'app.js': PAY['app.js'].replace('requireAuth, pay);', 'pay); // authwarden-ignore: fine') }], ({ aw, write }) => {
  const run = (env) => aw([], { env: { INPUT_GATE: 'true', ...env } });
  assert.equal(run({ INPUT_UNTRUSTED: 'false' }).status, 0);
  for (const yes of ['true', 'True', 'TRUE']) assert.equal(run({ INPUT_UNTRUSTED: yes }).status, 1, yes);
  const wrong = run({ INPUT_UNTRUSTED: 'yes please' });
  assert.equal(wrong.status, 2);
  assert.match(wrong.out, /The input "untrusted" is "yes please"/);
  write({ 'app.js': OPEN['app.js'], '.authwardenrc.json': '{"failOn":"critical"}' });
  const scan = (failOn) => aw([], { env: { INPUT_PATH: '.', 'INPUT_FAIL-ON': failOn } }).status;
  assert.deepEqual([scan('high'), scan(''), scan('none')], [1, 0, 0]);
}));

test('annotations name the file from the root of the repository', () => repo({ 'packages/api/auth.js': AUTH, 'packages/api/app.js': PAY['app.js'] }, [{ 'packages/api/app.js': OPEN['app.js'] }], ({ aw }) => {
  assert.match(aw(['gate', 'packages/api'], { env: { GITHUB_ACTIONS: 'true' } }).out, /^::error file=packages\/api\/app\.js,line=3/m);
}));

test('a file saved as UTF-16 is read, one that is no text has not lost its routes', () => {
  const source = (attribute) => `using Microsoft.AspNetCore.Mvc;\n[ApiController]\n[Route("api/orders")]\npublic class OrdersController : ControllerBase {\n  ${attribute}[HttpPost]\n  public IActionResult Create(Order o) { db.Add(o); return Ok(); }\n}\n`;
  const wide = (text) => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, 'utf16le')]);
  const before = { 'OrdersController.cs': source('[Authorize]\n  ') };
  passes(gate(before, { 'OrdersController.cs': wide(source('[Authorize]\n  ')) }));
  passes(gate(before, { 'OrdersController.cs': Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(source('[Authorize]\n  '), 'utf16le').swap16()]) }));
  blocks(gate(before, { 'OrdersController.cs': wide(source('')) }), /POST \/api\/orders lost its check/);
  stops(gate(before, { 'OrdersController.cs': Buffer.from(source(''), 'utf16le') }), /leaves it out now/);
});

test('names from the code start no command of GitHub', { skip: process.platform === 'win32' }, () => {
  const [, out] = gate({ 'a.js': 'x\n' }, { '::stop-commands::x/app.js': "const app = require('express')();\napp.post('/api/admin/##[error]x', run);\n" });
  assert.match(out, /stop-commands/);
  assert.doesNotMatch(out, /^\s*::(?!error file|warning file)|##\[/m);
});

test('a FastAPI guard that leaves asking to another dependency', () => {
  const head = 'from fastapi import Depends, FastAPI, Header, HTTPException, Request\napp = FastAPI()\n';
  const route = '@app.delete("/items/{id}")\ndef rm(id: int, user=Depends(current_user)):\n    db.rm(id)\n';
  const asks = (name) => `def ${name}(authorization: str = Header(None)):\n    user = jwt.decode(authorization, KEY, algorithms=["HS256"])\n    if not user:\n        raise HTTPException(status_code=401)\n    return user\n`;
  const before = { 'main.py': head + asks('current_user') + route };
  const relies = (params) => ({ 'main.py': `${head}${asks('claims')}def current_user(${params}):\n    return user\n${route}` });
  looks(gate(before, relies('user=Depends(claims)')), /current_user refuses nobody itself any more/);
  // The role is asked for in the dependency itself, and nothing else has changed
  const admin = (check) => ({ 'main.py': `${head}${asks('current_user')}def admin(user=Depends(current_user)):\n${check}    return user\n${route.replace('current_user', 'admin')}` });
  blocks(gate(admin('    if not user.boss:\n        raise HTTPException(status_code=403)\n'), admin('')), /admin turns nobody away/);
});

test('an error handed to next() and CORS headers', () => {
  const app = { 'app.js': "const app = require('express')();\nconst { requireAuth } = require('./auth');\napp.delete('/x/:id', requireAuth, remove);\n" };
  const auth = (body) => ({ ...app, 'auth.js': `const { NO_SESSION } = require('./errors');\nexports.requireAuth = (req, res, next) => {\n${body}\n};\n` });
  const before = auth('  if (!req.user) return res.status(401).end();\n  next();');
  for (const body of ['  if (!req.user) return next(NO_SESSION);\n  next();', '  next(req.user ? undefined : NO_SESSION);']) assert.equal(gate(before, auth(body))[0], 0);
  for (const body of ['  next();', '  next(null);', '  next(undefined);']) blocks(gate(before, auth(body)), /turns nobody away|lost its check/);
  const cors = (body) => ({ 'app.js': `const app = require('express')();\nconst { allowCors } = require('./cors');\napp.post('/contact', allowCors, send);\n`, 'cors.js': `exports.allowCors = (req, res, next) => {\n${body}  next();\n};\n` });
  assert.equal(gate(cors("  res.header('Access-Control-Allow-Credentials', 'true');\n"), cors('  req.cors = true;\n'))[0], 0);
});

test('an emptied guard that is made for a role', () => {
  for (const [open, close] of [['(role) => (req, res, next) => {', '};'], ['role => (req, res, next) => {', '};'], ['(role) =>\n  (req, res, next) => {', '};'], ['(role) => { return (req, res, next) => {', '}; };']]) {
    const files = (check) => ({
      'auth.js': `exports.requireAuth = (req, res, next) => { if (!req.user) return res.status(401).end(); next(); };\nexports.requireRole = ${open}\n${check}  next();\n${close}\n`,
      'app.js': "const app = require('express')();\nconst { requireAuth, requireRole } = require('./auth');\napp.delete('/users/:id', requireAuth, requireRole('admin'), remove);\n"
    });
    blocks(gate(files('  if (req.user.role !== role) return res.status(403).end();\n'), files('')), /requireRole turns nobody away/);
  }
});

test('what a Django view asks for', () => {
  const site = (view) => ({
    'manage.py': '', 'site/settings.py': "ROOT_URLCONF = 'site.urls'\n",
    'site/urls.py': 'from django.urls import path\nfrom app import views\nurlpatterns = [path("users/<int:pk>/", views.remove)]\n',
    'app/views.py': `from django.contrib.auth.decorators import login_required, permission_required, user_passes_test\nfrom django.contrib.admin.views.decorators import staff_member_required\n${view}def remove(request, pk):\n    User.objects.filter(pk=pk).delete()\n`
  });
  const login = site('@login_required\n');
  blocks(gate(site("@permission_required('auth.delete_user', raise_exception=True)\n"), login), /no longer asks for permission:auth\.delete_user/);
  blocks(gate(site("@login_required\n@permission_required('auth.delete_user')\n"), login), /no longer asks for permission:auth\.delete_user/);
  blocks(gate(site('@staff_member_required\n'), login), /no longer asks for role:staff/);
  blocks(gate(site('@user_passes_test(lambda u: u.is_superuser)\n'), login), /no longer asks for role:superuser/);
  passes(gate(login, site("@permission_required('auth.delete_user')\n")));
  looks(gate(site("@permission_required('auth.delete_user')\n"), site('@permission_required(DELETE_USER)\n')), /what permission_required\(\) asks for now could not be read/);
});

test('a role that is handed to another decorator', () => {
  const ctl = (deco) => ({ 'src/users.controller.ts': `import { Controller, Delete, UseGuards } from '@nestjs/common';\nimport { AuthGuard } from '@nestjs/passport';\nimport { Auth } from './auth.decorator';\n@Controller('admin')\nexport class UsersController {\n  ${deco}\n  @Delete(':id')\n  remove() { return this.users.remove(); }\n}\n`,
    'src/auth.decorator.ts': "import { applyDecorators, UseGuards } from '@nestjs/common';\nimport { AuthGuard } from '@nestjs/passport';\nexport const Auth = (...roles) => applyDecorators(Roles(...roles), UseGuards(AuthGuard('jwt'), RolesGuard));\n" });
  const before = ctl("@UseGuards(AuthGuard('jwt'), RolesGuard)\n  @Roles('admin')");
  looks(gate(before, ctl("@Auth('admin')")), /which is handed to Auth\(\) now/);
  blocks(gate(before, ctl("@UseGuards(AuthGuard('jwt'), RolesGuard)")), /no longer asks for role:admin/);
});
