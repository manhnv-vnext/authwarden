import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runScan } from '../src/index.js';

/** Guards that depend on how they are set up, lists of guards, and example values that are no secrets. */

async function scan(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-options-'));
  try {
    for (const [name, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), text);
    }
    return await runScan(dir, {});
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
const label = async (files) => (await scan(files)).routes.map(r => r.auth).join(',');
const rules = async (files, id) => (await scan(files)).findings.filter(f => f.ruleId === id);

// --- FastAPI: an object that is told whom to let in ----------------------------------------------------

const GATE = `from fastapi import FastAPI, APIRouter, Depends, Request, HTTPException
from app.people import Visitor, Buyer, Seller, is_visitor_kind
class Unauthorized(HTTPException): ...
def current_caller(request: Request):
    return request.state.caller
class Gate:
    def __init__(self, *, allowed, scopes=None):
        self.allowed = allowed
        self.scopes = scopes
    async def __call__(self, caller=Depends(current_caller)):
        if type(caller.kind) not in self.allowed:
            caller = Caller(Anonymous())
        if is_anonymous(caller):
            if Anonymous in self.allowed:
                return caller
            else:
                raise Unauthorized()
        if not self.scopes:
            return caller
        if caller.scopes & self.scopes:
            return caller
        raise HTTPException(status_code=403)
`;
const PEOPLE = 'class Visitor: ...\nclass Anonymous: ...\nclass Buyer: ...\nclass Seller: ...\nEverybody = Anonymous\n';
const gated = (setup, gate = GATE) => ({
  'app/people.py': PEOPLE,
  'app/main.py': `${gate.replace('import Visitor,', 'import Anonymous, Everybody,')}app = FastAPI()
${setup}
@app.post("/orders")
def create(body: dict, who=Depends(gate)):
    return save(body)
`
});

test('an object that lets guests in only when it is told to', async () => {
  assert.equal(await label(gated('gate = Gate(allowed={Buyer, Seller})')), 'protected');
  assert.equal(await label(gated('gate = Gate(allowed=frozenset({Buyer}), scopes={"orders"})')), 'protected');
  assert.equal(await label(gated('KINDS = {Buyer, Seller}\ngate = Gate(allowed=KINDS)')), 'protected');
  assert.notEqual(await label(gated('gate = Gate(allowed={Buyer, Anonymous})')), 'protected');
  assert.notEqual(await label(gated('KINDS = {Buyer, Anonymous}\ngate = Gate(allowed=KINDS)')), 'protected');
  assert.notEqual(await label(gated('gate = Gate(allowed={Buyer, Everybody})')), 'protected', 'another name for Anonymous');
  assert.notEqual(await label(gated('gate = Gate(allowed=load_kinds())')), 'protected');
  assert.notEqual(await label(gated('gate = Gate(allowed={Buyer} | EXTRA)')), 'protected');
  assert.notEqual(await label(gated('gate = Gate(allowed={Buyer, *EXTRA})')), 'protected');
  assert.notEqual(await label(gated('gate = Gate(**OPTIONS)')), 'protected');
  assert.notEqual(await label(gated('KINDS = {Buyer}\nKINDS.add(Anonymous)\ngate = Gate(allowed=KINDS)')), 'protected', 'filled later');
  assert.notEqual(await label(gated('KINDS = {Buyer}\nif DEBUG: KINDS = {Buyer, Anonymous}\ngate = Gate(allowed=KINDS)')), 'protected');
  assert.notEqual(await label(gated('gate = Gate(allowed={Buyer})\ngate.allowed = {Anonymous}')), 'protected', 'changed later');
  assert.notEqual(await label(gated('gate = Gate(allowed={Buyer})\nsetattr(gate, "allowed", {Anonymous})')), 'protected');
});

test('the options of the object are read only when they are what was passed', async () => {
  const altered = (from, to) => { assert.ok(GATE.includes(from)); return GATE.replace(from, to); };
  const one = 'gate = Gate(allowed={Buyer})';
  assert.notEqual(await label(gated(one, altered('self.allowed = allowed', 'self.allowed = allowed | {Anonymous}'))), 'protected');
  assert.notEqual(await label(gated(one, altered('self.scopes = scopes', 'self.scopes = scopes\n    def open(self):\n        self.allowed = {Anonymous}'))), 'protected');
  assert.notEqual(await label(gated(one, altered('self.scopes = scopes', 'self.scopes = scopes\n        self.allowed.add(Anonymous)'))), 'protected');
  assert.notEqual(await label(gated(one, altered('if Anonymous in self.allowed:', 'if Anonymous not in self.allowed:'))), 'protected');
  assert.notEqual(await label(gated(one, altered('raise Unauthorized()', 'log(caller)'))), 'protected');
  assert.notEqual(await label(gated(one, altered('if is_anonymous(caller):', 'if is_anonymous(caller) and self.scopes:'))), 'protected');
  assert.notEqual(await label(gated(one, altered('        if is_anonymous(caller):', '        caller = Caller(Buyer())\n        if is_anonymous(caller):'))), 'protected');
  assert.notEqual(await label(gated(one, altered('        if type(caller.kind)', '        if IS_LOCAL:\n            return caller\n        if type(caller.kind)'))), 'protected');
});

test('an object built by functions around it', async () => {
  const build = `def make_gate(allowed, scopes=None):
    kinds = frozenset(allowed)
    class Signed(Gate):
        async def __call__(self, caller=Depends(current_caller)):
            return await super().__call__(caller)
    return Signed(
        scopes=scopes,
        allowed=kinds,
    )
def store_guard(check=None, *, kinds=None):
    _kinds = kinds or {Buyer, Seller}
    _gate = make_gate(allowed=_kinds)
    def dependency(id: int, caller=Depends(_gate)):
        return find_store(id, caller)
    return dependency
`;
  assert.equal(await label(gated(`${build}gate = make_gate({Buyer})`)), 'protected');
  assert.equal(await label(gated(`${build}gate = store_guard()`)), 'protected');
  assert.equal(await label(gated(`${build}gate = store_guard(kinds={Seller})`)), 'protected');
  assert.notEqual(await label(gated(`${build}gate = make_gate({Buyer, Anonymous})`)), 'protected');
  assert.notEqual(await label(gated(`${build}gate = store_guard(kinds={Anonymous})`)), 'protected');
  assert.notEqual(await label(gated(`${build.replace('{Buyer, Seller}', '{Buyer, Anonymous}')}gate = store_guard()`)), 'protected');
  assert.notEqual(await label(gated(`${build.replace('kinds = frozenset(allowed)', 'kinds = frozenset(allowed)\n    kinds |= {Anonymous}')}gate = make_gate({Buyer})`)), 'protected');
});

test('two objects of one class are told apart', async () => {
  const files = gated('gate = Gate(allowed={Buyer})\nany_gate = Gate(allowed={Buyer, Anonymous})');
  files['app/main.py'] += '@app.get("/shop")\ndef shop(who=Depends(any_gate)):\n    return list_shop()\n';
  const labels = (await label(files)).split(',');
  assert.equal(labels[0], 'protected');
  assert.notEqual(labels[1], 'protected');
});

// --- FastAPI: routers made by a function -----------------------------------------------------------------

const built = (include, extra = '') => ({
  'app/orders.py': `from fastapi import APIRouter
def build_router(service):
    router = APIRouter(prefix="/orders")
    @router.post("/new")
    def create(body: dict):
        return service.save(body)
    return router
`,
  'app/main.py': `from fastapi import FastAPI, Depends
from app.orders import build_router
from app.auth import get_current_user
app = FastAPI()
${include}
${extra}`,
  'app/auth.py': 'from company_auth import get_current_user\ndef anyone(): ...\n'
});

test('include_router(build_router(...), dependencies=[...])', async () => {
  const GUARD = 'dependencies=[Depends(get_current_user)]';
  const found = (await scan(built(`app.include_router(build_router(db), prefix="/api", ${GUARD})`))).routes;
  assert.deepEqual(found.map(r => `${r.path} ${r.auth}`), ['/api/orders/new protected']);
  assert.equal(await label(built('app.include_router(build_router(db))')), 'unprotected');
  assert.equal(await label(built(`app.include_router(build_router(db), ${GUARD})`, 'app.include_router(build_router(db), prefix="/open")')), 'protected,unprotected');
  assert.notEqual(await label(built(`app.include_router(build_router(db), ${GUARD})`, 'other = build_router(db)\napp.include_router(other)')), 'protected');
  assert.notEqual(await label(built(`app.include_router(build_router(db), ${GUARD})`, 'plugins.register(build_router)')), 'protected');
});

test('two routers with one name, each made by its own function', async () => {
  const files = built('app.include_router(build_router(db), dependencies=[Depends(get_current_user)])', 'app.include_router(build_open())');
  files['app/main.py'] = files['app/main.py'].replace('import build_router', 'import build_router, build_open');
  files['app/orders.py'] += 'def build_open():\n    router = APIRouter()\n    @router.get("/health")\n    def health(): ...\n    return router\n';
  assert.equal(await label(files), 'protected,unprotected');
});

test('Depends(cast(Type, get_current_user))', async () => {
  const app = (who) => ({ 'main.py': `from typing import Any, Callable, cast
from fastapi import FastAPI, Depends
from company_auth import get_current_user
def anyone(): ...
app = FastAPI()
@app.post("/orders")
def create(body: dict, who=Depends(${who})): ...
` });
  assert.equal(await label(app('cast(Callable[..., Any], get_current_user)')), 'protected');
  assert.equal(await label(app('cast(Any, anyone)')), 'unprotected');
});

// --- Express: a list of middleware --------------------------------------------------------------------------

const lists = (list, use = 'router.post("/orders", mw.adminApi, create);') => ({
  'src/mw.js': `const auth = require('./auth');
const cors = require('./cors');
module.exports.adminApi = [${list}];
module.exports.openApi = [cors, parseBody];
`,
  'src/auth.js': 'module.exports = {};\n',
  'src/cors.js': 'module.exports = {};\n',
  'src/routes.js': `const express = require('express');
const mw = require('./mw');
const router = express.Router();
${use}
module.exports = router;
`
});

test('a list of middleware from another file', async () => {
  assert.equal(await label(lists('cors, auth.requireAuth')), 'protected');
  assert.equal(await label(lists('\n  auth.requireAuth,\n  cors,\n')), 'protected');
  assert.notEqual(await label(lists('cors, parseBody')), 'protected');
  assert.notEqual(await label(lists('cors, auth.optionalAuth')), 'protected');
  assert.notEqual(await label(lists('cors, DEBUG ? cors : auth.requireAuth')), 'protected');
  assert.notEqual(await label(lists('cors, auth.requireAuth', 'router.post("/orders", mw.openApi, create);')), 'protected');
  const changed = lists('cors, auth.requireAuth');
  changed['src/mw.js'] += 'if (process.env.OPEN) module.exports.adminApi = [cors];\n';
  assert.notEqual(await label(changed), 'protected');
  const es = lists('');
  es['src/mw.js'] = "import { requireAuth } from './auth.js';\nexport const adminApi = [requireAuth, parseBody];\n";
  es['src/routes.js'] = "import express from 'express';\nimport { adminApi } from './mw.js';\nconst router = express.Router();\nrouter.post('/orders', adminApi, create);\n";
  assert.equal(await label(es), 'protected');
});

test('a list of paths with a list of middleware, in front of a mounted router', async () => {
  const use = (guard) => `const orders = express.Router();
router.all(['/orders', '/orders/*'], ${guard});
router.use('/orders', orders);
orders.post('/', create);`;
  assert.equal(await label(lists('cors, auth.requireAuth', use('mw.adminApi'))), 'protected');
  assert.notEqual(await label(lists('cors, auth.requireAuth', use('mw.openApi'))), 'protected');
});

// --- SEC-007: connection strings in examples ------------------------------------------------------------------

const url = (password, host, scheme = 'postgresql') => `${scheme}://shop:${password}@${host}:5432/shop`;
const severity = async (name, value) => (await rules({ [name]: `DATABASE_URL="${value}"\n` }, 'SEC-007')).map(f => f.severity).join(',');

test('SEC-007: a password that is only a gap to fill in', async () => {
  for (const gap of ['***', '[password]', '[REDACTED]', '...', '{password}', '{}', '{self.password}', 'xxxxxxxxxxxx', 'CHANGE_ME', 'your-secure-password', 'replace-me-with-a-random-string']) {
    assert.equal(await severity('docs/setup.md', url(gap, 'db.shop.com')), '', gap);
  }
});

test('SEC-007: an ordinary password for a host nobody outside can reach, in an example or a test', async () => {
  for (const host of ['localhost', '127.0.0.1', 'db', 'db.internal', '10.20.30.40', '192.0.2.1', 'shop.svc.cluster.local', 'db.invalid']) {
    assert.equal(await severity('tests/test_db.py', url('hunter2', host)), 'MEDIUM', host);
  }
  assert.equal(await severity('.env.example', url('shopuserpass', 'localhost')), 'MEDIUM');
  assert.equal(await severity('docs/setup.md', url('mypassword', 'postgres')), 'MEDIUM');
});

test('SEC-007: everything else stays critical', async () => {
  const random = ['kT9vQ2xL', 'm4Zp7RwB1n'].join('');
  assert.equal(await severity('tests/test_db.py', url('hunter2', 'db.shop.com')), 'CRITICAL', 'a public host');
  assert.equal(await severity('tests/test_db.py', url('hunter2', '52.20.30.40')), 'CRITICAL', 'a public address');
  assert.equal(await severity('tests/test_db.py', url(random, 'db')), 'CRITICAL', 'a random password');
  assert.equal(await severity('src/db.py', url('hunter2', 'db.internal')), 'CRITICAL', 'code that runs');
  assert.equal(await severity('.env', url('hunter2', 'localhost')), 'CRITICAL');
  assert.equal(await severity('docker-compose.yml', url('hunter2', 'db')), 'CRITICAL');
});

// --- SAST-006: HTML that is fixed in the code ---------------------------------------------------------------------

test('SAST-006: constant text and files of the project are no input', async () => {
  const page = (head, value = 'STYLES') => rules({ 'src/Frame.tsx': `${head}\nexport const Frame = () => (\n  <style dangerouslySetInnerHTML={{ __html: ${value} }} />\n);\n` }, 'SAST-006');
  assert.equal((await page("import STYLES from '../styles/frame.css?inline';")).length, 0);
  assert.equal((await page('const STYLES = `\n  body { margin: 0 }\n  a { color: red }\n`;')).length, 0);
  assert.equal((await page("const STYLES = 'body { margin: 0 }';")).length, 0);
  assert.equal((await page('const STYLES = `\n  a { color: ${props.color} }\n`;')).length, 1);
  assert.equal((await page('let STYLES = `\n  a { }\n`;\nSTYLES = props.css;')).length, 1);
  assert.equal((await page('const STYLES = `\n  a { }\n` + props.css;')).length, 1);
  assert.equal((await page("import STYLES from '../styles/frame';")).length, 1);
  assert.equal((await page('', 'props.styles')).length, 1);
});

// --- Express: app.all matches whole paths ---------------------------------------------------------------------------

test('app.all(path, guard) guards only the paths that match', async () => {
  const app = async (guard, path) => label({ 'app.js': `const express = require('express');
const app = express();
${guard}
app.post('${path}', save);
` });
  const covered = [['/admin', '/admin'], ['/admin', '/Admin/'], ['/admin/*', '/admin/users'], ['/admin*', '/admin'], ['*', '/x'], ['/orders/:id', '/orders/:orderId'],
    ['/admin/*rest', '/admin/users'], ['/admin{/*rest}', '/admin'], ['/api/*', '/api/a/b']];
  for (const [guard, path] of covered) assert.equal(await app(`app.all('${guard}', requireAuth);`, path), 'protected', `${guard} ${path}`);
  const open = [['/admin', '/admin/users'], ['/admin/*', '/admin'], ['/admin/*', '/administrators'], ['/orders/:id', '/orders/:id/items'], ['/orders/new', '/orders/:id']];
  for (const [guard, path] of open) assert.equal(await app(`app.all('${guard}', requireAuth);`, path), 'unprotected', `${guard} ${path}`);
  assert.equal(await app("app.all(['/admin', '/admin/*'], requireAuth);", '/admin/users'), 'protected');
  assert.equal(await app("app.use('/admin', requireAuth);", '/admin/users'), 'protected');
});

test('a router that is mounted where app.all guards only the first path', async () => {
  const mount = (guard, path) => label({ 'app.js': `const express = require('express');
const app = express();
const orders = express.Router();
${guard}
app.use('/orders', orders);
orders.post('${path}', save);
` });
  assert.equal(await mount("app.all('/orders', requireAuth);", '/'), 'protected');
  assert.equal(await mount("app.all('/orders', requireAuth);", '/new'), 'unprotected');
  assert.equal(await mount("app.all('/orders/*', requireAuth);", '/new'), 'protected');
  assert.equal(await mount("app.use('/orders', requireAuth);", '/new'), 'protected');
});

test('a list of middleware in the same file', async () => {
  const app = (list) => label({ 'app.js': `const express = require('express');
const app = express();
const chain = ${list};
app.post('/orders', chain, save);
` });
  assert.equal(await app('[parseBody, requireAuth]'), 'protected');
  assert.notEqual(await app('[parseBody]'), 'protected');
  assert.notEqual(await app('[parseBody, requireAuth].filter(Boolean)'), 'protected');
  assert.notEqual(await app('[parseBody, requireAuth];\nchain.pop()'), 'protected');
  assert.notEqual(await app('[parseBody, requireAuth];\nfunction requireAuth(req, res, next) { next(); }'), 'protected');
});

test('req.user filled with the record that the URL names is no check', async () => {
  const app = (body) => label({ 'user.js': `exports.load = async function (req, res, next) {\n${body}\n};\n`, 'app.js': `const express = require('express');
const user = require('./user');
const app = express();
app.put('/users/:id', user.load, save);
` });
  assert.notEqual(await app("  const id = req.params.id;\n  req.user = users[Number(id)];\n  if (req.user) {\n    next();\n  } else {\n    next(new Error('not found'));\n  }"), 'protected');
  assert.notEqual(await app("  const { id } = req.params;\n  req.user = await User.findById(id);\n  if (!req.user) return res.status(404).end();\n  next();"), 'protected');
  assert.equal(await app("  const { id } = jwt.verify(req.cookies.sid, KEY);\n  req.user = await User.findById(id);\n  if (!req.user) return res.status(401).end();\n  next();"), 'protected');
  assert.equal(await app("  req.user = req.session.user;\n  if (!req.user) return res.status(401).end();\n  next();"), 'protected');
});
