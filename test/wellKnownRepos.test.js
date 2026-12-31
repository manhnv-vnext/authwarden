import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runScan } from '../src/index.js';

/** False alarms and wrong labels found by scanning well-known open source projects. */

async function scan(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-known-'));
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

// --- FastAPI: dependencies kept in variables --------------------------------------------------------

const HEAD = `from typing import Annotated, Final
from fastapi import FastAPI, APIRouter, Depends, Header, HTTPException, Query, Request
import base64, jwt
app = FastAPI()
from company_auth import get_current_user
def anyone(): ...
`;
const route = (source, who = 'who=Depends(gate)', args = '') => ({ 'main.py': `${HEAD}${source}
@app.post("/orders"${args})
def create(body: dict, ${who}):
    return save(body)
` });

test('gate = require_permission(...): the call is followed', async () => {
  assert.equal(await label(route('gate = require_permission("orders.write")')), 'protected');
  assert.equal(await label(route('def feature(who):\n    def inner(user=Depends(who)):\n        return user\n    return inner\ngate = feature(\n    get_current_user\n)')), 'protected');
  assert.equal(await label(route('def feature(who):\n    def inner(user=Depends(who)):\n        return user\n    return inner\ngate = feature(anyone)')), 'unprotected');
  assert.equal(await label(route('gate = SessionFactory(bind=engine)')), 'unprotected');
});

test('a parameter or a list that gets its Depends() from a variable', async () => {
  assert.equal(await label(route('signed_in: Final = Depends(get_current_user)', 'who: dict = signed_in')), 'protected');
  assert.equal(await label(route('signed_in = Depends(anyone)', 'who: dict = signed_in')), 'unprotected');
  assert.equal(await label(route('ONLY_US: Final = (Depends(get_current_user),)', 'x: int = 1', ', dependencies=ONLY_US')), 'protected');
  assert.equal(await label(route('ONLY_US = [Depends(get_current_user)]', 'x: int = 1', ', dependencies=ONLY_US')), 'protected');
  assert.equal(await label(route('ALL_OF_US = [Depends(anyone)]', 'x: int = 1', ', dependencies=ALL_OF_US')), 'unprotected');
  assert.equal(await label(route('', 'x: int = 1', ', dependencies=(Depends(get_current_user),)')), 'protected');
});

test('router: Final = APIRouter(dependencies=(...,)) guards its routes', async () => {
  assert.equal(await label({ 'main.py': `${HEAD}router: Final = APIRouter(
    prefix="/apps",
    dependencies=(Depends(get_current_user),),
)
@router.post("/new")
def create(body: dict): ...
` }), 'protected');
});

test('an async lookup of the project itself has to be awaited', async () => {
  const gate = (wait) => `async def load_user(request, db):
    return await db.get(request.cookies.get("sid"))
async def gate(request: Request, db=Depends(get_db)):
    user = ${wait}load_user(request, db)
    if user is not None:
        return user
    raise HTTPException(status_code=401)`;
  assert.equal(await label(route(gate('await '))), 'protected');
  assert.notEqual(await label(route(gate(''))), 'protected');
});

test('a service with auth in its name is not a check', async () => {
  assert.equal(await label(route('def get_auth_service():\n    return AuthService()', 'auth=Depends(get_auth_service)')), 'unprotected');
  assert.equal(await label(route('AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]', 'auth: AuthServiceDep')), 'unprotected');
  assert.equal(await label(route('', 'who=Depends(authenticate_client)')), 'protected');
  assert.equal(await label(route('from .deps import AuthDep', 'who: AuthDep')), 'protected');
});

test('claims of a token that is not verified prove nothing', async () => {
  const gate = (options) => `def gate(authorization: str = Header()):
    claims = jwt.decode(authorization, KEY${options})
    if not claims:
        raise HTTPException(status_code=401)
    return claims`;
  assert.equal(await label(route(gate(''))), 'protected');
  assert.notEqual(await label(route(gate(', options={"verify_signature": False}'))), 'protected');
});

// --- FastAPI: objects that are called ----------------------------------------------------------------

const CHECKER = (body) => `class Checker:
    def __init__(self, allowed):
        self.allowed = allowed
    async def __call__(self, ${body}
gate = Checker({"user"})`;

test('an object with __call__ is read like a function', async () => {
  assert.equal(await label(route(CHECKER('user=Depends(get_current_user)):\n        return user'))), 'protected');
  assert.equal(await label(route(CHECKER('request: Request):\n        row = find_session(request.cookies.get("sid"))\n        if row is None:\n            raise HTTPException(status_code=401)\n        return row'))), 'protected');
  assert.equal(await label(route(CHECKER('q: str = ""):\n        return q'))), 'unprotected');
});

test('an object that refuses some callers with 401 is unknown, also through a factory and super()', async () => {
  const checker = `class Checker:
    def __init__(self, allowed):
        self.allowed = allowed
    async def __call__(self, subject):
        if is_guest(subject):
            if "guest" in self.allowed:
                return subject
            raise Unauthorized()
        return subject
`;
  assert.equal(await label(route(checker + 'gate = Checker({"user"})')), 'unknown');
  assert.equal(await label(route(checker + `def make(allowed):
    class Signed(Checker):
        async def __call__(self, subject):
            return await super().__call__(subject)
    return Signed(allowed)
gate = make({"user"})`)), 'unknown');
});

// --- FastAPI: what is no proof -------------------------------------------------------------------------

test('a page token and a decoded text are not a signed-in caller', async () => {
  assert.equal(await label(route(`def gate(page_token: str = Query(...)):
    try:
        page_token = base64.b64decode(page_token.encode()).decode()
    except Exception:
        raise HTTPException(status_code=403)
    if not page_token:
        raise HTTPException(status_code=403)
    return page_token`)), 'unprotected');
  assert.notEqual(await label(route(`def gate(authorization: str = Header()):
    text = base64.b64decode(authorization).decode()
    if not text:
        raise HTTPException(status_code=401)
    return text`)), 'protected');
});

test('an optional user handed to a helper that refuses', async () => {
  const helper = (extra) => `async def check(user${extra}):
    if user is not None:
        return user
${extra ? '    if guests:\n        return GUEST\n' : ''}    raise HTTPException(status_code=401)
async def gate(user=Depends(optional_user)):
    return await check(user)`;
  assert.equal(await label(route(helper(''))), 'protected');
  assert.equal(await label(route(helper(', guests=False'))), 'unknown');
});

// --- Flask: decorators the project wrote itself ----------------------------------------------------------

const FLASK = (decorator, extra = '') => ({
  'shop/guards.py': `import functools
from flask import abort, redirect, request, session, g, jsonify
${decorator}
`,
  'shop/views.py': `from flask import Blueprint
from shop.guards import gate
bp = Blueprint("shop", __name__)
@bp.route("/orders", methods=["POST"])
@gate${extra}
def create():
    return save()
`
});
const wrapper = (body) => `def gate(f):
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
${body.split('\n').map(l => '        ' + l).join('\n')}
    return wrapper`;

for (const [name, body] of Object.entries({
  'calls the view only for a signed-in user': 'if authed():\n    return f(*args, **kwargs)\nelse:\n    if request.is_json:\n        abort(403)\n    else:\n        return redirect(url_for("auth.login"))',
  'turns others away first': 'if not is_admin():\n    abort(403)\nreturn f(*args, **kwargs)',
  'looks in the session': 'if "user_id" not in session:\n    return redirect("/login")\nreturn f(*args, **kwargs)',
  'looks at g.user': 'if g.user is None:\n    return jsonify(error="login"), 401\nreturn f(*args, **kwargs)',
  'decodes a JWT': 'token = request.headers.get("Authorization")\nif not token:\n    return jsonify(error="missing"), 401\ntry:\n    data = jwt.decode(token, KEY, algorithms=["HS256"])\nexcept Exception:\n    return jsonify(error="bad"), 401\nreturn f(*args, **kwargs)'
})) test(`Flask decorator that ${name}: protected`, async () => assert.equal(await label(FLASK(wrapper(body))), 'protected'));

for (const [name, body] of Object.entries({
  'only checks the time': 'if started() or is_admin():\n    return f(*args, **kwargs)\nabort(403)',
  'only measures': 'start = now()\nresult = f(*args, **kwargs)\nlog(now() - start)\nreturn result',
  'logs who it is': 'log(g.user)\nreturn f(*args, **kwargs)',
  'lets guests through by setting': 'if not authed() and STRICT:\n    abort(401)\nreturn f(*args, **kwargs)',
  'calls the view before it checks': 'result = f(*args, **kwargs)\nif not authed():\n    abort(401)\nreturn result',
  'only looks for a header': 'if not request.headers.get("Authorization"):\n    abort(401)\nreturn f(*args, **kwargs)',
  'has another way to the view': 'def call():\n    return f(*args, **kwargs)\nif request.method == "GET":\n    return call()\nif not authed():\n    abort(401)\nreturn call()',
  'calls the view in a condition': 'if f(*args, **kwargs):\n    return "ok"\nif not authed():\n    abort(401)\nreturn "no"',
  'reads a session value that is no user': 'if "cart" not in session:\n    abort(401)\nreturn f(*args, **kwargs)',
  'only looks whether a header is there': 'if "Authorization" not in request.headers:\n    abort(401)\nreturn f(*args, **kwargs)',
  'only logs a refusal': 'if not authed():\n    log("401 for", request.path)\nreturn f(*args, **kwargs)',
  'asks one of two': 'if not authed() and not started():\n    abort(401)\nreturn f(*args, **kwargs)',
  'reads the token without checking it': 'data = jwt.decode(request.headers.get("Authorization"), options={"verify_signature": False})\nif not data:\n    abort(401)\nreturn f(*args, **kwargs)',
  'swallows a bad token': 'try:\n    jwt.decode(request.headers.get("Authorization"), KEY)\nexcept Exception:\n    pass\nreturn f(*args, **kwargs)'
})) test(`Flask decorator that ${name}: never protected`, async () => assert.notEqual(await label(FLASK(wrapper(body))), 'protected'));

test('Flask decorator with arguments', async () => {
  const nested = `def gate(role):
    def outer(f):
        @functools.wraps(f)
        def wrapper(*args, **kwargs):
            if not authed():
                abort(401)
            return f(*args, **kwargs)
        return wrapper
    return outer`;
  assert.equal(await label(FLASK(nested, '("staff")')), 'protected');
});

test('Flask decorator that is switched off returns the view itself: never protected', async () => {
  const source = `def gate(f):
    if app.config["OPEN"]:
        return f
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        if not authed():
            abort(401)
        return f(*args, **kwargs)
    return wrapper`;
  assert.notEqual(await label(FLASK(source)), 'protected');
});

test('objects that are no guard', async () => {
  assert.equal(await label(route(`class Checker:
    def __init__(self, strict=True):
        self.strict = strict
    def __call__(self, authorization: str = Header(default=None)):
        if not authorization:
            raise HTTPException(status_code=401)
        return authorization
gate = Checker()`)), 'unprotected');
  assert.equal(await label(route('class AuthSettings:\n    pass\nauth_settings = AuthSettings()', 'conf: AuthSettings = auth_settings')), 'unprotected');
  assert.equal(await label(route('gate = AuthChecker(auto_error=False)')), 'unprotected');
  assert.equal(await label(route('from .elsewhere import Base\nclass Checker(Base):\n    pass\ngate = Checker()')), 'unprotected');
  assert.notEqual(await label(route(`class Base:
    async def __call__(self, token: str, soft: bool):
        user = find_user(token)
        if user is None and not soft:
            raise HTTPException(status_code=401)
        return user
class Checker(Base):
    async def __call__(self, authorization: str = Header()):
        return await super().__call__(authorization, True)
gate = Checker()`)), 'protected');
});

test('super().__call__ gets the arguments in their places', async () => {
  assert.equal(await label(route(`class Base:
    async def __call__(self, token):
        user = find_user(token)
        if user is None:
            raise HTTPException(status_code=401)
        return user
class Checker(Base):
    async def __call__(self, authorization: str = Header()):
        return await super().__call__(authorization)
gate = Checker()`)), 'protected');
});

// --- Express: a router mounted on another one of the same file ---------------------------------------------

const nested = (mount, tail = '') => ({ 'app.js': `const express = require('express');
const { requireAuth, tidy } = require('./mw');
module.exports = function build() {
  const main = express.Router('main');
  const orders = express.Router('orders');
${mount}
  orders.post('/new', (req, res) => { save(req.body); res.end(); });
${tail}
  return main;
};
` });

for (const [name, mount] of Object.entries({
  'guard before the mount': "  main.use('/orders', requireAuth);\n  main.use('/orders', orders);",
  'guard in the mount': "  main.use('/orders', requireAuth, orders);",
  'guard for everything': '  main.use(requireAuth);\n  main.use(orders);',
  'guard for a list of paths': "  main.all(['/orders', '/orders/*'], requireAuth);\n  main.use('/orders', orders);",
  'two levels': "  const inner = express.Router();\n  main.use('/v1', requireAuth, inner);\n  inner.use('/orders', orders);"
})) test(`nested router, ${name}: protected`, async () => assert.equal(await label(nested(mount)), 'protected'));

for (const [name, mount, tail] of [
  ['guard after the mount', "  main.use('/orders', orders);\n  main.use('/orders', requireAuth);"],
  ['guard after the router in the mount', "  main.use('/orders', orders, requireAuth);"],
  ['guard for another path', "  main.use('/invoices', requireAuth);\n  main.use('/orders', orders);"],
  ['guard that is a longer path', "  main.use('/orders/private', requireAuth);\n  main.use('/orders', orders);"],
  ['a second mount without the guard', "  main.use('/orders', requireAuth, orders);\n  main.use('/open', orders);"],
  ['handed to something else', "  main.use('/orders', requireAuth, orders);", '  publish(orders);'],
  ['exported', "  main.use('/orders', requireAuth, orders);", '  module.exports.orders = orders;'],
  ['other middleware', "  main.use('/orders', tidy, orders);"],
  ['guard only in a branch', "  if (STRICT) {\n    main.use('/orders', requireAuth);\n  }\n  main.use('/orders', orders);"]
]) test(`nested router, ${name}: not protected`, async () => assert.notEqual(await label(nested(mount, tail)), 'protected'));

test('two functions that use the same names', async () => {
  const files = nested("  main.use('/orders', requireAuth, orders);");
  files['app.js'] += `function other() {
  const main = express.Router();
  const orders = express.Router();
  main.use('/orders', orders);
  orders.post('/open', (req, res) => { save(req.body); res.end(); });
  return main;
}
`;
  assert.equal(await label(files), 'protected,unprotected');
});

// --- speed --------------------------------------------------------------------------------------------

test('a very long line, and a local db used in every function', async () => {
  const start = Date.now();
  const long = `DATA = {${'"a": (1, 2), '.repeat(40_000)}}\n`;
  const many = Array.from({ length: 400 }, (_, i) => `def get_${i}(db, key):\n    row = db.get(key)\n    return db.get_${(i + 1) % 400}(row)\n`).join('');
  assert.equal(await label(route(long + many + 'gate = get_current_user')), 'protected');
  assert.ok(Date.now() - start < 10_000, `took ${Date.now() - start} ms`);
});

// --- other rules ---------------------------------------------------------------------------------------

test('routes of a fake server in e2e/ are not the application, src/e2e/ is', async () => {
  const server = "const express = require('express');\nconst app = express();\napp.post('/pay', (req, res) => { save(req.body); res.end(); });\n";
  assert.equal(await label({ 'e2e/helpers/fake-pay.js': server }), '');
  assert.equal(await label({ 'src/e2e/keys.js': server }), 'unprotected');
});

test('a private key needs key material', async () => {
  const begin = '-----BEGIN ' + 'PRIVATE KEY-----', end = '-----END ' + 'PRIVATE KEY-----', body = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'.repeat(3);
  assert.equal((await rules({ 'a.json': JSON.stringify({ placeholder: `${begin}\n...\n${end}` }) }, 'SEC-008')).length, 0);
  assert.equal((await rules({ 'a.md': `| KEY | output of gpg, starts with \`${begin}\` |\n` }, 'SEC-008')).length, 0);
  assert.equal((await rules({ 'a.md': `A header (\`${begin}\`) without a key is only a sentence about private keys and nothing else.\n` }, 'SEC-008')).length, 0);
  const pieces = body.match(/.{1,30}/g);
  assert.equal((await rules({ 'a.js': `const key = '${begin}\\n' +\n${pieces.map(x => `  '${x}\\n' +`).join('\n')}\n  '${end}';\n` }, 'SEC-008')).length, 1);
  assert.equal((await rules({ 'a.env': `KEY="${begin}\\n${body.match(/.{1,64}/g).join('\\n')}\\n${end}"\n` }, 'SEC-008')).length, 1);
  assert.equal((await rules({ 'a.yml': `key: |\n  ${begin}\n${pieces.map(x => `  ${x}`).join('\n')}\n  ${end}\n` }, 'SEC-008')).length, 1);
  assert.equal((await rules({ 'a.json': JSON.stringify({ key: `${begin}\n${body}\n${end}` }) }, 'SEC-008')).length, 1);
  assert.equal((await rules({ 'a.pem': `${begin}\n${body.match(/.{1,64}/g).join('\n')}\n${end}\n` }, 'SEC-008')).length, 1);
});

test('the Docker socket in a comment or a variable is not a mount', async () => {
  const compose = (line) => ({ 'docker-compose.yml': `services:\n  app:\n    image: app\n${line}\n` });
  assert.equal((await rules(compose('    # /var/run/docker.sock is root on the host'), 'IAC-004')).length, 0);
  assert.equal((await rules(compose('    environment:\n      - DOCKER_SOCKET=/var/run/docker.sock'), 'IAC-004')).length, 0);
  assert.equal((await rules(compose('    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock'), 'IAC-004')).length, 1);
  assert.equal((await rules(compose('    volumes:\n      - type: bind\n        source: /var/run/docker.sock'), 'IAC-004')).length, 1);
});

test('HTML that goes through a sanitizer', async () => {
  const view = (value, before = '') => ({ 'View.jsx': `${before}\nexport const View = ({ bio }) => <div dangerouslySetInnerHTML={{ __html: ${value} }} />;\n` });
  assert.equal((await rules(view('sanitizeHtml(bio)'), 'SAST-006')).length, 0);
  assert.equal((await rules(view('clean', 'const clean = sanitizeHtml(text);'), 'SAST-006')).length, 0);
  assert.equal((await rules(view('bio'), 'SAST-006')).length, 1);
  assert.equal((await rules(view('bio + sanitizeHtml(x)'), 'SAST-006')).length, 1);
  assert.equal((await rules(view('unsanitized(bio)'), 'SAST-006')).length, 1);
});

test('SQL built from constants, and values that are bound', async () => {
  const q = async (text, ext = 'js') => (await rules({ [`q.${ext}`]: text }, 'SAST-001')).length;
  assert.equal(await q("const INDEX_NAME = 'orders_at';\ndb.raw(`select * from sqlite_master where name = '${INDEX_NAME}'`);\n"), 0);
  assert.equal(await q("const INDEX_NAME = req.query.name;\ndb.raw(`select * from sqlite_master where name = '${INDEX_NAME}'`);\n"), 1);
  assert.equal(await q("db.raw(`select * from orders where name = '${name}'`);\n"), 1);
  assert.equal(await q('_KIND = "other"\ndb.execute(f"DELETE FROM actions WHERE key = \'{_KIND}\'")\n', 'py'), 0);
  assert.equal(await q('db.prepare("update orders set note=? where id=?").run(`from ${req.body.start}`, id);\n'), 0);
  assert.equal(await q('db.query("update orders set note=\'" + req.body.note + "\' where id=1");\n'), 1);
  assert.equal(await q('db.query(`update orders set note=${req.body.note}`);\n'), 1);
});
