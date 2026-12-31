import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runScan } from '../src/index.js';

async function scan(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-scopes-'));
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

/** A guard module, for a dependency given as source. */
const guarded = (source, use = 'gate') => ({
  'main.py': `from fastapi import FastAPI, Depends, Header, Cookie, HTTPException, Request, status
import jwt
app = FastAPI()
${source}
@app.post("/orders")
def create(body: dict, who=Depends(${use})):
    return save(body)
`
});

const ROUTES = `from fastapi import APIRouter, Depends
def build_router(*, open_conn, staff_gate):
    router = APIRouter(prefix="/api/orders")
    @router.post("/")
    def create(body: dict, user=Depends(staff_gate)):
        return save(open_conn, body)
    return router
`;
const APP = (gate, extra = '') => `from fastapi import FastAPI, Depends, HTTPException
from webapi import orders
from company_auth import get_current_user
def make_app(open_conn):
    app = FastAPI()
    def staff_gate(user=Depends(get_current_user)):
        if not user.staff:
            raise HTTPException(status_code=403)
        return user
    def open_gate():
        return None
    app.include_router(orders.build_router(open_conn=open_conn, staff_gate=${gate}))
${extra}    return app
`;

// --- names passed into a function that builds a router ---------------------------------------------

test('a guard passed to a router factory protects its routes', async () => {
  assert.equal(await label({ 'webapi/orders.py': ROUTES, 'webapi/app.py': APP('staff_gate') }), 'protected');
});

test('an open dependency passed to a router factory does not', async () => {
  assert.equal(await label({ 'webapi/orders.py': ROUTES, 'webapi/app.py': APP('open_gate') }), 'unprotected');
});

test('every caller of the factory has to pass a guard', async () => {
  const second = '    app.include_router(orders.build_router(open_conn=open_conn, staff_gate=open_gate), prefix="/v2")\n';
  assert.notEqual(await label({ 'webapi/orders.py': ROUTES, 'webapi/app.py': APP('staff_gate', second) }), 'protected');
});

test('a factory nobody calls, or called with **options, is unknown and its finding is a hint', async () => {
  for (const files of [
    { 'webapi/orders.py': ROUTES },
    { 'webapi/orders.py': ROUTES, 'webapi/app.py': 'from webapi import orders\ndef make(options):\n    return orders.build_router(**options)\n' }
  ]) {
    const { routes, findings } = await scan(files);
    assert.deepEqual(routes.map(r => r.auth), ['unknown']);
    assert.match(routes[0].evidence, /staff_gate/);
    const finding = findings.find(f => f.ruleId === 'AUTH-002');
    assert.equal(finding.severity, 'MEDIUM');
    assert.equal(finding.confidence, 'LOW');
  }
});

test('a database handle passed to the factory is not a possible guard', async () => {
  assert.equal(await label({ 'orders.py': ROUTES.replace('Depends(staff_gate)', 'Depends(open_conn)') }), 'unprotected');
});

test('keyword arguments on lines of their own are not assignments', async () => {
  const app = APP('staff_gate').replace('(open_conn=open_conn, staff_gate=staff_gate)', '(\n        open_conn=open_conn,\n        staff_gate=staff_gate,\n    )');
  assert.match(app, /^ {8}staff_gate=staff_gate,$/m);
  assert.equal(await label({ 'webapi/orders.py': ROUTES, 'webapi/app.py': app }), 'protected');
});

test('calls in tests say nothing about the real app', async () => {
  const fake = 'from webapi import orders\ndef test_it():\n    orders.build_router(open_conn=None, staff_gate=lambda: None)\n';
  assert.equal(await label({ 'webapi/orders.py': ROUTES, 'webapi/app.py': APP('staff_gate'), 'tests/test_orders.py': fake }), 'protected');
});

test('a factory imported under another name is still found', async () => {
  const other = 'from webapi.orders import build_router as make_orders\ndef anyone(): ...\ndef other(app):\n    app.include_router(make_orders(open_conn=None, staff_gate=anyone))\n';
  assert.notEqual(await label({ 'webapi/orders.py': ROUTES, 'webapi/app.py': APP('staff_gate'), 'webapi/other.py': other }), 'protected');
});

test('a factory handed on as a value may be called with anything', async () => {
  const other = 'from webapi.orders import build_router\nFACTORIES = [build_router]\n';
  assert.equal(await label({ 'webapi/orders.py': ROUTES, 'webapi/app.py': APP('staff_gate'), 'webapi/other.py': other }), 'unknown');
});

test('two factories with one name are kept apart', async () => {
  const files = {
    'webapi/orders.py': ROUTES,
    'webapi/public.py': ROUTES.replace('/api/orders', '/api/feedback'),
    'webapi/app.py': APP('staff_gate', '    app.include_router(public.build_router(open_conn=open_conn, staff_gate=open_gate))\n').replace('import orders', 'import orders, public')
  };
  const { routes } = await scan(files);
  assert.deepEqual(routes.map(r => `${r.path} ${r.auth}`).sort(), ['/api/feedback/ unprotected', '/api/orders/ protected']);
});

test('positional arguments and defaults are matched to the right parameter', async () => {
  const routes = ROUTES.replace('*, open_conn, staff_gate', 'open_conn, staff_gate=None');
  const call = (args) => APP('staff_gate').replace('open_conn=open_conn, staff_gate=staff_gate', args);
  assert.equal(await label({ 'webapi/orders.py': routes, 'webapi/app.py': call('open_conn, staff_gate') }), 'protected');
  assert.notEqual(await label({ 'webapi/orders.py': routes, 'webapi/app.py': call('staff_gate, open_conn') }), 'protected');
  assert.notEqual(await label({ 'webapi/orders.py': routes, 'webapi/app.py': call('open_conn') }), 'protected');
});

test('guard = own or default: both have to be guards, and None falls through', async () => {
  const routes = (left, right) => ROUTES.replace('*, open_conn, staff_gate', '*, open_conn, staff_gate, reader=None, anyone=None')
    .replace('    @router', `    gate = ${left} or ${right}\n    @router`).replace('Depends(staff_gate)', 'Depends(gate)');
  const app = APP('staff_gate, anyone=open_gate');
  assert.equal(await label({ 'webapi/orders.py': routes('reader', 'staff_gate'), 'webapi/app.py': app }), 'protected');
  assert.notEqual(await label({ 'webapi/orders.py': routes('anyone', 'staff_gate'), 'webapi/app.py': app }), 'protected');
  assert.notEqual(await label({ 'webapi/orders.py': routes('staff_gate', 'reader'), 'webapi/app.py': app.replace('staff_gate=staff_gate', 'staff_gate=None') }), 'protected');
});

// --- names defined inside functions ----------------------------------------------------------------

test('a guard defined next to the route inside a function counts there only', async () => {
  const inner = (use) => ({
    'main.py': `from fastapi import FastAPI, APIRouter, Depends
from company_auth import get_current_user
def make():
    router = APIRouter()
    def editors(user=Depends(get_current_user)):
        return user
    ${use}
    return router
def other():
    router = APIRouter()
    @router.delete("/b")
    def remove(user=Depends(editors)):
        ...
    return router
`
  });
  assert.equal(await label(inner('@router.post("/a")\n    def add(user=Depends(editors)):\n        ...')), 'protected,unprotected');
});

test('an inner name hides the guard of the same name outside', async () => {
  assert.notEqual(await label({
    'main.py': `from fastapi import FastAPI, Depends
from company_auth import get_current_user
def gate(user=Depends(get_current_user)):
    return user
def make():
    app = FastAPI()
    def gate():
        return None
    @app.post("/a")
    def add(user=Depends(gate)):
        ...
    return app
`
  }), 'protected');
});

// --- functions that return a dependency ------------------------------------------------------------

const FEATURE = (inner) => `from fastapi import FastAPI, Depends
app = FastAPI()
from company_auth import get_current_user
def anyone(): ...
def feature(name, who):
${inner}
`;
test('a dependency factory is judged by what this call passes to it', async () => {
  const inner = '    async def dependency(user=Depends(who)):\n        yield user\n    return dependency';
  const { routes } = await scan({
    'main.py': FEATURE(inner) + `
@app.post("/a")
def a(user=Depends(feature("chat", get_current_user))): ...
@app.post("/b")
def b(user=Depends(feature("chat", anyone))): ...
`
  });
  assert.deepEqual(routes.map(r => r.auth), ['protected', 'unprotected']);
});

test('a dependency factory with an open branch does not protect', async () => {
  const inner = '    def strict(user=Depends(who)):\n        return user\n    def loose():\n        return None\n    if name == "public":\n        return loose\n    return strict';
  assert.notEqual(await label({ 'main.py': FEATURE(inner) + '\n@app.post("/a")\ndef a(user=Depends(feature("chat", get_current_user))): ...\n' }), 'protected');
});

// --- what the body of a dependency does ------------------------------------------------------------

const PROTECTED = {
  'looks the session up and refuses when there is none': `def gate(request: Request):
    row = find_session(request.cookies.get("sid"))
    if row is None:
        raise HTTPException(status_code=401)
    return row`,
  'verifies the bearer token in a helper': `def _bearer(authorization):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
    return authorization.removeprefix("Bearer ")
def check_service(token, audience):
    try:
        claims = id_token.verify_oauth2_token(token, _request, audience=audience)
    except ValueError as exc:
        raise HTTPException(status_code=401) from exc
    return claims["email"]
def gate(authorization: str | None = Header(default=None)):
    return check_service(_bearer(authorization), "api")`,
  'decodes a JWT': `def gate(authorization: str = Header()):
    try:
        return jwt.decode(authorization, KEY, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401)`,
  'asks for a flag of the person found': `def gate(request: Request):
    person, _ = load_identity(request)
    if not person.platform_admin:
        raise HTTPException(status_code=403, detail={"code": "x"})
    return person`,
  'returns the user it found, and refuses at the end': `def gate(request: Request):
    for source in (request.cookies.get("a"), request.headers.get("b")):
        pass
    person = find_user(request.cookies.get("a"))
    if person:
        return person
    raise HTTPException(status_code=401)`,
  'compares the key with a constant-time function': `def gate(x_api_key: str = Header()):
    if not secrets.compare_digest(x_api_key, SETTINGS.key):
        raise HTTPException(status_code=403)`,
  'resolves the token to a row': `def gate(request: Request):
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        raise HTTPException(status_code=401)
    with POOL.connection() as connection:
        record = resolve_token(connection, header.removeprefix("Bearer "))
    if record is None:
        audit("refused")
        raise AuthenticationError("unknown token")
    return record`,
  'makes an optional user required': `def gate(person=Depends(get_optional_user)):
    if person is None:
        raise HTTPException(status_code=401)
    return person`
};
for (const [name, source] of Object.entries(PROTECTED)) {
  test(`dependency that ${name}: protected`, async () => assert.equal(await label(guarded(source)), 'protected'));
}

const OPEN = {
  'only looks whether a header is there': `def gate(authorization: str | None = Header(default=None)):
    if not authorization:
        raise HTTPException(status_code=401)
    return authorization`,
  'only cuts the token out of the header': `def gate(authorization: str = Header()):
    token = read_bearer(authorization)
    if not token:
        raise HTTPException(status_code=401)
    return token`,
  'refuses for a reason that is not the caller': `def gate(request: Request):
    region = find_region(request)
    if not region:
        raise HTTPException(status_code=403)`,
  'opens a database session': `def gate():
    db = Session()
    try:
        yield db
    finally:
        db.close()`,
  'checks a rate limit': `def gate(request: Request):
    if not check_rate_limit(request):
        raise HTTPException(status_code=403)`
};
for (const [name, source] of Object.entries(OPEN)) {
  test(`dependency that ${name}: unprotected`, async () => assert.equal(await label(guarded(source)), 'unprotected'));
}

const DOUBT = {
  'lets a debug setting skip the check': `def gate(request: Request):
    if SETTINGS.debug:
        return None
    row = find_session(request.cookies.get("sid"))
    if row is None:
        raise HTTPException(status_code=401)
    return row`,
  'swallows the failure': `def gate(authorization: str = Header()):
    try:
        return jwt.decode(authorization, KEY, algorithms=["HS256"])
    except Exception:
        return None`,
  'falls back to a guest': `def gate(request: Request):
    row = find_session(request.cookies.get("sid"))
    if SETTINGS.guests:
        row = GUEST
    if row is None:
        raise HTTPException(status_code=401)
    return row`,
  'refuses only under a further condition': `def gate(request: Request):
    row = find_session(request.cookies.get("sid"))
    if row is None and SETTINGS.strict:
        raise HTTPException(status_code=401)
    return row`,
  'compares with a secret that may be unset': `def gate(x_api_key: str = Header(default=None)):
    if x_api_key != SETTINGS.key:
        raise HTTPException(status_code=401)`,
  'does not check the signature': `def gate(authorization: str = Header()):
    return jwt.decode(authorization, options={"verify_signature": False})`,
  'hands the token to something outside the project': `def gate(authorization: str = Header()):
    verifier.verify(authorization)`,
  'loads something with a default for an optional user': `def gate(person=Depends(get_optional_user)):
    prefs = load_prefs(person)
    if prefs is None:
        raise HTTPException(status_code=401)
    return prefs`,
  'returns from a finally block': `def gate(authorization: str = Header()):
    try:
        jwt.decode(authorization, KEY, algorithms=["HS256"])
    finally:
        if SETTINGS.debug:
            return True`,
  'asks for a user with a guest as default': `def gate(request: Request):
    user = get_user(request, default=GUEST)
    if user is None:
        raise HTTPException(status_code=401)`,
  'compares with a key that is empty by default': `def gate(x_api_key: str = Header("")):
    if not hmac.compare_digest(x_api_key, os.getenv("API_KEY", "")):
        raise HTTPException(status_code=401)`,
  'replaces the credential before it is checked': `def gate(authorization: str = Header()):
    authorization = SERVICE_TOKEN
    return jwt.decode(authorization, KEY, algorithms=["HS256"])`,
  'checks in a loop that may not run': `def gate(authorization: str = Header()):
    for key in KEYS:
        jwt.decode(authorization, key, algorithms=["HS256"])`
};
for (const [name, source] of Object.entries(DOUBT)) {
  test(`dependency that ${name}: never protected`, async () => assert.notEqual(await label(guarded(source)), 'protected'));
}

test('a doubtful dependency is shown as unknown, with its name', async () => {
  const { routes, findings } = await scan(guarded(DOUBT['lets a debug setting skip the check']));
  assert.equal(routes[0].auth, 'unknown');
  assert.match(routes[0].evidence, /gate/);
  assert.equal(findings.find(f => f.ruleId === 'AUTH-002').confidence, 'LOW');
});

test('require_principal is a guard by name', async () => {
  assert.equal(await label(guarded('from auth import require_principal', 'require_principal')), 'protected');
});

// --- input made to be slow --------------------------------------------------------------------------

const SLOW = {
  'functions that hand each other on': 'def f0(g):\n    r = APIRouter()\n    @r.post("/a")\n    def a(u=Depends(g)): ...\n' +
    Array.from({ length: 14 }, (_, i) => `def f${i + 1}(g):\n${`    f${i}(g)\n`.repeat(3)}`).join(''),
  'a line of many for': `def b(g):\n    r = APIRouter()\n    x = ${'for '.repeat(20000)}\n    @r.post("/a")\n    def a(u=Depends(g)): ...\n`,
  'deeply nested calls': `def gate(authorization: str = Header()):\n    x = ${'f('.repeat(15000)}authorization${')'.repeat(15000)}\n@app.post("/a")\ndef a(u=Depends(gate)): ...\n`,
  'a body of many lookups': `def gate(authorization: str = Header()):\n${Array.from({ length: 1000 }, (_, i) => `    x${i} = find_user(authorization)`).join('\n')}\n@app.post("/a")\ndef a(u=Depends(gate)): ...\n`
};
for (const [name, source] of Object.entries(SLOW)) {
  test(`${name}: finishes in time, and is not protected`, async () => {
    const started = Date.now();
    assert.notEqual(await label({ 'main.py': `from fastapi import FastAPI, APIRouter, Depends, Header\napp = FastAPI()\n${source}` }), 'protected');
    assert.ok(Date.now() - started < 3000, `${Date.now() - started} ms`);
  });
}
