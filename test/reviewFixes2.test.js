import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { runScan } from '../src/index.js';
import { scanSecrets, redactText } from '../src/engines/secretScanner.js';
import { patternBindings } from '../src/engines/authContext.js';

// Secret-shaped values are assembled at runtime so this file does not trip the scanner itself
const chars = (n, seed) => Array.from({ length: n }, (_, i) => 'aB3dE5fG7hJ9kL1mN3pQ5rS7tV9wX1yZ'[(i * 7 + seed) % 32]).join('');

function tmpTree(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-review2-'));
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

test('a long sk-proj- key with inner dashes is masked in full', async () => {
  const key = 'sk-' + 'proj-' + chars(60, 1) + '-' + chars(40, 2) + '_' + chars(54, 3);
  const dir = tmpTree({ 'app.js': `const client = new OpenAI({ apiKey: "${key}" });\n` });
  const res = await runScan(dir);
  const f = res.findings.find(x => x.ruleId === 'SEC-003');
  assert.ok(f, 'SEC-003 expected');
  assert.ok(!f.snippet.includes(key.slice(20, 40)) && !f.snippet.includes(key.slice(-30)), f.snippet);
  assert.equal(f.rawSecret, key);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('a connection-string password with spaces is masked in full', async () => {
  const dir = tmpTree({ 'app.py': 'conn = "Server=db.corp.local;Database=app;User Id=sa;Password=' + 'Winter Is Coming 2024;"\n' });
  const res = await runScan(dir);
  const f = res.findings.find(x => x.ruleId === 'SEC-007');
  assert.ok(f, 'SEC-007 expected');
  assert.ok(!/Coming|2024/.test(f.snippet), f.snippet);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('SAST findings on a line that holds a secret do not print the secret', async () => {
  const token = 'ghp' + '_' + chars(36, 5);
  const dir = tmpTree({ 'app.py': `r = requests.get("https://api.github.com/user", headers={"Authorization": "token ${token}"}, verify=False)\n` });
  const res = await runScan(dir);
  const sast = res.findings.find(x => x.ruleId === 'SAST-008');
  assert.ok(sast, 'SAST-008 expected');
  assert.ok(!sast.snippet.includes(token), sast.snippet);
  for (const f of res.findings) assert.ok(!JSON.stringify(f).includes(token), f.ruleId);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('redactText masks a secret cut short at the end of a truncated snippet', () => {
  const value = 'sk-' + chars(48, 7);
  const out = redactText(('x'.repeat(10) + value).slice(0, 30), [{ value, type: 'openai_key' }]);
  assert.ok(!out.includes(value.slice(4, 20)), out);
  assert.equal(out.length, 30);
});

test('SEC-007 stays fast on long lines without a password', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-redos-'));
  const p = path.join(dir, 'conn.json');
  fs.writeFileSync(p, '{"c":"' + Array(200).fill('Server=sql01;Database=app;User Id=svc;Trusted_Connection=True;').join('|') + '"}\n');
  const t = Date.now();
  scanSecrets({ path: p, relative: 'conn.json', name: 'conn.json', ext: '.json' });
  assert.ok(Date.now() - t < 1000, `took ${Date.now() - t} ms`);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('Pages Router: `const { method } = req` branches are judged per method', async () => {
  const dir = tmpTree({
    'pages/api/users.ts': `export default async function handler(req, res) {
  const { method } = req;
  if (method === 'POST') {
    const session = await getServerSession(req, res, authOptions);
    if (!session) return res.status(401).end();
    return res.json(await prisma.user.create({ data: req.body.x }));
  }
  if (method === 'DELETE') {
    await prisma.user.deleteMany();
    return res.status(204).end();
  }
  res.status(405).end();
}
`
  });
  const res = await runScan(dir);
  const by = Object.fromEntries(res.routes.map(r => [r.method, r.auth]));
  assert.equal(by.POST, 'protected');
  assert.equal(by.DELETE, 'unprotected');
  assert.ok(res.findings.some(f => f.ruleId === 'AUTH-002'));
  fs.rmSync(dir, { recursive: true, force: true });
});

test('destructuring keys are not identity variables', async () => {
  assert.deepEqual(patternBindings('{ data: { user } }'), ['user']);
  assert.deepEqual(patternBindings('{ data: session }'), ['session']);
  assert.deepEqual(patternBindings('{ user = null, ...rest }'), ['user', 'rest']);
  assert.deepEqual(patternBindings('[a, , b = 1]'), ['a', 'b']);

  const dir = tmpTree({
    'app/api/items/route.ts': `export async function POST(req: Request) {
  const { data: { user } } = await supabase.auth.getUser();
  const body = await req.json();
  const { data, error } = await supabase.from('items').insert(body).select();
  if (!data) return NextResponse.json({ error }, { status: 400 });
  return NextResponse.json(data);
}
`
  });
  const res = await runScan(dir);
  assert.equal(res.routes[0].auth, 'unprotected');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('`from . import users` resolves next to the importing file', async () => {
  const dir = tmpTree({
    'app/__init__.py': '\n',
    'app/main.py': 'from fastapi import FastAPI, Depends\nfrom . import users\nfrom .deps import get_current_admin\napp = FastAPI()\napp.include_router(users.router, prefix="/admin", dependencies=[Depends(get_current_admin)])\n',
    'app/users.py': 'from fastapi import APIRouter\nrouter = APIRouter()\n@router.delete("/users/{id}")\ndef remove(id: int):\n    return {}\n',
    'app/crud/users.py': 'from fastapi import APIRouter\nrouter = APIRouter()\n@router.get("/export")\ndef export():\n    return {}\n',
    'app/deps.py': 'from fastapi import HTTPException, Request\ndef get_current_admin(request: Request):\n    if not request.session.get(\"user_id\"):\n        raise HTTPException(status_code=401)\n'
  });
  const res = await runScan(dir);
  const del = res.routes.find(r => r.method === 'DELETE');
  const exp = res.routes.find(r => r.method === 'GET');
  assert.equal(del.path, '/admin/users/{id}');
  assert.equal(del.auth, 'protected');
  assert.equal(exp.path, '/export');
  assert.notEqual(exp.auth, 'protected');
  fs.rmSync(dir, { recursive: true, force: true });
});
