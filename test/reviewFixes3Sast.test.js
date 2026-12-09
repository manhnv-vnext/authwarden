import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { scanSecrets } from '../src/engines/secretScanner.js';
import { scanSAST } from '../src/engines/sastScanner.js';
import { scanBusinessLogic } from '../src/engines/businessLogicScanner.js';
import { maskSource } from '../src/utils/fileContext.js';

// Secret-shaped values are assembled at runtime so this file does not trip the scanner itself
const chars = (n, seed) => Array.from({ length: n }, (_, i) => 'aB3dE5fG7hJ9kL1mN3pQ5rS7tV9wX1yZ'[(i * 7 + seed) % 32]).join('');

/** Writes one file into a fresh temp dir and returns a scanner file object for it. */
function tmpFile(rel, content) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-review3-'));
  const p = path.join(dir, path.basename(rel));
  fs.writeFileSync(p, content);
  return { file: { path: p, relative: rel, name: path.basename(rel), ext: path.extname(rel) }, dir };
}

function withFile(rel, content, fn) {
  const { file, dir } = tmpFile(rel, content);
  try {
    return fn(file);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** Views must stay aligned with the source: same length and newlines at the same offsets. */
function assertAligned(src, views) {
  for (const v of [views.code, views.skeleton]) {
    assert.equal(v.length, src.length);
    for (let i = 0; i < src.length; i++) {
      if ((src[i] === '\n') !== (v[i] === '\n')) assert.fail(`newline mismatch at ${i}`);
    }
  }
}

// ---- 1. secrets ----

test('SEC-004: a current-length Stripe live key is found and masked in full', () => {
  const key = 'sk_' + 'live_51' + chars(97, 1);
  const rk = 'rk_' + 'live_51' + chars(97, 4);
  withFile('src/billing.js', `const stripe = new Stripe("${key}");\nconst restricted = "${rk}";\n`, (file) => {
    const found = scanSecrets(file).filter(f => f.ruleId === 'SEC-004');
    assert.equal(found.length, 2);
    assert.equal(found[0].rawSecret, key);
    assert.equal(found[1].rawSecret, rk);
    for (const f of found) assert.ok(!f.snippet.includes(chars(97, 1).slice(10, 40)) && !f.snippet.includes(chars(97, 4).slice(10, 40)), f.snippet);
  });
});

test('SEC-010: a generic secret longer than 80 characters is still found', () => {
  const value = chars(120, 9);
  withFile('src/config.js', `const conf = { api_key: "${value}" };\n`, (file) => {
    const f = scanSecrets(file).find(x => x.ruleId === 'SEC-010');
    assert.ok(f, 'SEC-010 expected');
    assert.equal(f.rawSecret, value);
  });
});

test('SEC-008: PGP armored private key block is found and its material redacted', () => {
  const header = '-----BEGIN ' + 'PGP PRIVATE KEY BLOCK-----';
  const material = 'lQOYBF' + chars(60, 3);
  withFile('src/keys.json', JSON.stringify({ key: header + '\n\n' + material }) + '\n', (file) => {
    const f = scanSecrets(file).find(x => x.ruleId === 'SEC-008');
    assert.ok(f, 'SEC-008 expected');
    assert.ok(!f.snippet.includes(material.slice(0, 20)), f.snippet);
    assert.ok(f.snippet.includes('[key material redacted]'), f.snippet);
  });
});

// ---- 2. maskSource ----

test('Go: a backtick raw string is a string, not the start of a comment', () => {
  const src = 'package main\n\nvar assets = regexp.MustCompile(`^/assets/*`)\nvar multi = `line one\n// not a comment\nline three`\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\texec.Command("sh", "-c", r.URL.Query().Get("cmd")) // run\n}\n';
  const views = maskSource(src, '.go');
  assertAligned(src, views);
  assert.ok(views.code.includes('exec.Command("sh", "-c", r.URL.Query().Get("cmd"))'));
  assert.equal(views.code.includes('// run'), false);
  assert.ok(views.code.includes('`^/assets/*`'), 'code keeps raw string contents');
  assert.ok(views.code.includes('// not a comment'), 'raw strings span lines');
  assert.equal(views.skeleton.includes('assets/'), false);
  assert.equal(views.skeleton.includes('not a comment'), false);
  assert.ok(views.skeleton.includes('regexp.MustCompile(`'));
});

test('JS: a "/" right after "=>" starts a regex literal', () => {
  const src = "const isComment = l => /^\\/*/.test(l);\nexec(req.query.cmd);\nconst half = n => n / 2; // c\nnext();\n";
  const views = maskSource(src, '.js');
  assertAligned(src, views);
  assert.ok(views.code.includes('exec(req.query.cmd);'));
  assert.ok(views.skeleton.includes('exec(req.query.cmd);'));
  assert.ok(views.skeleton.includes('n / 2;'));
  assert.equal(views.code.includes('// c'), false);
  assert.ok(views.code.includes('next();'));
});

// ---- 3. SAST-002 Python ----

test('SAST-002: Python os.system / os.popen / subprocess shell=True with request input', () => {
  const src = [
    'import os, subprocess',
    'def ping():',
    '    os.system("ping -c 1 " + request.args.get("host"))',
    '    os.popen("nslookup " + request.form["name"])',
    '    subprocess.run("dig " + request.args.get("d"), shell=True)',
    '    os.system("clear")',
    '    subprocess.run(["dig", request.args.get("d")])',
    ''
  ].join('\n');
  withFile('app/views.py', src, (file) => {
    const lines = scanSAST(file).filter(f => f.ruleId === 'SAST-002').map(f => f.line);
    assert.deepEqual(lines, [3, 4, 5]);
  });
});

// ---- 4. SAST-007 safe yaml loaders ----

test('SAST-007: yaml.load with a safe Loader is not flagged; unsafe loaders still are', () => {
  const src = [
    'a = yaml.load(data, Loader=yaml.SafeLoader)',
    'b = yaml.load(data, Loader=yaml.CSafeLoader)',
    'c = yaml.load(data, Loader=SafeLoader)',
    'd = yaml.load(data)',
    'e = yaml.load(data, Loader=yaml.Loader)',
    'f = yaml.load(data, Loader=yaml.UnsafeLoader)',
    'g = yaml.load(data, Loader=yaml.FullLoader)',
    'h = pickle.loads(data)',
    ''
  ].join('\n');
  withFile('app/load.py', src, (file) => {
    const lines = scanSAST(file).filter(f => f.ruleId === 'SAST-007').map(f => f.line);
    assert.deepEqual(lines, [4, 5, 6, 7, 8]);
  });
});

// ---- 5. taint scoping and sanitisers ----

test('taint: reassigning a tainted variable to a constant clears it', () => {
  const src = [
    "const fs = require('fs');",
    'function h(req, res) {',
    '  let file = req.query.file;',
    "  file = 'report.txt';",
    '  fs.readFileSync(file);',
    '}',
    ''
  ].join('\n');
  withFile('src/a.js', src, (file) => {
    assert.equal(scanSAST(file).filter(f => f.ruleId.startsWith('TAINT')).length, 0);
  });
});

test('taint: a conditional default does not clear taint', () => {
  const src = [
    "const fs = require('fs');",
    'function h(req, res) {',
    '  let file = req.query.file;',
    "  if (!file) file = 'report.txt';",
    '  fs.readFileSync(file);',
    '}',
    ''
  ].join('\n');
  withFile('src/a.js', src, (file) => {
    const f = scanSAST(file).find(x => x.ruleId === 'TAINT-003');
    assert.ok(f, 'TAINT-003 expected');
    assert.equal(f.dataFlow.sourceLine, 3);
  });
});

test('taint: a same-named constant in another function is not tainted', () => {
  const src = [
    "const fs = require('fs');",
    'function a(req, res) {',
    '  const id = req.params.id;',
    '  res.json({ id });',
    '}',
    'function b() {',
    "  const id = 'static-report';",
    '  return fs.readFileSync(id);',
    '}',
    'function c() {',
    '  return fs.readFileSync(id);',
    '}',
    ''
  ].join('\n');
  withFile('src/b.js', src, (file) => {
    assert.equal(scanSAST(file).filter(f => f.ruleId.startsWith('TAINT')).length, 0);
  });
});

test('taint: a value still flows into nested blocks of its own function', () => {
  const src = [
    "const { exec } = require('child_process');",
    "app.post('/run', (req, res) => {",
    '  const branch = req.body.branch;',
    '  if (branch) {',
    '    exec(`git checkout ${branch}`);',
    '  }',
    '});',
    ''
  ].join('\n');
  withFile('src/c.js', src, (file) => {
    const f = scanSAST(file).find(x => x.ruleId === 'TAINT-001');
    assert.ok(f, 'TAINT-001 expected');
    assert.equal(f.dataFlow.sourceLine, 3);
  });
});

test('taint: path.basename sanitises path sinks only; numeric casts sanitise all sinks', () => {
  const src = [
    "const fs = require('fs');",
    "const path = require('path');",
    "app.get('/f', (req, res) => {",
    '  const name = path.basename(req.query.file);',
    "  const full = path.join(__dirname, 'public', name);",
    '  fs.readFile(full, cb);',
    '  res.sendFile(path.join(__dirname, name));',
    '  exec(`cat ${name}`);',
    '  const id = parseInt(req.params.id, 10);',
    "  db.query('SELECT * FROM t WHERE id = ' + id);",
    '});',
    ''
  ].join('\n');
  withFile('src/d.js', src, (file) => {
    const taint = scanSAST(file).filter(f => f.ruleId.startsWith('TAINT'));
    assert.deepEqual(taint.map(f => [f.ruleId, f.line]), [['TAINT-001', 8]]);
  });
});

// ---- 6. LOGIC-002 dedupe ----

test('LOGIC-002: one check-then-act yields one finding on the check line', async () => {
  const src = [
    "console.log('a');",
    "console.log('b');",
    "console.log('c');",
    'function pay(user, amount) {',
    '  if (user.balance >= amount) { user.balance -= amount; }',
    '}',
    ''
  ].join('\n');
  const { file, dir } = tmpFile('src/wallet.js', src);
  try {
    const found = (await scanBusinessLogic(file, [])).filter(f => f.ruleId === 'LOGIC-002');
    assert.deepEqual(found.map(f => f.line), [5]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
