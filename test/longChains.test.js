import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runScan } from '../src/index.js';

// Files nobody writes by hand, but that a pull request can bring along: they must not stop the scan.

async function scan(name, text) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-long-'));
  try {
    fs.writeFileSync(path.join(dir, name), text);
    const start = Date.now();
    const { routes } = await runScan(dir, {});
    return { routes, ms: Date.now() - start };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('Rust: a router with a thousand routes and layers', async () => {
  const { routes, ms } = await scan('main.rs', `use axum::Router;\nfn main() { let a = Router::new()${'.route("/x", get(f)).layer(g)'.repeat(1000)}; serve(a); }\n`);
  assert.ok(routes.length > 0);
  assert.ok(routes.every(r => r.auth !== 'protected'));
  assert.ok(ms < 8000, `took ${ms} ms`);
});

test('Python: a view with thousands of decorators, and its check is still seen', async () => {
  const pile = Array.from({ length: 6000 }, (_, i) => `@app.route("/x", n=${i})\n`).join('');
  const { routes, ms } = await scan('app.py', `from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n${pile}@login_required\ndef f():\n    return ""\n`);
  assert.ok(routes.length > 0);
  assert.ok(routes.every(r => r.auth === 'protected'));
  assert.ok(ms < 8000, `took ${ms} ms`);
});
