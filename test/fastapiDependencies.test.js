import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { runScan } from '../src/index.js';

// The verdicts themselves are in test/shapes/fastapi.json

function project(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-fastapi-'));
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), content);
  }
  return dir;
}

test('the evidence names the dependency and the file that defines it', async () => {
  const dir = project({
    'app/deps.py': 'from typing import Annotated\nfrom fastapi import Depends\nMe = Annotated[User, Depends(get_current_user)]\n',
    'app/main.py': "from fastapi import FastAPI\nfrom .deps import Me\napp = FastAPI()\n@app.get('/orders')\ndef orders(me: Me):\n    return []\n"
  });
  const { routes } = await runScan(dir, {});
  fs.rmSync(dir, { recursive: true, force: true });
  assert.equal(routes[0].evidence, 'security dependency on route: Me (app/deps.py)');
});

test('a name listed under authIdentifiers counts inside a dependency too', async () => {
  const dir = project({
    'main.py': "from fastapi import FastAPI, Depends\napp = FastAPI()\ndef load(w=Depends(whoami)):\n    return w\n@app.post('/orders')\ndef create(o=Depends(load)):\n    return save()\n"
  });
  const before = await runScan(dir, {});
  const after = await runScan(dir, { authIdentifiers: ['whoami'] });
  fs.rmSync(dir, { recursive: true, force: true });
  assert.equal(before.routes[0].auth, 'unprotected');
  assert.equal(after.routes[0].auth, 'protected');
});

test('hundreds of dependencies that need each other are scanned in time', () => {
  const N = 400;
  const each = (count, line) => Array.from({ length: count }, (_, i) => line(i)).join('');
  const dir = project({
    'app/deps.py': 'from typing import Annotated\nfrom fastapi import Depends\n' + each(N, i =>
      `def d${i}(a=Depends(d${(i + 1) % N}), b=Depends(d${(i + 7) % N}), c=Depends(d${(i + 13) % N})):\n    return 1\nA${i} = Annotated[int, Depends(d${i})]\n`),
    'app/main.py': 'from fastapi import FastAPI\nfrom .deps import *\napp = FastAPI()\n' + each(N, i =>
      `@app.post('/r${i}')\ndef r${i}(x: A${i}, y=Depends(d${(i * 3) % N})):\n    return 1\n`)
  });
  try {
    // In a child process: a regression must fail the test, not hang the suite
    const child = `const { runScan } = await import(${JSON.stringify(path.resolve('src/index.js'))}); await runScan(process.argv[1], {});`;
    const res = spawnSync(process.execPath, ['--input-type=module', '-e', child, dir], { timeout: process.env.CI ? 30000 : 10000, encoding: 'utf8' });
    assert.equal(res.error, undefined, 'the scan did not finish in time');
    assert.equal(res.status, 0, res.stderr);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
