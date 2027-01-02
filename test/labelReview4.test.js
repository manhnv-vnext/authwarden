import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { spawnSync } from 'child_process';
import { runScan } from '../src/index.js';
import { CASES, PERF_CASES } from './fixtures/labelReview4Cases.mjs';

// Cases from the fourth adversarial review of route auth labelling (v1.12.0).
// route: 'METHOD pathSuffix'; want: 'protected' or 'not-protected' (labelling it protected is a silent miss).

function materialise(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-r4-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

for (const c of CASES) {
  test(`label review 4: ${c.name} -> ${c.want}`, async () => {
    const dir = materialise(c.files);
    try {
      const r = await runScan(dir, {});
      const [method, suffix] = c.route.split(' ');
      // A router that is mounted twice gives two entries: the least protected one counts
      const found = r.routes.filter(x => x.method === method && String(x.path).endsWith(suffix));
      const route = found.find(x => x.auth !== 'protected') || found[0];
      assert.ok(route, `route ${c.route} not inventoried; got ${r.routes.map(x => x.method + ' ' + x.path).join(', ')}`);
      if (c.want === 'protected') assert.equal(route.auth, 'protected', `${route.evidence} — ${c.why}`);
      else assert.notEqual(route.auth, 'protected', `wrongly protected by: ${route.evidence} — ${c.why}`);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
}

// Each one runs in a child process: a regression here must fail the test, not hang the suite
const CHILD = `
  const [fixtures, name, dir] = process.argv.slice(1);
  const { PERF_CASES } = await import(fixtures);
  const { runScan } = await import(${JSON.stringify(path.resolve('src/index.js'))});
  const fs = await import('fs'); const path = await import('path');
  const c = PERF_CASES.find(x => x.name === name);
  for (const [rel, content] of Object.entries(c.files)) {
    const full = path.join(dir, rel); fs.mkdirSync(path.dirname(full), { recursive: true }); fs.writeFileSync(full, content);
  }
  await runScan(dir, {});
`;
for (const c of PERF_CASES) {
  test(`label review 4: ${c.name} finishes in time`, () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-r4p-'));
    try {
      const fixtures = new URL('./fixtures/labelReview4Cases.mjs', import.meta.url).href;
      const started = Date.now();
      // CI runners are slower than a developer laptop; the regressions these guard against took seconds to minutes
      const limit = c.maxMs * (process.env.CI ? 3 : 1);
      const res = spawnSync(process.execPath, ['--input-type=module', '-e', CHILD, fixtures, c.name, dir], { timeout: limit, encoding: 'utf8' });
      assert.equal(res.error, undefined, `scan did not finish within ${limit} ms — ${c.why}`);
      assert.equal(res.status, 0, res.stderr);
      assert.ok(Date.now() - started < limit);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
}
