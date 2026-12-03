import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { spawnSync } from 'child_process';
import { runScan } from '../src/index.js';
import { CASES, PERF_CASES } from './fixtures/labelReview5Cases.mjs';

// Cases from the fifth adversarial review of route auth labelling (v1.13.0); this round measured the rule change of v1.12.0.
// route: 'METHOD pathSuffix'; want: 'protected' or 'not-protected' (labelling it protected is a silent miss).

function materialise(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-r5-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

for (const c of CASES) {
  test(`label review 5: ${c.name} -> ${c.want}`, async () => {
    const dir = materialise(c.files);
    try {
      const r = await runScan(dir, {});
      const [method, suffix] = c.route.split(' ');
      const route = r.routes.find(x => x.method === method && String(x.path).endsWith(suffix));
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
  test(`label review 5: ${c.name} finishes in time`, () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-r5p-'));
    try {
      const fixtures = new URL('./fixtures/labelReview5Cases.mjs', import.meta.url).href;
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
