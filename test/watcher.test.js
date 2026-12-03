import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { watchTree, isRelevantChange } from '../src/utils/watcher.js';

// Recursive fs.watch is unavailable on Linux before Node 19.1, so watch mode
// must fall back to watching each directory on its own.

function waitFor(cond, ms = 4000) {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const tick = () => {
      if (cond()) return resolve();
      if (Date.now() - started > ms) return reject(new Error('timed out'));
      setTimeout(tick, 25);
    };
    tick();
  });
}

for (const forceFallback of [false, true]) {
  test(`watchTree reports a change in a nested file (fallback=${forceFallback})`, async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-watch-'));
    fs.mkdirSync(path.join(dir, 'src', 'api'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src', 'api', 'a.js'), 'x\n');
    const seen = [];
    const w = watchTree(dir, (rel) => seen.push(rel), { forceFallback });
    try {
      await new Promise(r => setTimeout(r, 100));
      fs.writeFileSync(path.join(dir, 'src', 'api', 'a.js'), 'y\n');
      await waitFor(() => seen.some(f => f.replace(/\\/g, '/').endsWith('src/api/a.js')));
      assert.equal(w.mode, forceFallback ? 'per-directory' : w.mode);
    } finally {
      w.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
}

test('the fallback picks up directories created after watching started', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-watch-'));
  const seen = [];
  const w = watchTree(dir, (rel) => seen.push(rel), { forceFallback: true });
  try {
    await new Promise(r => setTimeout(r, 150)); // macOS can drop events right after a watch starts
    fs.mkdirSync(path.join(dir, 'later'));
    // The new directory is reported only after a watcher has been attached to it
    await waitFor(() => seen.some(f => f.replace(/\\/g, '/') === 'later'));
    fs.writeFileSync(path.join(dir, 'later', 'b.js'), 'x\n');
    await waitFor(() => seen.some(f => f.replace(/\\/g, '/').endsWith('later/b.js')));
  } finally {
    w.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('manifest and lockfile edits trigger a re-scan, report output does not', () => {
  assert.equal(isRelevantChange('package.json'), true);
  assert.equal(isRelevantChange('package-lock.json'), true);
  assert.equal(isRelevantChange('src/app.js'), true);
  assert.equal(isRelevantChange('node_modules/x/index.js'), false);
  assert.equal(isRelevantChange('.git/index'), false);
  assert.equal(isRelevantChange('report.sarif'), false);
  assert.equal(isRelevantChange('report.html'), false);
  assert.equal(isRelevantChange('authwarden-report.json', { outputFile: 'authwarden-report.json' }), false);
  assert.equal(isRelevantChange('.authwarden-baseline.json'), false);
});
