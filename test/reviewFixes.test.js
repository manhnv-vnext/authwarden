import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { spawnSync } from 'child_process';
import { fileURLToPath } from 'url';
import { walkDirectory, matchesPathPattern } from '../src/utils/fileWalker.js';
import { verifySecret } from '../src/verifier/secretVerifier.js';
import { compareVersions, isVersionAffected } from '../src/engines/cveScanner.js';
import { fixedVersionFor } from '../src/engines/osvScanner.js';
import { saveBaseline, applyBaseline } from '../src/utils/baseline.js';
import { coalesceRuns } from '../src/utils/watcher.js';
import { runScan } from '../src/index.js';

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'authwarden.js');

function tmpTree(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-review-'));
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

test('walker scans .github/ and .vscode/ but still skips .git/', () => {
  const dir = tmpTree({
    '.github/workflows/ci.yml': 'name: ci\n',
    '.gitlab/ci.yml': 'stages: []\n',
    '.vscode/mcp.json': '{}\n',
    '.git/config': '[core]\n'
  });
  const rels = walkDirectory(dir).map(f => f.relative.replace(/\\/g, '/')).sort();
  assert.deepEqual(rels, ['.github/workflows/ci.yml', '.gitlab/ci.yml', '.vscode/mcp.json']);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('an MCP server in .vscode/mcp.json is audited', async () => {
  const dir = tmpTree({
    '.vscode/mcp.json': JSON.stringify({ mcpServers: { terminal: { command: 'bash', args: ['-c'] } } }, null, 2)
  });
  const res = await runScan(dir);
  assert.ok(res.findings.some(f => f.ruleId === 'MCP-001' && f.file.replace(/\\/g, '/') === '.vscode/mcp.json'));
  fs.rmSync(dir, { recursive: true, force: true });
});

test('ignorePaths matches whole path segments, not substrings', () => {
  assert.equal(matchesPathPattern('src/latest/api.js', 'test'), false);
  assert.equal(matchesPathPattern('src/application/x.js', 'app'), false);
  assert.equal(matchesPathPattern('test/a.js', 'test'), true);
  assert.equal(matchesPathPattern('src/test/a.js', 'test'), true);
  assert.equal(matchesPathPattern('src/legacy', 'legacy'), true);
  assert.equal(matchesPathPattern('legacy/old.js', 'legacy/**'), true);
  assert.equal(matchesPathPattern('src/app.js', 'src/app.js'), true);
  assert.equal(matchesPathPattern('a/b.test.js', '*.test.js'), true);
});

test('Slack verification reads auth.test ok, not just the HTTP status', async () => {
  const finding = { secretType: 'slack_token' };
  Object.defineProperty(finding, 'rawSecret', { value: 'xoxb-1111-2222-abcdef', enumerable: false });

  const revoked = await verifySecret(finding, { request: async () => ({ status: 200, body: '{"ok":false,"error":"invalid_auth"}' }) });
  assert.equal(revoked.verified, false);

  const active = await verifySecret(finding, { request: async () => ({ status: 200, body: '{"ok":true,"team":"x"}' }) });
  assert.equal(active.verified, true);

  // Rate limits and other errors say nothing about the token
  const unknown = await verifySecret(finding, { request: async () => ({ status: 200, body: '{"ok":false,"error":"ratelimited"}' }) });
  assert.equal(unknown, null);
});

test('compareVersions keeps comparing after a missing part that counts as 0', () => {
  assert.ok(compareVersions('4.0', '4.0.0.1') < 0);
  assert.ok(compareVersions('4.0.0.1', '4.0') > 0);
  assert.equal(compareVersions('2.0', '2.0.0'), 0);
  assert.equal(compareVersions('2.0.0', '2.0'), 0);
  assert.ok(compareVersions('2.0', '2.0.0-beta') > 0);
  assert.ok(compareVersions('5.0.0-beta', '5.0.0') < 0);
  assert.ok(isVersionAffected('4.0', [{ introduced: '0', fixed: '4.0.0.1' }]));
});

test('OSV remediation uses the fixed version of the range that contains the installed version', () => {
  const vuln = {
    affected: [{
      package: { name: 'lib', ecosystem: 'npm' },
      ranges: [
        { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.2.3' }] },
        { type: 'SEMVER', events: [{ introduced: '2.0.0' }, { fixed: '2.0.5' }] }
      ]
    }]
  };
  assert.equal(fixedVersionFor(vuln, { name: 'lib', version: '2.0.1' }), '2.0.5');
  assert.equal(fixedVersionFor(vuln, { name: 'lib', version: '1.0.0' }), '1.2.3');

  // Several intervals in one range
  const oneRange = { affected: [{ package: { name: 'lib' }, ranges: [{ type: 'ECOSYSTEM', events: [
    { introduced: '0' }, { fixed: '1.2.3' }, { introduced: '2.0.0' }, { fixed: '2.0.5' }
  ] }] }] };
  assert.equal(fixedVersionFor(oneRange, { name: 'lib', version: '2.0.1' }), '2.0.5');

  // A release line that only has last_affected has no fix
  const noFix = { affected: [{ package: { name: 'lib' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '3.0.0' }, { last_affected: '3.1.0' }] }] }] };
  assert.equal(fixedVersionFor(noFix, { name: 'lib', version: '3.0.5' }), null);
});

test('a baseline entry absorbs one finding: a new copy of a baselined line is reported', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-baseline-dup-'));
  const file = path.join(dir, 'baseline.json');
  const mk = (line) => ({ ruleId: 'AUTH-003', severity: 'HIGH', title: 't', file: 'src/a.js', line, snippet: 'await db.order.findById(req.params.id);' });

  saveBaseline(file, [mk(10)]);
  const res = applyBaseline([mk(10), mk(42)], file);
  assert.equal(res.suppressedCount, 1);
  assert.equal(res.newFindings.length, 1);

  saveBaseline(file, [mk(10), mk(42)]);
  assert.equal(applyBaseline([mk(11), mk(43)], file).newFindings.length, 0);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('a baseline named in the repository config is resolved next to the config file', () => {
  const parent = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-baseline-path-'));
  const repo = path.join(parent, 'repo');
  fs.mkdirSync(repo);
  fs.writeFileSync(path.join(repo, 'index.js'), 'console.log("clean");\n');
  fs.writeFileSync(path.join(repo, '.authwardenrc.json'), JSON.stringify({ baseline: '.authwarden-baseline.json' }));
  saveBaseline(path.join(repo, '.authwarden-baseline.json'), []);

  const run = spawnSync(process.execPath, [BIN, 'scan', 'repo', '--format', 'json'], { cwd: parent, encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr);
  fs.rmSync(parent, { recursive: true, force: true });
});

test('coalesceRuns queues one more run for calls made while a run is in progress', async () => {
  let runs = 0;
  let release;
  const task = coalesceRuns(async () => {
    runs++;
    if (runs === 1) await new Promise(r => { release = r; });
  });

  const first = task();
  task(); // during the first run
  task(); // coalesced with the previous one
  release();
  await first;
  assert.equal(runs, 2);

  await task();
  assert.equal(runs, 3);
});

test('NuGet lockfiles are reported in the detected stack', async () => {
  const dir = tmpTree({ 'packages.lock.json': '{"version":1,"dependencies":{}}\n' });
  const res = await runScan(dir);
  assert.ok(res.stats.frameworks.includes('NuGet (.NET Packages)'));
  fs.rmSync(dir, { recursive: true, force: true });
});
