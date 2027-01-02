import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createMcpHandler } from '../src/mcpServer.js';

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'authwarden.js');

function project(run) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-mcp-'));
  const dir = path.join(base, 'app');
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(base, 'outside.js'), '');
  fs.writeFileSync(path.join(dir, 'app.js'), `const express = require('express');
const app = express();
app.get('/health', (req, res) => res.end());
app.post('/orders', requireAuth, requireRole('admin'), (req, res) => res.end());
app.post('/open', (req, res) => { db.order.create({ data: req.body }); res.end(); });
`);
  return Promise.resolve(run(dir)).finally(() => fs.rmSync(base, { recursive: true, force: true }));
}
const call = async (handle, name, args) => {
  const { result } = await handle({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } });
  return { error: result.isError, text: result.content[0].text, data: result.isError ? null : JSON.parse(result.content[0].text) };
};

test('mcp: the tools answer with routes and findings', () => project(async (dir) => {
  const handle = createMcpHandler(dir);
  const { data } = await call(handle, 'list_routes', { auth: 'protected' });
  assert.deepEqual(data.entries.map(r => [r.path, r.requires]), [['/orders', ['role:admin']]]);
  assert.equal(data.summary.total, 3);
  assert.equal((await call(handle, 'list_routes', { limit: 1 })).data.shown, 1);
  const found = (await call(handle, 'scan_findings', { rule: 'AUTH-002' })).data;
  assert.equal(found.entries[0].line, 5);
}));

test('mcp: nothing outside the root, no wrong arguments', () => project(async (dir) => {
  const handle = createMcpHandler(dir);
  assert.match((await call(handle, 'list_routes', { path: '../outside.js' })).text, /outside the root/);
  assert.match((await call(handle, 'list_routes', { path: '/' })).text, /outside the root/);
  if (process.platform !== 'win32') {
    fs.symlinkSync('..', path.join(dir, 'up'));
    assert.match((await call(handle, 'list_routes', { path: 'up' })).text, /outside the root/);
  }
  assert.match((await call(handle, 'list_routes', { auth: 'maybe' })).text, /one of/);
  assert.match((await call(handle, 'list_routes', { limit: 0 })).text, /limit/);
  assert.match((await call(handle, 'list_routes', { constructor: 'x' })).text, /unknown argument/);
  assert.match((await call(handle, 'diff_routes', {})).text, /git repository/);
}));

test('mcp: a session over stdio has only JSON on stdout', () => project((dir) => {
  const input = [
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}',
    '{"jsonrpc":"2.0","method":"notifications/initialized"}', 'not json',
    '{"jsonrpc":"2.0","id":2,"method":"tools/list"}', '{"jsonrpc":"2.0","id":3,"method":"nope"}',
    '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_routes"}}'
  ].join('\n') + '\n';
  const out = spawnSync(process.execPath, [BIN, 'mcp', dir], { input, encoding: 'utf8' });
  assert.equal(out.status, 0);
  const replies = out.stdout.trim().split('\n').map(l => JSON.parse(l));
  assert.deepEqual(replies.map(r => r.id), [1, null, 2, 3, 4]);
  assert.equal(replies[0].result.protocolVersion, '2025-03-26');
  assert.equal(replies[2].result.tools.length, 3);
  assert.equal(replies[3].error.code, -32601);
  assert.ok(replies[4].result.content);
}));
