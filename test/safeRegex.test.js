import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { matchesStars, safeRegex } from '../src/utils/safeRegex.js';
import { runScan } from '../src/index.js';

test('safeRegex() runs ordinary patterns', () => {
  for (const [pattern, text, want] of [
    ['^/admin', '/admin/orders', true],
    ['^/(_(profiler|wdt)|css|images|js)/', '/css/shop.css', true],
    ['^/api/(?!docs|login)', '/api/login', false],
    ['^[a-z0-9]+(?:-[a-z0-9]+)*$', 'my-first-order', true],
    ['^(?:\\d+|[a-f0-9]{8}-[a-f0-9]{4})$', '12', true],
    ['^/(.*)/orders/(.*)/lines/(.*)$', '/a/orders/b/lines/c', true],
    ['^(a|b)*$', 'abba', true]
  ]) assert.equal(safeRegex(pattern).test(text), want, pattern);
});

test('safeRegex() says null for a pattern that could take too long, or that is none', () => {
  const text = `${'a'.repeat(60)}!`;
  for (const pattern of ['^(a+)+$', '^(a|a)*$', '^(a*)*$', '^(\\w+\\s?)+$', '^((a|b)*)*$', '^(.*a){20}$', `${'a?'.repeat(40)}${'a'.repeat(40)}`, '^.*a.*a.*a.*a.*a.*a$', '(', 'x'.repeat(2000)]) {
    const start = Date.now();
    assert.equal(safeRegex(pattern).test(text), null, pattern.slice(0, 40));
    assert.ok(Date.now() - start < 500, pattern.slice(0, 40));
  }
});

test('matchesStars() takes any number of stars', () => {
  for (const [pattern, text, want] of [['admin*', 'admin/x', true], ['*/edit', 'orders/edit', true], ['a*a', 'a', false], ['*', '', true], ['login', 'login2', false], [`${'*a'.repeat(40)}*b`, 'a'.repeat(200), false]]) {
    assert.equal(matchesStars(pattern, text), want, pattern.slice(0, 40));
  }
});

test('a PHP statement that is nested very deeply does not hide the other routes', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-deep-'));
  try {
    fs.mkdirSync(path.join(dir, 'routes'));
    fs.writeFileSync(path.join(dir, 'routes/api.php'), `<?php
use Illuminate\\Support\\Facades\\Route;
$a = ${'$b . '.repeat(5000)}'';
$c = ${'('.repeat(5000)}1${')'.repeat(5000)};
Route::middleware('auth')->get('/orders', function () { return Order::all(); });
Route::get('/news', function () { return News::all(); });
`);
    const { routes } = await runScan(dir, {});
    assert.deepEqual(routes.map(r => `${r.path} ${r.auth}`).sort(), ['/api/news unprotected', '/api/orders protected']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
