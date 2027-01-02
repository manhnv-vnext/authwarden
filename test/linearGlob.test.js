import test from 'node:test';
import assert from 'node:assert/strict';
import { globMatches, plainRegexMatches } from '../src/utils/linearGlob.js';

test('globMatches: a star is any text, a parameter is one segment', () => {
  assert.equal(globMatches('/api/*', '/api/orders/1'), true);
  assert.equal(globMatches('/api/*', '/api'), false);
  assert.equal(globMatches('/staff/{id}/x', '/staff/{staffId}/x'), true);
  assert.equal(globMatches('/staff/{id}', '/staff/1/x'), false);
  assert.equal(globMatches('/a.b', '/axb'), false);
});

test('plainRegexMatches: reads plain expressions and answers null for any other', () => {
  assert.equal(plainRegexMatches('^/api/.*$', '/api/orders'), true);
  assert.equal(plainRegexMatches('/api/[^/]+', '/api/orders/1'), false);
  assert.equal(plainRegexMatches('/a\\.b', '/a.b'), true);
  for (const re of ['^/((?!public).)*$', '(a+)+$', '/ab?', '/(a|b)', '/\\d+', '/a{2}']) assert.equal(plainRegexMatches(re, '/a'), null, re);
});

test('globMatches takes time in proportion to pattern x text', () => {
  const started = Date.now();
  assert.equal(globMatches('*a'.repeat(2000), 'a'.repeat(1500) + 'b'), false);
  assert.ok(Date.now() - started < 2000);
});
