import test from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import { COLOURS, MARK } from '../src/brand.js';
import { generateHtml } from '../src/reporters/htmlReporter.js';
import { FILES, PICTURES } from '../scripts/render-brand.mjs';

const root = new URL('../', import.meta.url);
const read = (file) => fs.readFileSync(new URL(file, root), 'utf8').replace(/\r\n/g, '\n');

test('the files in assets/ are drawn from src/brand.js', () => {
  for (const [file, contents] of Object.entries(FILES)) {
    assert.equal(read(`assets/${file}`), contents, `assets/${file} is out of date: run "npm run brand -- --png"`);
  }
});

test('the PNG files exist in their size', () => {
  for (const [file, [, width, height]] of Object.entries(PICTURES)) {
    const png = fs.readFileSync(new URL(`assets/${file}`, root));
    assert.deepEqual([png.readUInt32BE(16), png.readUInt32BE(20)], [width, height], file);
  }
});

test('every picture in the README exists and has a text alternative', () => {
  const readme = read('README.md');
  const paths = [...readme.matchAll(/(?:src|srcset)="(assets\/[^"]+)"|\]\((assets\/[^)]+)\)/g)].map(m => m[1] || m[2]);
  assert.ok(paths.some(p => p.startsWith('assets/brand/lockup-')), 'the README opens with the AuthWarden lockup');
  for (const p of paths) assert.ok(fs.existsSync(new URL(p, root)), p);
  for (const [img] of readme.matchAll(/<img\b[^>]*>/g)) assert.match(img, /\balt="[^"]+"/, img);
});

test('the HTML report carries the mark', () => {
  const html = generateHtml({ findings: [], stats: { durationMs: 1, filesScanned: 0, frameworks: [], severities: {} }, targetDir: 'shop' });
  assert.ok(html.includes(MARK));
  assert.ok(html.includes(`--accent: ${COLOURS.sky};`));
  assert.match(html, /<link rel="icon" href="data:image\/svg\+xml,/);
});
