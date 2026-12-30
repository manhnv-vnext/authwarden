#!/usr/bin/env node
/**
 * Writes the logo files, the route state icons, the README badges and the social preview to assets/,
 * all from the mark in src/brand.js.
 *
 *   npm run brand            the SVG files
 *   npm run brand -- --png   also the PNG files; needs Chrome (or CHROME_PATH)
 *
 * test/brand.test.js fails when a file in assets/ is not what this script writes.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import { spawnSync } from 'child_process';
import { fileURLToPath } from 'url';
import { BAR, COLOURS, GATE, MARK } from '../src/brand.js';

const assets = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'assets');
const stroke = (d, colour, more = '') => `<path d="${d}" stroke="${colour}" stroke-width="8"${more}/>`;
const svg = (width, height, title, body, box = `0 0 ${width} ${height}`) =>
  `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="${box}" fill="none" role="img" aria-label="${title}"><title>${title}</title>${body}</svg>\n`;

// The name, drawn with the arch of the gate, so that it needs no font. The baseline is y = 0;
// strokes are 12 wide, small letters 52 high and capitals 72.
const BOWL = 'M30 -31a15 15 0 0 0 -30 0V-21a15 15 0 0 0 30 0';
const LETTERS = {
  A: [36, 'M0 0V-48a18 18 0 0 1 36 0V0M0 -26H36'],
  W: [60, 'M0 -72V-21a15 15 0 0 0 30 0V-54M30 -21a15 15 0 0 0 30 0V-72'],
  a: [30, `M30 -52V0${BOWL}`],
  d: [30, `M30 -72V0${BOWL}`],
  e: [30, 'M0 -25.5H30V-31a15 15 0 0 0 -30 0V-21a15 15 0 0 0 15 15H28'],
  h: [30, 'M0 -72V0M0 -31a15 15 0 0 1 30 0V0'],
  n: [30, 'M0 -52V0M0 -31a15 15 0 0 1 30 0V0'],
  r: [15, 'M0 -52V0M0 -31a15 15 0 0 1 15 -15H19'],
  t: [20, 'M7 -67V-18a12 12 0 0 0 12 12H23M-5 -46H23'],
  u: [30, 'M0 -52V-21a15 15 0 0 0 30 0M30 -52V0']
};
const STEP = 21.5; // from the last stroke of a letter to the first of the next one

function name(colour) {
  let x = 6;
  let body = '';
  for (const letter of 'AuthWarden') {
    const [width, d] = LETTERS[letter];
    body += `<path transform="translate(${x} 0)" d="${d}"/>`;
    x += width + STEP;
  }
  return { width: x - STEP + 6, body: `<g stroke="${colour}" stroke-width="12">${body}</g>` };
}

function lockupBody(colour) {
  const word = name(colour);
  return { width: 134 + word.width, body: `<g transform="scale(1.625)">${MARK}</g><g transform="translate(134 88)">${word.body}</g>` };
}

function lockup(colour) {
  const { width, body } = lockupBody(colour);
  return svg(width, 104, 'AuthWarden', body);
}

const mono = (colour) => svg(256, 256, 'AuthWarden', stroke(GATE, colour) + stroke(BAR, colour), '0 0 64 64');

// protected: the gate is barred. unprotected: it is open. unknown: there is a bar, but it cannot be told whether it holds.
const STATES = {
  protected: stroke(BAR, COLOURS.protected),
  unprotected: '',
  unknown: stroke(BAR, COLOURS.unknown, ' stroke-dasharray="9.6 9.6"')
};
const state = (key) => stroke(GATE, COLOURS[key]) + STATES[key];

// Badges of our own, so that the README does not wait for a badge service
const BADGES = {
  license: ['license', 'Apache 2.0'],
  dependencies: ['dependencies', '0'],
  node: ['node', '>=18'],
  marketplace: ['Marketplace', 'AuthWarden']
};
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
// Approximate advance widths of Verdana at 11px, wide enough for every character used above
const widthOf = (s) => Math.ceil([...s].reduce((w, c) => w + (/[A-Z0-9>=]/.test(c) ? 7.5 : /[ .il]/.test(c) ? 3.6 : 6.4), 0)) + 12;
function badge([label, value]) {
  const left = widthOf(label);
  const right = widthOf(value);
  return svg(left + right, 20, `${esc(label)}: ${esc(value)}`,
    `<rect width="${left}" height="20" fill="${COLOURS.ink}"/><rect x="${left}" width="${right}" height="20" fill="${COLOURS.cobalt}"/>` +
    `<g fill="${COLOURS.paper}" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11"><text x="${left / 2}" y="14">${esc(label)}</text><text x="${left + right / 2}" y="14">${esc(value)}</text></g>`);
}

function socialPreview() {
  const sans = `font-family="-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"`;
  const code = `font-family="'SF Mono',Menlo,Consolas,'Liberation Mono',monospace"`;
  const rows = [
    ['protected', 'DELETE', '/orders/:id', 'requireUser() refuses strangers'],
    ['unprotected', 'POST', '/billing/export', 'no auth check found'],
    ['unknown', 'PATCH', '/teams/:id', 'only checked in some cases']
  ].map(([key, method, route, why], i) =>
    `<g transform="translate(80 ${354 + i * 60})"><g transform="translate(0 -6) scale(.72)">${state(key)}</g>` +
    `<text x="68" y="28" ${code} font-size="26" fill="${COLOURS.mist}">${method}</text><text x="182" y="28" ${code} font-size="26" fill="${COLOURS.paper}">${route}</text>` +
    `<text x="500" y="28" ${sans} font-size="25" fill="${COLOURS.mist}">${why}</text></g>`).join('');
  return svg(1280, 640, 'AuthWarden: find the API routes that never check who is calling',
    `<rect width="1280" height="640" fill="${COLOURS.ink}"/>` +
    `<g transform="translate(80 64) scale(.72)">${lockupBody(COLOURS.paper).body}</g>` +
    `<g ${sans} font-size="58" font-weight="700" letter-spacing="-1" fill="${COLOURS.paper}"><text x="78" y="236">Find the API routes that</text><text x="78" y="304">never check who is calling</text></g>` +
    rows +
    `<text x="80" y="592" ${code} font-size="24" fill="${COLOURS.signal}">npx authwarden-cli routes .</text>` +
    `<text x="1200" y="592" text-anchor="end" ${sans} font-size="22" fill="${COLOURS.mist}">github.com/manhnv-vnext/authwarden</text>`);
}

// One picture for light and dark pages. The README of npm releases up to 1.21.0 shows assets/banner.svg.
function banner() {
  const { width, body } = lockupBody(COLOURS.paper);
  return svg(1200, 280, 'AuthWarden', `<rect width="1200" height="280" rx="16" fill="${COLOURS.ink}"/><g transform="translate(${(1200 - width) / 2} 88)">${body}</g>`);
}

/** Path below assets/ -> contents. */
export const FILES = {
  'logo.svg': svg(256, 256, 'AuthWarden', MARK, '0 0 64 64'),
  'banner.svg': banner(),
  'brand/lockup-light.svg': lockup(COLOURS.ink),
  'brand/lockup-dark.svg': lockup(COLOURS.paper),
  'brand/mark-black.svg': mono('#000000'),
  'brand/mark-white.svg': mono('#FFFFFF'),
  'brand/social-preview.svg': socialPreview(),
  ...Object.fromEntries(Object.keys(STATES).map(key => [`brand/state-${key}.svg`, svg(20, 20, key, state(key), '4 6 56 56')])),
  ...Object.fromEntries(Object.entries(BADGES).map(([file, texts]) => [`badges/${file}.svg`, badge(texts)]))
};

/** PNG below assets/ -> [SVG it is a picture of, width, height]. */
export const PICTURES = {
  'brand/icon-512.png': ['logo.svg', 512, 512],
  'social-preview.png': ['brand/social-preview.svg', 1280, 640]
};

function renderPictures() {
  const chrome = [
    process.env.CHROME_PATH,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe'
  ].find(p => p && fs.existsSync(p));
  if (!chrome) throw new Error('Chrome was not found. Set CHROME_PATH to render the PNG files.');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'authwarden-brand-'));
  for (const [file, [from, width, height]] of Object.entries(PICTURES)) {
    const page = path.join(dir, 'page.html');
    const image = Buffer.from(FILES[from]).toString('base64');
    fs.writeFileSync(page, `<body style="margin:0"><img src="data:image/svg+xml;base64,${image}" width="${width}" height="${height}" style="display:block">`);
    const { status, stderr } = spawnSync(chrome, ['--headless=new', '--disable-gpu', '--hide-scrollbars', `--user-data-dir=${path.join(dir, 'profile')}`,
      '--default-background-color=00000000', `--window-size=${width},${height}`, `--screenshot=${path.join(assets, file)}`, `file://${page}`], { encoding: 'utf8' });
    if (status !== 0) throw new Error(`Chrome could not render ${file}: ${stderr}`);
  }
  fs.rmSync(dir, { recursive: true, force: true });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  for (const [file, contents] of Object.entries(FILES)) {
    fs.mkdirSync(path.dirname(path.join(assets, file)), { recursive: true });
    fs.writeFileSync(path.join(assets, file), contents);
  }
  if (process.argv.includes('--png')) renderPictures();
  console.log(`assets/: ${Object.keys(FILES).length} SVG files${process.argv.includes('--png') ? ` and ${Object.keys(PICTURES).length} PNG files` : ''}`);
}
