#!/usr/bin/env node
// Writes the static README badges to assets/badges/ so the README does not
// depend on a third-party badge service being up.  node scripts/render-badges.mjs
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const out = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'assets', 'badges');
const badges = [
  ['license', 'license', 'Apache 2.0', '#007ec6'],
  ['dependencies', 'dependencies', '0', '#4c1'],
  ['node', 'node', '>=18.0.0', '#339933'],
  ['marketplace', 'Marketplace', 'AuthWarden', '#2088ff'],
];

// Approximate Verdana 11px advance widths; wide enough for every glyph used here.
const width = s => Math.ceil([...s].reduce((w, c) => w + (/[A-Z0-9>=]/.test(c) ? 7.5 : /[ .il]/.test(c) ? 3.6 : 6.4), 0)) + 12;
const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

fs.mkdirSync(out, { recursive: true });
for (const [file, label, value, color] of badges) {
  const lw = width(label), vw = width(value), w = lw + vw;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" role="img" aria-label="${esc(label)}: ${esc(value)}"><title>${esc(label)}: ${esc(value)}</title><g shape-rendering="crispEdges"><rect width="${lw}" height="20" fill="#555"/><rect x="${lw}" width="${vw}" height="20" fill="${color}"/></g><g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11"><text x="${lw / 2}" y="14">${esc(label)}</text><text x="${lw + vw / 2}" y="14">${esc(value)}</text></g></svg>\n`;
  fs.writeFileSync(path.join(out, `${file}.svg`), svg);
}
console.log(`wrote ${badges.length} badges to ${out}`);
