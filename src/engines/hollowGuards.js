import path from 'node:path';
import { getCode, getSkeleton } from '../utils/fileContext.js';
import { functionAt, jsNames, relOf } from './frameworks/jsSource.js';

const RETURNS_PROMISE = /^[^{]*?\)\s*:\s*Promise\s*</;
// if (OPEN.some((p) => req.originalUrl.includes(p))) return next(): a caller adds ?x=/public to any URL
const URL_CONTAINS = /\b(?:originalUrl|req(?:uest)?\s*\.\s*(?:raw\s*\.\s*)?url)\s*(?:\.\s*\w+\s*\(\s*\)\s*)?\.\s*(?:includes|indexOf|search|match|endsWith)\s*\(/;

/**
 * Guards that look right and hold nobody back, for JavaScript and TypeScript.
 *
 *   promise(file, skel, start)  "verify()" when a text tests the promise of an async function of the project
 *                               as if it were its answer:  const user = verify(token); if (!user) return 401
 *   guard(file, name, at)       the same for a middleware that is given by its name, and for one that lets a
 *                               request through for what stands anywhere in its URL: a reason, or null
 */
export function hollowGuards(project) {
  if (!project) return { promise: () => null, guard: () => null };
  if (project.hollowGuards) return project.hollowGuards;
  const names = jsNames(project);
  const memo = new Map();

  /** Where a name leads to, through const auth = require('./auth') and const { auth } = require('./auth') as well */
  const valueOf = (file, name, at) => {
    const value = names.valueOf(file, name, at);
    const spec = value && /^require\(\s*['"](\.[^'"]+)['"]\s*\)/.exec(getCode(value.file).slice(value.from, value.from + 300))?.[1];
    if (!spec) return value;
    const base = path.posix.join(path.posix.dirname(relOf(value.file)), spec);
    const target = [base, `${base}.js`, `${base}.cjs`, `${base}.ts`, `${base}/index.js`].map(r => project.filesByRel?.get(r)).find(Boolean);
    const made = target && /(?:^|[\n;])\s*module\s*\.\s*exports\s*=\s*/.exec(getSkeleton(target));
    if (!made) return null;
    const from = made.index + made[0].length;
    const id = /^([A-Za-z_$][\w$]*)\s*(?:;|\n|$)/.exec(getSkeleton(target).slice(from))?.[1];
    return id ? names.valueOf(target, id) : { file: target, from };
  };

  const isAsync = (file, name, at) => {
    const value = valueOf(file, name, at);
    if (!value || value.method) return false;
    const skel = getSkeleton(value.file);
    const fn = functionAt(skel, value.from);
    return Boolean(fn) && (fn.async || RETURNS_PROMISE.test(skel.slice(value.from, fn.from)));
  };

  const promise = (file, skel, start) => {
    for (const m of skel.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=\s*([A-Za-z_$][\w$]*)\s*\(/g)) {
      const v = m[1].replace(/\$/g, '\\$&');
      const rest = skel.slice(m.index + m[0].length);
      if (!new RegExp(`\\bif\\s*\\(\\s*!\\s*${v}\\s*\\)`).test(rest)) continue;
      if (new RegExp(`\\bawait\\s+${v}(?![\\w$])|(?<![\\w$.])${v}\\s*\\.\\s*(?:then|catch)\\b|(?<![\\w$.])${v}\\s*=(?!=)`).test(rest)) continue;
      if (isAsync(file, m[2], start + m.index)) return `${m[2]}()`;
    }
    for (const m of skel.matchAll(/\bif\s*\(\s*!\s*([A-Za-z_$][\w$]*)\s*\(/g)) if (isAsync(file, m[1], start + m.index)) return `${m[1]}()`;
    return null;
  };

  const byName = new Map(); // file -> Map(name -> reason): the same guard stands on many routes
  const guard = (file, name, at) => {
    if (!file || !/^[A-Za-z_$][\w$]*$/.test(name)) return null;
    if (!byName.has(file)) byName.set(file, new Map());
    const known = byName.get(file);
    if (!known.has(name)) known.set(name, judge(file, name, at));
    return known.get(name);
  };
  const judge = (file, name, at) => {
    const value = valueOf(file, name, at);
    if (!value || value.method) return null;
    const key = `${relOf(value.file)}:${value.from}`;
    if (memo.has(key)) return memo.get(key);
    memo.set(key, null);
    const skel = getSkeleton(value.file);
    const fn = functionAt(skel, value.from);
    if (!fn) return null;
    const body = skel.slice(fn.from, fn.to + 1);
    const asked = promise(value.file, body, fn.from);
    let why = asked ? `${name} tests the promise of ${asked}, which is not awaited` : null;
    if (!why) for (const m of body.matchAll(/\bif\s*\(((?:[^()]|\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))*)\)\s*\{?\s*(?:return\s+)?next\s*\(\s*\)/g)) if (URL_CONTAINS.test(m[1])) why = `${name} lets a request through for what stands anywhere in its URL, the query string included`;
    memo.set(key, why);
    return why;
  };
  project.hollowGuards = { promise, guard };
  return project.hollowGuards;
}
