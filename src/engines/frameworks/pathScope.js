import { balancedRange } from '../../utils/fileContext.js';
import { prefixCovers } from '../authContext.js';

/**
 * Which paths a middleware or hook checks, read from the conditions in its body:
 *
 *   if (url.pathname.startsWith('/admin') && !user) redirect('/login')   only /admin is checked
 *   if (event.path.startsWith('/api/public')) return                     /api/public is let through
 *
 * Returns (path, below) => true (checked), false (let through), or null (a condition that could not be read).
 * Express takes the mount path off req.path and req.url: `below` is what they say, when that is not the whole path.
 */

const PATH_VALUE = '(?:[\\w$]+(?:\\(\\s*[\\w$]*\\s*\\))?\\s*\\??\\.\\s*)*(?:pathname|path|url|originalUrl|routerPath|route\\s*\\??\\.\\s*id|routeId)(?![\\w$(])(?:\\s*\\.\\s*pathname)?';
const MENTIONS_PATH = /\bpathname\b|\brouteOptions\s*\??\.\s*url\b|\brouterPath\b|\broute\s*\??\.\s*id\b|\b(?:c|ctx|req|request|event|context)\s*(?:\.\s*req(?:uest)?\s*)?\.\s*(?:path|url|originalUrl)\b|\bgetRequestURL\s*\(/;
const TURNS_AWAY = /\bthrow\b|\bredirect\w*\s*\(|\b40[13]\b|\bunauthori[sz]ed\b/i;
const PASSES_ON = /^\s*\{?\s*(?:return\s+)?(?:await\s+)?(?:next|resolve|handler)\s*\(|^\s*\{?\s*return\s*;?\s*\}?\s*$/;

const SOMETHING_ELSE = /\bsearchParams\b|\bquery\b|\bheaders?\b|\bbody\b|\bmethod\b/i;
const ABOUT_CALLER = /user|session|\bauth|authori|token|cookie|api[-_]?key|secret|bearer/i;
const ASKS_PUBLIC = /^\s*(?:await\s+)?[\w$.]*(?:is_?)?(?:public|exempt|skip|unprotected|white_?list|allow_?list|open_?(?:path|route))/i;

/** The statement or block after an if(...). */
function branchAt(skel, at) {
  let k = at;
  while (/\s/.test(skel[k] || '')) k++;
  return skel[k] === '{' ? skel.slice(k, balancedRange(skel, k, skel.length)[1] + 1) : skel.slice(k, k + 300).split(/;|\n/)[0];
}

export function pathScope(skel, code, listOf = () => null) {
  if (!MENTIONS_PATH.test(skel) && ![...skel.matchAll(/\bif\s*\(/g)].some(m => ASKS_PUBLIC.test(skel.slice(m.index + m[0].length)))) return null;
  const arrays = new Map();
  for (const m of code.matchAll(/\b(?:const|let|var)\s+(\w+)\s*(?::[^=]+)?=\s*(?:new\s+Set\s*\(\s*)?\[([^\]]*)\]/g)) {
    const values = [...m[2].matchAll(/['"`]([^'"`]+)['"`]/g)].map(x => x[1]);
    if (values.length) arrays.set(m[1], values);
  }
  // PUBLIC_PATHS of the module, or of another one
  for (const m of skel.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*\.\s*(?:some|includes|has)\s*\(/g)) {
    const list = arrays.has(m[1]) ? null : listOf(m[1]);
    if (list) arrays.set(m[1], list);
  }
  // const isPublic = PUBLIC.some(p => pathname.startsWith(p)); const { pathname } = event.url
  const names = new Map();
  const values = new Map(); // names for the path -> what they were set to
  for (const m of code.matchAll(/\b(?:const|let|var)\s+([\w$]+)\s*(?::[^=;\n]+)?=(?![=>])\s*([^;\n]*(?:\n\s*[.?|&][^;\n]*)*)/g)) {
    if (new RegExp(`^(?:new\\s+URL\\s*\\([^)]*\\)\\s*\\.\\s*pathname|${PATH_VALUE})\\s*(?:(?:\\?\\?|\\|\\|)\\s*(['"\`])\\1)?\\s*$`).test(m[2].trim())) values.set(m[1], m[2]);
    else if (MENTIONS_PATH.test(m[2]) || [...values.keys()].some(v => new RegExp(`\\b${v}\\b`).test(m[2]))) names.set(m[1], m[2]);
  }
  const value = `(?:${[PATH_VALUE, ...[...values.keys()].map(v => `\\b${v.replace(/\$/g, '\\$')}\\b`)].join('|')})`;
  const gates = [];
  const exempts = [];
  const unsure = []; // paths that are checked under a further condition
  const spared = []; // paths that one refusal leaves out; another one may cover them
  let unread = false;
  let byList = false; // the only thing not read is a test for public paths

  for (const m of skel.matchAll(/\bif\s*\(/g)) {
    const [o, c] = balancedRange(skel, m.index + m[0].length - 1, skel.length);
    let cond = code.slice(o + 1, c);
    const asked = cond;
    for (const [name, expr] of names) cond = cond.replace(new RegExp(`(!\\s*)?(?<![\\w$.])${name}(?![\\w$(.])`, 'g'), (all, not) => `${not ? '!' : ''}(${expr})`);
    if (!new RegExp(value).test(cond) && !MENTIONS_PATH.test(cond)) {
      // if (isPublicPath(c)) return next(): some paths are let through, and which ones cannot be told
      if (ASKS_PUBLIC.test(cond) && PASSES_ON.test(branchAt(skel, c + 1))) byList = true;
      continue;
    }
    const tests = [];
    // `${base}/api`: the base path of the app is not part of the route
    const whole = !/\breq(?:uest)?\s*\??\.\s*(?:path|url)\b/.test([cond, ...[...values].filter(([v]) => new RegExp(`\\b${v}\\b`).test(cond)).map(([, set]) => set)].join(' ').replace(/\bbaseUrl\s*(?:\+|\}\s*\$\{)\s*req(?:uest)?\s*\.\s*(?:path|url)/g, ''));
    const add = (not, kind, text) => tests.push({ negated: Boolean(not), kind, whole, value: text.replace(/^\$\{[^}]*\}(?=\/|$)/, '') || '/' });
    for (const t of cond.matchAll(new RegExp(`(!\\s*\\(?\\s*)?${value}\\s*\\??\\.\\s*startsWith\\s*\\(\\s*['"\`]([^'"\`]+)['"\`]`, 'g'))) add(t[1], 'prefix', t[2]);
    for (const t of cond.matchAll(new RegExp(`(!\\s*\\(?\\s*)?${value}\\s*\\??\\.\\s*endsWith\\s*\\(\\s*['"\`]([^'"\`]+)['"\`]`, 'g'))) add(t[1], 'suffix', t[2]);
    for (const t of cond.matchAll(new RegExp(`${value}\\s*(===?|!==?)\\s*['"\`]([^'"\`]+)['"\`]`, 'g'))) add(t[1][0] === '!', 'exact', t[2]);
    // ['/login', '/signup'].includes(req.path)
    for (const t of cond.matchAll(new RegExp(`(!\\s*\\(?\\s*)?\\[((?:\\s*['"\`][^'"\`]*['"\`]\\s*,?)+)\\]\\s*\\.\\s*includes\\s*\\(\\s*${value}\\s*\\)`, 'g'))) for (const x of t[2].matchAll(/['"`]([^'"`]+)['"`]/g)) add(t[1], 'exact', x[1]);
    for (const [name, list] of arrays) {
      const some = cond.match(new RegExp(`(!\\s*\\(?\\s*)?\\b${name}\\s*\\.\\s*some\\s*\\([^)]*=>[\\s\\S]*?\\.\\s*startsWith`));
      if (some) list.forEach(v => add(some[1], 'prefix', v));
      const has = cond.match(new RegExp(`(!\\s*\\(?\\s*)?\\b${name}\\s*\\.\\s*(?:includes|has)\\s*\\(`));
      if (has) list.forEach(v => add(has[1], 'exact', v));
    }
    if (!tests.length && ASKS_PUBLIC.test(asked) && PASSES_ON.test(branchAt(skel, c + 1))) { byList = true; continue; }
    if (!tests.length || /\.\s*(?:test|match)\s*\(/.test(cond)) { unread = true; if (!tests.length) continue; }
    const branch = branchAt(skel, c + 1);
    const passes = PASSES_ON.test(branch);
    const checks = !passes && (TURNS_AWAY.test(branch) || /\b(?:require|ensure|assert|verify|check|auth)\w*\s*\(/i.test(branch));
    // && !url.searchParams.has('guest'), && method === 'POST': a caller that writes something else gets past it
    const loose = checks && cond.split('&&').some(part => SOMETHING_ELSE.test(part) && !ABOUT_CALLER.test(part));
    if (loose && tests.every(t => t.negated)) unread = true;
    for (const t of tests) {
      if (checks) (t.negated ? spared : loose ? unsure : gates).push(t);
      else if (passes) (t.negated ? gates : exempts).push(t);
      else unread = true;
    }
  }
  if (!gates.length && !exempts.length && !spared.length && !unsure.length && !unread && !byList) return null;
  const at = (t, { full, below }) => t.whole ? full : below;
  const hits = (t, paths, path = at(t, paths)) => t.kind === 'suffix' ? path.endsWith(t.value) : t.kind === 'exact' ? path === t.value : prefixCovers(t.value, path) || path.startsWith(t.value); // startsWith('/signup') is also /signup-stats
  const covers = (full, below = full) => {
    const path = { full, below };
    // endsWith('.json'): a caller who chooses the end of the path chooses the answer
    if ([...exempts, ...gates, ...spared].some(t => t.kind === 'suffix') && /(?:[:*][^/]*|\}|\])$/.test(full)) return null;
    if (exempts.some(t => hits(t, path))) return false;
    if (gates.some(t => hits(t, path))) return true;
    if (unsure.some(t => hits(t, path))) return null;
    if (spared.some(t => hits(t, path))) return false;
    if (unread || byList) return null;
    return gates.length === 0 && unsure.length === 0;
  };
  covers.byList = byList && !unread;
  return covers;
}
