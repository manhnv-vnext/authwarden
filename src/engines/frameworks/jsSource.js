import { getCode, getSkeleton, balancedRange, bodyBraceAfter, isTestSource } from '../../utils/fileContext.js';
import { helperAuth, expressionEnd, functionFrom, listRanges } from '../helperAuth.js';

/**
 * Reads JavaScript / TypeScript source for the framework engines: argument lists, method chains,
 * and what a name stands for, also when it is declared in another file of the project.
 * All offsets are into the skeleton / code views of utils/fileContext.js.
 */

export const JS_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts']);
export const relOf = (file) => file.relative.replace(/\\/g, '/');
export const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export const closeOf = (skel, open) => balancedRange(skel, open, skel.length)[1];

export function skipSpace(skel, at) {
  let i = at;
  while (/\s/.test(skel[i] || '')) i++;
  return i;
}

/** Offset after a type argument list `<...>` opening at `at`, or `at` when there is none. */
export function skipTypeArgs(skel, at) {
  if (skel[at] !== '<') return at;
  let depth = 0;
  let nested = 0; // Body: { title: string; done: boolean }
  for (let i = at; i < Math.min(skel.length, at + 3000); i++) {
    if ('({['.includes(skel[i])) nested++;
    else if (')}]'.includes(skel[i]) && --nested < 0) break;
    else if (skel[i] === '<') depth++;
    else if (skel[i] === '>' && skel[i - 1] !== '=' && --depth === 0) return i + 1;
    else if (skel[i] === ';' && !nested) break;
  }
  return at;
}

/** Arguments of a call whose "(" is at `open`: [[from, to], ...], without surrounding white space. */
export function argsOf(skel, open) {
  return listRanges(skel, open + 1, closeOf(skel, open)).map(([a, b]) => trimmed(skel, a, b)).filter(([a, b]) => a < b);
}

function trimmed(skel, a, b) {
  let from = a;
  let to = b;
  while (from < to && /\s/.test(skel[from])) from++;
  while (to > from && /\s/.test(skel[to - 1])) to--;
  return [from, to];
}

/** Properties of an object literal opening at `open`: [{ key, from, to, method }]; a spread has key '...'. */
export function propertiesOf(skel, code, open) {
  const out = [];
  for (const [a, b] of argsOf(skel, open)) {
    const text = skel.slice(a, b);
    if (text.startsWith('...')) { out.push({ key: '...', from: a + 3, to: b, at: a, method: false }); continue; }
    const quoted = text.match(/^(['"`])\s*\1\s*:\s*/);
    const plain = text.match(/^([A-Za-z_$][\w$]*)\s*:\s*/);
    if (text[0] === '[') {
      // [Provider.GitHub]: value
      const end = closeOf(skel, a);
      const colon = skel.slice(end + 1, b).match(/^\s*:\s*/);
      if (colon) out.push({ key: code.slice(a, end + 1), computed: trimmed(skel, a + 1, end), from: end + 1 + colon[0].length, to: b, at: a, method: false });
      continue;
    }
    if (quoted) {
      const key = code.slice(a + 1, skel.indexOf(quoted[1], a + 1));
      out.push({ key, from: a + quoted[0].length, to: b, at: a, method: false });
    } else if (plain) out.push({ key: plain[1], from: a + plain[0].length, to: b, at: a, method: false });
    else {
      const method = text.match(/^(?:async\s+)?(?:\*\s*)?([A-Za-z_$][\w$]*)\s*(?:<[^(]*>\s*)?\(/);
      if (method) out.push({ key: method[1], from: a, to: b, at: a, method: true });
      // 'GET /hi'(req, res) { ... }
      else if (/^(['"])\s*\1\s*\(/.test(text)) out.push({ key: code.slice(a + 1, skel.indexOf(text[0], a + 1)), from: a + text.search(/\s*\(/), to: b, at: a, method: true });
      else if (/^[A-Za-z_$][\w$]*$/.test(text)) out.push({ key: text, from: a, to: b, at: a, method: false });
    }
  }
  return out;
}

export const property = (skel, code, open, key) => propertiesOf(skel, code, open).find(p => p.key === key) || null;

/** The operands of `a + b + c` in [from, to). */
function sumOf(skel, from, to) {
  const out = [];
  let depth = 0;
  let start = from;
  for (let i = from; i < to; i++) {
    if ('([{'.includes(skel[i])) depth++;
    else if (')]}'.includes(skel[i])) depth--;
    else if (skel[i] === '+' && !depth && skel[i + 1] !== '+' && skel[i - 1] !== '+') { out.push(trimmed(skel, start, i)); start = i + 1; }
  }
  out.push(trimmed(skel, start, to));
  return out.every(([a, b]) => a < b) ? out : [];
}

/** Text of a string literal that fills [from, to), or null. */
export function literalAt(skel, code, from, to) {
  const quote = skel[from];
  if (!/['"`]/.test(quote || '') || skel[to - 1] !== quote || skel.indexOf(quote, from + 1) !== to - 1 || (quote === '`' && code.slice(from, to).includes('${'))) return null;
  return code.slice(from + 1, to - 1);
}

/** The string literals of `'x'` or `['x', 'y']` in [from, to), or null when it is anything else. */
export function literalsAt(skel, code, from, to) {
  const one = literalAt(skel, code, from, to);
  if (one !== null) return [one];
  if (skel[from] !== '[') return null;
  const items = argsOf(skel, from).map(([a, b]) => literalAt(skel, code, a, b));
  return items.length && items.every(x => x !== null) ? items : null;
}

/** The function written at `from`: { from, to, params, async } with its body range, or null. */
export function functionAt(skel, from) {
  const head = skel.slice(from).match(/^\s*(async\b\s*)?(?:(function\b\s*\*?\s*[\w$]*\s*)?(?:<(?:[^<>()]|<[^<>]*>)*>\s*)?\(|([A-Za-z_$][\w$]*)\s*=>\s*)/);
  if (!head) return null;
  const end = from + head[0].length;
  if (!head[2] && !head[3]) {
    // (a, b) => { ... }, not a parenthesised expression
    const close = closeOf(skel, end - 1);
    if (!/^\s*(?:=>|:)/.test(skel.slice(close + 1, close + 40))) return null;
  }
  return functionFrom(skel, end, { async: Boolean(head[1]), keyword: Boolean(head[2]), single: head[3] });
}

/** A method of an object literal or class, `async name(params) { body }`, starting at `from`. */
export function methodAt(skel, from) {
  const head = skel.slice(from).match(/^\s*(?:(?:public|private|protected|static|override|readonly)\s+)*(async\s+)?(?:\*\s*)?[#\w$]+\s*(?:<(?:[^<>()]|<[^<>]*>)*>\s*)?\(/);
  return head ? functionFrom(skel, from + head[0].length, { async: Boolean(head[1]), keyword: true }) : null;
}

/** Names of the parameters of a function: ['c', 'next']; a destructured one gives its text. */
export const paramsOf = (skel, fn) => fn.params[0] === fn.params[1] ? [] : listRanges(skel, fn.params[0] + 1, fn.params[1])
  .map(([a, b]) => skel.slice(a, b).trim()).map(t => t[0] === '{' || t[0] === '[' ? t.slice(0, balancedRange(t, 0, t.length)[1] + 1) : t.replace(/\s*[?:=][\s\S]*$/, ''));

/** Calls chained onto the expression that ends at `at`: .get(...).post(...): [{ name, at, open, close }]. */
export function chainFrom(skel, at, code = null) {
  const out = [];
  let pos = at;
  for (;;) {
    const next = skipSpace(skel, pos); // a comment between two calls can be of any length
    const quoted = code && skel[next] === '[' ? code.slice(next, next + 40).match(/^\[\s*['"](\w+)['"]\s*\]\s*/) : null; // app['get'](...)
    const link = quoted || skel.slice(next, next + 200).match(/^(?:!\s*)?\??\.\s*([A-Za-z_$][\w$]*)\s*/);
    if (!link) return { calls: out, end: pos };
    const open = skipSpace(skel, skipTypeArgs(skel, next + link[0].length));
    if (skel[open] !== '(') return { calls: out, end: pos };
    const close = closeOf(skel, open);
    out.push({ name: link[1], at: next + link[0].indexOf(link[1]), open, close });
    pos = close + 1;
  }
}

/** Where the expression begins whose next link `.name(` is at `at`: a.b(...).c(...) read backwards; -1 when it is none. */
export function startOfChain(skel, at) {
  let i = at;
  const back = () => { while (i > 0 && /\s/.test(skel[i - 1])) i--; };
  for (;;) {
    back();
    while (')]'.includes(skel[i - 1] || ' ')) {
      let depth = 0;
      for (i--; i >= 0; i--) {
        if (')]}'.includes(skel[i])) depth++;
        else if ('([{'.includes(skel[i]) && --depth === 0) break;
      }
      if (i < 0) return -1;
      back();
      // .context<{ db: Map<string, number[]> }>()
      if (skel[i - 1] === '>' && skel[i - 2] !== '=') {
        const from = i;
        let open = 0;
        for (i--; i >= 0 && from - i < 4000; i--) {
          if (skel[i] === '>' && skel[i - 1] !== '=') open++;
          else if (skel[i] === '<' && --open === 0) break;
        }
        if (skel[i] !== '<' || !/[\w$]/.test(skel[i - 1] || '')) i = from;
      }
    }
    const end = i;
    while (i > 0 && /[\w$]/.test(skel[i - 1])) i--;
    if (i === end) return -1;
    const start = i;
    back();
    if (skel[i - 1] !== '.') return start;
    i--;
    if (skel[i - 1] === '?') i--;
  }
}

/** The decorator `@Name(...)` or `@Name` at `at`: { name, at, open, close, end }, or null. */
function decoratorAt(skel, at) {
  const m = skel.slice(at, at + 200).match(/^@([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)/);
  if (!m) return null;
  const after = at + m[0].length;
  const open = skipSpace(skel, skipTypeArgs(skel, after));
  if (skel[open] !== '(') return { name: m[1], at, open: -1, close: -1, end: after };
  const close = closeOf(skel, open);
  return { name: m[1], at, open, close, end: close + 1 };
}

/**
 * Classes of a file with their decorators:
 * [{ name, at, parent: [from, to] | null, decorators, open, close, members: [{ name, at, decorators, params: [open, close], body: [open, close] }] }]
 */
export function classesOf(skel) {
  const out = [];
  let pending = [];
  let lastEnd = 0;
  const re = /@[A-Za-z_$]|(?<![\w$.@])class\s+([A-Za-z_$][\w$]*)/g;
  for (let m = re.exec(skel); m; m = re.exec(skel)) {
    if (m[0][0] === '@') {
      const d = decoratorAt(skel, m.index);
      if (pending.length && /\S/.test(skel.slice(lastEnd, m.index))) pending = [];
      pending.push(d);
      lastEnd = d.end;
      re.lastIndex = d.end;
      continue;
    }
    const between = skel.slice(lastEnd, m.index);
    const decorators = pending.length && /^(?:\s|\bexport\b|\bdefault\b|\babstract\b)*$/.test(between) ? pending : [];
    pending = [];
    let i = m.index + m[0].length;
    i = skipTypeArgs(skel, skipSpace(skel, i));
    let parent = null;
    const ext = skel.slice(i).match(/^\s*extends\s+/);
    if (ext) {
      const from = i + ext[0].length;
      const head = skel.slice(from).match(/^[A-Za-z_$][\w$.]*/);
      let end = from + (head ? head[0].length : 0);
      for (;;) {
        const k = skipSpace(skel, skipTypeArgs(skel, end));
        if (skel[k] !== '(') break;
        end = closeOf(skel, k) + 1;
      }
      parent = [from, end];
      i = end;
    }
    const open = skel.indexOf('{', skipTypeArgs(skel, i));
    if (open === -1) continue;
    const close = closeOf(skel, open);
    out.push({ name: m[1], at: m.index, parent, decorators, open, close, members: membersOf(skel, open, close) });
    re.lastIndex = close;
    lastEnd = close;
  }
  return out;
}

function membersOf(skel, open, close) {
  const out = [];
  let decorators = [];
  let i = open + 1;
  while (i < close) {
    const ch = skel[i];
    if (/[\s;,]/.test(ch)) { i++; continue; }
    if (ch === '@') {
      const d = decoratorAt(skel, i);
      if (!d) { i++; continue; }
      decorators.push(d);
      i = d.end;
      continue;
    }
    const head = skel.slice(i, Math.min(close, i + 400)).match(/^(?:(?:public|private|protected|static|override|readonly|abstract|async|get|set|declare)\s+)*(?:\*\s*)?([#A-Za-z_$][\w$]*)\s*[?!]?\s*/);
    if (head) {
      const after = skipSpace(skel, skipTypeArgs(skel, i + head[0].length));
      if (skel[after] === '(') {
        const end = closeOf(skel, after);
        const brace = bodyBraceAfter(skel, end);
        if (brace !== -1 && brace < close && !/[;]/.test(skel.slice(end + 1, brace).replace(/\{[^{}]*\}/g, ''))) {
          const bodyEnd = closeOf(skel, brace);
          out.push({ name: head[1], at: i, decorators, params: [after, end], body: [brace, bodyEnd] });
          i = bodyEnd + 1;
        } else i = end + 1;
        decorators = [];
        continue;
      }
      const value = skel.slice(i + head[0].length, close).match(/^(?::[^=;]*)?=(?![=>])\s*/);
      const from = value ? i + head[0].length + value[0].length : -1;
      const fn = from === -1 ? null : functionAt(skel, from);
      if (fn && skel[fn.from] === '{') out.push({ name: head[1], at: i, decorators, params: fn.params, body: [fn.from, fn.to] });
      i = from === -1 ? i + head[0].length : expressionEnd(skel, from) + 1;
      if (from !== -1 || /[;\n]/.test(skel[i] || '')) decorators = [];
      continue;
    }
    if ('{(['.includes(ch)) i = closeOf(skel, i) + 1;
    else { i++; if (ch !== ':') continue; }
  }
  return out;
}

const NOWHERE = { importsOf: () => new Map(), resolveSpec: () => null, locate: () => null, isInstalled: () => null };
const importMemo = new WeakMap(); // file -> { packages, bindings }, for one project

const namedMemo = new WeakMap(); // file -> Map(name -> matches)

/** The places in front of a name where a declaration of it may start: const, function *, exports., class; or a comma. */
function startsOf(skel, name) {
  const heads = [];
  let comma = false;
  for (let at = skel.indexOf(name); at !== -1; at = skel.indexOf(name, at + name.length)) {
    if (/[\w$]/.test(skel[at + name.length] || '')) continue;
    let i = at - 1;
    while (i >= 0 && /\s/.test(skel[i])) i--;
    if (skel[i] === ',') comma = true;
    if (skel[i] !== '*' && skel[i] !== '.' && !(i < at - 1 && /[trns]/.test(skel[i] || ''))) continue;
    const m = /\b(?:const|let|var|class|(?:async\s+)?function\s*\*?|exports\s*\.)$/.exec(skel.slice(Math.max(0, i - 60), i + 1));
    if (m) heads.push(Math.max(0, i - 60) + m.index);
  }
  return { heads, comma };
}

const aliasMemo = new WeakMap();
/** What a CommonJS file calls its exports: const helpers = module.exports;   const middleware = {}; ... module.exports = middleware; */
function exportNames(file, skel) {
  if (aliasMemo.has(file)) return aliasMemo.get(file);
  const out = new Set();
  if (skel.includes('exports')) {
    for (const m of skel.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:(?:module\s*\.\s*)?exports\s*=\s*)*(?:module\s*\.\s*)?exports\s*(?=[;\n=])/g)) out.add(m[1]);
    for (const m of skel.matchAll(/\bmodule\s*\.\s*exports\s*=\s*([A-Za-z_$][\w$]*)\s*(?=[;\n]|$)/g)) if (new RegExp(`\\b(?:const|let|var)\\s+${escapeRe(m[1])}\\s*=\\s*(?:\\{|(?:async\\s+)?function|(?:module\\s*\\.\\s*)?exports)`).test(skel)) out.add(m[1]);
  }
  aliasMemo.set(file, out);
  return out;
}

/** The value of `owner.name = value` in a file, as a match like those of bindingsNamed. */
const setOn = (skel, owner, name) => skel.includes(name) ? [...skel.matchAll(new RegExp(`(?<![\\w$.])${escapeRe(owner)}\\s*\\.\\s*${escapeRe(name)}\\s*=(?![=>])\\s*`, 'g'))] : [];

/** Where a file declares a name: matches of `const x =`, `function x(`, `exports.x =`, `class x`. */
function bindingsNamed(file, skel, name) {
  if (!namedMemo.has(file)) namedMemo.set(file, new Map());
  const known = namedMemo.get(file);
  if (known.has(name)) return known.get(name);
  const word = escapeRe(name);
  const found = [];
  const { heads, comma } = startsOf(skel, name);
  if (heads.length || comma) {
    const declares = heads.length ? new RegExp(`\\b(?:const|let|var)\\s+${word}(?![\\w$])\\s*(?::(?:[^=;]|=>)+?)?=(?![=>])\\s*|\\b(?:async\\s+)?function\\s*\\*?\\s*${word}\\s*(?:<[^(]*>)?\\(|\\bexports\\s*\\.\\s*${word}\\s*=(?![=>])\\s*|\\bclass\\s+${word}(?![\\w$])`, 'y') : null;
    for (const at of heads) {
      declares.lastIndex = at;
      const m = declares.exec(skel);
      if (m) found.push(m);
    }
    // var a = 1,
    //     name = require('./x');
    if (!found.length && comma) {
      for (const m of skel.matchAll(new RegExp(`,(\\s*)${word}\\s*=(?![=>])\\s*`, 'g'))) {
        const head = skel.slice(Math.max(0, m.index - 3000), m.index).match(/\b(?:const|let|var)\s[^;]*$/);
        if (head && !openBracket(head[0])) found.push(Object.assign([m[0].slice(1 + m[1].length)], { index: m.index + 1 + m[1].length }));
      }
    }
  }
  if (!found.length) for (const owner of exportNames(file, skel)) found.push(...setOn(skel, owner, name));
  known.set(name, found);
  return found;
}

/** True when a text opens a bracket that it does not close. */
function openBracket(text) {
  let depth = 0;
  for (const ch of text) {
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch) && --depth < 0) return true;
  }
  return depth > 0;
}

const blockEnds = new WeakMap(); // file -> Map(place -> end of the block around it)
/** Whether the block around a declaration is still open at a later place, or it stands at the top of the file. */
function sameScope(file, skel, at, seenFrom) {
  if (!blockEnds.has(file)) blockEnds.set(file, new Map());
  const known = blockEnds.get(file);
  if (!known.has(at)) {
    let depth = 0;
    let i = at;
    for (; i < skel.length; i++) {
      if (skel[i] === '{') depth++;
      else if (skel[i] === '}' && --depth < 0) break;
    }
    known.set(at, i < skel.length ? i : Infinity);
  }
  // Used before it is declared: fine at the top of the file
  return at < seenFrom ? known.get(at) >= seenFrom : known.get(at) === Infinity;
}

const namesOf = new WeakMap(); // project -> its names, with what was read once
/** Looks names up across the files of a project. */
export function jsNames(project) {
  if (project && !namesOf.has(project)) namesOf.set(project, readNames(project));
  return project ? namesOf.get(project) : readNames(project);
}
function readNames(project) {
  const resolver = project ? helperAuth(project, project.extraAuth || null) : NOWHERE;

  const read = (file) => {
    const known = importMemo.get(file);
    if (known && known.project === project) return known;
    const packages = new Map(); // local name -> { spec, name }: null is the default export, '*' a namespace
    const bindings = new Map(resolver.importsOf(file)); // local name -> { file, exported }
    const code = getCode(file) || '';
    const list = (text, separator, add) => {
      for (const part of text.split(',')) {
        const [orig, alias] = part.replace(/^\s*type\s+/, '').trim().split(separator);
        if (orig) add((alias || orig).trim(), orig.trim());
      }
    };
    for (const m of code.matchAll(/\bimport\s+(?:type\s+)?(?:([A-Za-z_$][\w$]*)\s*,?\s*)?(?:\*\s+as\s+([A-Za-z_$][\w$]*)|\{([^}]*)\})?\s*from\s*['"]([^'"]+)['"]/g)) {
      if (m[1]) packages.set(m[1], { spec: m[4], name: null });
      if (m[2]) packages.set(m[2], { spec: m[4], name: '*' });
      list(m[3] || '', /\s+as\s+/, (local, name) => packages.set(local, { spec: m[4], name: name === 'default' ? null : name }));
    }
    for (const m of code.matchAll(/(?:(?<![\w$.])([A-Za-z_$][\w$]*)|\{((?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*)\})\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)(?:\s*\.\s*([A-Za-z_$][\w$]*))?/g)) {
      const target = resolver.resolveSpec(file, m[3]);
      const add = (local, name) => {
        packages.set(local, { spec: m[3], name });
        if (target) bindings.set(local, { file: target, exported: name });
      };
      if (m[1]) add(m[1], m[4] || null);
      else list((m[2] || '').replace(/[\w$]+\s*:\s*\{(?:[^{}]|\{[^{}]*\})*\}|\s*=[^,]*/g, ''), /\s*:\s*/, add);
    }
    // const helpers = require('./helpers');   const { setupRoute } = helpers;
    for (const m of code.matchAll(/\b(?:const|let|var)\s*\{([^{}=]*)\}\s*=\s*([A-Za-z_$][\w$]*)\s*(?=[;\n])/g)) {
      const from = bindings.get(m[2]);
      if (from && (from.exported === null || from.exported === '*')) list(m[1].replace(/\/\*[\s\S]*?\*\/|\/\/.*/g, ''), /\s*:\s*/, (local, name) => { if (!bindings.has(local) && /^[\w$]+$/.test(name)) bindings.set(local, { file: from.file, exported: name }); });
    }
    const entry = { project, packages, bindings };
    importMemo.set(file, entry);
    return entry;
  };

  /**
   * The value a name stands for: { file, from, to, name } with the range of the expression or of the function
   * declaration it is bound to, following imports, or null. A null name is the default export.
   */
  const declaration = (file, name, before = Infinity, depth = 0) => {
    // A name the file does not declare itself is the same thing everywhere in it
    if (!file || depth || name === null || bindingsNamed(file, getSkeleton(file) || '', name).length) return findDeclaration(file, name, before, depth);
    if (!elsewhere.has(file)) elsewhere.set(file, new Map());
    const known = elsewhere.get(file);
    if (!known.has(name)) known.set(name, findDeclaration(file, name, before, depth));
    const value = known.get(name);
    return value && { ...value };
  };
  const elsewhere = new Map();
  const findDeclaration = (file, name, before, depth) => {
    if (!file || depth > 5) return null;
    const skel = getSkeleton(file) || '';
    const code = getCode(file) || '';
    if (name === null || name === 'default') {
      const m = /(?:\bexport\s+default\s+|\bmodule\s*\.\s*exports\s*=(?!=)\s*)/.exec(skel);
      if (!m) {
        // export { default } from './orders', export { router as default } from './orders'
        const from = code.match(/\bexport\s*\{(?:[^}]*,)?\s*(?:([A-Za-z_$][\w$]*)\s+as\s+)?default\s*(?:,[^}]*)?\}\s*from\s*['"]([^'"]+)['"]/);
        if (from) return declaration(resolver.resolveSpec(file, from[2]), !from[1] || from[1] === 'default' ? null : from[1], Infinity, depth + 1);
        const as = code.match(/\bexport\s*\{[^}]*?([A-Za-z_$][\w$]*)\s+as\s+default\b/);
        return as ? declaration(file, as[1], Infinity, depth + 1) : null;
      }
      const from = m.index + m[0].length;
      const id = skel.slice(from).match(/^([A-Za-z_$][\w$]*)[ \t]*(?:;|$|\r?\n(?!\s*[.?([]))/);
      if (id) return declaration(file, id[1], Infinity, depth + 1);
      return { file, from, to: expressionEnd(skel, from), name: '(default)' };
    }
    const found = bindingsNamed(file, skel, name);
    // Of several with this name, one that can be seen from there: not a local of another function
    const seen = found.length > 1 ? found.filter(m => sameScope(file, skel, m.index, Math.min(before, skel.length))) : found;
    const near = seen.length ? seen : found;
    const best = near.filter(m => m.index < before).pop() || near[0];
    if (best) {
      const isValue = /=\s*$/.test(best[0]);
      const from = isValue ? best.index + best[0].length : best.index;
      if (!isValue) return { file, from, to: skel.length, name };
      // const routes = require('./routes'): what that file exports
      const loaded = /^require\s*\(/.test(skel.slice(from, from + 20)) ? read(file).bindings.get(name) : null;
      if (loaded && loaded.exported !== '*') return declaration(loaded.file, loaded.exported, Infinity, depth + 1) || { file, from, to: expressionEnd(skel, from), name };
      const id = skel.slice(from).match(/^([A-Za-z_$][\w$]*)[ \t]*(?:;|$|\r?\n(?!\s*[.?([]))/);
      const same = id && id[1] !== name ? declaration(file, id[1], from, depth + 1) : null;
      return same || { file, from, to: expressionEnd(skel, from), name };
    }
    const bound = read(file).bindings.get(name);
    if (bound && bound.exported !== '*') return declaration(bound.file, bound.exported, Infinity, depth + 1);
    if (bound) return null;
    // export const { requireAuth } = new AuthMiddleware();
    const taken = new RegExp(`\\b(?:const|let|var)\\s*\\{(?:[^{}=:]*,)?\\s*${escapeRe(name)}\\s*(?:,[^{}=]*)?\\}\\s*=\\s*new\\s+([A-Za-z_$][\\w$]*)`).exec(skel);
    const method = taken && ownClass(file, skel, taken[1]) && classMember(file, taken[1], name);
    if (method) return method;
    // export { a as name } from './x', export * from './x', module.exports = { name }
    for (const m of code.matchAll(/\bexport\s*\{([^}]*)\}(?:\s*from\s*['"]([^'"]+)['"])?/g)) {
      for (const part of m[1].split(',')) {
        const [orig, alias] = part.trim().split(/\s+as\s+/);
        if ((alias || orig) !== name || (!m[2] && orig === name)) continue;
        return declaration(m[2] ? resolver.resolveSpec(file, m[2]) : file, orig === 'default' ? null : orig, Infinity, depth + 1);
      }
    }
    for (const m of code.matchAll(/\bexport\s*\*\s*from\s*['"]([^'"]+)['"]/g)) {
      const hit = declaration(resolver.resolveSpec(file, m[1]), name, Infinity, depth + 1);
      if (hit) return hit;
    }
    // module.exports = { admin, users: require('./users') };   module.exports = require('./routes');
    const whole = /\bmodule\s*\.\s*exports\s*=(?!=)\s*/.exec(skel);
    if (whole) {
      const from = whole.index + whole[0].length;
      const spec = code.slice(from).match(/^require\s*\(\s*['"]([^'"]+)['"]\s*\)\s*(?:;|\n|$)/);
      if (spec) return declaration(resolver.resolveSpec(file, spec[1]), name, Infinity, depth + 1);
      // const mw = { requireAuth }; module.exports = mw;
      const id = skel.slice(from).match(/^([A-Za-z_$][\w$]*)[ \t]*(?:;|$|\r?\n(?!\s*[.?([]))/);
      const kept = id && id[1] !== name && !/^(?:module|exports)$/.test(id[1]) && new RegExp(`\\b(?:const|let|var)\\s+${escapeRe(id[1])}(?![\\w$])`).test(skel) ? findValue(file, `${id[1]}.${name}`, Infinity) : null;
      if (kept) return kept;
      // module.exports = new AuthMiddleware();   module.exports = AuthMiddleware;
      const cls = skel.slice(from).match(/^(?:new\s+([A-Za-z_$][\w$]*)\s*(?:\(|;|$)|([A-Za-z_$][\w$]*)\s*(?:;|$|\n))/);
      const member = cls && ownClass(file, skel, cls[1] || cls[2]) && classMember(file, cls[1] || cls[2], name);
      if (member) return member;
      // module.exports = (users) => ({ requireAuth: ... }), for require('./auth')(users).requireAuth
      const maker = id ? declaration(file, id[1], Infinity, depth + 1) : { file, from };
      const fn = maker && maker.file === file ? functionAt(skel, maker.from) : null;
      const back = fn && (skel[fn.from] === '{' ? [...skel.slice(fn.from, fn.to).matchAll(/\breturn\s*(?=\{)/g)].pop() : /^\s*\(\s*(?=\{)/.exec(skel.slice(fn.from, fn.to)));
      const made = back ? property(skel, code, fn.from + back.index + back[0].length, name) : null;
      if (made) return { file, from: made.from, to: made.to, name, method: made.method };
      const p = skel[from] === '{' ? property(skel, code, from, name) : null;
      if (p && !p.method) {
        const loaded = code.slice(p.from, p.to).match(/^require\s*\(\s*['"]([^'"]+)['"]\s*\)\s*$/);
        const target = loaded && resolver.resolveSpec(file, loaded[1]);
        return (target && declaration(target, null, Infinity, depth + 1)) || { file, from: p.from, to: p.to, name };
      }
    }
    // require('./user')(middleware): that file adds to what this one exports
    for (const owner of exportNames(file, skel)) {
      for (const m of code.matchAll(new RegExp(`\\brequire\\s*\\(\\s*['"]([^'"]+)['"]\\s*\\)\\s*\\(\\s*${escapeRe(owner)}\\s*[,)]`, 'g'))) {
        const other = resolver.resolveSpec(file, m[1]);
        const text = other ? getSkeleton(other) || '' : '';
        const param = text.match(/\bmodule\s*\.\s*exports\s*=\s*(?:async\s+)?(?:function\s*[\w$]*\s*)?\(?\s*([A-Za-z_$][\w$]*)/);
        const set = param && setOn(text, param[1], name).pop();
        if (set) { const from = set.index + set[0].length; return { file: other, from, to: expressionEnd(text, from), name }; }
      }
    }
    return null;
  };

  const ownClass = (file, skel, name) => bindingsNamed(file, skel, name).some(m => /^class\b/.test(m[0]));
  /** A method `name(...) {}` or property `name = async () => {}` of a class. */
  const classMember = (file, className, member) => {
    const decl = declaration(file, className);
    const skel = decl ? getSkeleton(decl.file) : '';
    if (!/^class\b/.test(skel.slice(decl?.from))) return null;
    const open = skel.indexOf('{', decl.from);
    if (open === -1) return null;
    const end = closeOf(skel, open);
    for (const m of skel.slice(open, end).matchAll(new RegExp(`(?:^|[;{}\\n])\\s*((?:(?:public|private|protected|static|override|readonly|async)\\s+)*)${escapeRe(member)}\\s*(?=(=(?![=>])\\s*)|(?:<[^(]*>\\s*)?\\()`, 'g'))) {
      const start = open + m.index + m[0].indexOf(m[1] + member);
      const fn = m[2] ? null : methodAt(skel, start);
      if (fn && skel[fn.from] === '{' && fn.to <= end) return { file: decl.file, from: start, to: fn.to + 1, name: member, method: true };
      if (m[2]) { const from = open + m.index + m[0].length + m[2].length; return { file: decl.file, from, to: expressionEnd(skel, from), name: member }; }
    }
    return null;
  };

  /** enum RouteKey { Asset = 'assets' }: the place of its members, or null. */
  const enumOf = (file, name) => {
    const bound = read(file).bindings.get(name);
    const at = bound && bound.exported && bound.exported !== '*' ? bound : { file, exported: name };
    const skel = getSkeleton(at.file);
    const m = new RegExp(`\\benum\\s+${escapeRe(at.exported)}\\s*\\{`).exec(skel);
    return m ? { file: at.file, from: m.index + m[0].length - 1, isEnum: true } : null;
  };

  let usersIndex = null;
  /** The places that load a file as a whole: [{ file, local }] for `const routes = require('./routes')`, [{ file, at }] for the `require(...)` itself. */
  const usersOf = (file) => {
    if (!usersIndex) {
      usersIndex = new Map();
      const add = (target, use) => { if (!usersIndex.has(target)) usersIndex.set(target, []); usersIndex.get(target).push(use); };
      for (const other of project?.filesByRel?.values() || []) {
        if (!JS_EXTS.has(other.ext) || isTestSource(relOf(other))) continue;
        const code = getCode(other) || '';
        if (!/\brequire\b|\bimport\b/.test(code)) continue;
        for (const [local, b] of read(other).bindings) if (b.exported === null) add(b.file, { file: other, local });
        for (const m of code.matchAll(/(?<![\w$.])require\s*\(\s*['"](\.[^'"]*)['"]\s*\)/g)) {
          const target = resolver.resolveSpec(other, m[1]);
          if (target) add(target, { file: other, at: m.index, end: m.index + m[0].length });
        }
      }
    }
    return usersIndex.get(file) || [];
  };

  /** The functions of a file that can be called with something: [{ owner, params: [text], body: [from, to] }]; owner null is what the file exports. */
  const functionsOf = (file) => {
    if (takers.has(file)) return takers.get(file);
    const skel = getSkeleton(file) || '';
    const out = [];
    for (const m of skel.matchAll(/(?<![\w$.])(?:(module\s*\.\s*exports|export\s+default)\s*=?\s*|(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*=\s*)(?=(?:async\s*)?(?:function\b|\([^()]*\)\s*=>))|(?<![\w$.])(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/g)) {
      const fn = functionAt(skel, m[3] ? m.index : m.index + m[0].length);
      if (fn) out.push({ owner: m[1] ? null : (m[2] || m[3]).replace(/\s+/g, ''), params: paramsOf(skel, fn), body: [fn.from, fn.to] });
    }
    takers.set(file, out);
    return out;
  };
  const takers = new Map();

  /**
   * What a parameter is: module.exports = function (app, middleware) { ... } and routes(app, middleware) in the file that
   * loads it. { file, name, at } when every caller gives the same thing by its name, or null.
   */
  const givenAs = (file, name, before, seen) => {
    const inside = functionsOf(file).filter(f => f.body[0] <= before && before < f.body[1]).pop();
    const fn = inside || (before === Infinity ? functionsOf(file).find(f => f.owner === null) : null);
    const index = fn ? fn.params.indexOf(name) : -1;
    if (index === -1) return null;
    const key = `${relOf(file)}:${fn.body[0]}:${index}`;
    if (seen.has(key)) return null;
    seen.add(key);
    const calls = []; // [file, offset of the bracket]
    const calledAs = (other, callee) => {
      for (const m of (getSkeleton(other) || '').matchAll(new RegExp(`(?<![\\w$.]|\\bfunction\\s+)${callee.split('.').map(escapeRe).join('\\s*\\.\\s*')}\\s*\\(`, 'g'))) calls.push([other, m.index + m[0].length - 1]);
    };
    if (fn.owner && !/^(?:module\.)?exports\b/.test(fn.owner)) calledAs(file, fn.owner);
    const whole = fn.owner === null || declaration(file, null)?.from === fn.body[0];
    if (whole) {
      for (const use of usersOf(file)) {
        const skel = getSkeleton(use.file) || '';
        if (use.local) { calledAs(use.file, use.local); continue; }
        const next = skipSpace(skel, use.end);
        if (skel[next] === '(') { calls.push([use.file, next]); continue; }
        // const mounts = { feed: require('./feeds') };   mounts.feed(app, middleware)
        const key = skel.slice(Math.max(0, use.at - 60), use.at).match(/([A-Za-z_$][\w$]*)\s*:\s*$/);
        const owner = key && skel.slice(0, use.at).match(/[\s\S]*\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\{[^{}]*$/);
        if (owner) calledAs(use.file, `${owner[1]}.${key[1]}`);
      }
    }
    let same = null;
    for (const [other, open] of calls) {
      const arg = argsOf(getSkeleton(other), open)[index];
      const text = arg && getSkeleton(other).slice(...arg).replace(/\s+/g, '');
      if (!text || !/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/.test(text)) return null;
      const root = text.split('.')[0];
      const known = read(other).bindings.get(root) || (bindingsNamed(other, getSkeleton(other), root).length ? { file: other, exported: root } : null);
      const place = known ? { file: other, name: text, at: arg[0], id: `${relOf(known.file)}|${known.exported}|${text.slice(root.length)}` } : givenAs(other, root, arg[0], seen);
      if (!place) return null;
      const full = known ? place : { ...place, name: place.name + text.slice(root.length), id: place.id + text.slice(root.length) };
      if (same && same.id !== full.id) return null;
      same = full;
    }
    return same;
  };

  /** The file behind a member of what a file exports: Object.assign(module.exports, { admin: require('./admin') }); */
  const loadedMember = (file, member) => {
    const skel = getSkeleton(file) || '';
    const code = getCode(file) || '';
    const objects = [...skel.matchAll(/\b(?:module\s*\.\s*exports|export)\s*=(?!=)\s*(?=\{)/g)].map(m => m.index + m[0].length);
    for (const owner of ['module.exports', 'exports', ...exportNames(file, skel)]) {
      for (const m of skel.matchAll(new RegExp(`\\bObject\\s*\\.\\s*assign\\s*\\(\\s*${escapeRe(owner)}\\s*,\\s*(?=\\{)`, 'g'))) objects.push(m.index + m[0].length);
    }
    for (const at of objects) {
      const p = property(skel, code, at, member);
      const spec = p && !p.method && code.slice(p.from, p.to).match(/^require\s*\(\s*['"]([^'"]+)['"]\s*\)\s*$/);
      if (spec) return resolver.resolveSpec(file, spec[1]);
      // get authorize() { return require('./authorize'); }
      const getter = new RegExp(`\\bget\\s+${escapeRe(member)}\\s*\\(\\s*\\)[^{}]*\\{\\s*return\\s+require\\s*\\(\\s*['"]([^'"]+)['"]\\s*\\)\\s*;?\\s*\\}`).exec(code.slice(at, closeOf(skel, at)));
      if (getter) return resolver.resolveSpec(file, getter[1]);
    }
    return null;
  };

  /** The value of `name` or `object.member` seen from a file: a namespace import, an imported object, or an object of the file. */
  const valueOf = (file, dotted, before = Infinity) => {
    const direct = findValue(file, dotted, before);
    if (direct || !dotted.includes('.')) return direct;
    const root = dotted.trim().split(/[\s.]/)[0];
    if (read(file).bindings.has(root) || !functionsOf(file).some(f => f.params.includes(root))) return null;
    const given = givenAs(file, root, before, new Set());
    return given && findValue(given.file, given.name + dotted.trim().slice(root.length), given.at);
  };
  const findValue = (file, dotted, before) => {
    const [name, member, ...deeper] = dotted.replace(/\s+/g, '').split('.');
    if (!member) return declaration(file, name, before);
    if (deeper.length) {
      // PATHS.users.list: an object inside an object
      const from = read(file).bindings.get(name);
      const loaded = from?.exported === null || from?.exported === '*' ? loadedMember(from.file, member) : null;
      if (loaded) {
        const known = declaration(loaded, deeper[0]);
        if (deeper.length === 1) return known;
      }
      let value = findValue(file, `${name}.${member}`, before);
      for (const key of deeper) {
        if (!value || value.method) return null;
        const skel = getSkeleton(value.file);
        const prop = skel[value.from] === '{' ? property(skel, getCode(value.file), value.from, key) : null;
        value = prop && { file: value.file, from: prop.from, to: prop.to, name: key, method: prop.method };
        // { users: { root: usersRoot } }: the constant behind it
        const id = value && !value.method && skel.slice(value.from, value.to).match(/^[A-Za-z_$][\w$]*$/);
        if (id) value = declaration(value.file, id[0], value.from) || value;
      }
      return value;
    }
    const bound = read(file).bindings.get(name);
    if (bound?.exported === '*' || (bound && bound.exported === null)) {
      const direct = declaration(bound.file, member);
      if (direct) return direct;
    }
    const found = declaration(file, name, before) || enumOf(file, name);
    const owner = found && { ...found };
    if (!owner) return null;
    const skel = getSkeleton(owner.file);
    const frozen = skel.slice(owner.from).match(/^Object\s*\.\s*freeze\s*\(\s*(?=\{)/);
    if (frozen) owner.from += frozen[0].length;
    const made = skel.slice(owner.from).match(/^new\s+([A-Za-z_$][\w$]*)/) || skel.slice(owner.from).match(/^class\s+([A-Za-z_$][\w$]*)/);
    if (made) return classMember(owner.file, made[1], member);
    if (skel[owner.from] !== '{') return null;
    if (owner.isEnum) {
      const end = closeOf(skel, owner.from);
      const m = new RegExp(`(?<![\\w$.])${escapeRe(member)}\\s*=\\s*`).exec(skel.slice(owner.from, end));
      if (!m) return null;
      const from = owner.from + m.index + m[0].length;
      const comma = skel.slice(from, end).search(/[,\n]/);
      const to = comma === -1 ? end : from + comma;
      return { file: owner.file, from, to: from + skel.slice(from, to).trimEnd().length, name: member };
    }
    const prop = property(skel, getCode(owner.file), owner.from, member);
    if (!prop) return null;
    const id = !prop.method && skel.slice(prop.from, prop.to).match(/^[A-Za-z_$][\w$]*$/);
    return (id && declaration(owner.file, id[0])) || { file: owner.file, from: prop.from, to: prop.to, name: member, method: prop.method };
  };

  /**
   * The text an expression stands for: 'x', `${BASE}/x`, BASE + '/x' or a constant of the project; null when it is
   * anything else. lookup(name) may give the text of a name (null: it has none; undefined: look it up).
   */
  const textOf = (file, from, to, lookup = null, depth = 0) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    to -= (skel.slice(Math.max(from, to - 40), to).match(/\s+as\s+(?:const|string)\s*$/) || [''])[0].length;
    const plain = literalAt(skel, code, from, to);
    if (plain !== null) return plain;
    const named = (name) => {
      const given = lookup?.(name);
      if (given !== undefined) return given;
      const value = valueOf(file, name, from);
      if (!value) return null;
      return (depth < 4 && !value.method && /['"`]/.test(getSkeleton(value.file).slice(value.from, value.to)) ? textOf(value.file, value.from, value.to, null, depth + 1) : null);
    };
    const parameter = (name) => `:${name.split('.').pop() || 'x'}`;
    if (skel[from] === '`' && skel[to - 1] === '`' && !/`\s*\+/.test(skel.slice(from, to))) {
      return code.slice(from + 1, to - 1).replace(/\$\{\s*([\w$.]*)[^}]*\}/g, (all, name) => (name && named(name)) ?? parameter(name));
    }
    const id = skel.slice(from, to).match(/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/);
    if (id) return named(id[0]);
    // process.env.BASE_PATH || '/api': the text that stands there when nothing is set
    const preset = skel.slice(from, to).match(/^[\w$.?\s[\]'"]+(?:\|\||\?\?)\s*(?=(['"`])\s*\1\s*$)/);
    if (preset) return literalAt(skel, code, from + preset[0].length, to);
    const parts = sumOf(skel, from, to);
    if (parts.length < 2) return null;
    // At least one part is a text, or this adds up numbers
    const texts = parts.map(([a, b]) => textOf(file, a, b, lookup, depth + 1));
    if (texts.every(t => t === null)) return null;
    return texts.map((t, i) => t ?? parameter((skel.slice(...parts[i]).match(/^[\w$.]*/) || [''])[0])).join('');
  };

  /** The texts of one expression or of a list of them, or null. */
  const textsOf = (file, from, to) => {
    const one = textOf(file, from, to);
    if (one !== null) return [one];
    const skel = getSkeleton(file);
    if (skel[from] !== '[') return null;
    const items = argsOf(skel, from).map(([a, b]) => textOf(file, a, b));
    return items.length && items.every(x => x !== null) ? items : null;
  };

  return { textOf, textsOf, packagesOf: (file) => read(file).packages, bindingsOf: (file) => read(file).bindings, declaration, valueOf, resolveSpec: resolver.resolveSpec, isInstalled: resolver.isInstalled };
}

export { expressionEnd };
