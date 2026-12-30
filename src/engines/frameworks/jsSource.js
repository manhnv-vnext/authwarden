import { getCode, getSkeleton, balancedRange, bodyBraceAfter } from '../../utils/fileContext.js';
import { helperAuth, expressionEnd, functionFrom, listRanges } from '../helperAuth.js';

/**
 * Reads JavaScript / TypeScript source for the framework engines: argument lists, method chains,
 * and what a name stands for, also when it is declared in another file of the project.
 * All offsets are into the skeleton / code views of utils/fileContext.js.
 */

export const JS_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']);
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
  for (let i = at; i < Math.min(skel.length, at + 3000); i++) {
    if (skel[i] === '<') depth++;
    else if (skel[i] === '>' && skel[i - 1] !== '=' && --depth === 0) return i + 1;
    else if (skel[i] === ';') break;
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
    if (quoted) {
      const key = code.slice(a + 1, skel.indexOf(quoted[1], a + 1));
      out.push({ key, from: a + quoted[0].length, to: b, at: a, method: false });
    } else if (plain) out.push({ key: plain[1], from: a + plain[0].length, to: b, at: a, method: false });
    else {
      const method = text.match(/^(?:async\s+)?(?:\*\s*)?([A-Za-z_$][\w$]*)\s*(?:<[^(]*>\s*)?\(/);
      if (method) out.push({ key: method[1], from: a, to: b, at: a, method: true });
      else if (/^[A-Za-z_$][\w$]*$/.test(text)) out.push({ key: text, from: a, to: b, at: a, method: false });
    }
  }
  return out;
}

export const property = (skel, code, open, key) => propertiesOf(skel, code, open).find(p => p.key === key) || null;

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
export function chainFrom(skel, at) {
  const out = [];
  let pos = at;
  for (;;) {
    const next = skipSpace(skel, pos); // a comment between two calls can be of any length
    const link = skel.slice(next, next + 200).match(/^(?:!\s*)?\??\.\s*([A-Za-z_$][\w$]*)\s*/);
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

/** Looks names up across the files of a project. */
export function jsNames(project) {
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
    for (const m of code.matchAll(/(?:(?<![\w$.])([A-Za-z_$][\w$]*)|\{([^{}]*)\})\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)(?:\s*\.\s*([A-Za-z_$][\w$]*))?/g)) {
      const target = resolver.resolveSpec(file, m[3]);
      const add = (local, name) => {
        packages.set(local, { spec: m[3], name });
        if (target) bindings.set(local, { file: target, exported: name });
      };
      if (m[1]) add(m[1], m[4] || null);
      else list(m[2] || '', /\s*:\s*/, add);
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
    if (!file || depth > 5) return null;
    const skel = getSkeleton(file) || '';
    const code = getCode(file) || '';
    if (name === null || name === 'default') {
      const m = /(?:\bexport\s+default\s+|\bmodule\s*\.\s*exports\s*=(?!=)\s*)/.exec(skel);
      if (!m) {
        const as = code.match(/\bexport\s*\{[^}]*?([A-Za-z_$][\w$]*)\s+as\s+default\b/);
        return as ? declaration(file, as[1], Infinity, depth + 1) : null;
      }
      const from = m.index + m[0].length;
      const id = skel.slice(from).match(/^([A-Za-z_$][\w$]*)[ \t]*(?:;|$|\r?\n(?!\s*[.?([]))/);
      if (id) return declaration(file, id[1], Infinity, depth + 1);
      return { file, from, to: expressionEnd(skel, from), name: '(default)' };
    }
    const word = escapeRe(name);
    const found = [...skel.matchAll(new RegExp(`\\b(?:const|let|var)\\s+${word}(?![\\w$])\\s*(?::[^=;]+?)?=(?![=>])\\s*|\\b(?:async\\s+)?function\\s*\\*?\\s*${word}\\s*(?:<[^(]*>)?\\(|\\bexports\\s*\\.\\s*${word}\\s*=(?![=>])\\s*|\\bclass\\s+${word}(?![\\w$])`, 'g'))];
    const best = found.filter(m => m.index < before).pop() || found[0];
    if (best) {
      const isValue = /=\s*$/.test(best[0]);
      const from = isValue ? best.index + best[0].length : best.index;
      if (!isValue) return { file, from, to: skel.length, name };
      const id = skel.slice(from).match(/^([A-Za-z_$][\w$]*)[ \t]*(?:;|$|\r?\n(?!\s*[.?([]))/);
      const same = id && id[1] !== name ? declaration(file, id[1], from, depth + 1) : null;
      return same || { file, from, to: expressionEnd(skel, from), name };
    }
    const bound = read(file).bindings.get(name);
    if (bound && bound.exported !== '*') return declaration(bound.file, bound.exported, Infinity, depth + 1);
    if (bound) return null;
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
    return null;
  };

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

  /** The value of `name` or `object.member` seen from a file: a namespace import, an imported object, or an object of the file. */
  const valueOf = (file, dotted, before = Infinity) => {
    const [name, member] = dotted.replace(/\s+/g, '').split('.');
    if (!member) return declaration(file, name, before);
    const bound = read(file).bindings.get(name);
    if (bound?.exported === '*' || (bound && bound.exported === null)) {
      const direct = declaration(bound.file, member);
      if (direct) return direct;
    }
    const owner = declaration(file, name, before) || enumOf(file, name);
    if (!owner) return null;
    const skel = getSkeleton(owner.file);
    const made = skel.slice(owner.from).match(/^new\s+([A-Za-z_$][\w$]*)/) || skel.slice(owner.from).match(/^class\s+([A-Za-z_$][\w$]*)/);
    if (made) return classMember(owner.file, made[1], member);
    if (skel[owner.from] !== '{') return null;
    if (owner.isEnum) {
      const end = closeOf(skel, owner.from);
      const m = new RegExp(`(?<![\\w$.])${escapeRe(member)}\\s*=\\s*`).exec(skel.slice(owner.from, end));
      if (!m) return null;
      const from = owner.from + m.index + m[0].length;
      const comma = skel.slice(from, end).search(/[,\n]/);
      return { file: owner.file, from, to: comma === -1 ? end : from + comma, name: member };
    }
    const prop = property(skel, getCode(owner.file), owner.from, member);
    if (!prop) return null;
    const id = !prop.method && skel.slice(prop.from, prop.to).match(/^[A-Za-z_$][\w$]*$/);
    return (id && declaration(owner.file, id[0])) || { file: owner.file, from: prop.from, to: prop.to, name: member, method: prop.method };
  };

  /** The text an expression stands for: 'x', `${BASE}/x` or a constant of the project; null when it is anything else. */
  const textOf = (file, from, to) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const plain = literalAt(skel, code, from, to);
    if (plain !== null) return plain;
    const named = (name) => {
      const value = valueOf(file, name, from);
      return value ? literalAt(getSkeleton(value.file), getCode(value.file), value.from, value.to) : null;
    };
    if (skel[from] === '`' && skel[to - 1] === '`') {
      return code.slice(from + 1, to - 1).replace(/\$\{\s*([\w$.]*)[^}]*\}/g, (all, name) => (name && named(name)) ?? `:${name.split('.').pop() || 'x'}`);
    }
    const id = skel.slice(from, to).match(/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?$/);
    return id ? named(id[0]) : null;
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
