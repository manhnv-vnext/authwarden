import { balancedRange, getCode, getSkeleton, isTestSource, readText } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';

/**
 * Reads Go source for the Go engine: the functions, methods and package variables of a project, imports,
 * and the statements of a body. It relies on the layout that gofmt gives every Go file.
 */

const OPEN = '([{';

export const closeAt = (skel, open, end = skel.length) => balancedRange(skel, open, end)[1];

export function trim(skel, from, to) {
  while (from < to && /\s/.test(skel[from])) from++;
  while (to > from && /\s/.test(skel[to - 1])) to--;
  return [from, to];
}

/**
 * The same ranges are read again for each route that comes by. What a range holds only depends on the text, so
 * it is kept; nobody changes the arrays that come out of here.
 */
const keptFor = (read) => {
  let texts = new Map();
  return (skel, from, to, sep = '') => {
    let kept = texts.get(skel);
    if (!kept) {
      if (texts.size > 500) texts = new Map();
      texts.set(skel, kept = new Map());
    }
    let own = kept.get(sep);
    if (!own) kept.set(sep, own = new Map());
    const key = from * 0x4000000 + to;
    if (!own.has(key)) own.set(key, read(skel, from, to, sep));
    return own.get(key);
  };
};

/** Splits a range at top-level separators: `sep` is a string such as ',' or '&&'. */
export const split = keptFor(splitAt);
function splitAt(skel, from, to, sep) {
  const out = [];
  let start = from;
  for (let i = from; i < to; i++) {
    if (OPEN.includes(skel[i])) i = closeAt(skel, i, to);
    else if (skel.startsWith(sep, i)) { out.push(trim(skel, start, i)); start = i + sep.length; i = start - 1; }
  }
  out.push(trim(skel, start, to));
  return out.filter(([a, b]) => b > a);
}

/** The brace that opens a block after a header; a brace right behind a type belongs to a literal. */
function blockAfter(skel, i, to) {
  for (; i < to; i++) {
    if (skel[i] === '{' && /\s/.test(skel[i - 1])) return i;
    if (OPEN.includes(skel[i])) i = closeAt(skel, i, to);
  }
  return -1;
}

function lineEnd(skel, i, to) {
  for (; i < to; i++) {
    if (OPEN.includes(skel[i])) { i = closeAt(skel, i, to); continue; }
    if (skel[i] === ';') return i;
    if (skel[i] === '\n' && !/[.,+\-*/&|=<>(]\s*$/.test(skel.slice(Math.max(0, i - 60), i))) return i;
  }
  return to;
}

/**
 * Statements of the block between `from` and `to`:
 *   { type: 'if', init, cond, then, other }   ranges; other: a block range, a nested if, or null
 *   { type: 'switch', init, tag, cases: [{ exprs: [range] | null for default, body }] }
 *   { type: 'for', head, body } | { type: 'block', body } | { type: 'return', value } | { type: 'simple', at }
 */
export const statements = keptFor(statementsIn);
function statementsIn(skel, from, to) {
  const out = [];
  let i = from;
  const readIf = (at) => {
    const open = blockAfter(skel, at + 2, to);
    if (open === -1) return [null, lineEnd(skel, at, to)];
    const parts = split(skel, at + 2, open, ';');
    const close = closeAt(skel, open, to);
    const st = { type: 'if', init: parts.length > 1 ? parts[0] : null, cond: parts[parts.length - 1], then: [open + 1, close], other: null };
    const more = /^\s*else\s*(?=(if\b|\{))/.exec(skel.slice(close + 1, close + 40));
    if (!more) return [st, close + 1];
    const next = close + 1 + more[0].length;
    if (skel[next] === '{') {
      const end = closeAt(skel, next, to);
      st.other = { type: 'block', body: [next + 1, end] };
      return [st, end + 1];
    }
    const [nested, end] = readIf(next);
    st.other = nested;
    return [st, end];
  };
  while (i < to) {
    if (/[\s;]/.test(skel[i])) { i++; continue; }
    const word = (/^[A-Za-z_]\w*/.exec(skel.slice(i, i + 12)) || [''])[0];
    if (word === 'if') {
      const [st, end] = readIf(i);
      if (st) out.push(st);
      i = Math.max(end, i + 2);
    } else if (word === 'for' || word === 'switch' || word === 'select') {
      const open = blockAfter(skel, i + word.length, to);
      if (open === -1) { i = lineEnd(skel, i, to) + 1; continue; }
      const close = closeAt(skel, open, to);
      if (word === 'for') out.push({ type: 'for', head: trim(skel, i + 3, open), body: [open + 1, close] });
      else {
        const parts = split(skel, i + word.length, open, ';');
        const cases = [];
        const marks = [...skel.slice(open + 1, close).matchAll(/^[ \t]*(case\b|default\s*:)/gm)].map(m => open + 1 + m.index + m[0].length - m[1].length)
          .filter(at => depthOf(skel, open + 1, at) === 0);
        marks.forEach((at, n) => {
          const end = n + 1 < marks.length ? marks[n + 1] : close;
          let colon = at;
          while (colon < end && skel[colon] !== ':') colon = OPEN.includes(skel[colon]) ? closeAt(skel, colon, end) + 1 : colon + 1;
          cases.push({ exprs: skel.startsWith('case', at) ? split(skel, at + 4, colon, ',') : null, body: [colon + 1, end] });
        });
        out.push({ type: 'switch', init: parts.length > 1 ? parts[0] : null, tag: parts.length ? parts[parts.length - 1] : null, cases });
      }
      i = close + 1;
    } else if (skel[i] === '{') {
      const close = closeAt(skel, i, to);
      out.push({ type: 'block', body: [i + 1, close] });
      i = close + 1;
    } else {
      const end = lineEnd(skel, i, to);
      if (word === 'return') out.push({ type: 'return', value: trim(skel, i + 6, end) });
      else if (word === 'defer' || word === 'go') out.push({ type: 'later', at: trim(skel, i + word.length, end) });
      else out.push({ type: 'simple', at: trim(skel, i, end) });
      i = end + 1;
    }
  }
  return out;
}

function depthOf(skel, from, to) {
  let depth = 0;
  for (let i = from; i < to; i++) {
    if (OPEN.includes(skel[i])) depth++;
    else if (')]}'.includes(skel[i])) depth--;
  }
  return depth;
}

/** `a, b := value`: { names: [range], value: range, declares }, or null. */
export function assignment(skel, from, to) {
  for (let i = from; i < to; i++) {
    if (OPEN.includes(skel[i])) { i = closeAt(skel, i, to); continue; }
    if (skel[i] !== '=') continue;
    if (skel[i + 1] === '=' || /[=!<>+\-*/|&%^]/.test(skel[i - 1])) return null;
    const declares = skel[i - 1] === ':';
    return { names: split(skel, from, declares ? i - 1 : i, ','), value: trim(skel, i + 1, to), declares };
  }
  return null;
}

/** A function literal at the start of a range: { params: [{ name, type }], body: [from, to] }, or null. */
export function literalAt(skel, from, to = skel.length) {
  const m = /^func\s*\(/.exec(skel.slice(from, from + 20));
  if (!m) return null;
  const open = from + m[0].length - 1;
  const close = closeAt(skel, open, to);
  const body = bodyAfter(skel, close + 1);
  return body ? { params: paramsOf(skel, open, close), body, end: body[1] + 1 } : null;
}

function bodyAfter(skel, i) {
  for (; i < skel.length; i++) {
    if (skel[i] === '(' || skel[i] === '[') { i = closeAt(skel, i); continue; }
    if (skel[i] === '{') {
      if (/(?:interface|struct)$/.test(skel.slice(Math.max(0, i - 9), i))) { i = closeAt(skel, i); continue; }
      return [i + 1, closeAt(skel, i)];
    }
    if (skel[i] === '\n' || skel[i] === ',' || skel[i] === ')') return null;
  }
  return null;
}

/** (a, b string, r *gin.Context) -> [{ name, type }] */
function paramsOf(skel, open, close) {
  const parts = split(skel, open + 1, close, ',').map(([a, b]) => skel.slice(a, b).replace(/\s+/g, ' '));
  const named = parts.some(p => /^\w+ \S/.test(p) && !/^(?:func|chan|map|interface|struct)\b/.test(p));
  let type = '';
  const out = [];
  for (const p of [...parts].reverse()) {
    if (!named) { out.unshift({ name: '_', type: p }); continue; }
    const m = p.match(/^(\w+)(?: (.*))?$/);
    if (!m) { out.unshift({ name: '_', type: p }); continue; }
    if (m[2]) type = m[2];
    out.unshift({ name: m[1], type });
  }
  return out;
}

const DECL = /^func[ \t]*(?:\([ \t]*(?:(\w+)[ \t]+)?\*?[ \t]*(\w+)(?:\[[^\]\n]*\])?[ \t]*\)[ \t]*)?(\w+)[ \t]*(?:\[[^\]\n]*\][ \t]*)?\(/gm;

/** The Go code of a project. */
export function createGo(files) {
  const own = files.filter(f => f.ext === '.go' && !isTestSource(f.relative) && !/(?:^|[\\/])(?:testdata|fixtures|mocks?)[\\/]/.test(f.relative));
  const dirOf = (file) => relOf(file).replace(/\/?[^/]*$/, '');
  const byDir = new Map();
  for (const f of own) {
    const dir = dirOf(f);
    if (!byDir.has(dir)) byDir.set(dir, []);
    byDir.get(dir).push(f);
  }
  // module name -> folder, for projects with more than one go.mod
  const modules = files.filter(f => f.name === 'go.mod').map(f => ({ name: (/^module\s+(\S+)/m.exec(readText(f) || '') || [])[1], dir: dirOf(f) })).filter(m => m.name)
    .sort((a, b) => b.name.length - a.name.length || b.dir.length - a.dir.length);
  const moduleMemo = new Map();
  const moduleOf = (dir) => {
    if (!moduleMemo.has(dir)) moduleMemo.set(dir, modules.reduce((best, m) => (!m.dir || (dir + '/').startsWith(m.dir + '/')) && (!best || m.dir.length > best.dir.length) ? m : best, null));
    return moduleMemo.get(dir);
  };
  /** The folder an import stands for, seen from a file; null when it is not part of the project. */
  const folderOf = (path, file) => {
    const from = dirOf(file) + '/';
    const inside = (m) => !m.dir || from.startsWith(m.dir + '/');
    const fits = modules.filter(m => path === m.name || path.startsWith(m.name + '/'));
    const mod = fits.find(inside) || fits[0];
    if (mod) { const dir = [mod.dir, path.slice(mod.name.length + 1)].filter(Boolean).join('/'); return byDir.has(dir) ? dir : null; }
    return modules.some(inside) ? null : dirs.find(d => path === d || path.endsWith('/' + d)) ?? null;
  };
  const dirs = [...byDir.keys()].filter(Boolean).sort((a, b) => b.length - a.length);

  const functions = new Map(); // name -> [{ file, dir, name, type, self, at }]
  for (const file of own) {
    const text = readText(file) || '';
    for (const m of text.matchAll(DECL)) {
      const fn = { file, dir: dirOf(file), name: m[3], type: m[2] || null, self: m[1] || null, at: m.index, paren: m.index + m[0].length - 1 };
      if (!functions.has(m[3])) functions.set(m[3], []);
      functions.get(m[3]).push(fn);
    }
  }
  /** Fills in params and body of a declaration. */
  const opened = (fn) => {
    if (fn.body !== undefined) return fn;
    const skel = getSkeleton(fn.file) || '';
    const close = closeAt(skel, fn.paren);
    fn.params = paramsOf(skel, fn.paren, close);
    fn.body = bodyAfter(skel, close + 1);
    fn.result = fn.body ? skel.slice(close + 1, fn.body[0] - 1).trim() : '';
    return fn;
  };

  const importMemo = new Map();
  /** Local name -> { path, dir: folder of the project | null } */
  const importsOf = (file) => {
    if (importMemo.has(file)) return importMemo.get(file);
    const out = new Map();
    const code = getCode(file) || '';
    const add = (alias, path) => {
      const dir = folderOf(path, file);
      const said = dir === null || alias ? null : /^package[ \t]+(\w+)/m.exec(getCode((byDir.get(dir) || []).find(f => !/_test\.go$/.test(f.relative))) || '');
      const last = said ? said[1] : path.replace(/\/v\d+$/, '').split('/').pop().replace(/\.v\d+$/, '').replace(/^go-/, '');
      out.set(alias && alias !== '.' ? alias : last, { path, dir });
      // github.com/labstack/echo-jwt is package echojwt
      if (!alias && last.includes('-') && !out.has(last.replace(/-/g, ''))) out.set(last.replace(/-/g, ''), { path, dir });
    };
    for (const m of code.matchAll(/^import[ \t]+(?:([\w.]+)[ \t]+)?"([^"]+)"/gm)) add(m[1], m[2]);
    for (const b of code.matchAll(/^import[ \t]*\(([\s\S]*?)^\)/gm)) for (const m of b[1].matchAll(/^[ \t]*(?:([\w.]+)[ \t]+)?"([^"]+)"/gm)) add(m[1], m[2]);
    importMemo.set(file, out);
    return out;
  };

  const varMemo = new Map();
  /** The value of a package variable or constant: { file, from, to }, or null. */
  const variable = (dir, name) => {
    const key = `${dir}#${name}`;
    if (varMemo.has(key)) return varMemo.get(key);
    varMemo.set(key, null);
    for (const file of byDir.get(dir) || []) {
      if (!(readText(file) || '').includes(name)) continue;
      const skel = getSkeleton(file);
      const m = new RegExp(`^(?:var|const)[ \\t]+${name}\\b[^=\\n]*=[ \\t]*|^\\t${name}\\b(?:[ \\t]+[\\w.*\\[\\]]+)?[ \\t]*=[ \\t]*`, 'gm');
      for (const hit of skel.matchAll(m)) {
        if (hit[0][0] === '\t' && !/^(?:var|const)[ \t]*\($/m.test(lastTopLine(skel, hit.index))) continue;
        const from = hit.index + hit[0].length;
        const found = { file, from, to: trim(skel, from, lineEnd(skel, from, skel.length))[1] };
        varMemo.set(key, found);
        return found;
      }
    }
    return null;
  };

  const fieldMemo = new Map();
  /** The type of a struct field with this name in a folder: 'pkg.Type' or 'Type', or null when it is not the same everywhere. */
  /** var APIv1 *gin.RouterGroup: the type of a package variable that gets its value later, or null. */
  const declaredType = (dir, name) => {
    for (const file of byDir.get(dir) || []) {
      if (!(readText(file) || '').includes(name)) continue;
      const skel = getSkeleton(file);
      const m = new RegExp(`^var[ \\t]+${name}[ \\t]+\\*?([\\w.]+)[ \\t]*$`, 'm').exec(skel);
      if (m) return m[1];
      const inBlock = new RegExp(`^\\t${name}[ \\t]+\\*?([\\w.]+)[ \\t]*$`, 'm').exec(skel);
      if (inBlock && /^var[ \t]*\($/.test(lastTopLine(skel, inBlock.index))) return inBlock[1];
    }
    return null;
  };
  /** The fields of a struct in their order: [{ name, type }]; null when it is not one of the project. */
  const structFields = (dir, name) => {
    for (const file of byDir.get(dir) || []) {
      const at = (readText(file) || '').search(new RegExp(`^(?:type[ \\t]+|\\t)${name}[ \\t]+struct[ \\t]*\\{`, 'm'));
      if (at === -1) continue;
      const skel = getSkeleton(file);
      const open = skel.indexOf('{', at);
      return fieldsIn(skel, open, closeAt(skel, open));
    }
    return null;
  };
  /** The tag behind g.Meta in a request type of GoFrame, or null. */
  const metaTag = (dir, name) => {
    for (const file of byDir.get(dir) || []) {
      const at = (readText(file) || '').search(new RegExp(`^(?:type[ \\t]+|\\t)${name}[ \\t]+struct[ \\t]*\\{`, 'm'));
      const m = at === -1 ? null : /^[^}]*?\bg\.Meta[ \t]+`([^`]*)`/.exec(getCode(file).slice(at));
      if (m) return m[1];
    }
    return null;
  };
  /** type Routes []Route: the type of the items, or null. */
  const itemType = (dir, name) => {
    for (const file of byDir.get(dir) || []) {
      const m = (readText(file) || '').match(new RegExp(`^(?:type[ \\t]+|\\t)${name}[ \\t]+\\[\\]\\*?((?:\\w+\\.)?\\w+)`, 'm'));
      if (m) return m[1];
    }
    return null;
  };
  const appendMemo = new Map();
  /** list = append(list, a, b) in the functions of a package: [{ file, from, to }], in the order of its files. */
  const appended = (dir, name) => {
    const key = `${dir}#${name}`;
    if (appendMemo.has(key)) return appendMemo.get(key);
    const out = [];
    appendMemo.set(key, out);
    for (const file of byDir.get(dir) || []) {
      if (!(readText(file) || '').includes(name)) continue;
      const skel = getSkeleton(file);
      for (const m of skel.matchAll(new RegExp(`(?<![\\w.])${name}\\s*=\\s*append\\(\\s*${name}\\s*,`, 'g'))) {
        const open = m.index + m[0].indexOf('(');
        for (const [from, to] of split(skel, open + 1, closeAt(skel, open), ',').slice(1)) out.push({ file, from, to });
      }
    }
    return out;
  };
  const valueMemo = new Map();
  /** ctx.AdminCheck, where some function makes &ServiceContext{AdminCheck: ...}: what it is, when it is only made once. */
  const fieldValue = (scope, dotted) => {
    const parts = dotted.split('.');
    const name = parts.pop();
    const type = typeOf(scope, parts, importsOf(scope.file).get(parts[0]));
    if (!type || type.dir === null) return null;
    const key = `${type.dir}:${type.name}.${name}`;
    if (valueMemo.has(key)) return valueMemo.get(key);
    const found = [];
    for (const file of byDir.get(type.dir) || []) {
      if (/_test\.go$/.test(file.relative) || !(readText(file) || '').includes(name)) continue;
      const skel = getSkeleton(file);
      for (const m of skel.matchAll(new RegExp(`(?<![\\w.\\]])${type.name}\\{`, 'g'))) {
        const open = m.index + m[0].length - 1;
        for (const [a, b] of split(skel, open + 1, closeAt(skel, open), ',')) { const f = new RegExp(`^${name}\\s*:\\s*`).exec(skel.slice(a, b)); if (f) found.push({ file, from: a + f[0].length, to: b }); }
      }
    }
    valueMemo.set(key, found.length === 1 ? found[0] : null);
    return valueMemo.get(key);
  };
  /** The comments right above a function. */
  const commentsOf = (fn) => { const lines = (readText(fn.file) || '').slice(0, fn.at).split('\n').slice(0, -1); let n = lines.length; while (n && /^\/\//.test(lines[n - 1])) n--; return lines.slice(n); };
  /** The method of a type, or of one that it embeds. */
  const methodIn = (dir, type, name, depth = 0) => {
    const own = (functions.get(name) || []).find(f => f.type === type && f.dir === dir);
    if (own) return opened(own);
    if (depth < 5) for (const file of byDir.get(dir) || []) {
      const skel = getSkeleton(file);
      const at = new RegExp(`^(?:type[ \\t]+|\\t)${type}[ \\t]+struct[ \\t]*\\{`, 'm').exec(skel);
      if (!at) continue;
      const open = at.index + at[0].length - 1;
      for (const m of skel.slice(open, closeAt(skel, open)).matchAll(/^\s*\*?(?:(\w+)\.)?([A-Z]\w*)[ \t]*$/gm)) {
        const there = m[1] ? importsOf(file).get(m[1])?.dir : dir;
        const found = there === null || there === undefined ? null : methodIn(there, m[2], name, depth + 1);
        if (found) return found;
      }
    }
    return null;
  };
  const embedMemo = new Map();
  /** Folders of the structs that structs of a folder embed: type Orders struct { *core.Controller } */
  const embeds = (dir) => {
    if (embedMemo.has(dir)) return embedMemo.get(dir);
    const out = new Set();
    embedMemo.set(dir, out);
    for (const file of byDir.get(dir) || []) for (const m of (getSkeleton(file) || '').matchAll(/^\t\*?(\w+)\.([A-Z]\w*)[ \t]*$/gm)) {
      const there = importsOf(file).get(m[1])?.dir;
      if (there !== null && there !== undefined && there !== dir && structFields(there, m[2])) out.add(there);
    }
    return out;
  };
  const fieldType = (dir, name) => {
    const key = `${dir}#${name}`;
    if (fieldMemo.has(key)) return fieldMemo.get(key);
    const types = new Set();
    for (const file of byDir.get(dir) || []) {
      if (!(readText(file) || '').includes(name)) continue;
      for (const m of (getSkeleton(file) || '').matchAll(new RegExp(`^\\t+${name}[ \\t]+\\*?([\\w.]+)[ \\t]*(?:\`[^\\n]*)?$`, 'gm'))) if (!/^(?:string|int\d*|bool|error)$/.test(m[1])) types.add(m[1]);
    }
    const out = types.size === 1 ? [...types][0] : null;
    fieldMemo.set(key, out);
    return out;
  };

  /**
   * The declarations a name may stand for, seen from `scope` ({ file, fn }): Name, pkg.Name, value.Method, a.b.Method.
   * More than one when the type of the value could not be told.
   */
  const lookup = (scope, dotted) => {
    const parts = dotted.split('.');
    const name = parts.pop();
    const all = functions.get(name) || [];
    if (!all.length) return [];
    const dir = dirOf(scope.file);
    if (!parts.length) return all.filter(f => !f.type && f.dir === dir).map(opened);
    const imported = importsOf(scope.file).get(parts[0]);
    if (imported && parts.length === 1) return imported.dir === null ? [] : all.filter(f => !f.type && f.dir === imported.dir).map(opened);
    const home = moduleOf(dir);
    const methods = all.filter(f => f.type && (modules.length < 2 || moduleOf(f.dir) === home));
    if (methods.length < 2) return methods.map(opened);
    const type = typeOf(scope, parts, imported);
    if (type && isInterface(type.dir, type.name)) {
      // Whoever implements it, and not what stands in for them
      const asked = methodsOf(type.dir, type.name);
      const some = methods.filter(f => f.type !== scope.fn?.type && !/^(?:Unimplemented|\w*(?:Mock|Stub|Fake|Noop)\w*)/.test(f.type));
      const whole = some.filter(f => asked.every(name => (functions.get(name) || []).some(x => x.type === f.type && x.dir === f.dir)));
      const real = whole.length ? whole : some;
      if (real.length) return real.map(opened);
    }
    if (type) {
      const exact = methods.filter(f => f.type === type.name && (type.dir === null || f.dir === type.dir));
      if (exact.length) return exact.map(opened);
      // An interface, or an alias: whoever has a method of that name in the same folder
      const near = methods.filter(f => f.dir === type.dir);
      if (near.length) return near.map(opened);
    }
    const others = methods.filter(f => parts.length < 2 || !f.type.startsWith('Unimplemented') && f.type !== scope.fn?.type);
    if (others.length && others.length < methods.length) return others.map(opened);
    const here = methods.filter(f => f.dir === dir);
    return (here.length ? here : methods).map(opened);
  };
  const interfaceMemo = new Map();
  const isInterface = (dir, name) => {
    const key = `${dir}#${name}`;
    if (!interfaceMemo.has(key)) interfaceMemo.set(key, dir !== null && (byDir.get(dir) || []).some(f => (readText(f) || '').includes(`type ${name} interface`)));
    return interfaceMemo.get(key);
  };
  const methodsMemo = new Map();
  /** The method names an interface asks for. */
  const methodsOf = (dir, name) => {
    const key = `${dir}#${name}`;
    if (methodsMemo.has(key)) return methodsMemo.get(key);
    let out = [];
    for (const file of byDir.get(dir) || []) {
      const at = (readText(file) || '').indexOf(`type ${name} interface`);
      if (at === -1) continue;
      const skel = getSkeleton(file);
      const open = skel.indexOf('{', at);
      out = [...skel.slice(open, closeAt(skel, open)).matchAll(/^\t([A-Za-z]\w*)\(/gm)].map(m => m[1]);
      break;
    }
    methodsMemo.set(key, out);
    return out;
  };
  const typeOf = (scope, parts, imported) => {
    const dir = dirOf(scope.file);
    const read = (text, file) => {
      const m = text && text.replace(/^[*&]+/, '').match(/^(?:(\w+)\.)?(\w+)$/);
      if (!m) return null;
      return { name: m[2], dir: m[1] ? importsOf(file).get(m[1])?.dir ?? null : dirOf(file) };
    };
    let type = null;
    const [first] = parts;
    if (!/^\w+$/.test(first)) return null; // limits[key].max
    if (scope.fn?.self === first) type = { name: scope.fn.type, dir };
    const param = (scope.fn?.params || []).find(p => p.name === first);
    if (!type && param) type = read(param.type, scope.file);
    if (!type && scope.fn?.body) {
      const skel = getSkeleton(scope.file).slice(scope.fn.body[0], scope.fn.body[1]);
      const m = new RegExp(`(?<![\\w.])${first}(?:,[ \\t]*\\w+)?[ \\t]*:?=[ \\t]*(&?)([\\w.]+)[ \\t]*([({])`).exec(skel) || new RegExp(`\\bvar[ \\t]+${first}[ \\t]+(\\*?)([\\w.]+)[ \\t]*(?=\\n)`).exec(skel);
      if (m) type = m[3] !== '(' ? read(m[2], scope.file) : resultType(scope, m[2]);
    }
    if (!type && !imported) {
      const at = variable(dir, first);
      const m = at && getSkeleton(at.file).slice(at.from, at.to).match(/^&?([\w.]+)[ \t]*([({])/);
      if (m) type = m[2] === '{' ? read(m[1], at.file) : resultType({ file: at.file }, m[1]);
    }
    for (const field of parts.slice(1)) {
      const where = type?.dir ?? imported?.dir ?? dir;
      const text = fieldType(where, field);
      type = text ? read(text, (byDir.get(where) || [])[0] || scope.file) : null;
    }
    return type;
  };
  const resultType = (scope, callee) => {
    const [fn] = callee.includes('.') || functions.has(callee) ? lookup({ file: scope.file }, callee) : [];
    if (!fn) return null;
    const m = fn.result.replace(/^\(/, '').match(/^\*?(?:(\w+)\.)?(\w+)/);
    return m ? { name: m[2], dir: m[1] ? importsOf(fn.file).get(m[1])?.dir ?? null : fn.dir } : null;
  };

  /** New(h).Handler: the method of what a call gives back. */
  const methodOfResult = (scope, callee, method) => {
    const type = resultType(scope, callee);
    return (type && functions.get(method) || []).filter(f => f.type === type.name && f.dir === type.dir);
  };

  const all = () => [...functions.values()].flat();
  /** The folder that declares the type of a.b, as far as that can be told. */
  const typeFolder = (scope, dotted) => { const parts = dotted.split('.'); return typeOf(scope, parts, importsOf(scope.file).get(parts[0]))?.dir ?? null; };
  return { files: own, byDir, dirOf, all, opened, importsOf, variable, lookup, functions, typeFolder, fieldType, declaredType, methodOfResult, structFields, embeds, fieldValue, commentsOf, methodIn, itemType, appended, resultType, metaTag, typeOf: (scope, dotted) => { const parts = dotted.split('.'); return typeOf(scope, parts, importsOf(scope.file).get(parts[0])); } };
}

/** The fields between the braces of a struct: `a, b string` gives two. */
export function fieldsIn(skel, open, close) {
  return split(skel, open + 1, close, '\n').flatMap(([a, b]) => split(skel, a, b, ';')).flatMap(([a, b]) => {
    const m = /^(\w+(?:\s*,\s*\w+)*)\s+(\S[^`"]*)/.exec(skel.slice(a, b));
    if (m) return m[1].split(',').map(name => ({ name: name.trim(), type: m[2].trim() }));
    const alone = /^\*?(?:\w+\.)?(\w+)$/.exec(skel.slice(a, b).trim());
    return alone ? [{ name: alone[1], type: skel.slice(a, b).trim() }] : [];
  });
}

function lastTopLine(skel, index) {
  let end = index;
  while (end > 0) {
    const start = skel.lastIndexOf('\n', end - 1) + 1;
    const line = skel.slice(start, end);
    if (line && !/^\s|^\)/.test(line)) return line.trim();
    if (/^\)/.test(line)) return '';
    end = start - 1;
  }
  return '';
}

/** The text of a string literal, of a concatenation, or of a constant; parts that cannot be read are left out. */
export function textOf(go, file, from, to, depth = 0) {
  const skel = getSkeleton(file);
  const parts = split(skel, from, to, '+');
  if (parts.length > 1) return parts.map(([a, b]) => textOf(go, file, a, b, depth + 1) ?? '').join('');
  const [a, b] = parts[0] || [from, to];
  const code = getCode(file).slice(a, b);
  const quoted = code.match(/^(?:"((?:[^"\\]|\\.)*)"|`([^`]*)`)$/);
  if (quoted) return quoted[1] ?? quoted[2];
  if (depth > 4) return null;
  const name = code.match(/^(?:(\w+)\.)?(\w+)$/);
  const cased = /^strings\.To(Upper|Lower)\s*\(/.exec(code);
  if (cased) { const inner = textOf(go, file, a + cased[0].length, b - 1, depth + 1); return inner && (cased[1] === 'Upper' ? inner.toUpperCase() : inner.toLowerCase()); }
  if (!name) return null;
  if (name[1] === 'http' && /^Method[A-Z][a-z]+$/.test(name[2])) return name[2].slice(6).toUpperCase();
  const dir = name[1] ? go.importsOf(file).get(name[1])?.dir : go.dirOf(file);
  const at = dir === null || dir === undefined ? null : go.variable(dir, name[2]);
  return at ? textOf(go, at.file, at.from, at.to, depth + 1) : null;
}

/**
 * a.b(x).c[i].(T) -> { base: 'a', segs: [{ kind: 'field', name } | { kind: 'call', args: [range], open } | { kind: 'index', at: range }
 *   | { kind: 'assert', at } | { kind: 'literal', open }], end }, or null for anything else.
 */
export const chainOf = keptFor(chainIn);
function chainIn(skel, from, to) {
  while (from < to && /[&*\s]/.test(skel[from])) from++;
  // (&Orders{}).Register(g)
  if (skel[from] === '(') {
    const close = closeAt(skel, from, to);
    const inner = chainOf(skel, from + 1, close);
    if (!inner || inner.end < trim(skel, from + 1, close)[1]) return null;
    const rest = close + 1 < to ? segmentsOf(skel, close + 1, to) : { segs: [], end: to };
    return rest && { base: inner.base, segs: [...inner.segs, ...rest.segs], end: rest.end };
  }
  const base = /^[A-Za-z_]\w*/.exec(skel.slice(from, from + 80));
  if (!base || base[0] === 'func') return null;
  const rest = segmentsOf(skel, from + base[0].length, to);
  return rest && { base: base[0], ...rest };
}

function segmentsOf(skel, from, to) {
  const segs = [];
  let i = from;
  while (i < to) {
    const gap = /^\s*/.exec(skel.slice(i, i + 200))[0].length;
    const ch = skel[i];
    if (ch === '(') {
      const close = closeAt(skel, i, to);
      segs.push({ kind: 'call', open: i, args: split(skel, i + 1, close, ',') });
      i = close + 1;
    } else if (ch === '[') {
      const close = closeAt(skel, i, to);
      segs.push({ kind: 'index', at: trim(skel, i + 1, close) });
      i = close + 1;
    } else if (ch === '{') {
      segs.push({ kind: 'literal', open: i });
      i = closeAt(skel, i, to) + 1;
    } else if (skel[i + gap] === '.' && i + gap < to) {
      i += gap + 1;
      i += /^\s*/.exec(skel.slice(i, i + 200))[0].length;
      if (skel[i] === '(') { const end = closeAt(skel, i, to); segs.push({ kind: 'assert', at: [i + 1, end] }); i = end + 1; continue; }
      const name = /^\w+/.exec(skel.slice(i, i + 80));
      if (!name) return null;
      segs.push({ kind: 'field', name: name[0] });
      i += name[0].length;
    } else if (skel.slice(i, i + 3) === '...') i += 3;
    else return i + gap >= to ? { segs, end: i } : null;
  }
  return { segs, end: i };
}
