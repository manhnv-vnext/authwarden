import { getCode, getSkeleton, balancedRange, readText } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';
import { parseYaml } from '../../utils/miniYaml.js';

/**
 * Reads Java and Kotlin source for the Spring engine: types with their annotations, methods and supertypes,
 * the texts of annotation arguments, and application.properties / application.yml.
 */

export const isKotlin = (file) => file.ext === '.kt';
const MODIFIER = /^(?:public|protected|private|internal|abstract|final|static|sealed|non-sealed|open|data|inner|override|suspend|inline|operator|tailrec|external|default|synchronized|strictfp|native|companion|value|annotation|fun|expect|actual)$/;

/** Ranges between the commas of [from, to), brackets and generics respected. */
export function splitArgs(skel, from, to) {
  const out = [];
  let depth = 0;
  let start = from;
  const push = (end) => { let a = start; let b = end; while (a < b && /\s/.test(skel[a])) a++; while (b > a && /\s/.test(skel[b - 1])) b--; if (a < b) out.push([a, b]); };
  for (let i = from; i < to; i++) {
    const ch = skel[i];
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) depth--;
    else if (ch === ',' && depth === 0) { push(i); start = i + 1; }
  }
  push(to);
  return out;
}

/** The annotations and modifiers in front of `at`: { start, annotations: [{ name, at, args: [from, to] | null }] }. */
function headBefore(skel, at) {
  const annotations = [];
  let i = at;
  for (;;) {
    let j = i;
    while (j > 0 && /\s/.test(skel[j - 1])) j--;
    let args = null;
    let end = j;
    if (skel[j - 1] === ')') {
      let depth = 0;
      let k = j - 1;
      for (; k >= 0; k--) { if (skel[k] === ')') depth++; else if (skel[k] === '(' && --depth === 0) break; }
      if (k < 0) break;
      args = [k + 1, j - 1];
      end = k;
      while (end > 0 && /\s/.test(skel[end - 1])) end--;
    }
    const word = skel.slice(Math.max(0, end - 200), end).match(/(@?)(?:(?:file|field|get|set|param|property)\s*:\s*)?([A-Za-z_][\w.-]*)$/);
    if (!word) break;
    const start = end - word[0].length;
    if (word[1]) annotations.unshift({ name: word[2].split('.').pop(), at: start, args });
    else if (args || !MODIFIER.test(word[2])) break;
    i = start;
  }
  return { start: i, annotations };
}

const memo = new WeakMap();

/** The types a file declares: [{ name, kind, file, at, open, close, annotations, supers: [{ name, generics }], methods }]. */
export function typesOf(file) {
  if (memo.has(file)) return memo.get(file);
  const skel = getSkeleton(file) || '';
  const kotlin = isKotlin(file);
  const out = [];
  for (const m of skel.matchAll(/(?<![\w$.:])(@interface|annotation\s+class|enum\s+class|enum|class|interface|object|record)\s+([A-Z]\w*)/g)) {
    if (/\bcompanion\s+$/.test(skel.slice(Math.max(0, m.index - 12), m.index))) continue;
    const nameEnd = m.index + m[0].length;
    // The header runs to the "{"; a Kotlin type may have no body at all
    let i = nameEnd;
    let round = 0;
    let open = -1;
    for (; i < skel.length; i++) {
      const ch = skel[i];
      if (ch === '(') round++;
      else if (ch === ')') round--;
      else if (round) continue;
      else if (ch === '{') { open = i; break; } else if (ch === ';' || ch === '}') break;
      else if (kotlin && ch === '\n' && !/[,:(<]\s*$/.test(skel.slice(nameEnd, i)) && !/^\s*(?:[:{,(]|where\b)/.test(skel.slice(i, i + 200))) break;
    }
    const type = { name: m[2], kind: /interface$/.test(m[1]) && m[1][0] === '@' ? 'annotation' : /^annotation/.test(m[1]) ? 'annotation' : m[1], file, at: m.index, open, close: open === -1 ? i : balancedRange(skel, open, skel.length)[1], header: [nameEnd, i] };
    const head = headBefore(skel, m.index);
    Object.assign(type, { start: head.start, annotations: head.annotations, supers: supersOf(skel.slice(nameEnd, i), kotlin) });
    out.push(type);
  }
  for (const type of out) type.methods = type.open === -1 ? [] : methodsOf(file, type);
  memo.set(file, out);
  return out;
}

function supersOf(header, kotlin) {
  let text = header;
  // Constructor parameters and generics of the type itself are no supertypes
  const drop = (s) => { let depth = 0; let r = ''; for (const ch of s) { if (ch === '(') depth++; else if (ch === ')') depth--; else if (!depth) r += ch; } return r; };
  text = drop(text).replace(/^\s*<(?:[^<>]|<[^<>]*>)*>/, '');
  text = kotlin ? (text.match(/:([\s\S]*)$/) || ['', ''])[1] : text.replace(/\bpermits\b[\s\S]*$/, '').replace(/\b(?:extends|implements)\b/g, ',');
  const out = [];
  let depth = 0;
  let part = '';
  for (const ch of text + ',') {
    if (ch === '<') depth++;
    if (ch === '>') depth--;
    if (ch === ',' && !depth) {
      const m = part.trim().replace(/^@\w+\s*/, '').match(/^([\w.]+)\s*(?:<([\s\S]*)>)?/);
      if (m) out.push({ name: m[1].split('.').pop(), generics: m[2] ? m[2].split(',').map(x => x.trim()) : [] });
      part = '';
    } else part += ch;
  }
  return out;
}

function methodsOf(file, type) {
  const skel = getSkeleton(file);
  const out = [];
  let brace = 0;
  let round = 0;
  for (let i = type.open + 1; i < type.close; i++) {
    const ch = skel[i];
    if (ch === '{') brace++;
    else if (ch === '}') brace--;
    else if (ch === ')') round--;
    else if (ch === '(') {
      const before = brace || round ? null : skel.slice(Math.max(type.open + 1, i - 200), i);
      const named = before && (isKotlin(file) ? before.match(/\bfun\s+(?:<[^()]*>\s*)?(?:[\w.<>?]+\.)?(\w+|`\s*`)\s*$/) : before.match(/(?:[\w>\]?]\s+|[>\]]\s*)([A-Za-z_]\w*)\s*$/));
      if (named && !/\b(?:new|return|throw|else)\s+\w+\s*$/.test(before) && !/@[\w.]*\s*$/.test(before.slice(0, named.index + named[0].length - named[1].length))) {
        const close = balancedRange(skel, i, skel.length)[1];
        const after = skel.slice(close + 1, close + 400);
        const isMethod = isKotlin(file) || /^\s*(?:\[\s*\]\s*)*(?:throws\s+[\w.,\s@]+)?(?:default\b[^;]*)?[{;]/.test(after);
        if (isMethod) {
          const nameAt = i - (before.length - before.lastIndexOf(named[1]));
          // Annotations stand in front of the return type: go back to the end of the member before
          const from = isKotlin(file) ? i - before.length + before.lastIndexOf('fun') : typeStart(skel, nameAt, type.open);
          const head = headBefore(skel, from);
          const bodyAt = close + 1 + (after.match(/^[^;{=]*(?=\{)/) || [''])[0].length;
          out.push({ name: named[1], at: nameAt, start: head.start, annotations: head.annotations, params: [i + 1, close], types: splitArgs(skel, i + 1, close).map(r => paramType(skel.slice(...r), isKotlin(file))), body: skel[bodyAt] === '{' ? [bodyAt, balancedRange(skel, bodyAt, skel.length)[1]] : null, isPrivate: /\bprivate\b/.test(skel.slice(head.start, nameAt)), type });
        }
        i = close;
        continue;
      }
      round++;
    }
  }
  return out;
}

/** The type of a parameter without its generics: @RequestBody List<T> values -> List */
function paramType(text, kotlin) {
  let t = text;
  for (let m; (m = t.match(/^\s*@[\w.:]+\s*/));) { t = t.slice(m[0].length); if (t[0] === '(') t = t.slice(balancedRange(t, 0, t.length)[1] + 1); }
  t = kotlin ? (t.match(/:\s*([\s\S]*)$/) || ['', t])[1] : t.replace(/^\s*final\s+/, '').trim().replace(/\s+\w+(?:\s*\[\s*\])?$/, '');
  return (t.trim().match(/^[\w.]+/) || [''])[0].split('.').pop();
}
/** Whether two methods are the same one, seen from a class and from what it inherits: save(T) and save(Book). */
export const sameMethod = (a, b) => a.name === b.name && a.types.length === b.types.length &&
  a.types.every((t, i) => t.toLowerCase() === b.types[i].toLowerCase() || /^[A-Z][A-Z0-9]?$/.test(t) || /^[A-Z][A-Z0-9]?$/.test(b.types[i]) || (/^(?:int|Integer|Int)$/.test(t) && /^(?:int|Integer|Int)$/.test(b.types[i])));

/** Where the return type in front of a Java method name begins. */
function typeStart(skel, nameAt, floor) {
  let i = nameAt;
  let depth = 0;
  for (; i > floor; i--) {
    const ch = skel[i - 1];
    if (ch === '>') depth++;
    else if (ch === '<') depth--;
    else if (!depth && /[;{})]/.test(ch)) break;
    else if (!depth && ch === '\n' && /\S/.test(skel.slice(i, nameAt))) break;
    else if (!depth && /\s/.test(ch) && MODIFIER.test((skel.slice(Math.max(0, i - 20), i - 1).match(/[\w-]+$/) || [''])[0]) && /\S/.test(skel.slice(i, nameAt))) break;
  }
  // An annotation on the same line: @GetMapping("/x") String list()
  const line = skel.slice(i, nameAt).match(/^\s*(?:@[\w.]+\s+)+/);
  return line ? i + line[0].length : i;
}

/** Finds types and texts by name. */
export function jvmNames(files, moduleOf) {
  const own = files.filter(f => f.ext === '.java' || f.ext === '.kt');
  const byName = new Map();
  for (const f of own) for (const t of typesOf(f)) byName.set(t.name, [...(byName.get(t.name) || []), t]);
  const constants = new Map(); // name -> [{ type, file, from, to }]
  for (const f of own) {
    const skel = getSkeleton(f) || '';
    if (!/\bfinal\b|\bval\b|\binterface\b/.test(skel)) continue;
    for (const m of skel.matchAll(/(?:\b(?:const\s+)?val\s+|(?<![\w.])String\s+)([A-Za-z_]\w*)\s*(?::\s*String\s*)?=\s*/g)) {
      const from = m.index + m[0].length;
      let to = from;
      for (let depth = 0; to < skel.length; to++) {
        const ch = skel[to];
        if ('([{'.includes(ch)) depth++;
        else if (')]}'.includes(ch)) { if (!depth--) break; } else if (!depth && (ch === ';' || (isKotlin(f) && ch === '\n' && !/\+\s*$/.test(skel.slice(from, to))))) break;
      }
      const type = typesOf(f).filter(t => t.open !== -1 && t.open < m.index && m.index < t.close).sort((a, b) => b.open - a.open)[0] || null;
      constants.set(m[1], [...(constants.get(m[1]) || []), { type, file: f, from, to }]);
    }
  }

  const nearest = (all, file, where) => {
    const inFile = all.filter(x => where(x) === file);
    if (inFile.length) return inFile;
    const module = moduleOf(relOf(file));
    const inModule = all.filter(x => moduleOf(relOf(where(x))) === module);
    return inModule.length ? inModule : all;
  };
  /** The type a simple name stands for in a file: the file, its imports, its package, then the project. */
  const typeNamed = (name, file) => {
    const all = nearest(byName.get(name) || [], file, t => t.file);
    if (all.length < 2) return all[0] || null;
    const imported = (getCode(file).match(new RegExp(`\\bimport\\s+(?:static\\s+)?([\\w.]+)\\.${name}\\b`)) || [])[1];
    const at = imported && all.find(t => relOf(t.file).replace(/\/[^/]*$/, '').endsWith(imported.replace(/\./g, '/')));
    const dir = relOf(file).replace(/[^/]*$/, '');
    return at || all.find(t => relOf(t.file).replace(/[^/]*$/, '') === dir) || all[0];
  };

  const constant = (name, file, depth) => {
    const parts = name.split('.');
    const last = parts.pop();
    let all = constants.get(last) || [];
    const owner = parts.filter(p => p !== 'Companion').pop();
    if (owner) {
      const t = typeNamed(owner, file);
      all = all.filter(c => c.type && (t ? c.type === t : c.type.name === owner));
    } else {
      const imported = (getCode(file).match(new RegExp(`\\bimport\\s+(?:static\\s+)?([\\w.]+)\\.${last}\\b`)) || [])[1];
      const named = imported ? all.filter(c => imported === packageOf(c.file) || imported === `${packageOf(c.file)}.${c.type?.name}`) : [];
      const visible = all.filter(c => c.file === file || !c.type || !isKotlin(c.file));
      const near = named.length ? named : nearest(visible.length ? visible : all, file, c => c.file);
      const beside = near.filter(c => packageOf(c.file) === packageOf(file));
      all = beside.length ? beside : near;
    }
    const texts = new Set(all.map(c => textOf(c.file, c.from, c.to, depth + 1)));
    return texts.size === 1 ? [...texts][0] : null;
  };

  /** The text of "a" + B + "c", "$A/x" or a constant; null when a part of it is unknown. */
  const textOf = (file, from, to, depth = 0) => {
    if (depth > 5) return null;
    const skel = getSkeleton(file);
    const code = getCode(file);
    let out = '';
    let i = from;
    for (;;) {
      while (i < to && /[\s+]/.test(skel[i])) i++;
      if (i >= to) return out;
      if (skel[i] === '"') {
        const quote = skel.startsWith('"""', i) ? '"""' : '"';
        const end = skel.indexOf(quote, i + quote.length);
        if (end === -1 || end >= to) return null;
        let text = code.slice(i + quote.length, end);
        if (isKotlin(file)) {
          let known = true;
          text = text.replace(/\\\$/g, '\u0000').replace(/\$\{\s*([\w.]+)\s*\}|\$([A-Za-z_]\w*)/g, (all, a, b) => { const v = constant(a || b, file, depth); if (v === null) known = false; return v ?? ''; }).replace(/\u0000/g, '$');
          if (!known) return null;
        }
        out += text.replace(/\\(["\\])/g, '$1');
        i = end + quote.length;
        continue;
      }
      const id = skel.slice(i, to).match(/^[A-Za-z_][\w.]*/);
      if (!id || skel[i + id[0].length] === '(') return null;
      const value = constant(id[0], file, depth);
      if (value === null) return null;
      out += value;
      i += id[0].length;
    }
  };

  /** The texts of an argument: one, {"a", "b"}, ["a", "b"] or arrayOf("a", "b"). A part that is unknown is null. */
  const textsOf = (file, from, to) => {
    const skel = getSkeleton(file);
    const list = skel.slice(from, to).match(/^(?:[{[]|(?:arrayOf|listOf|List\s*\.\s*of|Arrays\s*\.\s*asList)\s*\(|\*\s*arrayOf\s*\()/);
    if (!list) return [textOf(file, from, to)];
    const open = from + list[0].length - 1;
    return splitArgs(skel, open + 1, balancedRange(skel, open, skel.length)[1]).map(([a, b]) => textOf(file, a, b));
  };

  /** Arguments of an annotation by name; a positional one is called `value`. */
  const argsOf = (file, args) => {
    const out = new Map();
    if (!args) return out;
    const skel = getSkeleton(file);
    for (const [a, b] of splitArgs(skel, ...args)) {
      const m = skel.slice(a, b).match(/^(\w+)\s*=(?!=)\s*/);
      const key = m ? m[1] : 'value';
      out.set(key, [...(out.get(key) || []), [m ? a + m[0].length : a, b]]);
    }
    return out;
  };

  return { files: own, byName, typeNamed, textOf, textsOf, argsOf };
}

export const packageOf = (file) => (getSkeleton(file) || '').match(/^\s*package\s+([\w.]+)/m)?.[1] || '';

/** Settings of application.properties and application.yml, without those of a profile: Map(key -> text). */
export function springSettings(files) {
  const out = new Map();
  for (const f of files) {
    const name = relOf(f).split('/').pop();
    if (/^(?:application|bootstrap)\.properties$/.test(name)) {
      for (const line of String(readText(f) ?? '').split(/\r?\n/)) {
        const m = line.match(/^\s*([\w.[\]-]+)\s*[=:]\s*(.*?)\s*$/);
        if (m) out.set(relaxed(m[1]), m[2]);
      }
    } else if (/^(?:application|bootstrap)\.ya?ml$/.test(name)) {
      const text = String(readText(f) ?? '').split(/^---\s*$/m).filter(d => !/\bon-profile\b|^[ \t]*profiles:[ \t]*\S/m.test(d))[0] || '';
      const walk = (value, key) => {
        if (Array.isArray(value)) { if (value.every(v => typeof v !== 'object')) out.set(relaxed(key), value.map(String)); else value.forEach((v, i) => walk(v, `${key}[${i}]`)); }
        else if (value && typeof value === 'object' && !Array.isArray(value)) for (const [k, v] of Object.entries(value)) walk(v, key ? `${key}.${k}` : k);
        else if (value !== null && value !== undefined && typeof value !== 'object') out.set(relaxed(key), String(value));
      };
      try { walk(parseYaml(text), ''); } catch { /* not a file this can read */ }
    }
  }
  return out;
}
/** contextPath, context-path and context_path are the same key. */
export const relaxed = (key) => key.replace(/[-_]/g, '').toLowerCase();
