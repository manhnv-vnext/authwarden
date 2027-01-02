import { getCode, getSkeleton, balancedRange } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';
import { splitArgs } from './jvmSource.js';

/**
 * Reads C# source for the ASP.NET Core engine: types with their attributes, bases, constructors and methods, and
 * the text of an expression. A partial class is one type.
 */

const memo = new WeakMap();
const TYPE = /(?:^|\s)(class|interface|struct|record(?:\s+(?:class|struct))?|enum)\s+([A-Za-z_]\w*)/;

/** Attributes at the start of a declaration: [{ name, at, args: [from, to] | null }], and where they end. */
function attributesAt(skel, from, to) {
  const out = [];
  let i = from;
  for (;;) {
    const skip = skel.slice(i, to).match(/^(?:\s+|#[^\n]*(?:\n|$))+/);
    if (skip) i += skip[0].length;
    if (skel[i] !== '[') return { attributes: out, end: i };
    const close = balancedRange(skel, i, skel.length)[1];
    for (const [a, b] of splitArgs(skel, i + 1, close)) {
      const m = skel.slice(a, b).match(/^(?:(\w+)\s*:\s*)?((?:\w+\.)*\w+)(?:\s*<[^()]*>)?\s*(\()?/);
      if (!m || (m[1] && !/^(?:method|type)$/.test(m[1]))) continue;
      const open = m[3] ? a + m[0].length - 1 : -1;
      out.push({ name: m[2].split('.').pop().replace(/Attribute$/, ''), at: a, args: open === -1 ? null : [open + 1, balancedRange(skel, open, skel.length)[1]] });
    }
    i = close + 1;
  }
}

/** The types of a file: [{ name, kind, file, at, open, close, attributes, bases, modifiers, generic, methods, constructors, properties }]. */
export function csTypesOf(file) {
  if (memo.has(file)) return memo.get(file);
  const skel = getSkeleton(file) || '';
  const out = [];
  const scan = (from, to, owner) => {
    let start = from;
    let round = 0;
    for (let i = from; i < to; i++) {
      const ch = skel[i];
      if (ch === '[' && !round && !skel.slice(start, i).trim().replace(/#[^\n]*/g, '').replace(/\[[^\]]*\]/g, '').trim()) { i = balancedRange(skel, i, skel.length)[1]; continue; }
      if (ch === '(') {
        const close = balancedRange(skel, i, skel.length)[1];
        if (owner) member(start, i, close, owner);
        else if (/\bdelegate\b/.test(skel.slice(start, i))) round = 0;
        i = close;
        continue;
      }
      if (ch === ';') { if (owner) property(start, i, owner); typeAt(start, i, -1, owner); start = i + 1; continue; }
      if (ch !== '{') { if (ch === '}') start = i + 1; continue; }
      const close = balancedRange(skel, i, skel.length)[1];
      const head = skel.slice(start, i);
      const type = typeAt(start, i, close, owner);
      if (type) scan(i + 1, close, type);
      else if (/\bnamespace\s+[\w.]+\s*$/.test(head)) { start = i + 1; continue; } else if (owner) property(start, close + 1, owner);
      i = close;
      // Property initialisers and expression bodies go on after the "}"
      start = i + 1;
    }
  };
  const typeAt = (from, to, close, owner) => {
    const { attributes, end } = attributesAt(skel, from, to);
    const head = skel.slice(end, to);
    const m = head.match(TYPE);
    if (!m || /[=]|\bnew\s*$|\bwhere\b/.test(head.slice(0, m.index)) || (close === -1 && !/^(?:record|class)/.test(m[1]))) return null;
    let rest = head.slice(m.index + m[0].length);
    const generic = rest.match(/^\s*<[^{]*?>(?=\s*[(:{]|\s*$|\s*where\b)/);
    if (generic) rest = rest.slice(generic[0].length);
    const base = rest.replace(/^\s*\((?:[^()]|\([^()]*\))*\)/, '').match(/^\s*:\s*([\s\S]*)$/);
    const list = base ? base[1].replace(/\bwhere\b[\s\S]*$/, '') : '';
    const type = {
      name: m[2], kind: m[1].split(/\s/)[0], file, at: end + m.index + (m[0].length - m[0].trimStart().length), start: from, open: close === -1 ? to : to, close: close === -1 ? to : close, attributes,
      modifiers: head.slice(0, m.index).trim(), generic: Boolean(generic), owner,
      bases: splitArgs(list, 0, list.length).map(([a, b]) => list.slice(a, b).match(/^(?:\w+(?:\.|::))*(\w+)\s*(?:<([\s\S]*)>)?/)).filter(Boolean).map(x => ({ name: x[1], generics: x[2] || '' })),
      methods: [], constructors: [], properties: []
    };
    out.push(type);
    return type;
  };
  const member = (from, open, close, owner) => {
    const { attributes, end } = attributesAt(skel, from, open);
    const head = skel.slice(end, open);
    if (/[={;]/.test(head.replace(/=>/, '=')) || TYPE.test(head)) return;
    const m = head.match(/([\w>\]?)]\s+|^\s*)([A-Za-z_]\w*)\s*(?:<[\w\s,]*>)?\s*$/);
    if (!m) return;
    const modifiers = (head.match(/^\s*((?:(?:public|private|protected|internal|static|virtual|override|abstract|sealed|async|new|extern|unsafe|partial|readonly)\s+)*)/) || ['', ''])[1];
    const isCtor = m[2] === owner.name;
    if (!isCtor && !head.slice(modifiers.length, m.index + m[1].length).trim()) return;
    const after = skel.slice(close + 1, close + 600).match(/^\s*(?::\s*(?:base|this)\s*\(|(?:where\s[^{;=]*)?(\{|=>|;))/);
    if (!after) return;
    const entry = { name: m[2], at: end + head.lastIndexOf(m[2]), start: from, attributes, modifiers, params: [open + 1, close], type: owner, body: null, base: null, returns: head.slice(modifiers.length, m.index + m[1].length).trim() };
    let p = close + 1 + after[0].length;
    if (!after[1]) {
      const o = p - 1;
      const c = balancedRange(skel, o, skel.length)[1];
      entry.base = { args: [o + 1, c], own: /:\s*this/.test(after[0]) };
      p = c + 1 + (skel.slice(c + 1, c + 200).match(/^\s*(\{|=>)/) || [''])[0].length;
    }
    if (skel[p - 1] === '{') entry.body = balancedRange(skel, p - 1, skel.length);
    else if (after[1] === '=>' || skel.slice(p - 2, p) === '=>') entry.body = [p, endOfExpression(skel, p)];
    (isCtor ? owner.constructors : owner.methods).push(entry);
  };
  const property = (from, to, owner) => {
    const { attributes, end } = attributesAt(skel, from, to);
    const m = skel.slice(end, to).match(/^((?:(?:public|private|protected|internal|static|virtual|override|abstract|sealed|new|const|readonly|required)\s+)*)[\w.]+(?:<[^=;{(]*>)?(?:\[\])?\??\s+([A-Za-z_]\w*)\s*(=>|=(?!=)|\{)/);
    if (!m || owner.properties.some(p => p.name === m[2])) return;
    let at = end + m[0].length;
    if (m[3] === '{') {
      const c = balancedRange(skel, at - 1, skel.length)[1];
      const init = skel.slice(c + 1, c + 60).match(/^\s*=\s*/) || null;
      const get = skel.slice(at, c).match(/\bget\s*=>\s*/);
      at = init ? c + 1 + init[0].length : get ? at + get.index + get[0].length : -1;
    }
    owner.properties.push({ name: m[2], attributes, modifiers: m[1], from: at === -1 ? -1 : skipSpaces(skel, at), to: at === -1 ? -1 : endOfExpression(skel, at) });
  };
  scan(0, skel.length, null);
  memo.set(file, out);
  return out;
}

const skipSpaces = (skel, at) => { let i = at; while (/\s/.test(skel[i] || '')) i++; return i; };
export function endOfExpression(skel, at) {
  let i = at;
  for (let depth = 0; i < skel.length; i++) {
    const ch = skel[i];
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) { if (!depth--) break; } else if (ch === ';' && !depth) break;
  }
  return i;
}

/** Finds types, constants and texts by name. */
export function csNames(files, moduleOf) {
  const byName = new Map();
  for (const f of files) for (const t of csTypesOf(f)) byName.set(t.name, [...(byName.get(t.name) || []), t]);

  /** The type a name stands for: in the file, its project, then the solution. */
  const typeNamed = (name, file) => {
    const all = byName.get(name) || [];
    if (all.length < 2) return all[0] || null;
    const spaces = [...(getSkeleton(file) || '').matchAll(/\b(?:using|namespace)\s+([\w.]+)\s*[;{\n]/g)].map(m => m[1]);
    const inModule = all.filter(t => moduleOf(relOf(t.file)) === moduleOf(relOf(file)));
    const spaceOf = (t) => (getSkeleton(t.file).match(/\bnamespace\s+([\w.]+)/) || ['', ''])[1];
    const near = (list) => list.find(t => spaces.includes(spaceOf(t))) || list.find(t => spaces.some(s => s.startsWith(`${spaceOf(t)}.`)));
    const chosen = all.find(t => t.file === file) || near(inModule) || near(all) || inModule[0] || all[0];
    // Two classes of one name and no word on which one is meant
    return near(all) || chosen.file === file || partsOf(chosen).length === all.length || inModule.length === 1 ? chosen : null;
  };
  /** The other parts of a partial class, itself included. */
  const partsOf = (type) => /\bpartial\b/.test(type.modifiers) ? (byName.get(type.name) || []).filter(t => /\bpartial\b/.test(t.modifiers) && moduleOf(relOf(t.file)) === moduleOf(relOf(type.file))) : [type];
  const lineage = (type, seen = new Set()) => {
    if (!type || seen.has(type) || seen.size > 20) return [];
    seen.add(type);
    const bases = partsOf(type).flatMap(p => p.bases).filter(b => b.name !== type.name).map(b => typeNamed(b.name, type.file)).filter(t => t && t.kind !== 'interface');
    return [type, ...bases.flatMap(t => lineage(t, seen))];
  };

  /** The text of "a" + B, $"{A}/x", nameof(X) or a constant; null when a part is unknown. env: names of a constructor. */
  let loose = false;
  /** The same, with a part that is unknown as {name}. */
  const looseText = (file, from, to, env = null) => {
    loose = true;
    try { return textOf(file, from, to, env); } finally { loose = false; }
  };
  const unknownPart = (text) => (loose ? `{${text.replace(/\(.*$/s, '').split('.').pop().replace(/\W/g, '') || 'value'}}` : null);
  const textOf = (file, from, to, env = null, depth = 0) => {
    if (depth > 6) return null;
    const skel = getSkeleton(file);
    const code = getCode(file);
    let out = '';
    let i = from;
    for (;;) {
      while (i < to && /[\s+]/.test(skel[i])) i++;
      if (i >= to) return out;
      const str = code.slice(i, to).match(/^([$@]*)("{3,}|")/);
      if (str) {
        const open = i + str[0].length;
        let end = open;
        if (str[2].length > 2) end = code.indexOf(str[2], open);
        else for (let holes = 0; end < to; end++) {
          if (str[1].includes('$') && code[end] === '{') { if (code[end + 1] === '{') end++; else holes++; } else if (holes && code[end] === '}') holes--;
          else if (!holes && code[end] === '\\' && !str[1].includes('@')) end++;
          else if (!holes && code[end] === '"') break;
        }
        if (end < 0 || end >= to) return null;
        let text = code.slice(open, end);
        if (str[1].includes('$')) {
          let known = true;
          text = text.replace(/\{\{|\}\}|\{([^{}]+)\}/g, (all, hole) => {
            if (!hole) return all[0];
            const value = nameText(hole.trim().replace(/:[^:.()]*$/, ''), file, i, env, depth) ?? unknownPart(hole.trim());
            if (value === null) known = false;
            return value ?? '';
          });
          if (!known) return null;
        }
        out += text;
        i = end + str[2].length;
        continue;
      }
      const id = skel.slice(i, to).match(/^(?:nameof\s*\(\s*[\w.]+\s*\)|[A-Za-z_][\w.]*)/);
      const num = !id && skel.slice(i, to).match(/^\d+/);
      if (num) { out += num[0]; i += num[0].length; continue; }
      if (!id || /[([]/.test(skel[i + id[0].length] || '')) return loose && depth === 0 ? out + unknownPart(id?.[0] || 'value') : null;
      const value = nameText(id[0], file, i, env, depth) ?? (depth === 0 ? unknownPart(id[0]) : null);
      if (value === null) return null;
      out += value;
      i += id[0].length;
    }
  };
  /** string x = …: name -> positions of the values, once per file. */
  const localsMemo = new Map();
  const localsOf = (file) => {
    if (!localsMemo.has(file)) {
      const map = new Map();
      for (const m of getSkeleton(file).matchAll(/\b(?:string|String|var)\s+(\w+)\s*=(?!=)\s*/g)) map.set(m[1], [...(map.get(m[1]) || []), m.index + m[0].length]);
      localsMemo.set(file, map);
    }
    return localsMemo.get(file);
  };
  const nameText = (name, file, at, env, depth) => {
    const of = name.match(/^nameof\s*\(\s*([\w.]+)\s*\)$/);
    if (of) return of[1].split('.').pop();
    if (env?.has(name)) return env.get(name);
    if (!/^[\w.]+$/.test(name)) return null;
    const parts = name.split('.');
    const last = parts.pop();
    if (parts.length) {
      const owner = typeNamed(parts[parts.length - 1], file);
      const p = owner && partsOf(owner).flatMap(t => lineage(t)).flatMap(t => t.properties.map(x => ({ x, t }))).find(({ x }) => x.name === last);
      return p && p.x.from !== -1 ? textOf(p.t.file, p.x.from, p.x.to, null, depth + 1) : null;
    }
    // A local, a member of the class around, or one of `using static`
    const skel = getSkeleton(file);
    const local = (localsOf(file).get(last) || []).filter(x => x < at).pop();
    if (local) { const from = local; return textOf(file, from, endOfExpression(skel, from), null, depth + 1); }
    const around = csTypesOf(file).filter(t => t.start <= at && at <= t.close).sort((a, b) => b.start - a.start);
    for (const t of around) for (const x of partsOf(t).flatMap(p => lineage(p))) {
      const p = x.properties.find(y => y.name === last);
      if (p && p.from !== -1) return textOf(x.file, p.from, p.to, null, depth + 1);
    }
    return null;
  };
  /** The texts of new[] { "a", "b" }, ["a", "b"] or a single text; null for a part that is unknown. */
  const textsOf = (file, from, to) => {
    const skel = getSkeleton(file);
    const list = skel.slice(from, to).match(/^(?:new\s*(?:string\s*)?\[\s*\]\s*\{|new\s+List\s*<\s*string\s*>\s*(?:\(\s*\)\s*)?\{|\[)/);
    if (!list) return [textOf(file, from, to)];
    const open = from + list[0].length - 1;
    return splitArgs(skel, open + 1, balancedRange(skel, open, skel.length)[1]).map(([a, b]) => textOf(file, a, b));
  };
  /** { positional: [[from, to]], named: Map } of an argument list: name: value and Name = value. */
  const argsOf = (file, args) => {
    const out = { positional: [], named: new Map() };
    if (!args) return out;
    const skel = getSkeleton(file);
    for (const [a, b] of splitArgs(skel, ...args)) {
      const m = skel.slice(a, b).match(/^(\w+)\s*(?::(?!:)|=(?![=>]))\s*/);
      if (m) out.named.set(m[1].toLowerCase(), [a + m[0].length, b]);
      else out.positional.push([a, b]);
    }
    return out;
  };
  return { byName, typeNamed, partsOf, lineage, textOf, looseText, textsOf, argsOf };
}
