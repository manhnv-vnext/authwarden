import { balancedRange, getCode, getSkeleton } from '../../utils/fileContext.js';
import { pyFunctionBody } from '../authContext.js';
import { splitRanges, stringLiteral } from '../djangoScanner.js';
import { resolvePyModule } from '../fastapiDependencies.js';
import { escapeRe, relOf } from './jsSource.js';

/**
 * Reads Python source for the framework engines: calls with their arguments, and what a name stands for,
 * also when it is declared in another module of the project. Offsets are into the skeleton / code views.
 */

const trimmed = (skel, from, to) => {
  while (from < to && /\s/.test(skel[from])) from++;
  while (to > from && /\s/.test(skel[to - 1])) to--;
  return [from, to];
};

/** Arguments of a call whose "(" (or a list whose "[") is at `open`: [{ name | null, from, to }]. */
export function pyArgs(skel, open) {
  const [, close] = balancedRange(skel, open, skel.length);
  return splitRanges(skel, open + 1, close).map(([a, b]) => {
    const [from, to] = trimmed(skel, a, b);
    const named = skel.slice(from, to).match(/^(\w+)\s*=(?!=)\s*/);
    return named ? { name: named[1], from: from + named[0].length, to } : { name: null, from, to };
  }).filter(x => x.to > x.from);
}

export const pyText = (file, arg) => arg ? stringLiteral(getCode(file).slice(arg.from, arg.to)) : null;

const declared = new WeakMap();
/** What a module declares at its top level: Map(name -> { def } | { cls } | { at, from }), the first of each kind */
function declaredIn(file) {
  if (declared.has(file)) return declared.get(file);
  const out = new Map();
  for (const m of (getSkeleton(file) || '').matchAll(/^(?:(?:async[ \t]+)?(def|class)[ \t]+(\w+)|(\w+)[ \t]*(?::[^=\n]+)?=(?!=)[ \t]*)/gm)) {
    const name = m[2] || m[3];
    if (!out.has(name)) out.set(name, {});
    const own = out.get(name);
    if (m[1] === 'def') own.def ??= m.index + m[0].lastIndexOf('def', m[0].length - name.length - 1);
    else if (m[1]) own.cls ??= m.index;
    else if (own.at === undefined) { own.at = m.index; own.from = m.index + m[0].length; }
  }
  declared.set(file, out);
  return out;
}

/** Looks names up across the Python files of a project. */
export function pyNames(files) {
  const byRel = new Map(files.map(f => [relOf(f), f]));
  const rels = [...byRel.keys()];
  const memo = new Map();

  const importsOf = (file) => {
    if (memo.has(file)) return memo.get(file);
    const out = new Map(); // local name -> { module: file | null, spec, name: exported name | null for the module itself }
    const rel = relOf(file);
    const skel = getSkeleton(file) || '';
    const find = (dotted) => byRel.get(resolvePyModule(rels, dotted, rel)) || null;
    for (const m of skel.matchAll(/^[ \t]*from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(\([^)]*\)|[^\n;]+)/gm)) {
      for (const part of m[2].replace(/[()\\]/g, ' ').split(',')) {
        const [name, alias] = part.trim().split(/\s+as\s+/);
        if (!/^\w+$/.test(name || '')) continue;
        // from api.routes import mirrors: a module, or a name in api/routes/__init__.py
        const module = find(m[1]);
        const dotted = m[1].endsWith('.') ? m[1] + name : `${m[1]}.${name}`;
        const own = module && declaredIn(module).has(name);
        const sub = own ? null : find(dotted);
        out.set(alias || name, sub && sub !== module ? { module: sub, spec: dotted, name: null } : { module, spec: m[1], name });
      }
    }
    for (const m of skel.matchAll(/^[ \t]*import[ \t]+([\w.]+)(?:[ \t]+as[ \t]+(\w+))?[ \t]*$/gm)) out.set(m[2] || m[1], { module: find(m[1]), spec: m[1], name: null });
    memo.set(file, out);
    return out;
  };

  /**
   * What a dotted name stands for: { file, kind: 'def' | 'class' | 'value', name, at, from, to }, with the offset of
   * the declaration and the range of the value; { spec, name } for something from outside the project; or null.
   */
  const lookup = (file, dotted, depth = 0) => {
    if (!file || depth > 6 || !/^\w+(?:\.\w+)*$/.test(dotted)) return null;
    const skel = getSkeleton(file) || '';
    const parts = dotted.split('.');
    const [name] = parts;
    if (parts.length === 1) {
      const own = declaredIn(file).get(name);
      if (own?.def !== undefined) return { file, kind: 'def', name, at: own.def };
      if (own?.cls !== undefined) return { file, kind: 'class', name, at: own.cls };
      if (own) return { file, kind: 'value', name, at: own.at, from: own.from, to: valueEnd(skel, own.from) };
    }
    const imported = importsOf(file);
    for (let n = parts.length; n > 0; n--) {
      const hit = imported.get(parts.slice(0, n).join('.'));
      if (!hit) continue;
      const rest = [...(hit.name ? [hit.name] : []), ...parts.slice(n)];
      if (!hit.module) return { spec: hit.spec, name: rest[rest.length - 1] || hit.spec };
      return rest.length ? lookup(hit.module, rest.join('.'), depth + 1) : null;
    }
    return null;
  };

  const moduleAt = (dotted, from) => byRel.get(resolvePyModule(rels, dotted, relOf(from))) || null;

  return { lookup, importsOf, moduleAt };
}

/** End of an expression that starts at `from`: the end of its line, brackets skipped. */
export function valueEnd(skel, from) {
  let i = from;
  while (i < skel.length && skel[i] !== '\n') i = '([{'.includes(skel[i]) ? balancedRange(skel, i, skel.length)[1] + 1 : i + 1;
  return trimmed(skel, from, i)[1];
}

/** Classes a class is made from, as written. */
export function basesOf(skel, at) {
  const m = skel.slice(at, at + 400).match(/^class[ \t]+\w+[ \t]*\(/);
  return m ? pyArgs(skel, at + m[0].length - 1).filter(a => !a.name).map(a => skel.slice(a.from, a.to).replace(/\[[\s\S]*$/, '')) : [];
}

/** Body of the def at `at` in both views: { skel, code }. */
export function pyBody(file, at) {
  const skel = pyFunctionBody(getSkeleton(file), at);
  const start = getSkeleton(file).indexOf(skel, at);
  return { skel, code: getCode(file).slice(start, start + skel.length), start };
}

/** The methods of the class at `at`: Map(name -> offset of its def). */
export function methodsOf(skel, at) {
  const out = new Map();
  const end = /\n(?=[^\s)\]}])/g;
  end.lastIndex = at + 1;
  const stop = (end.exec(skel) || { index: skel.length }).index;
  for (const m of skel.slice(at, stop).matchAll(/^([ \t]+)(?:async[ \t]+)?def[ \t]+(\w+)/gm)) if (!out.has(m[2])) out.set(m[2], at + m.index + m[0].lastIndexOf('def'));
  return out;
}
