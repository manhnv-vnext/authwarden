import { balancedRange, getCode, getSkeleton } from '../../utils/fileContext.js';
import { chainOf } from './jvmGuards.js';
import { isKotlin, splitArgs, typesOf } from './jvmSource.js';

/**
 * What an expression that is handed to a router stands for: a lambda, a method reference, a field that holds one,
 * a method that returns one, or an object with a method of its own.
 */
export function createJvmHandlers(jvm, guards, entry = /^(?:handle|invoke|accept|apply)$/) {
  const { names } = jvm;
  const { typeNamed } = names;
  const typeAt = (file, at) => typesOf(file).filter(t => t.open !== -1 && t.open < at && at < t.close).sort((a, b) => b.open - a.open)[0] || null;

  /** { file, range, params, type } of a lambda at the start of a range; null for anything else. */
  const lambda = (file, [from, to]) => {
    const skel = getSkeleton(file);
    while (from < to && /\s/.test(skel[from])) from++;
    const type = typeAt(file, from);
    if (isKotlin(file) && skel[from] === '{') {
      const close = Math.min(balancedRange(skel, from, skel.length)[1], skel.length);
      const head = /^\{\s*(?:\(?\s*([\w\s:.,<>?]+?)\s*\)?\s*->)?/.exec(skel.slice(from, close));
      return { file, range: [from + head[0].length, close], params: (head[1] || 'it').split(',').map(p => p.split(':')[0].trim()), type };
    }
    const head = /^(?:\(([^()]*)\)|(\w+))\s*->\s*/.exec(skel.slice(from, to));
    if (!head) return null;
    const params = (head[2] || head[1]).split(',').map(p => p.trim().split(/\s+/).pop()).filter(Boolean);
    const start = from + head[0].length;
    if (skel[start] === '{') return { file, range: [start + 1, balancedRange(skel, start, skel.length)[1]], params, type };
    return { file, range: [start, to], params, type };
  };
  const paramsOf = (m) => splitArgs(getSkeleton(m.type.file), ...m.params).map(r => { const t = getSkeleton(m.type.file).slice(...r); return isKotlin(m.type.file) ? /^(?:@\w+\s+)*(\w+)\s*:/.exec(t)?.[1] : /(\w+)\s*$/.exec(t)?.[1]; }).filter(Boolean);
  const ofMethod = (x) => ({ file: x.file, range: guards.bodyRange(x), params: paramsOf(x.m), type: x.t, name: `${x.t.name}.${x.m.name}` });
  const ofType = (t) => {
    const x = guards.above(t).flatMap(y => y.methods.filter(m => entry.test(m.name) && m.body).map(m => ({ m, t: y, file: y.file })))[0];
    return x ? { ...ofMethod(x), name: t.name, type: t } : null;
  };
  /** The initializer of a field or a variable by its name, near an offset or in a type. */
  const valueOf = (name, file, type, at = Infinity) => {
    const skel = getSkeleton(file);
    const all = [...skel.matchAll(new RegExp(`(?<![\\w.])(?:this\\s*\\.\\s*)?${name}\\s*(?::\\s*[\\w<>.?, ()->]+?)?\\s*=(?!=)\\s*`, 'g'))].filter(m => !type || (type.open < m.index && m.index < type.close));
    const m = all.filter(x => x.index < at).pop() || all[0];
    if (!m) return null;
    const from = m.index + m[0].length;
    let to = from;
    for (; to < skel.length; to++) {
      if ('([{'.includes(skel[to])) { to = balancedRange(skel, to, skel.length)[1]; continue; }
      if (skel[to] === ';' || skel[to] === '}' || (isKotlin(file) && skel[to] === '\n' && !/^\s*[.?]/.test(skel.slice(to, to + 80)))) break;
    }
    return [from, to];
  };
  /** Kotlin functions outside of a class. */
  const topLevel = (name, file) => {
    for (const f of [file, ...names.files]) {
      if (!isKotlin(f)) continue;
      const skel = getSkeleton(f);
      const m = new RegExp(`(?<![\\w])fun\\s+(?:<[^>]*>\\s*)?(?:[\\w.<>?]+\\.)?${name}\\s*\\(`).exec(skel);
      if (!m || typeAt(f, m.index)) continue;
      const close = balancedRange(skel, m.index + m[0].length - 1, skel.length)[1];
      const rest = /^\s*(?::\s*[\w<>.?, ()->]+?)?\s*([={])\s*/.exec(skel.slice(close + 1));
      if (!rest) continue;
      const start = close + 1 + rest[0].length;
      const params = splitArgs(skel, m.index + m[0].length, close).map(r => skel.slice(...r).split(':')[0].trim());
      const range = rest[1] === '{' ? [start, balancedRange(skel, close + 1 + rest[0].lastIndexOf('{'), skel.length)[1]] : [start, valueEnd(skel, start)];
      return { file: f, range, params, type: null, name, expression: rest[1] === '=', head: [m.index, close], paramRange: [m.index + m[0].length, close] };
    }
    return null;
  };
  const valueEnd = (skel, from) => { let to = from; for (; to < skel.length; to++) { if ('([{'.includes(skel[to])) { to = balancedRange(skel, to, skel.length)[1]; continue; } if (skel[to] === '\n' && !/^\s*[.?]/.test(skel.slice(to, to + 80))) break; } return to; };

  /** What an expression stands for: a piece of code as above, or { made: 'Cls', text } for something of a library. */
  const resolve = (file, range, at = range[0], depth = 0) => {
    const skel = getSkeleton(file);
    let [from, to] = range;
    while (from < to && /\s/.test(skel[from])) from++;
    while (to > from && /\s/.test(skel[to - 1])) to--;
    const text = skel.slice(from, to);
    if (!text || depth > 5) return null;
    const own = lambda(file, [from, to]);
    if (own) return own;
    // enabled ? JWTAuthHandler.create(jwt) : ctx -> ctx.next()
    if (oneOfTwo(skel, from, to, isKotlin(file))) return { made: 'one of two handlers', either: text, text, file, range: [from, to] };
    const type = typeAt(file, from);
    // Handler { ctx -> ... }
    const wrapped = isKotlin(file) && /^[A-Z]\w*\s*(?=\{)/.exec(text);
    if (wrapped) return lambda(file, [from + wrapped[0].length, to]);
    const reference = /^(?:(this|[\w.]+?)(?:\s*\(\s*\))?)?\s*::\s*(\w+)$/.exec(text);
    if (reference) {
      const on = !reference[1] || reference[1] === 'this' ? '' : `${reference[1].split('.').pop()}.`;
      const x = guards.callees(`${on}${reference[2]}`, type, file)[0];
      if (x) return ofMethod(x);
      return isKotlin(file) ? topLevel(reference[2], file) : null;
    }
    const made = /^(?:new\s+)?([A-Z]\w*)\s*(?:<[^>]*>)?\s*\(/.exec(text);
    if (made && balancedRange(skel, from + made[0].length - 1, to)[1] >= to - 1) {
      const t = typeNamed(made[1], file);
      return t ? ofType(t) : { made: made[1], text, file, range: [from, to] };
    }
    const call = /^((?:\w+\s*\.\s*)*\w+)\s*\(/.exec(text);
    if (call && balancedRange(skel, from + call[0].length - 1, to)[1] >= to - 1) {
      const x = guards.callees(call[1], type, file)[0];
      const f = x ? ofMethod(x) : isKotlin(file) && !call[1].includes('.') ? topLevel(call[1], file) : null;
      if (f) {
        const inside = getSkeleton(f.file).slice(...f.range);
        const back = f.expression ? [f.range[0], f.range[1]] : (() => { const m = [...inside.matchAll(/\breturn\s+/g)].pop(); if (!m) return null; const s = f.range[0] + m.index + m[0].length; let e = s; const sk = getSkeleton(f.file); for (; e < f.range[1]; e++) { if ('([{'.includes(sk[e])) { e = balancedRange(sk, e, f.range[1])[1]; continue; } if (sk[e] === ';' || (isKotlin(f.file) && sk[e] === '\n')) break; } return [s, e]; })();
        return back ? resolve(f.file, back, back[0], depth + 1) : null;
      }
      return { made: call[1].split('.').find(p => /^[A-Z]/.test(p)) || call[1], text, file, range: [from, to] };
    }
    const chain = /^(\w+)(?:\s*\.\s*(\w+))?$/.exec(text.replace(/^this\s*\.\s*/, ''));
    if (chain) {
      const [, first, second] = chain;
      if (second) {
        const t = guards.typeOfName(first, file);
        const v = t && valueOf(second, t.file, t);
        return v ? resolve(t.file, v, v[0], depth + 1) : null;
      }
      const v = valueOf(first, file, null, at);
      if (v && v[0] !== from) return resolve(file, v, v[0], depth + 1);
      const t = guards.typeOfName(first, file);
      return t ? ofType(t) : null;
    }
    return { made: /[A-Z]\w*/.exec(text)?.[0] || text, text, file, range: [from, to] };
  };
  return { resolve, lambda, typeAt, topLevel, valueOf, ofType };
}

/** Whether an expression is a ? b : c, or if (a) b else c. */
function oneOfTwo(skel, from, to, kotlin) {
  if (kotlin) return /^(?:if|when)\s*[({]/.test(skel.slice(from, from + 20));
  for (let i = from; i < to; i++) { if ('([{'.includes(skel[i])) i = balancedRange(skel, i, to)[1]; else if (skel[i] === '?') return true; else if (skel.startsWith('->', i)) return false; }
  return false;
}

/** "/users/" + id + "/x" -> "/users/{id}/x": what is not known becomes a parameter. */
export function loosePath(names, file, [from, to], vars = null) {
  const own = (text) => (vars && Object.hasOwn(vars, text) ? vars[text] : null);
  const alone = own(getSkeleton(file).slice(from, to).trim());
  if (alone !== null) return alone;
  const whole = names.textOf(file, from, to);
  if (whole !== null) return whole;
  const skel = getSkeleton(file);
  const parts = [];
  let start = from;
  for (let i = from; i <= to; i++) {
    if (i < to && '([{"'.includes(skel[i])) { i = skel[i] === '"' ? skel.indexOf('"', i + 1) : balancedRange(skel, i, to)[1]; if (i < 0) break; continue; }
    if (i === to || skel[i] === '+') { parts.push([start, i]); start = i + 1; }
  }
  return parts.map(r => {
    const code = getCode(file);
    const raw = code.slice(...r).trim();
    const text = own(raw) ?? names.textOf(file, ...r);
    if (text !== null) return text;
    if (raw[0] !== '"') return `{${raw.replace(/\([^()]*\)/g, '').match(/\w+/g)?.pop() || 'value'}}`;
    const at = code.indexOf(raw, r[0]);
    return raw.replace(/\$\{([^{}]*)\}|\$([A-Za-z_]\w*)/g, (all, a, b, offset) => {
      const name = a ?? b;
      const s = at + offset + (a === undefined ? 1 : 2);
      return own(name) ?? names.textOf(file, s, s + name.length) ?? `{${name.replace(/\([^()]*\)/g, '').match(/\w+/g)?.pop() || 'value'}}`;
    }).replace(/^"+|"+$/g, '');
  }).join('');
}
export { chainOf };
