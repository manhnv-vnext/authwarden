import { getCode, getSkeleton, getLines, balancedRange, fileOfText, lineAt } from '../utils/fileContext.js';

/**
 * Guards that a change has emptied, told by their text alone: the function refused somebody before, and now it
 * neither refuses nor asks anything else. A guard that was rewritten in another way is not told apart from a bad
 * one here; the gate names its routes and leaves them to the reader.
 */

const REFUSES = /\b[45]\d\d\b|unauthori[sz]ed|forbidden|denied|\bthrow\b|\braise\b|\babort|\breject|redirect|\breturn\s+false\b|\bpanic\b/i;
// What a function may call without asking anybody: next(), console.log(), logger.info()
const HANDS_ON = /^(?:next|call_next|proceed|handle|ServeHTTP|Next|yield|log|info|debug|warn|error|print|println|Println|if|for|while|switch|return|function)$/;
const NAMES = /not recognised as auth: ([^;]+)/;
const TURNS_AWAY = /\b40[13]\b|unauthori[sz]ed|forbidden|denied|\bredirect|not_?authenticated|\bcredentials/i;

/** The function called `name` in a file: { line, params, code, skel } of its body, or null when it is not written out there. */
function functionNamed(file, name) {
  const skel = getSkeleton(file) || '';
  const n = name.replace(/\$/g, '\\$&');
  const m = new RegExp(`\\b(?:function|def|func|fn|fun)\\s+(?:\\([^()]*\\)\\s*)?${n}\\s*\\(` +
    `|(?:\\b(?:const|let|var)\\s+|\\bexports\\s*\\.\\s*)${n}\\s*(?::[^=\\n]+)?=\\s*(?:async\\s*)?(?:function\\s*\\w*\\s*)?\\(`).exec(skel);
  if (!m) return null;
  const close = balancedRange(skel, m.index + m[0].length - 1, skel.length)[1] + 1;
  const start = close + (/^[^{};\n]*?(?:=>\s*|:(?=\s*(?:\n|$))|(?=\{))/.exec(skel.slice(close)) || [''])[0].length;
  if (start === close && skel[start] !== '{') return null;
  let to;
  if (file.ext === '.py') {
    const own = skel.slice(skel.lastIndexOf('\n', m.index) + 1, m.index).match(/^\s*/)[0].length;
    const end = skel.slice(start).search(new RegExp(`\\n[ \\t]{0,${own}}\\S`));
    to = end === -1 ? skel.length : start + end;
  } else if (skel[start] === '{') to = balancedRange(skel, start, skel.length)[1] + 1;
  else to = start + (skel.slice(start).search(/[;\n]|$/));
  return { line: lineAt(skel, m.index), params: skel.slice(m.index + m[0].length, close - 1), code: getCode(file).slice(start, to), skel: skel.slice(start, to) };
}

/** The functions that a file gives a name to. */
const functionsOf = (file) => [...(getSkeleton(file) || '').matchAll(/\b(?:def|function|func|fn|fun)\s+(?:\([^()]*\)\s*)?([\w$]+)\s*\(|(?:\b(?:const|let|var)\s+|\bexports\s*\.\s*)([\w$]+)\s*(?::[^=\n]+)?=/g)].map(m => m[1] || m[2]);

/** Whether a function neither refuses nor asks anything else. Calling a parameter hands on: next(), done(), f(*args). */
function isHollow({ code, skel, params }, ext) {
  if (REFUSES.test(code)) return false;
  const own = new Set([params, ...[...skel.matchAll(/\(([^()]*)\)\s*(?::[^={]*)?(?:=>|\{|->|:)/g)].map(m => m[1]), ...[...skel.matchAll(/([\w$]+)\s*=>|\bdef\s+(\w+)/g)].map(m => m[1] || m[2])]
    .flatMap(text => text.match(/[A-Za-z_$][\w$]*/g) || []));
  return [...skel.matchAll(/(\.\s*)?([A-Za-z_$][\w$]*)\s*\(/g)].every(([, member, name]) => HANDS_ON.test(name) || (!member && own.has(name)) ||
    (ext === '.py' && /^(?:wraps|[A-Z]\w*)$/.test(name))); // return User(id=1)
}

/**
 * [{ name, file, line, accepted, routes }] for the guards that a change has emptied. `routes` had a check, each
 * has the names around it; those in `faded` are unknown now, and the evidence may name the guard. A label may trust a guard for its name, so what the function did and does is read here as well.
 */
export function emptiedGuards(routes, faded, textsBefore, textsAfter, untrusted = false) {
  const before = [...textsBefore].map(([rel, text]) => fileOfText(rel, text));
  const after = [...textsAfter].map(([rel, text]) => fileOfText(rel, text));
  const defined = new Set(before.flatMap(functionsOf));
  const routesOf = new Map();
  const add = (name, route) => {
    if (!routesOf.has(name)) routesOf.set(name, new Set());
    routesOf.get(name).add(route);
  };
  const named = new Set();
  for (const d of faded) {
    for (const name of (NAMES.exec(d.evidence)?.[1] || '').split(/\s*,\s*/).map(n => n.split('.').pop())) {
      if (/^[A-Za-z_$][\w$]*$/.test(name)) { add(name, d); named.add(name); }
    }
  }
  for (const r of routes) for (const names of r.names || []) for (const name of names) if (defined.has(name)) add(name, r);
  const out = [];
  for (const [name, behind] of routesOf) {
    if (!defined.has(name)) continue;
    for (const old of before) {
      const was = functionNamed(old, name);
      // A validation or a rate limit that is gone is no lost check
      if (!was || !(named.has(name) ? REFUSES : TURNS_AWAY).test(was.code)) continue;
      const file = after.find(f => f.relative === old.relative && functionNamed(f, name)) || after.find(f => functionNamed(f, name));
      const now = file && functionNamed(file, name);
      if (!now || !isHollow(now, file.ext) || out.some(g => g.file === file.relative && g.name === name)) continue;
      const accepted = !untrusted && /authwarden-(?:ignore|disable-line)/.test(getLines(file)[now.line - 1] || '');
      out.push({ name, file: file.relative, line: now.line, accepted, routes: [...behind] });
    }
  }
  return out;
}
