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

/** The function called `name` in a file: { line, code, skel } of its body, or null when it is not written out there. */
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
  return { line: lineAt(skel, m.index), code: getCode(file).slice(start, to), skel: skel.slice(start, to) };
}

/** [{ name, file, line, accepted, routes }] for the guards of routes that went from protected to unknown. */
export function emptiedGuards(faded, textsBefore, textsAfter, untrusted = false) {
  const routesOf = new Map();
  for (const d of faded) {
    for (const name of (NAMES.exec(d.after.evidence)?.[1] || '').split(/\s*,\s*/).map(n => n.split('.').pop())) {
      if (!/^[A-Za-z_$][\w$]*$/.test(name)) continue;
      if (!routesOf.has(name)) routesOf.set(name, []);
      routesOf.get(name).push(d);
    }
  }
  if (!routesOf.size) return [];
  const before = [...textsBefore].map(([rel, text]) => fileOfText(rel, text));
  const after = [...textsAfter].map(([rel, text]) => fileOfText(rel, text));
  const out = [];
  for (const [name, routes] of routesOf) {
    const was = before.map(f => functionNamed(f, name)).find(Boolean);
    if (!was || !REFUSES.test(was.code)) continue;
    for (const file of after) {
      const now = functionNamed(file, name);
      if (!now) continue;
      const calls = [...now.skel.matchAll(/([A-Za-z_$][\w$]*)\s*\(/g)].map(m => m[1]);
      if (REFUSES.test(now.code) || !calls.every(c => HANDS_ON.test(c))) break;
      const accepted = !untrusted && /authwarden-(?:ignore|disable-line)/.test(getLines(file)[now.line - 1] || '');
      out.push({ name, file: file.relative, line: now.line, accepted, routes });
      break;
    }
  }
  return out;
}
