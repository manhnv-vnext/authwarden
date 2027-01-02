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
const TURNS_AWAY = /\b40[13]\b|unauthori[sz]ed|forbidden|denied|\bredirect|not_?authenticated|(?:invalid|bad|missing|wrong|validate)[\s_-]*credentials|credentials_exception/i;
// Who calls is asked by another dependency, or by a type that stands for one: user: CurrentUser
const ASKS_ANOTHER = /\b(?:Depends|Security)\s*\(|:\s*[A-Z]\w*(?!\w*[\[.])/;

/** The function called `name` in a file: { line, params, code, skel } of its body, or null when it is not written out there. */
function functionNamed(file, name) {
  const skel = getSkeleton(file) || '';
  const n = name.replace(/\$/g, '\\$&');
  const m = new RegExp(`\\b(?:function|def|func|fn|fun)\\s+(?:\\([^()]*\\)\\s*)?${n}\\s*\\(` +
    `|(?:\\b(?:const|let|var)\\s+|\\bexports\\s*\\.\\s*)${n}\\s*(?::[^=\\n]+)?=\\s*(?:async\\s*)?(?:function\\s*\\w*\\s*)?(?:\\(|[\\w$]+(?=\\s*=>))`).exec(skel);
  if (!m) return null;
  const close = m[0].endsWith('(') ? balancedRange(skel, m.index + m[0].length - 1, skel.length)[1] + 1 : m.index + m[0].length;
  let start = close + (/^[^{};\n]*?(?:=>\s*|:(?=\s*(?:\n|$))|(?=\{))/.exec(skel.slice(close)) || [''])[0].length;
  if (start === close && skel[start] !== '{') return null;
  // (role) => (req, res, next) => { ... }: what is done with a caller stands behind the last arrow
  for (let inner; file.ext !== '.py' && (inner = /^(?:async\s*)?(?:\([^()]*\)|[\w$]+)\s*(?::[^={}\n]+)?=>\s*/.exec(skel.slice(start, start + 400)));) start += inner[0].length;
  let to;
  if (file.ext === '.py') {
    const own = skel.slice(skel.lastIndexOf('\n', m.index) + 1, m.index).match(/^\s*/)[0].length;
    const end = skel.slice(start).search(new RegExp(`\\n[ \\t]{0,${own}}\\S`));
    to = end === -1 ? skel.length : start + end;
  } else if (skel[start] === '{') to = balancedRange(skel, start, skel.length)[1] + 1;
  else to = start + (skel.slice(start).search(/[;\n]|$/));
  return { line: lineAt(skel, m.index), params: skel.slice(m.index, start), code: getCode(file).slice(start, to), skel: skel.slice(start, to) };
}

/** The functions that a file gives a name to. */
const functionsOf = (file) => [...(getSkeleton(file) || '').matchAll(/\b(?:def|function|func|fn|fun)\s+(?:\([^()]*\)\s*)?([\w$]+)\s*\(|(?:\b(?:const|let|var)\s+|\bexports\s*\.\s*)([\w$]+)\s*(?::[^=\n]+)?=/g)].map(m => m[1] || m[2]);

/**
 * A FastAPI dependency that leaves asking to another one: claims=Depends(verified). Its label was read from there, so
 * only the loss of its own refusal is told here: the parameters are the same, and no function next to it refuses more.
 */
function leftToAnother(name, was, now, before, after) {
  const plain = (text) => text.replace(/\s+/g, '');
  if (plain(was.params) !== plain(now.params)) return true;
  if (!ASKS_ANOTHER.test(now.params)) return false;
  const refusals = (files, n) => Math.max(0, ...files.map(f => (functionNamed(f, n)?.code.match(new RegExp(TURNS_AWAY, 'gi')) || []).length));
  return [...new Set(after.flatMap(functionsOf))].some(n => n !== name && refusals(after, n) > refusals(before, n));
}

/** Whether a function neither refuses nor asks anything else. Calling a parameter hands on: next(), done(), f(*args). */
function isHollow({ code, skel, params }, ext) {
  if (REFUSES.test(code)) return false;
  const own = new Set([params, ...[...skel.matchAll(/\(([^()]*)\)\s*(?::[^={]*)?(?:=>|\{|->|:)/g)].map(m => m[1]), ...[...skel.matchAll(/([\w$]+)\s*=>|\bdef\s+(\w+)/g)].map(m => m[1] || m[2])]
    .flatMap(text => text.match(/[A-Za-z_$][\w$]*/g) || []));
  // next(NO_SESSION): an error is handed on, and nobody gets through
  const handsOnAnError = (at, name) => ext !== '.py' && ext !== '.go' && (name === 'next' || own.has(name)) &&
    !/^\s*(?:null|undefined|void 0)?\s*$/.test(argsAt(at)) && !argsAt(at).includes(',') && !own.has(argsAt(at).trim().replace(/^\.{3}/, ''));
  const argsAt = (open) => skel.slice(open + 1, balancedRange(skel, open, skel.length)[1]);
  const calls = [...skel.matchAll(/(\.\s*)?([A-Za-z_$][\w$]*)\s*\(/g)];
  if (calls.some(m => !m[1] && handsOnAnError(m.index + m[0].length - 1, m[2]))) return false;
  return calls.every(([, member, name]) => HANDS_ON.test(name) || (!member && own.has(name)) ||
    (ext === '.py' && /^(?:wraps|[A-Z]\w*)$/.test(name))); // return User(id=1)
}

/**
 * [{ name, file, line, accepted, relies, routes }] for the guards that a change has emptied. `routes` had a check, each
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
      const told = [...behind];
      const relies = file.ext === '.py' && told.every(r => r.framework === 'FastAPI' && r.auth === 'protected') && leftToAnother(name, was, now, before, after);
      out.push({ name, relies, file: file.relative, line: now.line, accepted, routes: told });
    }
  }
  return out;
}
