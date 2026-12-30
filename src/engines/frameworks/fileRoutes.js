import { getCode, getSkeleton } from '../../utils/fileContext.js';
import { JS_EXTS, escapeRe, expressionEnd, relOf, skipSpace } from './jsSource.js';

/** Shared by the frameworks whose routes are files that export their handlers: SvelteKit, Remix, React Router. */

const CONTEXT = '(?:(?:event|c|ctx|context|args)\\s*\\??\\.\\s*)?(?:locals|context)';
const CALLER_WORD = /^(?:(?:current|auth|logged_?in)_?)?(?:user|session|account|auth|viewer|member|userId|token_?data|claims|identity)$/i;

/**
 * Names in a handler that hold the caller, read from what the framework's hooks put there:
 *   locals.user, const { user } = locals, const session = await locals.auth(), ({ locals: { user } }) => ...
 */
export function contextCallers(skel) {
  const out = [`${CONTEXT}\\s*\\??\\.\\s*(?:user|session|auth|account|currentUser|userId|member|viewer|authSession)(?:\\s*\\??\\.\\s*(?:user|id|userId))?(?!\\s*\\()`];
  const add = (pattern) => {
    for (const part of pattern.replace(/^\s*\{|\}\s*$/g, '').split(/[,{}]/)) {
      const name = part.replace(/\s*=[\s\S]*$/, '').split(':').pop().trim();
      if (CALLER_WORD.test(name)) out.push(name);
    }
  };
  // const { session } = await locals.safeGetSession(); const { userId } = context.getSession()
  const source = `${CONTEXT}(?:\\s*\\??\\.\\s*(?:auth|session|(?:safe)?_?(?:get|validate|require)?_?(?:session|user|auth|validate)\\w*)(?:\\s*\\.\\s*\\w+)?\\s*(?:\\([^()]*\\))?)?`;
  for (const m of skel.matchAll(new RegExp(`\\b(?:const|let|var)\\s+(\\{[^=;]*\\}|[\\w$]+)\\s*(?::[^=;\\n]+)?=(?![=>])\\s*(?:await\\s+)?\\(?\\s*(?:await\\s+)?${source}\\s*\\)?\\s*(?:;|\\n|$|\\?\\?|\\|\\|)`, 'gi'))) add(m[1]);
  // ({ locals: { user, safeGetSession } }) => { const { session } = await safeGetSession() }
  const params = skel.slice(0, 1500).match(/\blocals\s*:\s*(\{[^{}]*\})/);
  if (params) {
    add(params[1]);
    for (const fn of params[1].matchAll(/\b(?:auth|validate|(?:safe)?_?get_?(?:session|user|auth)\w*)\b/gi)) {
      for (const m of skel.matchAll(new RegExp(`\\b(?:const|let|var)\\s+(\\{[^=;]*\\}|[\\w$]+)\\s*=(?![=>])\\s*(?:await\\s+)?${escapeRe(fn[0])}\\s*\\(`, 'g'))) add(m[1]);
    }
  }
  return out;
}

/**
 * The exports of a file with one of the given names: [{ name, file, from, to, method, wrapped }].
 *   export async function POST(event) {}, export const POST = ..., export { save as POST },
 *   export const { action, loader } = createRoute(...): `wrapped`, the range is the call
 */
export function exportsNamed(names, file, wanted) {
  const skel = getSkeleton(file) || '';
  const code = getCode(file) || '';
  const out = new Map();
  const list = wanted.join('|');
  for (const m of skel.matchAll(new RegExp(`\\bexport\\s+(?:async\\s+)?function\\s*\\*?\\s*(${list})(?![\\w$])`, 'g'))) {
    out.set(m[1], { name: m[1], file, from: m.index + m[0].search(/(?:async\s+)?function/), to: skel.length });
  }
  for (const m of skel.matchAll(new RegExp(`\\bexport\\s+(?:const|let|var)\\s+(${list})(?![\\w$])\\s*(?::[^=;]+?)?=(?![=>])\\s*`, 'g'))) {
    const from = m.index + m[0].length;
    out.set(m[1], { name: m[1], file, from, to: expressionEnd(skel, from) });
  }
  // const { action, loader } = createActionApiRoute(...); export { action, loader }
  for (const m of skel.matchAll(/(\bexport\s+)?\b(?:const|let|var)\s+\{([^{}=]*)\}\s*=(?![=>])\s*/g)) {
    for (const part of m[2].split(',')) {
      const [orig, alias] = part.split(':').map(x => x.trim());
      const name = alias || orig;
      if (!wanted.includes(name) || out.has(name)) continue;
      if (!m[1] && !new RegExp(`\\bexport\\s*\\{[^}]*(?<![\\w$])${name}(?![\\w$])`).test(skel)) continue;
      const from = m.index + m[0].length;
      out.set(name, { name, file, from, to: expressionEnd(skel, from), wrapped: true });
    }
  }
  for (const m of code.matchAll(/\bexport\s*\{([^}]*)\}(?:\s*from\s*['"]([^'"]+)['"])?/g)) {
    for (const part of m[1].split(',')) {
      const [orig, alias] = part.trim().split(/\s+as\s+/);
      const name = (alias || orig || '').trim();
      if (!wanted.includes(name) || out.has(name)) continue;
      const target = m[2] ? names.resolveSpec(file, m[2]) : file;
      const value = target && names.valueOf(target, orig);
      if (value) out.set(name, { ...value, name });
    }
  }
  return [...out.values()];
}

/** Files of these extensions that lie in a directory named `dir`, by the project directory above it. */
export const inDirectory = (files, dir) => files.filter(f => JS_EXTS.has(f.ext) && new RegExp(`(?:^|/)${dir}/`).test(relOf(f)));

/** The first object literal at or after an offset that only white space and "(" separate from it, or -1. */
export function objectAt(skel, at) {
  let i = skipSpace(skel, at);
  while (skel[i] === '(') i = skipSpace(skel, i + 1);
  return skel[i] === '{' ? i : -1;
}
