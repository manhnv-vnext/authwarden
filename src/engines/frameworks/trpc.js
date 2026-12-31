import { getCode, getSkeleton, lineAt, isTestSource } from '../../utils/fileContext.js';
import { JS_EXTS, argsOf, chainFrom, closeOf, functionAt, skipSpace, startOfChain } from './jsSource.js';
import { createJsGuards } from './jsGuards.js';
import { createReporter } from './report.js';
import { stateOf } from './routerTree.js';

/**
 * tRPC procedures: protectedProcedure.input(...).mutation(async ({ ctx, input }) => { ... }).
 *
 * A procedure is protected by the middleware it is built with, however many files that takes
 * (t.procedure.use(isAuthed) -> authedProcedure -> adminProcedure -> createScopedProcedure('orders')), or by a
 * check in its own function.
 */

const KIND = { mutation: 'MUTATION', query: 'QUERY', subscription: 'SUBSCRIPTION' };
const CALL = /\.\s*(mutation|query|subscription)\s*\(/g;
const PUBLIC_NAME = /^(?:public|open|anon\w*|unauth\w*|maybe\w*|optional\w*|base|guest)/i;
const CHECKED_NAME = /^(?:protected|private|authed|authenticated|auth|admin|user|member|owner|staff|signed_?in|logged_?in)\w*procedure$/i;
const FIX = 'Build it on a procedure that checks the session: t.procedure.use(isAuthed), where isAuthed throws a TRPCError with the code UNAUTHORIZED.';

/** Names of the routers around an offset: viewer: router({ webhook: router({ remove: ... }) }) gives ['viewer', 'webhook']. */
export function routerNames(skel, code, at) {
  const names = [];
  let depth = 0;
  for (let i = at - 1; i >= 0; i--) {
    const ch = skel[i];
    if (')]}'.includes(ch)) depth++;
    else if ('([{'.includes(ch)) {
      if (depth) { depth--; continue; }
      if (ch !== '{') continue;
      const before = code.slice(Math.max(0, i - 200), i);
      const named = before.match(/(?:([\w$]+|['"][\w$.-]+['"])\s*:\s*|\b(?:const|let|var)\s+([\w$]+)\s*(?::[^=]*)?=\s*)[\w$.]*\s*\(?\s*$/);
      if (named) names.unshift((named[1] || named[2]).replace(/['"]/g, '').replace(/_?Routers?$/i, ''));
      if (named?.[2]) break;
    }
  }
  return names.filter(n => n && !/^(?:app|root|_app|router)$/i.test(n));
}

export const LINK_TOKEN = /\b(?:input|data)\s*\.\s*(?:token|(?:recipient|invite|invitation|verification|signing|share|access|unsubscribe)Token)\b|\{[^{}]*\b(?:token|(?:recipient|invite|invitation|verification|signing|share|access|unsubscribe)Token)\b[^{}]*\}\s*=\s*(?:opts\s*\.\s*)?input\b/;

/** Past the names of a contract: os.orders.create.use(...) */
export function memberEnd(skel, at) {
  for (;;) {
    const m = skel.slice(at, at + 200).match(/^\s*\.\s*[A-Za-z_$][\w$]*(?![\w$]|\s*[<(])/);
    if (!m) return at;
    at += m[0].length;
  }
}

/**
 * createProcedures(guards) -> procedure(file, from, to): { guards, label } of what a procedure is built with, or null.
 *   rootOf(file, parts, from) -> { label, after }: where a chain of another library starts (oRPC); tRPC's is t.procedure
 */
export function createProcedures(guards, rootOf = null) {
  const { names } = guards;
  const memo = new Map();

  /** What the procedure in [from, to) is built with: { guards, label }; null when it is no procedure. */
  const procedure = (file, from, to, depth = 0) => {
    if (depth > 8) return null;
    const skel = getSkeleton(file);
    from = skipSpace(skel, from);
    const head = skel.slice(from, to).match(/^([A-Za-z_$][\w$]*)((?:\s*\.\s*[A-Za-z_$][\w$]*)*)/);
    if (!head) return null;
    const parts = [head[1], ...head[2].split('.').map(x => x.trim()).filter(Boolean)];
    const called = skel[skipSpace(skel, from + head[0].length)] === '(';
    let base = null;
    let after = from + head[1].length; // the calls that follow start here
    const start = rootOf?.(file, parts, from);
    const direct = rootOf ? -1 : parts.indexOf('procedure', 1);
    if (start) {
      base = { guards: [], label: start.label };
      after = start.after;
    } else if (direct > 0) {
      base = { guards: [], label: 'procedure' };
      after = from + head[0].match(new RegExp(`^(?:[^.]*\\.){${direct}}\\s*procedure`))[0].length;
    } else {
      const factory = called && parts.length === 1;
      base = named(file, parts[0], from, depth);
      if (!base && parts.length > 1) {
        base = named(file, `${parts[0]}.${parts[1]}`, from, depth);
        if (base) after = from + head[0].match(/^[^.]*\.\s*[\w$]+/)[0].length;
      }
      if (base && factory) after = closeOf(skel, skipSpace(skel, after)) + 1;
      if (base && rootOf) after = memberEnd(skel, after);
    }
    if (!base) return null;
    const list = [...base.guards];
    for (const call of chainFrom(skel, after).calls) {
      if (call.at >= to) break;
      const args = argsOf(skel, call.open);
      if (call.name === 'use') list.push(...(rootOf ? args.slice(0, 1) : args).map(([a, b]) => guards.argument(file, a, b)));
      else if (/^(?:concat|unstable_concat)$/.test(call.name) && args.length) list.push(...(procedure(file, ...args[0], depth + 1)?.guards || [{ state: 'other', label: 'concat', file, line: lineAt(getCode(file), call.at) }]));
    }
    return { guards: list, label: base.label };
  };

  /** The procedure a name stands for, its own or the one that a function of that name returns. */
  const named = (file, name, at, depth) => {
    const value = names.valueOf(file, name, at);
    if (!value) {
      const last = name.split('.').pop();
      if (!names.packagesOf(file).has(name.split('.')[0]) && !names.bindingsOf(file).has(name.split('.')[0])) return null;
      if (CHECKED_NAME.test(last)) return { guards: [{ state: 'checked', byName: true, label: last, file, line: lineAt(getCode(file), at) }], label: last };
      return /procedure$/i.test(last) ? { guards: PUBLIC_NAME.test(last) || last === 'procedure' ? [] : [{ state: 'other', label: last, file, line: lineAt(getCode(file), at) }], label: last } : null;
    }
    const key = `${value.file.relative}:${value.from}`;
    if (memo.has(key)) return memo.get(key);
    memo.set(key, null);
    const skel = getSkeleton(value.file);
    const fn = functionAt(skel, value.from);
    let made = null;
    if (fn) {
      const text = skel.slice(fn.from, fn.to + 1);
      const starts = text[0] === '{' ? [...text.matchAll(/\breturn\s+(?=[A-Za-z_$])/g)].map(m => fn.from + m.index + m[0].length) : [fn.from];
      const all = starts.map(s => procedure(value.file, s, fn.to, depth + 1));
      const found = all.filter(Boolean);
      if (found.length) made = found.find(p => !p.guards.some(g => g.state === 'checked')) || found[0];
    } else made = procedure(value.file, value.from, value.to, depth + 1);
    // A public procedure may still look at an API key: that keeps nobody out who has none
    if (made && PUBLIC_NAME.test(value.name || name)) made = { ...made, guards: made.guards.filter(g => g.state === 'checked') };
    if (made) made = { ...made, label: value.name || name };
    memo.set(key, made);
    return made;
  };

  return procedure;
}

export function scanTrpc(files, ctx) {
  const sources = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative));
  if (!sources.some(f => /['"]@trpc\/server['"]/.test(getCode(f) || ''))) return [];
  const guards = createJsGuards(ctx.project || null);
  const { names } = guards;
  const { route, findings } = createReporter(ctx);
  const procedure = createProcedures(guards);

  let any = false;
  for (const file of sources) {
    const skel = getSkeleton(file) || '';
    if (!/\.\s*(?:mutation|query|subscription)\s*\(/.test(skel)) continue;
    const code = getCode(file);
    for (const m of skel.matchAll(CALL)) {
      const start = startOfChain(skel, m.index);
      if (start === -1 || start === m.index) continue;
      const built = procedure(file, start, m.index);
      if (!built) continue;
      const open = m.index + m[0].length - 1;
      const handler = argsOf(skel, open)[0];
      if (!handler) continue;
      const before = code.slice(Math.max(0, start - 120), start);
      const key = before.match(/(?:([\w$]+)|['"]([^'"]+)['"])\s*:\s*$/) || before.match(/\b(?:const|let|var)\s+([\w$]+)\s*(?::[^=]*)?=\s*$/);
      const own = key ? (key[1] || key[2]).replace(/(?:Route|Procedure|Mutation|Query)$/, '') : null;
      const path = [...routerNames(skel, code, start), own || `:${KIND[m[1]].toLowerCase()}`].join('.');
      const line = lineAt(code, m.index);
      const list = built.guards.map(g => g.byName || g.file === file ? g : { ...g, label: `${built.label} (${g.label})` });
      const done = list.some(g => g.state === 'checked' && !g.covers && !g.unless && !g.leaves);
      const state = stateOf(path, KIND[m[1]], list, done ? null : guards.handler(file, ...handler), { file });
      ctx.routedFiles?.add(file);
      any = true;
      // The link in an e-mail is the key: whoever holds the token may do this one thing
      if (state.auth === 'unprotected' && LINK_TOKEN.test(code.slice(handler[0], handler[1] + 1))) Object.assign(state, { auth: 'unknown', evidence: 'no login, but it works with a token from the input; whether that is enough could not be shown' });
      route({ file, line, framework: 'tRPC', method: KIND[m[1]], path, ...state, mutates: m[1] === 'mutation', fix: FIX });
    }
  }
  // The route that serves the router: the procedures behind it are listed one by one
  if (any) for (const file of sources) if (/\b(?:fetchRequestHandler|createNextApiHandler)\s*\(/.test(getSkeleton(file) || '')) ctx.mountFiles?.set(file, 'tRPC');
  return findings;
}
