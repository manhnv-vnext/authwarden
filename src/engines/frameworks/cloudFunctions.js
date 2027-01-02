import { getCode, getSkeleton, isTestSource, lineAt, readText } from '../../utils/fileContext.js';
import { firstWrite } from '../helperAuth.js';
import { RATE_LIMIT_SIGNALS } from '../apiAuthScanner.js';
import { JS_EXTS, argsOf, escapeRe, functionAt, literalAt, methodAt, paramsOf, property, relOf, skipSpace, skipTypeArgs, startOfChain } from './jsSource.js';
import { createJsGuards } from './jsGuards.js';
import { createReporter } from './report.js';
import { stateOf } from './routerTree.js';

/**
 * Functions that a backend platform puts on the internet one by one:
 *
 *   Convex               convex/orders.ts: export const add = mutation({ args, handler });  http.route({ path, method, handler })
 *   Firebase Functions   export const addOrder = onCall(async (request) => ...), onRequest(async (req, res) => ...)
 *   Supabase             supabase/functions/add-order/index.ts: Deno.serve(async (req) => ...)
 */

const scriptsOf = (files) => files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative) && !/\.(?:test|spec|d)\.\w+$/.test(f.relative));
const word = (name) => `(?<![\\w$.])${escapeRe(name)}(?![\\w$])`;
const limitedIn = (file) => RATE_LIMIT_SIGNALS.some(s => s.test(getSkeleton(file)));

/** Names that a body binds to something: const { auth, user: me } = <source>. */
function boundFrom(skel, source) {
  const out = [];
  for (const m of skel.matchAll(new RegExp(`\\b(?:const|let|var)\\s+(\\{[^=;]*\\}|[A-Za-z_$][\\w$]*)\\s*(?::[^=;\\n]+)?=(?![=>])\\s*\\(?\\s*(?:await\\s+)?${source}`, 'g'))) {
    if (m[1][0] === '{') out.push(...m[1].slice(1, -1).split(',').map(p => p.replace(/\s*=[\s\S]*$/, '').split(':').pop().trim()).filter(n => /^[\w$]+$/.test(n)));
    else out.push(m[1]);
  }
  return out;
}

/* ------------------------------------------------------------------ Convex */

const CONVEX_KIND = /^(internal)?(query|mutation|action|httpAction)(?:Generic)?$/i;
// getAuthUserId(ctx), getCurrentUser(ctx), authComponent.safeGetAuthUser(ctx): given nothing but the context, it is about the caller
const CONVEX_CALLER = '(?:[\\w$]+\\s*\\.\\s*)*(?:safe)?[Gg]et\\w*(?:User|Identity|Viewer|Session|Member|Profile|Account|Clerk)\\w*\\s*\\(\\s*(?:ctx|context)\\s*(?:as\\s+\\w+\\s*)?\\)';
const CONVEX_FIX = 'Ask for the caller at the start of the function: const identity = await ctx.auth.getUserIdentity(); if (!identity) throw new Error("Not signed in"). Use internalMutation, internalQuery or internalAction for what only your own functions call.';

export function scanConvex(files, ctx) {
  const own = scriptsOf(files).filter(f => /(?:^|\/)convex\/(?!_generated\/)/.test(relOf(f)));
  if (!own.some(f => /['"](?:convex\/server|[^'"]*_generated\/server)(?:\.js)?['"]/.test(getCode(f) || ''))) return [];
  const guards = createJsGuards(ctx.project || null, { packages: ({ spec }) => /^convex(?:-helpers)?\//.test(spec) ? 'inner' : null });
  const { names } = guards;
  const { route, findings } = createReporter(ctx);
  const memo = new Map();
  const callers = (skel) => boundFrom(skel, CONVEX_CALLER);

  /** What a function of that name makes: { kind, internal, guards }, or null. */
  const builder = (file, name, at, depth = 0) => {
    if (depth > 6) return null;
    const p = names.packagesOf(file).get(name.split('.')[0]);
    if (p && /(?:^convex\/server|_generated\/server(?:\.js)?)$/.test(p.spec)) {
      const m = (p.name === '*' ? name.split('.')[1] || '' : p.name || '').match(CONVEX_KIND);
      return m ? { kind: m[2], internal: Boolean(m[1]), guards: [] } : null;
    }
    const value = names.valueOf(file, name, at);
    if (!value) return null;
    const key = `${relOf(value.file)}:${value.from}`;
    if (!memo.has(key)) { memo.set(key, null); memo.set(key, made(value, name, depth)); }
    return memo.get(key);
  };
  const made = (value, name, depth) => {
    const skel = getSkeleton(value.file);
    const text = skel.slice(value.from, value.to);
    const same = text.match(/^\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*(?:as\s[\s\S]*)?;?\s*$/);
    if (same) return builder(value.file, same[1], value.from, depth + 1);
    // customMutation(mutation, { args: {}, input: async (ctx, args) => { ...; return { ctx: { user }, args: {} } } }), zCustomQuery(query, customCtx(async (ctx) => ...))
    const call = text.match(/^\s*(?:[\w$]+\s*\.\s*)?(?:z(?:od)?)?custom(?:Query|Mutation|Action|FnBuilder)\s*(?=[(<])/i);
    if (!call) return null;
    const open = skipSpace(skel, skipTypeArgs(skel, value.from + call[0].length));
    const [base, change] = skel[open] === '(' ? argsOf(skel, open) : [];
    const inner = base && builder(value.file, skel.slice(...base).trim().replace(/\s+as\s[\s\S]*$/, ''), base[0], depth + 1);
    if (!inner) return null;
    const verdict = change ? customised(value.file, change) : null;
    const label = { label: name, file: value.file, line: lineAt(getCode(value.file), value.from) };
    const guard = !verdict ? change && guards.isAuthName(name) ? [{ state: 'other', ...label }] : []
      : verdict.checked ? [{ state: 'checked', ...label }] : verdict.doubt ? [{ state: 'partly', why: `${name} checks the caller, but not provably on every path`, ...label }] : [];
    return { ...inner, guards: [...inner.guards, ...guard] };
  };
  const customised = (file, [from, to], depth = 0) => {
    const skel = getSkeleton(file);
    const at = skipSpace(skel, from);
    if (depth > 4) return null;
    if (skel[at] === '{') {
      const input = property(skel, getCode(file), at, 'input');
      return input ? judge(file, input) : null;
    }
    const name = skel.slice(at, to).match(/^([A-Za-z_$][\w$]*)\s*$/);
    if (name) {
      const value = names.valueOf(file, name[1], at);
      return value ? customised(value.file, [value.from, value.to], depth + 1) : null;
    }
    const fn = skel.slice(at, to).match(/^customCtx\w*\s*\(/);
    const first = fn && argsOf(skel, at + fn[0].length - 1)[0];
    return first ? judge(file, { from: first[0], to: first[1] }) : null;
  };
  const judge = (file, { from, to, method }) => {
    const skel = getSkeleton(file);
    const value = /^\s*[A-Za-z_$][\w$]*\s*$/.test(skel.slice(from, to)) ? names.valueOf(file, skel.slice(from, to).trim(), from) : null;
    const text = value ? getSkeleton(value.file).slice(value.from, value.to) : skel.slice(from, to);
    return guards.handler(file, from, to, { method, more: callers(text) });
  };

  for (const file of own) {
    const skel = getSkeleton(file) || '';
    const code = getCode(file);
    const module = relOf(file).replace(/^(?:.*\/)?convex\//, '').replace(/\.[cm]?[jt]sx?$/, '').replace(/\//g, '.');
    for (const m of skel.matchAll(/\bexport\s+(?:const\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*|default\s+)([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*(?=[(<])/g)) {
      const at = m.index + m[0].length;
      const open = skipSpace(skel, skipTypeArgs(skel, at));
      if (skel[open] !== '(') continue;
      const built = builder(file, m[2], m.index);
      if (!built || built.internal || /^http/i.test(built.kind)) continue;
      const [spec] = argsOf(skel, open);
      if (!spec) continue;
      const run = skel[spec[0]] === '{' ? property(skel, code, spec[0], 'handler') : { from: spec[0], to: spec[1] };
      if (!run) continue;
      ctx.routedFiles?.add(file);
      const method = built.kind.toUpperCase();
      const path = `${module}.${m[1] || 'default'}`;
      const done = built.guards.some(g => g.state === 'checked');
      route({
        file, line: lineAt(code, m.index), framework: 'Convex', method, path, ...stateOf(path, method, built.guards, done ? null : judge(file, run), { file }),
        mutates: built.kind !== 'query', limited: limitedIn(file), fix: CONVEX_FIX
      });
    }
    if (!/\bhttpRouter\s*\(/.test(skel) && !/\bHttpRouter\b/.test(skel)) continue;
    for (const m of skel.matchAll(/(?<![\w$.])[A-Za-z_$][\w$]*\s*\.\s*route\s*\(\s*(?=\{)/g)) {
      const at = m.index + m[0].length;
      const [path, prefix, method, run] = ['path', 'pathPrefix', 'method', 'handler'].map(k => property(skel, code, at, k));
      const url = path || prefix;
      if (!url || !run) continue;
      const said = names.textOf(file, url.from, url.to) ?? '/{path}';
      const full = prefix ? `${said.replace(/\/$/, '')}/*` : said;
      const verb = (method && literalAt(skel, code, method.from, method.to)) || 'GET';
      ctx.routedFiles?.add(file);
      route({ file, line: lineAt(code, m.index), framework: 'Convex HTTP', method: verb, path: full, ...stateOf(full, verb, [], judge(file, run), { file }), limited: limitedIn(file), fix: 'Check the caller at the start of the httpAction, or the signature of the webhook.' });
    }
  }
  return findings;
}

/* ------------------------------------------------------- Firebase Functions */

export function scanFirebaseFunctions(files, ctx) {
  const own = scriptsOf(files).filter(f => /\bon(?:Request|Call|CallGenkit)\s*[(<]/.test(getSkeleton(f) || '') && /['"]firebase-functions(?:\/[\w/-]+)?['"]/.test(getCode(f)));
  if (!own.length) return [];
  const guards = createJsGuards(ctx.project || null, { packages: ({ spec }) => /^firebase-functions(?:\/|$)/.test(spec) ? 'inner' : null });
  const { names } = guards;
  const { route, findings } = createReporter(ctx);

  for (const file of own) {
    const skel = getSkeleton(file);
    const code = getCode(file);
    for (const m of skel.matchAll(/(?<![\w$])on(Request|Call|CallGenkit)\s*(?=[(<])/g)) {
      const open = skipSpace(skel, skipTypeArgs(skel, m.index + m[0].length));
      if (skel[open] !== '(') continue;
      const start = /\.\s*$/.test(skel.slice(0, m.index)) ? startOfChain(skel, m.index + m[0].trimEnd().length) : m.index;
      const root = start >= 0 && skel.slice(start).match(/^[A-Za-z_$][\w$]*/)?.[0];
      if (!root || !/^firebase-functions(?:\/|$)/.test(names.packagesOf(file).get(root)?.spec || '')) continue;
      const args = argsOf(skel, open);
      const run = args[args.length - 1];
      if (!run) continue;
      // exports.app = onRequest(app): not what is being declared here
      const value = /^\s*[A-Za-z_$][\w$]*\s*$/.test(skel.slice(...run)) ? names.valueOf(file, skel.slice(...run).trim(), skel.lastIndexOf('\n', start) + 1) : null;
      const at = value || { file, from: run[0], to: run[1] };
      const there = getSkeleton(at.file);
      // onRequest(app): the routes of the application are listed one by one
      if (m[1] === 'Request' && /^\s*(?:await\s+)?(?:express|fastify|Fastify|new\s+(?:Hono|Koa|Elysia))\s*[(<]/.test(there.slice(at.from, at.to))) continue;
      if (m[1] === 'Request' && /^\s*require\s*\(\s*['"]express['"]\s*\)\s*\(/.test(getCode(at.file).slice(at.from, at.to))) continue;
      const before = code.slice(Math.max(0, start - 200), start);
      const name = (before.match(/(?:\b(?:const|let|var)\s+|(?:^|[^\w$.])(?:module\s*\.\s*)?exports\s*\.\s*)([\w$]+)\s*(?::[^=;]*)?=\s*$/) || before.match(/([\w$]+)\s*:\s*$/) || before.match(/\bexport\s+(default)\s+$/) || [])[1];
      if (!name) continue;
      const list = [];
      for (const [a] of args.slice(0, -1)) {
        if (skel[a] !== '{') continue;
        const invoker = property(skel, code, a, 'invoker');
        // Only accounts of Google Cloud that were given the right to call it
        if (invoker && !/\bpublic\b/.test(code.slice(invoker.from, invoker.to))) list.push({ state: 'checked', label: 'invoker', line: lineAt(code, invoker.at) });
        const policy = property(skel, code, a, 'authPolicy');
        if (policy) list.push({ state: /^\s*(?:isSignedIn|hasClaim)\s*\(/.test(skel.slice(policy.from, policy.to)) || /\bauth\s*(?:!==?\s*null|\?|&&|!=)|!!\s*auth\b/.test(skel.slice(policy.from, policy.to)) ? 'checked' : 'partly', label: 'authPolicy', line: lineAt(code, policy.at) });
      }
      const more = [];
      const fn = functionAt(there, at.from);
      if (m[1] !== 'Request' && fn) {
        // v2 (request) => request.auth;  v1 (data, context) => context.auth
        const params = paramsOf(there, fn);
        const body = there.slice(fn.from, fn.to + 1);
        for (const p of params.slice(0, 2)) {
          if (p.trim()[0] === '{') {
            const auth = p.match(/(?<![\w$.])auth\s*(?::\s*([\w$]+))?\s*(?=[,}=])/);
            if (auth) more.push(...withFields(body, auth[1] || 'auth'));
          } else if (/^[\w$]+/.test(p.trim())) {
            const id = p.trim().match(/^[\w$]+/)[0];
            more.push(...withFields(body, `${id}\\s*\\??\\.\\s*auth`, false));
            for (const n of boundFrom(body, `${escapeRe(id)}\\s*(?=;|\\n|$)`)) if (n === 'auth') more.push(...withFields(body, 'auth'));
          }
        }
      }
      const method = m[1] === 'Request' ? asked(there.slice(at.from, at.to), getCode(at.file).slice(at.from, at.to)) : ['POST'];
      ctx.routedFiles?.add(file);
      const verdict = guards.handler(at.file, at.from, value ? at.from + (fn ? fn.to + 1 - at.from : at.to - at.from) : at.to, { more });
      for (const verb of method) {
        const path = `/${name}`;
        route({ file, line: lineAt(code, m.index), framework: 'Firebase Functions', method: verb, path, ...stateOf(path, verb, list, verdict, { file }), limited: limitedIn(file), about: name,
          ...(method.named ? {} : { mutates: Boolean(firstWrite(there.slice(at.from, at.to))) || /\.\s*(?:set|update|delete|add|create|commit|send\w*|remove)\s*\(/.test(there.slice(at.from, at.to).replace(/\b(?:res|response|headers|cors|params|searchParams|map|cache)\s*\.\s*\w+\s*\(/gi, '')) }),
          fix: m[1] === 'Request' ? 'Verify the ID token at the start of the function: await getAuth().verifyIdToken(token), and answer 401 without one.' : "Refuse callers who are not signed in: if (!request.auth) throw new HttpsError('unauthenticated', 'Sign in first')." });
      }
    }
  }
  return findings;
}

/** An object that stands for the caller, with what is read from it: [request.auth, request.auth.uid, uid]. */
function withFields(body, source, plain = true) {
  const at = plain ? word(source) : `(?<![\\w$.])${source}(?![\\w$])`;
  const field = '(?:\\s*\\??\\.\\s*(?:uid|token(?:\\s*\\??\\.\\s*(?:uid|email|sub|\\w+))?))?';
  return [`${at}${field}`, ...boundFrom(body, `${at}${field}\\s*(?:;|\\n|$|\\|\\||\\?\\?|!)`)];
}

/** The methods that a function which gets every request asks for; POST when it names none. */
function asked(skel, code) {
  const out = new Set();
  for (const m of code.matchAll(/\bmethod\s*(?:\.\s*toUpperCase\s*\(\s*\)\s*)?[!=]==?\s*(['"`])(GET|POST|PUT|PATCH|DELETE)\1/g)) out.add(m[2]);
  if (/\bswitch\s*\([^)]*\bmethod\b/.test(skel)) for (const m of code.matchAll(/\bcase\s*(['"`])(GET|POST|PUT|PATCH|DELETE)\1/g)) out.add(m[2]);
  return Object.assign(out.size ? [...out] : ['POST'], { named: out.size > 0 });
}

/* --------------------------------------------------- Supabase Edge Functions */

const ANON = 'the gateway lets in every JWT of the project, the public anon key too, and no check was found in the function; whether that is enough could not be shown';
const RLS = "no check in the function, but it reads the database with the caller's own token; whether the policies there turn strangers away could not be shown";

export function scanSupabaseFunctions(files, ctx) {
  const own = scriptsOf(files).map(file => ({ file, m: relOf(file).match(/^(.*?(?:^|\/)supabase\/)functions\/([\w.-]+)\/index\.[cm]?[jt]sx?$/) })).filter(x => x.m && !/^[_.]/.test(x.m[2]));
  if (!own.length) return [];
  const guards = createJsGuards(ctx.project || null, {});
  const { names } = guards;
  const { route, findings } = createReporter(ctx);
  const configs = new Map();
  const verifies = (root, name) => {
    if (!configs.has(root)) configs.set(root, (files.map(f => relOf(f) === `${root}config.toml` ? readText(f) : null).find(Boolean) || '').replace(/^\s*#.*$/gm, ''));
    const section = configs.get(root).match(new RegExp(`^\\s*\\[functions\\.["']?${escapeRe(name)}["']?\\]([^]*?)(?=^\\s*\\[|(?![^]))`, 'm'));
    return !section || !/^\s*verify_jwt\s*=\s*false\b/m.test(section[1]);
  };
  for (const { file, m: [, root, name] } of own) {
    const skel = getSkeleton(file) || '';
    const code = getCode(file);
    for (const m of skel.matchAll(/(?<![\w$.])(Deno\s*\.\s*serve|[A-Za-z_$][\w$]*)\s*(?=\()/g)) {
      if (!m[1].startsWith('Deno') && !/\/http\/server(?:\.ts)?$/.test(names.packagesOf(file).get(m[1])?.spec || '')) continue;
      const open = m.index + m[0].length;
      const args = argsOf(skel, open);
      const run = args.filter(([a]) => skel[a] !== '{').pop();
      if (!run || /^[\w$]+\s*\.\s*(?:fetch|handle)\b/.test(skel.slice(...run))) continue;
      const value = /^\s*[A-Za-z_$][\w$]*\s*$/.test(skel.slice(...run)) ? names.valueOf(file, skel.slice(...run).trim(), run[0]) : null;
      const at = value || { file, from: run[0], to: run[1] };
      const there = getSkeleton(at.file);
      const fn = value ? functionAt(there, at.from) || methodAt(there, at.from) : null;
      const range = [at.from, fn ? fn.to + 1 : at.to];
      const text = getCode(at.file).slice(...range);
      if (/^\s*(?:new\s+)?(?:Hono|Application|createYoga|createSchema)\b/.test(text)) continue;
      const verdict = guards.handler(file, ...run);
      const path = `/functions/v1/${name}`;
      ctx.routedFiles?.add(file);
      const methods = asked(there.slice(...range), text);
      for (const method of methods) {
        const state = stateOf(path, method, [], verdict, { file });
        const gate = verifies(root, name);
        if (state.auth === 'unprotected') {
          if (/\bglobal\s*:\s*\{\s*headers\b/.test(there.slice(...range)) && !/SERVICE_ROLE|SECRET_KEY/i.test(text)) Object.assign(state, { auth: 'unknown', evidence: RLS });
          else if (gate) Object.assign(state, { auth: 'unknown', evidence: ANON });
        }
        route({ file, line: lineAt(code, m.index), framework: 'Supabase Edge Functions', method, path, ...state, limited: limitedIn(file), about: `/${name}`, fix: 'Ask Supabase who the caller is: const { data: { user } } = await supabase.auth.getUser(token), and answer 401 when there is no user.' });
      }
      break;
    }
  }
  return findings;
}
