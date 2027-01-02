import { balancedRange, getCode, getSkeleton, isTestPath, lineAt } from '../../utils/fileContext.js';
import { branchesAround } from '../../utils/branches.js';
import { antMatches } from '../authContext.js';
import { relOf } from './jsSource.js';
import { createReporter, joinUrl } from './report.js';
import { createJvmGuards } from './jvmGuards.js';
import { createJvmHandlers, loosePath } from './jvmHandlers.js';
import { createJvmProject } from './jvmProject.js';
import { isKotlin, splitArgs, typesOf } from './jvmSource.js';

/**
 * Vert.x Web in Java and Kotlin. A router keeps its handlers in the order they were added; a handler covers the
 * routes added after it whose path it matches. Routers are followed through sub-routers and through the methods that
 * get or return them.
 */

const VERB = { get: 'GET', post: 'POST', put: 'PUT', patch: 'PATCH', delete: 'DELETE', head: 'HEAD', options: 'OPTIONS', route: null };
const SHORT = 'get|post|put|patch|delete|head|options|route';
/** Handlers of vertx-web that answer 401 themselves. */
const LIBRARY = /^(?:JWTAuthHandler|BasicAuthHandler|BasicAuthenticationHandler|DigestAuthHandler|OAuth2AuthHandler|OAuth2AuthenticationHandler|RedirectAuthHandler|FormLoginRedirectHandler|APIKeyHandler|ChainAuthHandler|SimpleAuthenticationHandler|WebAuthnHandler|WebAuthn4JHandler|JWTAuthenticationHandler|AuthorizationHandler|OtpAuthHandler|TotpAuthHandler|HotpAuthHandler)$/;
const HARMLESS = /^(?:BodyHandler|CorsHandler|CookieHandler|SessionHandler|StaticHandler|LoggerHandler|TimeoutHandler|ResponseTimeHandler|ResponseContentTypeHandler|FaviconHandler|ErrorHandler|CSRFHandler|HSTSHandler|CSPHandler|XFrameHandler|TemplateHandler|SockJSHandler|GraphQLHandler|GraphiQLHandler|HealthCheckHandler|MultiTenantHandler|MethodOverrideHandler|LanguageHeader|PrometheusScrapingHandler|ProxyHandler|UserSessionHandler|FormLoginHandler)$/;
const FIX = 'Put an authentication handler (JWTAuthHandler, OAuth2AuthHandler, ...) in front of it, before the route is added, or refuse the request in a handler of your own (ctx.fail(401)).';

export function scanVertx(files, ctx) {
  const own = files.filter(f => (f.ext === '.java' || f.ext === '.kt') && !isTestPath(relOf(f)));
  const uses = own.filter(f => /\bio\.vertx\.(?:\w+\.)*ext\.web\b/.test(getSkeleton(f) || '') && /\bRouter\b/.test(getSkeleton(f)));
  if (!uses.length) return [];
  const { route, findings } = createReporter(ctx);
  const jvm = createJvmProject(files, own, ctx);
  const { names } = jvm;
  const guards = createJvmGuards(names);
  const handlers = createJvmHandlers(jvm, guards);
  const { resolve, typeAt } = handlers;

  /* ── bodies of code ── */

  const bodies = [];
  for (const file of uses) {
    const skel = getSkeleton(file);
    for (const t of typesOf(file)) {
      for (const m of t.methods) if (m.body) bodies.push({ file, type: t, name: m.name, range: guards.bodyRange({ m, file }), params: splitArgs(skel, ...m.params).map(r => skel.slice(...r)) });
      // a constructor
      for (const x of skel.slice(t.open + 1, t.close).matchAll(new RegExp(`(?<!new\\s+)\\b${t.name}\\s*\\(`, 'g'))) {
        const open = t.open + 1 + x.index + x[0].length - 1;
        const close = balancedRange(skel, open, skel.length)[1];
        const o = /^\s*(?:throws\s+[\w.,\s]+)?\{/.exec(skel.slice(close + 1, close + 200));
        if (o) bodies.push({ file, type: t, name: t.name, range: [close + o[0].length + 1, balancedRange(skel, close + o[0].length, skel.length)[1]], params: splitArgs(skel, open + 1, close).map(r => skel.slice(...r)) });
      }
    }
    if (isKotlin(file)) for (const m of skel.matchAll(/\bfun\s+(?:[\w.<>?]+\.)?(\w+)\s*\(/g)) { if (typeAt(file, m.index)) continue; const f = handlers.topLevel(m[1], file); if (f?.file === file) bodies.push({ ...f, params: [getSkeleton(file).slice(...f.paramRange)].join().split(',') }); }
  }
  const paramName = (text) => (/^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:final\s+)?(?:(?:[\w.]+\.)?Router\s+(\w+)|(\w+)\s*:\s*Router\b)/.exec(text) || []).slice(1).find(Boolean);
  const bodyAt = (file, at) => bodies.filter(b => b.file === file && b.range[0] <= at && at < b.range[1]).sort((a, b) => b.range[0] - a.range[0])[0] || null;

  /* ── routers: one for each variable, field or parameter that holds one ── */

  const routers = new Map();
  const routerOf = (key) => { if (!routers.has(key)) routers.set(key, { key, entries: [], mounted: 0, same: [] }); return routers.get(key); };
  /** The router a name stands for at an offset. */
  const named = (name, file, body) => {
    const id = relOf(file);
    const skel = getSkeleton(file);
    if (body) {
      const text = skel.slice(...body.range);
      if (body.params.some(p => paramName(p) === name)) return routerOf(`${id}:${body.range[0]}:${name}`);
      if (new RegExp(`\\b(?:Router|var|val)\\s+${name}\\s*[=:;]`).test(text)) return routerOf(`${id}:${body.range[0]}:${name}`);
    }
    if (new RegExp(`\\bRouter\\??\\s+${name}\\b|\\b${name}\\s*:\\s*Router\\b|\\b${name}\\s*=\\s*Router\\s*\\.\\s*router`).test(skel)) return routerOf(`${id}:${body?.type?.name || ''}:${name}`);
    // A field that a class above this one has
    const up = body?.type && guards.above(body.type).slice(1).find(t => new RegExp(`\\bRouter\\??\\s+${name}\\b|\\b${name}\\s*:\\s*Router\\b`).test(getSkeleton(t.file)));
    return up ? routerOf(`${relOf(up.file)}:${up.name}:${name}`) : null;
  };
  const returned = (body) => {
    const skel = getSkeleton(body.file);
    const m = [...skel.slice(...body.range).matchAll(/\breturn\s+(?:this\s*\.\s*)?(\w+)\s*(?:[;}\n]|$)/g)].pop();
    return m ? named(m[1], body.file, body) : null;
  };
  /** The router an expression gives: a variable, or a method that returns one. */
  const routerFrom = (file, range, body) => {
    const text = getSkeleton(file).slice(...range).trim();
    const plain = /^(?:this\s*\.\s*)?(\w+)$/.exec(text);
    if (plain) return named(plain[1], file, body);
    const call = /(?:^|\.)\s*(\w+)\s*\((?:[^()]|\([^()]*\))*\)\s*$/.exec(text);
    if (!call) return null;
    const start = range[0] + getSkeleton(file).slice(...range).lastIndexOf(call[1]);
    const found = calleeAt(file, call[1], start, body);
    return found ? returned(found) : null;
  };
  const calleeAt = (file, name, at, body) => {
    const skel = getSkeleton(file);
    const front = skel.slice(Math.max(0, at - 160), at);
    let cls = '';
    if (/\.\s*$/.test(front)) {
      const receiver = /(?<![\w.)])((?:this\s*\.\s*)?\w+)\s*\.\s*$/.exec(front)?.[1].replace(/^this\s*\.\s*/, '');
      cls = receiver ? (receiver === 'this' ? '' : `${receiver}.`) : /\bnew\s+([A-Z]\w*)\s*\([^;{}]*\)\s*\.\s*$/.exec(front)?.[1] ? `${/\bnew\s+([A-Z]\w*)\s*\([^;{}]*\)\s*\.\s*$/.exec(front)[1]}.` : '?.';
    }
    const x = guards.callees(`${cls}${name}`, body?.type, file)[0];
    if (x) { const r = guards.bodyRange(x); return bodies.find(b => b.file === x.file && b.range[0] === r[0]) || null; }
    return bodies.find(b => b.name === name && !b.type) || null;
  };

  /* ── what is added to them ── */

  const slashed = (text) => text.replace(/:([A-Za-z_]\w*)/g, '{$1}');
  for (const file of uses) {
    const skel = getSkeleton(file);
    const seen = new Set();
    for (const m of skel.matchAll(new RegExp(`(?<![\\w.)])((?:this\\s*\\.\\s*)?[A-Za-z_]\\w*)(?:\\s*\\.\\s*(?:${SHORT}|mountSubRouter)\\s*\\()`, 'g'))) {
      const body = bodyAt(file, m.index);
      const router = named(m[1].replace(/^this\s*\.\s*/, ''), file, body);
      if (!router) continue;
      // The whole chain: router.get("/a").handler(x).handler(y)
      const chain = [];
      let i = m.index + m[1].length;
      for (;;) {
        const link = /^\s*\.\s*(\w+)\s*(?=[({])/.exec(skel.slice(i, i + 200));
        if (!link) break;
        const open = i + link[0].length;
        let end = open - 1;
        const args = [];
        if (skel[open] === '(') { end = balancedRange(skel, open, skel.length)[1]; args.push(...splitArgs(skel, open + 1, end)); }
        const brace = isKotlin(file) && /^[ \t]*\{/.exec(skel.slice(end + 1, end + 40));
        if (brace) { const o = end + brace[0].length; const close = balancedRange(skel, o, skel.length)[1]; args.push([o, close + 1]); end = close; }
        chain.push({ name: link[1], args, at: i + link[0].indexOf(link[1]) });
        i = end + 1;
      }
      let entry = null;
      const flush = () => { if (entry && (entry.handlers.length || entry.sub)) router.entries.push(entry); entry = null; };
      for (const c of chain) {
        if (c.name === 'mountSubRouter') { flush(); router.entries.push({ at: c.at, file, methods: [], path: `${slashed(loosePath(names, file, c.args[0]))}/*`, handlers: [], sub: c.args[1] && routerFrom(file, c.args[1], body), subText: true }); continue; }
        if (c.name in VERB) {
          const verb = VERB[c.name];
          // router.route("/x").get(handler)
          if (entry && !entry.handlers.length && verb && c.args.length && !/^\s*"/.test(skel.slice(...c.args[0]))) { entry.methods.push(verb); entry.handlers.push(...c.args.map(r => resolve(file, r))); continue; }
          flush();
          const args = [...c.args];
          const said = args[0] && /^(?:[\w.]*HttpMethod\s*\.\s*)?(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/.exec(skel.slice(...args[0]).trim());
          if (said) args.shift();
          entry = { at: m.index === c.at ? m.index : c.at, file, methods: verb ? [verb] : said ? [said[1]] : [], path: args[0] ? slashed(loosePath(names, file, args[0])) : null, handlers: [], sub: null };
          continue;
        }
        if (!entry) continue;
        if (c.name === 'path') entry.path = slashed(loosePath(names, file, c.args[0]));
        else if (c.name === 'method') { const v = c.args[0] && /(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*$/.exec(skel.slice(...c.args[0])); if (v) entry.methods.push(v[1]); } else if (/^(?:pathRegex|routeWithRegex)$/.test(c.name)) entry.path = '/{path}';
        else if (/^(?:handler|blockingHandler|respond|coroutineHandler|coHandler|suspendHandler)$/.test(c.name) && c.args.length) entry.handlers.push(resolve(file, c.args[c.args.length - 1].length ? (c.name === 'handler' ? c.args[0] : c.args[c.args.length - 1]) : c.args[0]) || { made: '?' });
        else if (c.name === 'subRouter' && c.args[0]) { entry.sub = routerFrom(file, c.args[0], body); entry.subText = true; }
      }
      flush();
      if (seen.has(m.index)) continue;
      seen.add(m.index);
    }
    // fill(router): the parameter of the method called is the same router
    for (const m of skel.matchAll(/(?<![\w@])([A-Za-z_]\w*)\s*\(/g)) {
      const body = bodyAt(file, m.index);
      const open = m.index + m[0].length - 1;
      if (/^(?:if|for|while|switch|when|catch|return)$/.test(m[1])) continue;
      const args = splitArgs(skel, open + 1, balancedRange(skel, open, skel.length)[1]);
      const given = args.map(r => { const t = /^(?:this\s*\.\s*)?(\w+)$/.exec(skel.slice(...r)); return t ? named(t[1], file, body) : null; });
      if (!given.some(Boolean)) continue;
      const made = /\bnew\s+$/.test(skel.slice(Math.max(0, m.index - 8), m.index)) || (isKotlin(file) && /^[A-Z]/.test(m[1]));
      const target = made ? bodies.find(b => b.name === m[1] && b.type?.name === m[1]) : calleeAt(file, m[1], m.index, body);
      if (!target) continue;
      given.forEach((r, i) => { const p = r && target.params[i] && paramName(target.params[i]); const inner = p && named(p, target.file, target); if (inner && inner !== r) { r.entries.push({ at: m.index, file, methods: [], path: null, handlers: [], sub: inner, same: true }); } });
    }
  }
  // Fields that are set from a parameter: this.router = router
  for (const b of bodies) {
    for (const m of getSkeleton(b.file).slice(...b.range).matchAll(/\bthis\s*\.\s*(\w+)\s*=\s*(\w+)\s*(?:;|\n)/g)) {
      const from = b.params.some(p => paramName(p) === m[2]) && named(m[2], b.file, b);
      const field = from && named(m[1], b.file, { ...b, params: [], range: [0, 0] });
      if (field && field !== from) from.entries.push({ at: b.range[0] + m.index, file: b.file, methods: [], path: null, handlers: [], sub: field, same: true });
    }
  }
  for (const r of routers.values()) {
    r.entries.sort((a, b) => (a.file === b.file ? a.at - b.at : 0));
    for (const e of r.entries) if (e.sub) e.sub.mounted++;
  }

  /* ── judging ── */

  const passes = /\.\s*next\s*\(\s*\)|^\s*next\s*\(\s*\)/;
  const goesOn = (h) => Boolean(h?.range && !h.made && passes.test(getSkeleton(h.file).slice(...h.range)));
  const judge = (h, r) => {
    if (h.made) return LIBRARY.test(h.made) ? { checked: true } : HARMLESS.test(h.made) ? {} : { doubt: /auth|security|permission|token/i.test(h.either || h.made) };
    return guards.judge(h.file, h.range, { path: r.path, relative: r.path, method: r.method, type: h.type, requests: h.params, ...(goesOn(h) ? { passes } : { handler: true }) });
  };
  const labelOf = (h) => h.made || h.name || `at ${relOf(h.file)}:${lineAt(getCode(h.file), h.range[0])}`;
  const covers = (layer, path) => layer.pattern === null || antMatches(layer.pattern, path);
  const isWide = (e) => e.path === null || /\*$/.test(e.path);

  /** The `if`s around the place where something is added to a router. */
  const branchesOf = (e) => {
    if (!e.branches) {
      const range = bodyAt(e.file, e.at)?.range;
      const skel = getSkeleton(e.file);
      e.branches = range && /\b(?:if|else|switch|when)\b/.test(skel.slice(range[0], e.at)) ? branchesAround(skel, range[0], e.at, { returns: true, kotlin: isKotlin(e.file) }).map(b => `${relOf(e.file)}:${b[0]}`) : [];
    }
    return e.branches;
  };
  const walk = (router, prefix, layers, stack, around = []) => {
    if (stack.includes(router) || stack.length > 12) return layers;
    for (const e of router.entries) {
      const branches = [...around, ...branchesOf(e)];
      const pattern = e.path === null ? (prefix === '/' ? null : `${prefix}/**`) : joinUrl(prefix, e.path).replace(/\{[^{}]*\}/g, '*').replace(/\/?\*$/, '/**');
      if (e.sub) {
        const inner = [...layers, ...e.handlers.filter(Boolean).map(h => ({ h, pattern, branches, methods: e.methods }))];
        const after = walk(e.sub, e.same ? prefix : joinUrl(prefix, (e.path || '').replace(/\/?\*$/, '')), inner, [...stack, router], branches);
        if (e.same) layers = after;
        continue;
      }
      if (e.subText) continue;
      const list = e.handlers.filter(Boolean);
      const last = list[list.length - 1];
      // A handler that passes the request on, or one for a whole part, is no route
      const isLayer = last && (goesOn(last) || (last.made && (LIBRARY.test(last.made) || (HARMLESS.test(last.made) && !/^(?:SockJS|GraphQL|GraphiQL|HealthCheck|PrometheusScraping)/.test(last.made)))) || (isWide(e) && (last.made || e.path === null)));
      const mine = list.map(h => ({ h, pattern, branches, methods: e.methods }));
      if (isLayer) { layers = [...layers, ...mine]; continue; }
      for (const method of e.methods.length ? e.methods : ['ANY']) {
        const path = joinUrl(prefix, e.path || '/').replace(/\/\*$/, '/{path}');
        const r = { path, method };
        let doubt = null;
        let answer = null;
        for (const layer of [...layers, ...mine]) {
          if (!layer.h || !covers(layer, path) || (layer.methods.length && method !== 'ANY' && !layer.methods.includes(method)) || (layer.methods.length && method === 'ANY' && !mine.includes(layer))) continue;
          const v = judge(layer.h, r);
          if (v.checked && layer.branches.some(b => !branches.includes(b))) { doubt ||= { auth: 'unknown', evidence: `middleware ${labelOf(layer.h)} is only added under a condition` }; continue; }
          if (v.checked) { answer = { auth: 'protected', evidence: `handler ${labelOf(layer.h)}` }; break; }
          if (v.doubt) doubt ||= { auth: 'unknown', evidence: `middleware ${labelOf(layer.h)} checks the caller, but not provably on every path` };
        }
        answer ||= doubt;
        ctx.routedFiles?.add(e.file);
        route({ file: e.file, line: lineAt(getCode(e.file), e.at), framework: 'Vert.x', method, path, auth: answer?.auth || 'unprotected', evidence: answer?.evidence || 'no auth check found', fix: FIX });
      }
    }
    return layers;
  };
  for (const r of routers.values()) if (!r.mounted) walk(r, '/', [], []);
  return findings;
}
