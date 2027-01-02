import { balancedRange, getCode, getSkeleton, isTestPath, lineAt } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';
import { createReporter, joinUrl } from './report.js';
import { createJvmGuards } from './jvmGuards.js';
import { createJvmHandlers, loosePath } from './jvmHandlers.js';
import { createJvmProject, plain } from './jvmProject.js';
import { splitArgs } from './jvmSource.js';

/**
 * http4k: an application is an expression, so it is read as one. `"/x" bind GET to handler`, `routes(...)`,
 * `filter.then(...)` and `contract { }` give lists of routes; names stand for what they are assigned or return.
 */

const VERBS = /^(?:Method\s*\.\s*)?(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|PURGE)$/;
/** Filters and securities of http4k that answer 401 themselves. */
const LIBRARY = /\bServerFilters\s*\.\s*(?:BasicAuth|BearerAuth|ApiKeyAuth|AwsAuth|DigestAuth)\b|\b(?:ApiKeySecurity|BasicAuthSecurity|BearerAuthSecurity|OAuthSecurity|AuthCodeOAuthSecurity|ImplicitOAuthSecurity|ClientCredentialsOAuthSecurity|OpenIdConnectSecurity|UserCredentialsOAuthSecurity|RefreshTokenSecurity)\b|\.\s*authFilter\b/;
const HARMLESS = /\b(?:ServerFilters\s*\.\s*(?:Cors|CatchAll|CatchLensFailure|GZip\w*|InitialiseRequestContext|SetContentType|RequestTracing|CopyHeaders|HandleRemoteRequestFailed|ReplaceResponseContentsWithStaticFile|Micrometer\w*|OpenTelemetry\w*)|DebuggingFilters|ResponseFilters|CachingFilters|MicrometerMetrics|TrafficFilters|NoSecurity|PrintRequest\w*)\b/;
const FIX = 'Put a filter that refuses unknown callers in front of it: ServerFilters.BearerAuth { ... }.then(routes(...)), or a security in the contract.';

export function scanHttp4k(files, ctx) {
  const own = files.filter(f => (f.ext === '.kt' || f.ext === '.java') && !isTestPath(relOf(f)));
  const uses = own.filter(f => f.ext === '.kt' && /\borg\.http4k\b/.test(getSkeleton(f) || ''));
  if (!uses.length) return [];
  const { route, findings } = createReporter(ctx);
  const jvm = createJvmProject(files, own, ctx);
  const { names } = jvm;
  const guards = createJvmGuards(names);
  const handlers = createJvmHandlers(jvm, guards);
  const { typeAt } = handlers;
  const ADDS = /\broutes\s*\(|\bbind\b|\bbindContract\b|\bcontract\s*[({]/;

  /* ── expressions ── */

  const trim = (skel, [a, b]) => { while (a < b && /[\s;]/.test(skel[a])) a++; while (b > a && /[\s;,]/.test(skel[b - 1])) b--; return [a, b]; };
  /** Without the brackets around the whole. */
  const bare = (skel, r) => { r = trim(skel, r); while (skel[r[0]] === '(' && balancedRange(skel, r[0], r[1])[1] === r[1] - 1) r = trim(skel, [r[0] + 1, r[1] - 1]); return r; };
  /** The words outside of brackets that join an expression: [{ word, at, end }] */
  const joints = (skel, [from, to]) => {
    const out = [];
    for (let i = from; i < to; i++) {
      if ('([{'.includes(skel[i])) { i = balancedRange(skel, i, to)[1]; continue; }
      if (skel[i] === '"') { const e = skel.indexOf('"', i + 1); i = e === -1 ? to : e; continue; }
      if (/\w/.test(skel[i - 1] || ' ')) continue;
      const m = /^(bindContract|bind|to|meta|by)\b(?!\s*[=(.,)])|^(bindContract|bind|to|meta)(?=\s*\()/.exec(skel.slice(i, i + 13));
      if (m && i > from) { out.push({ word: m[1] || m[2], at: i, end: i + m[0].length }); i += m[0].length - 1; }
    }
    return out;
  };
  /** The links of a chain: a.then(b).withFilter(c) -> [{ name: null, range }, { name: 'then', args }, ...] */
  const links = (skel, [from, to]) => {
    const out = [];
    let start = from;
    let name = null;
    for (let i = from; i <= to; i++) {
      if (i < to && '([{'.includes(skel[i])) {
        i = balancedRange(skel, i, to)[1];
        continue;
      }
      const next = i < to && /^\s*\??\.\s*(then|withFilter|withBasePath|withHostPattern|asServer|start|withNotFoundHandler|let|also|apply|filter)\s*(?=[({])/.exec(skel.slice(i, i + 80));
      if (i === to || next) {
        out.push({ name, range: [start, i] });
        if (!next) break;
        name = next[1];
        start = i + next[0].length;
        i = start - 1;
      }
    }
    return out;
  };
  const inside = (skel, [a, b]) => { const [x, y] = trim(skel, [a, b]); return skel[x] === '(' ? splitArgs(skel, x + 1, balancedRange(skel, x, y)[1]) : [[x, y]]; };

  const used = new Set();
  const memo = new Map();
  /** The routes an expression gives: [{ method, path, at, file, handler, filters }] */
  const read = (file, range, depth = 0) => {
    const skel = getSkeleton(file);
    range = bare(skel, range);
    const key = `${relOf(file)}:${range[0]}:${range[1]}`;
    if (memo.has(key)) return memo.get(key);
    memo.set(key, []);
    const out = depth > 25 || range[0] >= range[1] ? [] : readIt(file, range, depth);
    memo.set(key, out);
    return out;
  };
  /** GET, Method.GET, or the name an import gives it */
  const verbAt = (file, range) => {
    const skel = getSkeleton(file);
    const text = skel.slice(...range);
    const verb = VERBS.exec(text)?.[1];
    if (verb || !/^\w+$/.test(text)) return verb || null;
    return new RegExp(`\\bimport\\s+org\\.http4k\\.core\\.Method\\.([A-Z]+)\\s+as\\s+${text}\\b`).exec(skel)?.[1] || null;
  };
  const pathText = (file, range) => {
    // "/users" / Path.int().of("id")
    const skel = getSkeleton(file);
    const parts = [];
    let start = range[0];
    for (let i = range[0]; i <= range[1]; i++) {
      if (i < range[1] && '([{'.includes(skel[i])) { i = balancedRange(skel, i, range[1])[1]; continue; }
      if (i < range[1] && skel[i] === '"') { const e = skel.indexOf('"', i + 1); if (e !== -1) i = e; continue; }
      if (i === range[1] || skel[i] === '/') { parts.push(trim(skel, [start, i])); start = i + 1; }
    }
    return joinUrl(...parts.map(r => { const of = /\.\s*of\s*\(\s*("[^"]*")/.exec(skel.slice(...r)); return of ? `{${/"([^"]*)"/.exec(getCode(file).slice(...r).slice(of.index))[1]}}` : plain(loosePath(names, file, r)); }));
  };
  const readIt = (file, range, depth) => {
    const skel = getSkeleton(file);
    const all = joints(skel, range);
    const binding = all.find(j => j.word === 'bind' || j.word === 'bindContract');
    if (binding) {
      const meta = all.find(j => j.word === 'meta' && j.at < binding.at);
      // Tool(...) bind { }: the tools of an MCP server have no path
      if (/^(?!Path\b)[A-Z][\w.]*\s*\(/.test(skel.slice(...range)) || /\bmcp\b/i.test(skel.slice(0, 3000).match(/^import.*$/gm)?.join() || '')) return [];
      const left = trim(skel, [range[0], meta ? meta.at : binding.at]);
      if (binding.word === 'bind' && !skel.slice(...left).includes('"') && names.textOf(file, ...left) === null && !/path|url|uri|root|prefix|getenv/i.test(skel.slice(...left))) return [];
      const path = pathText(file, trim(skel, [range[0], meta ? meta.at : binding.at]));
      const to = all.find(j => j.word === 'to' && j.at > binding.at);
      const filters = [];
      const secured = meta && /\bsecurity\s*=\s*([^\n;]+)/.exec(skel.slice(meta.end, binding.at));
      if (secured) { const s = meta.end + secured.index + secured[0].length - secured[1].length; filters.push({ file, range: [s, s + secured[1].length], replaces: true }); }
      const at = range[0];
      if (to) {
        const verb = verbAt(file, bare(skel, [binding.end, to.at]));
        if (!verb && binding.word === 'bindContract') return [];
        return [{ method: verb || 'ANY', path, at, file, handler: [to.end, range[1]], filters, contract: binding.word === 'bindContract' }];
      }
      const rest = bare(skel, [binding.end, range[1]]);
      const verb = verbAt(file, rest);
      if (verb) return [{ method: verb, path, at, file, handler: null, filters }];
      const inner = read(file, rest, depth + 1);
      if (inner.length) return inner.map(r => ({ ...r, path: joinUrl(path, r.path), at: r.path === '' ? at : r.at }));
      return /^(?:static|singlePageApp|ResourceLoader|websockets|sse)\b/.test(skel.slice(...rest)) || !isHandler(file, rest) ? [] : [{ method: 'ANY', path, at, file, handler: rest, filters }];
    }
    // GET to handler, inside of "/x" bind routes(...)
    const pair = all.find(j => j.word === 'to');
    const verb = pair && verbAt(file, bare(skel, [range[0], pair.at]));
    if (verb) return [{ method: verb, path: '', at: range[0], file, handler: [pair.end, range[1]], filters: [] }];
    if (pair) return [];
    const chain = links(skel, range);
    if (chain.length > 1) {
      let routes = null;
      let filters = [{ file, range: chain[0].range }];
      const first = read(file, chain[0].range, depth + 1);
      if (first.length) { routes = first; filters = []; }
      for (const link of chain.slice(1)) {
        const args = inside(skel, link.range);
        if (link.name === 'then' && args[0]) {
          const next = routes ? [] : read(file, args[0], depth + 1);
          if (next.length) routes = next.map(r => ({ ...r, filters: [...filters, ...r.filters] }));
          else if (!routes) filters.push({ file, range: args[0] });
        } else if ((link.name === 'withFilter' || link.name === 'filter') && args[0] && routes) routes = routes.map(r => ({ ...r, filters: [{ file, range: args[0] }, ...r.filters] }));
        else if (link.name === 'withBasePath' && args[0] && routes) routes = routes.map(r => ({ ...r, path: joinUrl(loosePath(names, file, args[0]), r.path) }));
      }
      return routes || [];
    }
    const text = skel.slice(...range);
    const list = /^(?:\w+\s*\.\s*)?(?:routes|listOf|arrayOf|poly|setOf)\s*\(/.exec(text);
    if (list) {
      const open = range[0] + list[0].length - 1;
      return splitArgs(skel, open + 1, balancedRange(skel, open, range[1])[1]).flatMap(r => read(file, skel[r[0]] === '*' ? [r[0] + 1, r[1]] : r, depth + 1));
    }
    if (/^contract\s*[({]/.test(text)) return readContract(file, range, depth);
    const named = /^(?:this\s*\.\s*)?((?:[A-Za-z_]\w*\s*\.\s*)?[A-Za-z_]\w*)\s*(\(|$)/.exec(text);
    if (named) return stands(file, named[1].replace(/\s/g, ''), named[2] === '(', range, depth);
    return [];
  };
  const readContract = (file, range, depth) => {
    const skel = getSkeleton(file);
    const open = skel.indexOf(skel.slice(range[0]).match(/[({]/)[0], range[0]);
    const close = balancedRange(skel, open, range[1])[1];
    if (skel[open] === '(') {
      const args = splitArgs(skel, open + 1, close);
      const lock = args.find(r => /Security\b/.test(skel.slice(...r)) && !ADDS.test(skel.slice(...r)));
      return args.flatMap(r => read(file, r, depth + 1)).map(r => ({ ...r, filters: lock && !r.filters.some(f => f.replaces) ? [{ file, range: lock }, ...r.filters] : r.filters }));
    }
    const out = [];
    let lock = null;
    for (const m of skel.slice(open + 1, close).matchAll(/\b(routes|security)\s*(\+?=)\s*/g)) {
      const from = open + 1 + m.index + m[0].length;
      const to = endOf(skel, from, close);
      if (m[1] === 'security') lock = { file, range: [from, to] }; else out.push(...read(file, [from, to], depth + 1));
    }
    return out.map(r => ({ ...r, filters: lock && !r.filters.some(f => f.replaces) ? [lock, ...r.filters] : r.filters }));
  };
  /** Where a Kotlin expression that begins at `from` ends. */
  const endOf = (skel, from, limit) => {
    let i = from;
    for (; i < limit; i++) {
      if ('([{'.includes(skel[i])) { i = balancedRange(skel, i, limit)[1]; continue; }
      if (skel[i] === ';' || skel[i] === '}' || skel[i] === ')') break;
      if (skel[i] === '\n' && !/^\s*(?:[.?]|(?:bind|bindContract|to|meta)\b)/.test(skel.slice(i, i + 200)) && !/(?:[=(,+]|\b(?:bind|bindContract|to|meta|by))\s*$/.test(skel.slice(Math.max(from, i - 30), i)) && skel.slice(from, i).trim()) break;
    }
    return i;
  };
  /** The expressions a piece of code gives back. */
  const given = (body) => {
    const skel = getSkeleton(body.file);
    if (body.expression) return [body.range];
    const returns = [...skel.slice(...body.range).matchAll(/\breturn(?:@\w+)?\s+/g)].map(m => { const s = body.range[0] + m.index + m[0].length; return [s, endOf(skel, s, body.range[1])]; });
    return returns;
  };
  const bodyOfMethod = (t, m) => {
    const skel = getSkeleton(t.file);
    if (m.body) return { file: t.file, range: guards.bodyRange({ m, file: t.file }) };
    const eq = /^\s*(?::\s*[\w<>.?, ()->]+?)?\s*=\s*/.exec(skel.slice(m.params[1] + 1, m.params[1] + 300));
    return eq ? { file: t.file, range: [m.params[1] + 1 + eq[0].length, endOf(skel, m.params[1] + 1 + eq[0].length, t.close)], expression: true } : null;
  };
  /** What a name stands for: a value, a function, or an object that is itself a handler. */
  const stands = (file, name, called, range, depth) => {
    const [last, on] = name.split('.').reverse();
    const type = typeAt(file, range[0]);
    const use = (f, r) => { used.add(`${relOf(f)}:${trim(getSkeleton(f), r)[0]}`); return read(f, r, depth + 1); };
    if (called) {
      const owner = on ? guards.typeOfName(on, file) : type;
      for (const t of owner ? guards.above(owner) : []) { const m = t.methods.find(x => x.name === last); const b = m && bodyOfMethod(t, m); if (b) return given(b).flatMap(r => use(t.file, r)); }
      const top = handlers.topLevel(last, file);
      if (top) return given(top).flatMap(r => use(top.file, r));
    }
    const t = !on || called ? names.typeNamed(last, file) : null;
    if (t && /^(?:class|object)$/.test(t.kind)) {
      // class Api(...) : HttpHandler by routes(...), or with operator fun invoke()
      const by = /\bby\s+/.exec(getSkeleton(t.file).slice(...t.header));
      if (by) { const s = t.header[0] + by.index + by[0].length; return use(t.file, [s, t.header[1]]); }
      return t.methods.filter(m => /^(?:invoke|routes|route|app|api)$/.test(m.name)).slice(0, 1).flatMap(m => { const b = bodyOfMethod(t, m); return b ? given(b).flatMap(r => use(t.file, r)) : []; });
    }
    if (called) return [];
    const owner = on ? guards.typeOfName(on, file) : null;
    if (on && !owner) return [];
    const places = owner ? [[owner.file, owner]] : [[file, null], ...own.filter(f => f !== file && f.ext === '.kt' && samePackage(f, file, last)).map(f => [f, null])];
    for (const [f, holder] of places) {
      const v = declared(last, f, holder);
      if (v && !(f === file && v[0] <= range[0] && range[0] < v[1])) return use(f, v);
    }
    return [];
  };
  const packageOf = (f) => /^\s*package\s+([\w.]+)/m.exec(getSkeleton(f))?.[1] || '';
  const samePackage = (f, file, name) => packageOf(f) === packageOf(file) || new RegExp(`\\bimport\\s+${packageOf(f).replace(/\./g, '\\.')}\\.(?:${name}\\b|\\*)`).test(getSkeleton(file));
  const declared = (name, file, holder) => {
    const skel = getSkeleton(file);
    for (const m of skel.matchAll(new RegExp(`\\bval\\s+${name}\\s*(?::\\s*[\\w<>.?, ()->]+?)?\\s*(?:=(?!=)|by\\s+lazy\\s*\\{|\\s+get\\s*\\(\\s*\\)\\s*=)\\s*`, 'g'))) {
      if (holder && !(holder.open < m.index && m.index < holder.close)) continue;
      const s = m.index + m[0].length;
      return [s, endOf(skel, s, skel.length)];
    }
    return null;
  };
  const isHandler = (file, range) => { const t = getSkeleton(file).slice(...range); return /^\{|^::|^\w+::|Handler\b/.test(t) || /^[\w.]+(?:\(|$)/.test(t); };

  /* ── roots: expressions that no other expression names ── */

  const roots = [];
  for (const file of uses) {
    const skel = getSkeleton(file);
    if (!ADDS.test(skel)) continue;
    const seen = [];
    const add = (s, e) => { const r = trim(skel, [s, e]); if (r[0] < r[1] && ADDS.test(skel.slice(...r)) && !seen.some(x => x[0] <= r[0] && r[0] < x[1])) { seen.push(r); roots.push({ file, range: r }); } };
    for (const m of skel.matchAll(/\bval\s+\w+\s*(?::\s*[\w<>.?, ()->]+?)?\s*=(?!=)\s*|\breturn(?:@\w+)?\s+|\)\s*(?::\s*[\w<>.?, ()->]+?)?\s*=(?!=)\s*|\bHttpHandler\s+by\s+/g)) { const s = m.index + m[0].length; add(s, endOf(skel, s, skel.length)); }
    // main() { routes(...).asServer(...) }
    for (const m of skel.matchAll(/(?:^|[\n;{]\s*)(?=[\w"(])(?=[^\n]*(?:\broutes\s*\(|\bthen\s*\(|\bcontract\s*[({]))/g)) { const s = m.index + m[0].length; if (!seen.some(x => x[0] <= s && s < x[1]) && !/^(?:val|var|fun|import|class|return|routes\s*\+?=)\b/.test(skel.slice(s, s + 20))) add(s, endOf(skel, s, skel.length)); }
  }
  const found = roots.map(r => ({ ...r, routes: read(r.file, r.range) }));

  /* ── judging ── */

  const judgeFilter = (f, r) => {
    const skel = getSkeleton(f.file);
    let text = skel.slice(...f.range);
    let place = f;
    for (let i = 0; i < 4; i++) {
      if (/^\s*NoSecurity\b/.test(text)) return {};
      // if (enabled) ServerFilters.BearerAuth(...) else Filter.NoOp
      if (/^[\s(]*(?:if|when)\s*[({]/.test(text)) return /auth|secur|token|login/i.test(text) ? { doubt: true, label: 'one of two filters' } : {};
      const known = LIBRARY.exec(text);
      if (known) {
        const label = known[0].replace(/\s/g, '').replace(/^ServerFilters\./, '');
        // BearerAuth { true }, BasicAuth("realm") { it.user.isNotBlank() }
        const asks = /^\s*(?:\((?:[^(){}]|\([^()]*\))*(?:\)\s*)?)?(\{[\s\S]*)$/.exec(text.slice(known.index + known[0].length))?.[1];
        const says = asks && asks.slice(1, balancedRange(asks, 0, asks.length)[1]).replace(/^[^{}()]*->/, '').trim();
        if (says === 'true') return {};
        return says && !says.replace(/\w+(?:\.\w+)*\s*\.\s*(?:(?:isNotBlank|isNotEmpty|isNullOrBlank|isNullOrEmpty|isBlank|isEmpty|length|count)\s*(?:\(\s*\))?|(?:startsWith|endsWith|contains|matches)\s*\(\s*"[^"]*"\s*\))|\w+\s*!=\s*null|[\s!&|<>=\d]/g, '') ? { doubt: true, label } : { checked: true, label };
      }
      if (HARMLESS.test(text)) return {};
      const name = /^\s*(?:[A-Za-z_]\w*\s*\.\s*)?([A-Za-z_]\w*)\s*(\([\s\S]*\))?\s*$/.exec(text);
      if (!name || /^Filter$/.test(name[1])) break;
      const type = typeAt(place.file, place.range[0]);
      const m = name[2] && type && guards.above(type).flatMap(t => t.methods.filter(x => x.name === name[1]).map(x => [t, x]))[0];
      const top = name[2] && !m ? handlers.topLevel(name[1], place.file) : null;
      const body = m ? bodyOfMethod(...m) : top;
      const at = body ? given(body)[0] && [body.file, given(body)[0]] : own.filter(x => x.ext === '.kt').map(x => [x, declared(name[1], x, null)]).find(x => x[1] && (x[0] === place.file || samePackage(x[0], place.file, name[1])));
      if (!at) {
        const t = names.typeNamed(name[1], place.file);
        const invoke = t?.methods.find(x => x.name === 'invoke');
        const b = invoke && bodyOfMethod(t, invoke);
        const inner = b && (given(b)[0] || b.range);
        if (!inner) return /auth|secur|token|login/i.test(name[1]) ? { doubt: true, label: name[1] } : {};
        place = { file: t.file, range: inner, label: name[1] };
      } else place = { file: at[0], range: at[1], label: name[1] };
      text = getSkeleton(place.file).slice(...place.range);
    }
    // Filter { next -> { request -> ... } }
    const s = getSkeleton(place.file);
    const start = s.indexOf('{', place.range[0]);
    if (start === -1 || start >= place.range[1]) return {};
    const outer = handlers.lambda(place.file, [start, place.range[1]]);
    const nested = outer && handlers.lambda(place.file, outer.range);
    if (!nested) return {};
    const next = outer.params[0] || 'next';
    const v = guards.judge(place.file, nested.range, { path: r.path, relative: r.path, method: r.method, type: nested.type, requests: nested.params, passes: new RegExp(`\\b${next}\\s*(?:\\(|\\.\\s*invoke\\s*\\()`) });
    return { ...v, label: place.label || 'a filter' };
  };
  for (const root of found) {
    if (used.has(`${relOf(root.file)}:${root.range[0]}`)) continue;
    for (const r of root.routes) {
      let answer = null;
      let doubt = null;
      for (const f of r.filters) {
        const v = judgeFilter(f, r);
        if (v.checked) { answer = { auth: 'protected', evidence: `filter ${v.label}` }; break; }
        if (v.doubt) doubt ||= { auth: 'unknown', evidence: `middleware ${v.label} checks the caller, but not provably on every path` };
      }
      // to authFilter.then { ... }
      const steps = r.handler ? links(getSkeleton(r.file), bare(getSkeleton(r.file), r.handler)) : [];
      if (!answer && steps.length > 1 && steps.slice(1).every(s => s.name === 'then')) {
        for (const s of steps.slice(0, -1)) {
          const v = judgeFilter({ file: r.file, range: inside(getSkeleton(r.file), s.range)[0] || s.range }, r);
          if (v.checked) { answer = { auth: 'protected', evidence: `filter ${v.label}` }; break; }
          if (v.doubt) doubt ||= { auth: 'unknown', evidence: `middleware ${v.label} checks the caller, but not provably on every path` };
        }
      }
      const h = !answer && r.handler ? handlers.resolve(r.file, steps.length > 1 ? inside(getSkeleton(r.file), steps[steps.length - 1].range)[0] : r.handler) : null;
      if (h?.range && !h.made) {
        const v = guards.judge(h.file, h.range, { path: r.path, relative: r.path, method: r.method, handler: true, type: h.type, requests: h.params });
        if (v.checked) answer = { auth: 'protected', evidence: 'checked in the handler' };
        else if (v.doubt) doubt ||= { auth: 'unknown', evidence: 'the handler looks at the caller, but not provably on every path' };
      }
      answer ||= doubt;
      ctx.routedFiles?.add(r.file);
      route({ file: r.file, line: lineAt(getCode(r.file), r.at), framework: 'http4k', method: r.method, path: joinUrl(r.path), auth: answer?.auth || 'unprotected', evidence: answer?.evidence || 'no auth check found', fix: FIX });
    }
  }
  return findings;
}
