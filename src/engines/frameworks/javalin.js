import { balancedRange, getCode, getSkeleton, isTestPath, lineAt } from '../../utils/fileContext.js';
import { branchesAround } from '../../utils/branches.js';
import { globMatches } from '../../utils/linearGlob.js';
import { relOf } from './jsSource.js';
import { createReporter, joinUrl } from './report.js';
import { createJvmGuards } from './jvmGuards.js';
import { chainOf, createJvmHandlers, loosePath } from './jvmHandlers.js';
import { createJvmProject } from './jvmProject.js';
import { isKotlin, splitArgs, typesOf } from './jvmSource.js';

/**
 * Javalin and Spark in Java and Kotlin: routes on the application object or through static imports, in groups that
 * are followed into the methods that fill them. `before` handlers and the access manager of Javalin are judged by
 * what they do with a caller who is not signed in.
 */

const VERB = { get: 'GET', post: 'POST', put: 'PUT', patch: 'PATCH', delete: 'DELETE', head: 'HEAD', options: 'OPTIONS', any: 'ANY', sse: 'GET' };
const CALL = /(?<![\w@])([A-Za-z_]\w*)\s*(?=[({])/g;
const OPEN_ROLE = /(?:^|_|\.)(?:ANYONE|ANY|PUBLIC|OPEN|GUEST|ANONYMOUS|UNAUTHENTICATED|UNAUTHORIZED|EVERYONE|NOBODY|NONE|LOGGED_OUT)$/i;
const FIX = { Javalin: 'Refuse the request in a before handler that covers the path (throw new UnauthorizedResponse()), or in the access manager.', Spark: 'Refuse the request in a before filter that covers the path (halt(401)).' };
const CRUD = [['GET', 'getAll', ''], ['POST', 'create', ''], ['GET', 'getOne', 1], ['PATCH', 'update', 1], ['DELETE', 'delete', 1]];

/** "/staff/*" and "/staff/{id}/x" against the path of a route. */
const covers = (pattern, path) => globMatches(pattern, path);

export function scanJavalin(files, ctx) {
  const own = files.filter(f => (f.ext === '.java' || f.ext === '.kt') && !isTestPath(relOf(f)));
  const kindOf = (f) => { const s = getSkeleton(f) || ''; return /\bio\.javalin\b/.test(s) ? 'Javalin' : /\bimport\s+(?:static\s+)?spark\.(?:\*|Spark\b|Service\b|Route|Request\b|Filter\b)/.test(s) ? 'Spark' : null; };
  const kinds = new Map(own.map(f => [f, kindOf(f)]));
  if (![...kinds.values()].some(Boolean)) return [];
  const { route, findings } = createReporter(ctx);
  const jvm = createJvmProject(files, own, ctx);
  const { names } = jvm;
  const guards = createJvmGuards(names);
  const handlers = createJvmHandlers(jvm, guards);
  const { resolve, typeAt } = handlers;

  /* ── reading ── */

  const isApp = (name, file) => {
    const skel = getSkeleton(file);
    return new RegExp(`\\b(?:Javalin|JavalinConfig|RouterConfig|Service|JavalinDefaultRoutingApi|JavalinDefaultRouting)\\??\\s+${name}\\b|\\b${name}\\s*:\\s*(?:Javalin|Service)\\b|\\b${name}\\s*=\\s*(?:io\\.javalin\\.)?(?:Javalin\\s*[.(]|Service\\s*\\.\\s*ignite|ignite\\s*\\()`).test(skel);
  };
  const statics = new Map();
  const isStatic = (file) => {
    if (!statics.has(file)) statics.set(file, /\bimport\s+(?:static\s+)?(?:io\.javalin\.apibuilder\.ApiBuilder|spark\.Spark)\s*\.\s*[\w*]/.test(getSkeleton(file)));
    return statics.get(file);
  };
  /** The bracket and the trailing Kotlin lambda of a call: { args: [ranges], end } */
  const argsAt = (file, at) => {
    const skel = getSkeleton(file);
    let end = at;
    const args = [];
    if (skel[at] === '(') { end = balancedRange(skel, at, skel.length)[1]; args.push(...splitArgs(skel, at + 1, end)); }
    if (isKotlin(file)) {
      let next = skel[at] === '{' ? at : end + 1;
      while (/[ \t]/.test(skel[next] || '')) next++;
      if (skel[next] === '{') { const close = balancedRange(skel, next, skel.length)[1]; args.push([next, close + 1]); end = close; }
    }
    return { args, end };
  };
  const direct = (file, range) => {
    const text = getSkeleton(file).slice(...range);
    return isStatic(file) ? /\b(?:get|post|put|patch|delete|crud|path|before|sse|any)\s*[({]/.test(text) : [...text.matchAll(/\b(\w+)\s*\.\s*(?:get|post|put|patch|delete|before|routes|apiBuilder|any)\s*[({]/g)].some(m => isApp(m[1], file)) || (/\bJavalin\s*\.\s*create/.test(text) && /[)}]\s*\.\s*(?:get|post|put|patch|delete|before|routes)\s*[({]/.test(text));
  };
  const fills = new Map();
  /** Whether a piece of code adds routes, itself or through what it calls. */
  const adds = (body, depth = 0) => {
    const key = `${relOf(body.file)}:${body.range[0]}`;
    if (fills.has(key)) return fills.get(key);
    fills.set(key, false);
    const found = Boolean(kinds.get(body.file)) && direct(body.file, body.range) || (depth < 5 && calledBy(body).some(b => adds(b, depth + 1)));
    fills.set(key, found);
    return found;
  };
  const constructorOf = (t) => {
    const skel = getSkeleton(t.file);
    const m = new RegExp(`\\b${t.name}\\s*\\(`, 'g');
    for (let x; (x = m.exec(skel.slice(0, t.close)));) {
      if (x.index < t.open) continue;
      const close = balancedRange(skel, x.index + x[0].length - 1, skel.length)[1];
      const o = /^\s*(?:throws\s+[\w.,\s]+)?\{/.exec(skel.slice(close + 1, close + 200));
      if (o) { const start = close + o[0].length; return { file: t.file, range: [start + 1, balancedRange(skel, start, skel.length)[1]], params: [], type: t }; }
    }
    const init = isKotlin(t.file) && /\binit\s*\{/.exec(skel.slice(t.open, t.close));
    if (!init) return null;
    const start = t.open + init.index + init[0].length - 1;
    return { file: t.file, range: [start + 1, balancedRange(skel, start, skel.length)[1]], params: [], type: t };
  };
  const calleeAt = (file, m, type) => {
    const skel = getSkeleton(file);
    const made = /^[A-Z]/.test(m[1]) && (isKotlin(file) || /\bnew\s+$/.test(skel.slice(Math.max(0, m.index - 8), m.index)));
    if (made) { const t = names.typeNamed(m[1], file); return t ? constructorOf(t) : null; }
    const receiver = /(?<![\w.)])((?:this\s*\.\s*)?\w+)\s*\.\s*$/.exec(skel.slice(Math.max(0, m.index - 80), m.index))?.[1].replace(/^this\s*\.\s*/, '');
    const x = guards.callees(`${receiver && receiver !== 'this' ? `${receiver}.` : receiver ? '' : chainOf(skel, m.index)}${m[1]}`, type, file)[0];
    if (x) return { file: x.file, range: guards.bodyRange(x), params: [], type: x.t };
    return isKotlin(file) && (!receiver || isApp(receiver, file)) ? handlers.topLevel(m[1], file) : null;
  };
  const calledBy = (body) => {
    const text = getSkeleton(body.file).slice(...body.range);
    return [...text.matchAll(CALL)].map(m => { const hit = [m[0], m[1]]; hit.index = body.range[0] + m.index; return calleeAt(body.file, hit, body.type); }).filter(Boolean);
  };

  /* ── walking ── */

  const apps = [];
  const visited = new Set();
  const pathOf = (file, range) => loosePath(names, file, range).replace(/:([A-Za-z_]\w*)/g, '{$1}').replace(/<([A-Za-z_][\w-]*)>/g, '{$1}');
  const isText = (file, r) => { const t = getSkeleton(file).slice(...r).trim(); return /^"/.test(t) || (/^[\w.]+(?:\s*\+|$)/.test(t) && names.textOf(file, ...r) !== null) || (/^[A-Za-z_][\w.]*\s*\+\s*/.test(t)); };

  const walk = (body, state, depth) => {
    const { file, range, type } = body;
    const key = `${relOf(file)}:${range[0]}`;
    if (depth > 12 || state.stack.includes(key)) return;
    state = { ...state, stack: [...state.stack, key] };
    visited.add(key);
    const kind = kinds.get(file);
    const skel = getSkeleton(file);
    const ends = new Set();
    // The `if`s around a place, with those around the calls that lead here
    const held = /\b(?:if|switch|when|else)\b/.test(skel.slice(...range));
    const branchesAt = (at) => (held ? [...state.branches, ...branchesAround(skel, range[0], at, { returns: true, kotlin: isKotlin(file) }).map(b => `${key}:${b[0]}`)] : state.branches);
    CALL.lastIndex = 0;
    const hits = [...skel.slice(...range).matchAll(CALL)];
    let skip = range[0];
    for (const hit of hits) {
      const at = range[0] + hit.index;
      if (at < skip) continue;
      const m = [hit[0], hit[1]];
      m.index = at;
      const name = hit[1];
      const open = at + hit[0].length;
      const before = skel.slice(Math.max(range[0], at - 120), at);
      const receiver = /(?<![\w.)}])((?:this\s*\.\s*)?\w+(?:\s*\.\s*router)?)\s*\.\s*$/.exec(before)?.[1].replace(/^this\s*\.\s*/, '');
      const chained = !receiver && /[)}]\s*\.\s*$/.test(before) && ends.has(at - /\s*\.\s*$/.exec(before)[0].length - 1);
      const free = !receiver && !/\.\s*$/.test(before);
      const mine = kind && (chained || (free && isStatic(file)) || (free && isKotlin(file) && state.receiver) || (receiver && (/^(?:ApiBuilder|Spark)$/.test(receiver) || isApp(receiver.split('.')[0].trim(), file) || (/^(?:config|cfg|it)\.router$/.test(receiver.replace(/\s/g, ''))) || (receiver === 'router' && name === 'apiBuilder'))));
      if (/^(?:if|for|while|switch|when|catch|return|synchronized)$/.test(name)) continue;
      const { args, end } = argsAt(file, open);
      if (receiver === 'Javalin' && /^create/.test(name)) {
        const inner = args[0] && handlers.lambda(file, args[0]);
        const context = inner && /\bcontextPath\s*=\s*([^;\n]+)/.exec(skel.slice(...inner.range));
        if (context) { const s = inner.range[0] + context.index + context[0].length - context[1].length; state.app.root = names.textOf(file, s, s + context[1].trimEnd().length) || ''; }
        const manager = inner && /\baccessManager\s*(?=[({])/.exec(skel.slice(...inner.range));
        if (manager) setManager(file, argsAt(file, inner.range[0] + manager.index + manager[0].length).args[0], state);
        ends.add(end);
        continue;
      }
      if (mine) {
        ends.add(end);
        if (name === 'path') { const inner = args[1] && resolve(file, args[1]); if (inner?.range && !inner.made) walk(inner, { ...state, branches: branchesAt(at), prefix: joinUrl(state.prefix, pathOf(file, args[0])) }, depth + 1); skip = end; continue; }
        if (name === 'routes' || name === 'apiBuilder') { const inner = args[0] && groupOf(file, args[0]); if (inner) walk(inner, { ...state, branches: branchesAt(at) }, depth + 1); skip = end; continue; }
        if (name === 'accessManager') { setManager(file, args[0], state); skip = end; continue; }
        if (/^(?:before|beforeMatched)$/.test(name) && args.length) {
          const texts = args.filter((r, i) => i < args.length - 1 || !isKotlin(file)).filter(r => isText(file, r));
          const handler = args.find(r => !texts.includes(r));
          if (handler) state.app.befores.push({ at, file, name, branches: branchesAt(at), pattern: texts.length ? joinUrl(state.prefix, pathOf(file, texts[0])) : state.prefix === '/' ? null : `${state.prefix}*`, handler: resolve(file, handler) });
          skip = end;
          continue;
        }
        if (name === 'crud') { addCrud(file, at, args, state); skip = end; continue; }
        const added = /^add(?:Http)?Handler$/.test(name) && /\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*$/.exec(args[0] ? skel.slice(...args[0]) : '');
        if (VERB[name] || added) {
          const rest = added ? args.slice(1) : args;
          const text = rest[0] && isText(file, rest[0]) ? pathOf(file, rest[0]) : '';
          const others = text || (rest[0] && isText(file, rest[0])) ? rest.slice(1) : rest;
          // map.get("key") does not hand over a handler
          if (!others.length || (kind === 'Spark' && !added && others.length > 3)) continue;
          const at0 = others.find(r => !/^"|(?:^|\.)[A-Z][A-Z0-9_]*$|\bRole\w*\b|^(?:roles|Set\s*\.\s*of|setOf)\b/.test(skel.slice(...r).trim())) || others[0];
          state.app.routes.push({ file, at, kind, branches: branchesAt(at), method: added ? added[1] : VERB[name], path: joinUrl(state.prefix, text), handler: resolve(file, at0), roles: rolesOf(file, others.filter(r => r !== at0)) });
          skip = end;
          continue;
        }
      }
      const next = calleeAt(file, m, type);
      if (next && adds(next)) { walk(next, { ...state, branches: branchesAt(at), receiver: Boolean(next.head) }, depth + 1); }
    }
  };
  const rolesOf = (file, ranges) => [...ranges.map(r => getSkeleton(file).slice(...r)).join(',').matchAll(/(?<![\w(])(?:[A-Za-z_]\w*\s*\.\s*)*([A-Z]\w*)\b(?!\s*[.(])/g)].map(m => m[1]).filter(r => !/^(?:Set|List|Role|TEXT|JSON)$/.test(r));
  /** An EndpointGroup: a lambda, a method, or an object with addEndpoints(). */
  const groupOf = (file, range) => {
    const text = getSkeleton(file).slice(...range).trim();
    const cls = /^(?:new\s+)?([A-Z]\w*)\s*(?:\(|$)/.exec(text)?.[1];
    const t = cls ? names.typeNamed(cls, file) : /^\w+$/.test(text) ? guards.typeOfName(text, file) : null;
    const m = t && t.methods.find(x => x.name === 'addEndpoints' && x.body);
    if (m) return { file: t.file, range: guards.bodyRange({ m, file: t.file }), params: [], type: t };
    const inner = resolve(file, range);
    return inner?.range && !inner.made ? inner : null;
  };
  const setManager = (file, range, state) => { if (range) state.app.manager = resolve(file, range, range[0]) || { made: 'an access manager' }; };
  const addCrud = (file, at, args, state) => {
    if (!args.length) return;
    const text = isText(file, args[0]) ? pathOf(file, args[0]) : '';
    const full = joinUrl(state.prefix, text);
    const rest = text ? args.slice(1) : args;
    const cls = rest[0] && /(?:new\s+)?([A-Z]\w*)/.exec(getSkeleton(file).slice(...rest[0]))?.[1];
    const t = cls ? names.typeNamed(cls, file) : rest[0] ? guards.typeOfName(getSkeleton(file).slice(...rest[0]).trim(), file) : null;
    for (const [method, name, one] of CRUD) {
      const x = t && t.methods.find(y => y.name === name && y.body);
      state.app.routes.push({ file: t && x ? t.file : file, at: x ? x.at : at, kind: 'Javalin', method, path: one ? full : full.replace(/\/\{[^{}]*\}$/, '') || '/', handler: x ? { file: t.file, range: guards.bodyRange({ m: x, file: t.file }), params: [], type: t } : null, roles: rolesOf(file, rest.slice(1)) });
    }
  };

  /* roots: code that adds routes and is not reached from other code */
  const bodies = [];
  for (const file of own) {
    if (!kinds.get(file)) continue;
    for (const t of typesOf(file)) {
      for (const m of t.methods) if (m.body) bodies.push({ file, range: guards.bodyRange({ m, file }), params: [], type: t });
      const c = constructorOf(t);
      if (c) bodies.push(c);
    }
    if (isKotlin(file)) for (const m of getSkeleton(file).matchAll(/\bfun\s+(?:[\w.<>?]+\.)?(\w+)\s*\(/g)) if (!typeAt(file, m.index)) { const f = handlers.topLevel(m[1], file); if (f?.file === file) bodies.push(f); }
  }
  const adding = bodies.filter(b => adds(b));
  const creates = (b) => /\bJavalin\s*\.\s*create|\bignite\s*\(/.test(getSkeleton(b.file).slice(...b.range));
  const called = new Set(adding.flatMap(b => calledBy(b).map(c => `${relOf(c.file)}:${c.range[0]}`)));
  const start = (b) => {
    if (visited.has(`${relOf(b.file)}:${b.range[0]}`)) return;
    const app = { routes: [], befores: [], manager: null, root: '', module: jvm.moduleOf(relOf(b.file)), made: creates(b) };
    apps.push(app);
    walk(b, { prefix: '/', branches: [], app, stack: [], receiver: false }, 0);
  };
  const id = (b) => `${relOf(b.file)}:${b.range[0]}`;
  for (const b of adding.filter(x => !called.has(id(x)))) start(b);
  for (const b of adding) start(b);

  /* ── judging ── */

  const judge = (h, r, more = {}) => guards.judge(h.file, h.range, { path: r.path, relative: r.path, method: r.method, type: h.type, requests: h.params, key: r.roles?.join() || '', ...more });
  const labelOf = (h) => h?.name || (h ? `at ${relOf(h.file)}:${lineAt(getCode(h.file), h.range[0])}` : 'a handler');
  /** permittedRoles.contains(Role.ANYONE), decided with the roles of the route */
  const factOf = (r) => (file, range) => {
    const t = getSkeleton(file).slice(...range).trim();
    const m = /^[\w.()]*[rR]oles\w*(?:\s*\(\s*\))?\s*\.\s*(contains|isEmpty|isNotEmpty)\s*\(([^()]*)\)$/.exec(t);
    if (!m) return /^[\w.()]*[rR]oles\w*(?:\s*\(\s*\))?\s*(?:==\s*null|\.\s*size\s*\(\s*\)\s*==\s*0)$/.test(t) ? !r.roles.length : null;
    if (m[1] !== 'contains') return (r.roles.length === 0) === (m[1] === 'isEmpty');
    const role = /([A-Z]\w*)\s*$/.exec(m[2])?.[1];
    return role ? r.roles.includes(role) : null;
  };
  const answerFor = (app, r) => {
    let doubt = null;
    for (const b of app.befores) {
      if (b.pattern && !covers(b.pattern, r.path)) continue;
      const h = b.handler;
      if (!h) continue;
      if (h.made) { if (/auth/i.test(h.either || h.made)) doubt ||= { auth: 'unknown', evidence: `middleware ${h.made} comes from a library` }; continue; }
      const v = judge(h, r, { fact: factOf(r) });
      if (v.checked && b.branches.some(x => !(r.branches || []).includes(x))) { doubt ||= { auth: 'unknown', evidence: `middleware ${labelOf(h)} is only added under a condition` }; continue; }
      if (v.checked) return { auth: 'protected', evidence: `${b.name} handler ${labelOf(h)}` };
      if (v.doubt) doubt ||= { auth: 'unknown', evidence: `middleware ${labelOf(h)} checks the caller, but not provably on every path` };
    }
    const open = r.roles.some(x => OPEN_ROLE.test(x));
    if (app.manager) {
      const m = app.manager;
      const v = m.range && !m.made ? judge(m, r, { passes: /\b\w+\s*\.\s*handle\s*\(/, fact: factOf(r) }) : null;
      if (v?.checked && !(r.roles.length && open)) return { auth: 'protected', evidence: `access manager ${labelOf(m)}` };
      if (!open && (r.roles.length || v?.doubt)) doubt ||= { auth: 'unknown', evidence: `the access manager ${v ? 'checks the caller, but not provably for this route' : 'could not be read'}` };
    }
    const own = r.handler?.range && !r.handler.made ? judge(r.handler, r, { handler: true }) : null;
    if (own?.checked) return { auth: 'protected', evidence: 'checked in the handler' };
    if (!doubt && r.roles.length && !open) doubt = { auth: 'unknown', evidence: `roles ${r.roles.join(', ')} are named, but nothing that reads them was found` };
    return doubt || (own?.doubt ? { auth: 'unknown', evidence: 'the handler looks at the caller, but not provably on every path' } : null);
  };
  for (const app of apps) {
    const main = apps.filter(a => a.made && a.module === app.module);
    // Routes that nothing leads to belong to the one application of their module
    if (!app.made && main.length === 1) { app.befores.push(...main[0].befores); app.manager ||= main[0].manager; app.root ||= main[0].root; }
    for (const r of app.routes) {
      if (!r.handler && r.kind === 'Spark') continue;
      const answer = answerFor(app, r);
      ctx.routedFiles?.add(r.file);
      route({ file: r.file, line: lineAt(getCode(r.file), r.at), framework: r.kind, method: r.method, path: joinUrl(app.root, r.path), auth: answer?.auth || 'unprotected', evidence: answer?.evidence || 'no auth check found', fix: FIX[r.kind] });
    }
  }
  return findings;
}
