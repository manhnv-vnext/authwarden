import { balancedRange, getCode, getSkeleton } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';

/**
 * How aiohttp, Sanic, Litestar, Tornado, Falcon, Bottle and Robyn register routes, for the code that pyApps.js
 * runs through. Their applications are routers with a `lib`; what they are given is kept as it was written:
 *
 *   r.steps    [{ value, view, kind }]  hooks and middlewares in front of every route of the router
 *   r.options  the arguments the router was made with
 */

const VERB = '(?:get|post|put|patch|delete|head|options|trace|connect)';
const KINDS = [
  [/^aiohttp\.(?:\w+\.)*Application$/, { lib: 'aiohttp', app: true, label: 'aiohttp' }],
  [/^aiohttp\.(?:\w+\.)*RouteTableDef$/, { lib: 'aiohttp', label: 'aiohttp' }],
  [/^sanic\.(?:\w+\.)*Sanic$/, { lib: 'sanic', app: true, label: 'Sanic' }],
  [/^sanic\.(?:\w+\.)*Blueprint$/, { lib: 'sanic', label: 'Sanic' }],
  [/^sanic\.(?:\w+\.)*(?:BlueprintGroup|Blueprint\.group)$/, { lib: 'sanic', label: 'Sanic', group: true }],
  [/^(?:litestar|starlite)\.(?:\w+\.)*(?:Litestar|Starlite)$/, { lib: 'litestar', app: true, label: 'Litestar' }],
  [/^(?:litestar|starlite)\.(?:\w+\.)*Router$/, { lib: 'litestar', label: 'Litestar' }],
  [/^tornado\.(?:\w+\.)*Application$/, { lib: 'tornado', app: true, label: 'Tornado' }],
  [/^falcon\.(?:\w+\.)*(?:App|API)$/, { lib: 'falcon', app: true, label: 'Falcon' }],
  [/^bottle\.Bottle$/, { lib: 'bottle', app: true, label: 'Bottle' }],
  [/^robyn\.(?:\w+\.)*Robyn$/, { lib: 'robyn', app: true, label: 'Robyn' }],
  [/^robyn\.(?:\w+\.)*SubRouter$/, { lib: 'robyn', label: 'Robyn' }]
];
/** Objects whose name and arguments matter later: JWTAuth(...), auth_basic(check), falcon.before(hook) */
const KEPT = /\.(?:\w*Auth\w*|DefineMiddleware|JWTMiddleware|before|auth_basic|authenticated|protected|scoped|required|requires_\w+)$/;

export const USES_LIBRARY = /\b(?:aiohttp|sanic|litestar|starlite|tornado|falcon|bottle|robyn)\b|\.(?:add_routes|add_subapp|add_handlers)\s*\(/;
export const SETS_UP_LIBRARY = /\.(?:add_(?:routes?|get|post|put|patch|delete|view|subapp|handlers|websocket_route|middleware|hook)|blueprint|register_middleware|include_router|mount|merge|install)\s*\(|\b(?:web\.Application|RouteTableDef|Sanic|Blueprint|Litestar|Starlite|Application|falcon\.\w*(?:App|API)|Bottle|Robyn|SubRouter)\s*\(|@\w[\w.]*\.(?:middleware|on_request|hook|websocket)\b/;

const CONTROLLER = /^(?:litestar|starlite)\w*\.(?:\w+\.)*\w*Controller$/;
const TORNADO_HANDLER = /^tornado\.(?:\w+\.)*(?:RequestHandler|WebSocketHandler)$/;
const HA_VIEW = /(?:^|\.)HomeAssistantView$/;

export const libraryKind = (name) => { const hit = KINDS.find(([re]) => re.test(name)); return hit ? { kind: 'more', ...hit[1] } : null; };

/** The router that the parameter of a function which nobody in the project calls stands for. */
export function libraryOfParam(file, name, type, text) {
  if (/\bweb\.Application\b/.test(type)) return 'aiohttp';
  const typed = /\b(Sanic|Litestar|Bottle|Robyn)\b/.exec(type);
  if (typed) return typed[1].toLowerCase();
  if (type && !/\b(?:Application|App|API|Any)\b/.test(type)) return null;
  if (new RegExp(`(?<![\\w.])${name}\\s*\\.\\s*(?:router\\s*\\.\\s*add_\\w+|add_routes|add_subapp)\\s*\\(`).test(text)) return 'aiohttp';
  const use = new RegExp(`(?<![\\w.])${name}\\s*\\.\\s*(add_route|blueprint|route|get|post|put|patch|delete|add_handlers|add_websocket_route)\\s*\\(`).exec(text);
  if (!use) return null;
  const skel = getSkeleton(file);
  const from = (lib) => new RegExp(`^[ \\t]*(?:from|import)[ \\t]+${lib}\\b`, 'm').test(skel);
  if (use[1] === 'add_handlers') return from('tornado') ? 'tornado' : null;
  if (use[1] === 'blueprint') return 'sanic';
  return from('sanic') ? 'sanic' : from('falcon') ? 'falcon' : from('bottle') ? 'bottle' : from('robyn') ? 'robyn' : null;
}
const LABELS = { aiohttp: 'aiohttp', sanic: 'Sanic', litestar: 'Litestar', tornado: 'Tornado', falcon: 'Falcon', bottle: 'Bottle', robyn: 'Robyn' };
export const labelOf = (lib) => LABELS[lib];

/** r"/users/(?P<id>\d+)/?$" -> "/users/{id}" */
function tornadoPath(pattern) {
  let n = 0;
  let out = '';
  const text = pattern.replace(/^\^/, '').replace(/\$$/, '').replace(/\/\?$/, '');
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '\\') { out += /[dwsDWSb]/.test(text[i + 1] || '') ? '*' : text[i + 1] || ''; i++; continue; }
    if (text[i] !== '(') { out += text[i]; continue; }
    let depth = 0;
    let end = i;
    for (; end < text.length; end++) { if (text[end] === '\\') end++; else if (text[end] === '(') depth++; else if (text[end] === ')' && --depth === 0) break; }
    const inside = text.slice(i + 1, end);
    const named = /^\?P<(\w+)>/.exec(inside);
    if (named || inside[0] !== '?') { n++; out += `{${named ? named[1] : `arg${n}`}}`; } else if (/^\?:/.test(inside)) out += tornadoPath(inside.slice(2)); // (?!x), (?=x) take no part of the path
    i = end;
    if (/[?*+]/.test(text[i + 1] || '')) i++;
  }
  return out.replace(/\[\^?[^\]]*\][*+?]?|\.[*+]\??/g, '*').replace(/\*{2,}|\*[+*?]/g, '*');
}

export function createLibraries({ newRouter, given, textOf, register, mount, memberOf, libBase, evaluate, moduleOf, moduleEnv }) {
  const lists = []; // [router, list, scope, at]: lists of handlers, which may grow until the application runs
  const placed = new Set(); // what some application serves
  const classes = []; // every class of the files that were run
  let standard = null; // the application of a bottle module that names none
  const NOTHING = { k: 'const', v: 'None' };
  /** A module with on_get() in it serves as well as an object does. */
  const resourceOf = (v) => (v?.k === 'mod' ? { k: 'class', file: v.file, name: relOf(v.file).split('/').pop().replace(/\.py$/, ''), bases: [], decorators: [], node: { at: 0, end: 0, body: [] }, env: moduleEnv(v.file) } : v);
  const deco = (use) => ({ k: 'deco', use });
  const itemsOf = (v) => (v?.k === 'list' ? v.items : v ? [v] : []);
  // "GET", or HttpMethod.GET
  const wordOf = (x) => x?.v ?? (x?.k === 'lib' && /(?:Method|HTTPMethod)\.[A-Z]+$/.test(x.name) ? x.name.split('.').pop() : undefined);
  const texts = (arg) => { const v = arg?.value(); return v?.k === 'lib' ? (wordOf(v) ? [wordOf(v)] : null) : v?.k === 'list' ? v.items.map(wordOf).filter(x => typeof x === 'string') : v?.k === 'str' ? [v.v] : null; };
  const upper = (arg) => { const list = texts(arg)?.map(x => x.toUpperCase()); return list?.length ? list : null; };
  const step = (r, value, view = null, more = {}) => { r.steps.push({ value, view, ...more }); };
  const rangeOf = (scope, args) => (args.seg ? [args.seg.open, balancedRange(getSkeleton(scope.file), args.seg.open)[1]] : null);

  /* ── making one ── */

  const make = (kind, name, args, scope, from, cls) => {
    const r = newRouter('more', { lib: kind.lib, app: Boolean(kind.app), group: kind.group, label: kind.label, cls, steps: [], options: new Map(), madeIn: scope.fn?.node, decl: { file: scope.file, at: from, args: rangeOf(scope, args) } });
    for (const a of args) if (a.name) r.options.set(a.name, a);
    const option = (n, place = -1) => given(args, n, place);
    if (kind.lib === 'aiohttp') {
      const list = option('middlewares')?.value();
      r.attrs.set('middlewares', list?.k === 'list' ? { ...list, items: [...list.items] } : { k: 'list', items: [], lost: Boolean(option('middlewares')) });
    }
    if (kind.lib === 'sanic') {
      if (!kind.app) { const p = option('url_prefix'); r.prefix = p ? textOf(p) || '' : ''; if (p?.value()?.k === 'const') r.prefix = ''; r.version = versionOf(option('version')); }
      if (kind.group) for (const a of args.filter(x => !x.name)) for (const bp of itemsOf(a.value())) mount(r, bp, null, scope, args, from, { grouped: true });
    }
    if (kind.lib === 'litestar') {
      const p = option('path', kind.app ? -1 : 0);
      r.prefix = p ? textOf(p) || '' : '';
      const handlers = option('route_handlers', kind.app ? 0 : 1)?.value();
      if (handlers) lists.push([r, handlers, scope, from]);
    }
    if (kind.lib === 'tornado') { const handlers = option('handlers', 0)?.value(); if (handlers) lists.push([r, handlers, scope, from]); }
    if (kind.lib === 'falcon') for (const m of itemsOf(option('middleware')?.value())) step(r, m, null, { falcon: true });
    if (kind.lib === 'robyn') { const p = option('prefix', 1); r.prefix = p ? textOf(p) || '' : ''; }
    return r;
  };
  const versionOf = (arg) => { const v = arg?.value(); return v && v.v !== 'None' && v.v !== undefined ? String(v.v) : null; };

  /* ── calls on the module: web.get("/x", h), route("/ping"), Blueprint.group(a, b) ── */

  const libCall = (name, args, scope, from) => {
    const kind = libraryKind(name);
    if (kind) return make(kind, name, args, scope, from, null);
    const last = name.split('.').pop();
    if (/^aiohttp\./.test(name)) {
      if (new RegExp(`^${VERB}$`).test(last)) return { k: 'webroute', methods: [last.toUpperCase()], args, scope, at: from, path: given(args, 'path', 0), view: given(args, 'handler', 1) };
      if (last === 'view') return { k: 'webroute', methods: null, args, scope, at: from, path: given(args, 'path', 0), view: given(args, 'handler', 1) };
      if (last === 'route') return { k: 'webroute', methods: star(upper(given(args, 'method', 0))), args, scope, at: from, path: given(args, 'path', 1), view: given(args, 'handler', 2) };
      if (/^(?:static|run_app|AppRunner)$/.test(last)) { for (const a of args) a.value(); return NOTHING; }
    }
    if (/^tornado\./.test(name) && /^(?:url|URLSpec|Rule)$/.test(last)) return { k: 'list', items: [given(args, 'pattern', 0)?.value() ?? null, given(args, 'handler', 1)?.value() ?? null, given(args, 'kwargs', 2)?.value() ?? null], whole: true, site: { scope, at: from } };
    if (/^(?:litestar|starlite)\./.test(name) && /^(?:get|post|put|patch|delete|head|route|websocket|websocket_listener|websocket_stream|asgi)$/.test(last)) {
      const path = given(args, 'path', 0);
      const mark = { args, scope, at: from, paths: path ? texts(path) || [textOf(path)] : [''], methods: last === 'route' ? upper(given(args, 'http_method')) || ['GET'] : /^websocket/.test(last) ? ['WS'] : last === 'asgi' ? ['ANY'] : [last.toUpperCase()] };
      return deco((fn, at) => { if (fn?.k === 'func') (fn.marks ||= []).push({ ...mark, decorator: at }); });
    }
    if (/^bottle\./.test(name)) {
      if (/^(?:default_app|app)$/.test(last)) return module(scope);
      if (new RegExp(`^(?:${VERB}|route|hook|install|mount|add_hook|merge)$`).test(last)) return call(scope, module(scope), last, args, from) ?? null;
    }
    if (/^(?:aiohttp|sanic|litestar|starlite|tornado|falcon|bottle|robyn|aiohttp_\w+|litestar_\w+|sanic_\w+|falcon_\w+|bottle_\w+)\./.test(name) && KEPT.test(name)) return { k: 'made', name, args, scope, at: from };
    return undefined;
  };
  const module = (scope) => (standard ||= newRouter('more', { lib: 'bottle', app: true, label: 'Bottle', steps: [], options: new Map(), decl: { file: scope.file, at: 0, args: null } }));
  const star = (methods) => methods?.map(m => (m === '*' ? 'ANY' : m)) || null;

  /* ── calls on an application ── */

  /** null, a value, or undefined for what an application does not do itself */
  const call = (scope, r, name, args, from) => {
    const site = { scope, at: from, args };
    const add = (path, methods, view, more = {}) => register(r, more.site || site, path, methods, view, more);
    const paths = (arg) => texts(arg) || (arg ? [textOf(arg)] : []);
    const isVerb = new RegExp(`^${VERB}$`).test(name);
    switch (r.lib) {
      case 'aiohttp': {
        if (name === 'add_routes') { for (const a of args) addWebRoutes(r, a.value(), scope, from); return NOTHING; }
        const verb = /^add_(get|post|put|patch|delete|head|options|view)$/.exec(name);
        if (verb) { add(textOf(given(args, 'path', 0)), verb[1] === 'view' ? null : [verb[1].toUpperCase()], given(args, 'handler', 1)?.value()); return NOTHING; }
        if (name === 'add_route') { add(textOf(given(args, 'path', 1)), star(upper(given(args, 'method', 0))) || ['ANY'], given(args, 'handler', 2)?.value()); return NOTHING; }
        if (name === 'add_subapp') { mount(r, given(args, 'subapp', 1)?.value(), textOf(given(args, 'prefix', 0)), scope, args, from); return NOTHING; }
        if (name === 'add_domain') { mount(r, given(args, 'subapp', 1)?.value(), '', scope, args, from); return NOTHING; }
        if (name === 'add_resource') return { k: 'resource', router: r, path: textOf(given(args, 'path', 0)) };
        if (name === 'add_static' || name === 'static') return NOTHING;
        if (r.app) return undefined;
        if (isVerb || name === 'view') return deco((view, at) => add(textOf(given(args, 'path', 0)), name === 'view' ? null : [name.toUpperCase()], view, { decorator: at }));
        if (name === 'route') return deco((view, at) => add(textOf(given(args, 'path', 1)), star(upper(given(args, 'method', 0))) || ['ANY'], view, { decorator: at }));
        return undefined;
      }
      case 'sanic': {
        const version = versionOf(given(args, 'version'));
        if (isVerb || name === 'route') {
          const path = given(args, 'uri', 0);
          if (!path) return undefined;
          return deco((view, at) => add(textOf(path), name === 'route' ? upper(given(args, 'methods', 1)) || ['GET'] : [name.toUpperCase()], view, { decorator: at, version }));
        }
        if (name === 'websocket') return deco((view, at) => add(textOf(given(args, 'uri', 0)), ['WS'], view, { decorator: at, version }));
        if (name === 'add_route') { const view = given(args, 'handler', 0)?.value(); add(textOf(given(args, 'uri', 1)), upper(given(args, 'methods', 2)), view, { version }); return view || NOTHING; }
        if (name === 'add_websocket_route') { add(textOf(given(args, 'uri', 1)), ['WS'], given(args, 'handler', 0)?.value(), { version }); return NOTHING; }
        if (name === 'blueprint' || (r.group && /^(?:append|insert|extend)$/.test(name))) {
          const prefix = given(args, 'url_prefix');
          const of = given(args, 'blueprint', name === 'insert' ? 1 : 0)?.value();
          for (const bp of itemsOf(of)) mount(r, bp, prefix ? textOf(prefix) : null, scope, args, from, { grouped: r.group || bp?.group, version });
          return NOTHING;
        }
        if (/^(?:middleware|on_request|on_middleware)$/.test(name)) {
          const what = args[0]?.value();
          if (what?.k === 'func') { step(r, what); return what; }
          if (texts(args[0])?.[0] === 'response') return deco(() => {});
          return deco((fn) => step(r, fn));
        }
        if (name === 'register_middleware') { if (texts(given(args, 'attach_to', 1))?.[0] !== 'response') step(r, args[0]?.value()); return NOTHING; }
        if (name === 'on_response') return deco(() => {});
        return undefined;
      }
      case 'litestar': {
        if (name === 'register') { const v = args[0]?.value(); if (v) lists.push([r, v, scope, from]); return NOTHING; }
        return undefined;
      }
      case 'tornado': {
        if (name === 'add_handlers') { const v = given(args, 'host_handlers', 1)?.value(); if (v) lists.push([r, v, scope, from]); return NOTHING; }
        return undefined;
      }
      case 'falcon': {
        if (name === 'add_route') { add(textOf(given(args, 'uri_template', 0)), null, resourceOf(given(args, 'resource', 1)?.value()), { suffix: texts(given(args, 'suffix'))?.[0] || null }); return NOTHING; }
        if (name === 'add_sink') { const p = textOf(given(args, 'prefix', 1)) || '/'; add(`${p.replace(/\/$/, '')}/*`, ['ANY'], given(args, 'sink', 0)?.value()); return NOTHING; }
        if (name === 'add_middleware') { for (const m of itemsOf(args[0]?.value())) step(r, m, null, { falcon: true }); return NOTHING; }
        return undefined;
      }
      case 'bottle': {
        if (isVerb || name === 'route') {
          const path = given(args, 'path', 0);
          const methods = name === 'route' ? upper(given(args, 'method', 1)) || ['GET'] : [name.toUpperCase()];
          const view = given(args, 'callback', name === 'route' ? 2 : -1)?.value();
          const all = path ? paths(path) : null;
          const put = (v, at) => { for (const p of all || [`/${v?.name || ''}`]) add(p, methods, v, { decorator: at }); };
          if (view) { put(view, null); return view; }
          return deco(put);
        }
        if (name === 'mount') { const [a, b] = [args[0]?.value(), args[1]?.value()]; if (a?.k === 'router') mount(r, a, textOf(args[1]), scope, args, from); else mount(r, b, textOf(args[0]), scope, args, from); return NOTHING; }
        if (name === 'merge') { mount(r, args[0]?.value(), '', scope, args, from); return NOTHING; }
        if (name === 'install') { step(r, args[0]?.value(), null, { plugin: true }); return args[0]?.value() || NOTHING; }
        if (name === 'hook') { const before = texts(args[0])?.[0] === 'before_request'; return deco((fn) => { if (before) step(r, fn); }); }
        if (name === 'add_hook') { if (texts(args[0])?.[0] === 'before_request') step(r, args[1]?.value()); return NOTHING; }
        return undefined;
      }
      case 'robyn': {
        const only = given(args, 'auth_required')?.value()?.v === 'True';
        if (isVerb) { const path = given(args, 'endpoint', 0); return path ? deco((view, at) => add(textOf(path), [name.toUpperCase()], view, { decorator: at, signed: only })) : undefined; }
        if (name === 'websocket') return deco((view, at) => add(textOf(given(args, 'endpoint', 0)), ['WS'], view, { decorator: at }));
        if (name === 'view') return deco((view, at) => add(textOf(given(args, 'endpoint', 0)), null, view, { decorator: at }));
        if (name === 'add_route') { add(textOf(given(args, 'endpoint', 1)), upper(given(args, 'route_type', 0)) || ['ANY'], given(args, 'handler', 2)?.value(), { signed: only }); return NOTHING; }
        if (name === 'include_router') { mount(r, args[0]?.value(), '', scope, args, from); return NOTHING; }
        if (name === 'before_request') { const p = args[0] ? textOf(args[0]) : null; return deco((fn) => step(r, fn, null, { path: p })); }
        return undefined;
      }
      default: return undefined;
    }
  };

  /** resource = app.router.add_resource("/x"); resource.add_route("GET", handler) */
  const onResource = (scope, v, name, args, from) => {
    if (name !== 'add_route') return null;
    register(v.router, { scope, at: from, args }, v.path, star(upper(given(args, 'method', 0))) || ['ANY'], given(args, 'handler', 1)?.value());
    return NOTHING;
  };

  const attribute = (r, name) => {
    if (r.lib === 'aiohttp' && name === 'router') return r;
    if (/^(?:url_)?prefix$/.test(name)) return { k: 'str', v: r.prefix || '' };
    return undefined;
  };

  const addWebRoutes = (r, v, scope, from) => {
    if (v?.k === 'router') { mount(r, v, '', scope, null, from); return; }
    for (const x of itemsOf(v)) {
      if (x?.k === 'router') mount(r, x, '', scope, null, from);
      else if (x?.k === 'webroute') register(r, { scope: x.scope, at: x.at, args: x.args }, textOf(x.path), x.methods, x.view?.value(), {});
      else if (x?.k === 'list') addWebRoutes(r, x, scope, from);
    }
  };

  /* ── handlers of Litestar and Tornado ── */

  const marksOf = (cls, name, fn) => {
    // @get("/x") on a method: nobody ran the decorators of a class body
    if (!fn.marksRead) {
      fn.marksRead = true;
      const skel = getSkeleton(fn.file);
      for (const d of fn.decorators) {
        const v = /^@\s*[\w.]+\s*\(/.test(skel.slice(d.at, d.end)) ? evaluate({ ...fn.scope, depth: 1 }, d.at + 1, d.end) : null;
        if (v?.k === 'deco') v.use(fn, d.at);
      }
    }
    return fn.marks || [];
  };
  const addMarks = (r, fn, ctl = null, prefix = '') => {
    placed.add(fn);
    for (const m of fn.marks || []) for (const p of m.paths) register(r, { scope: { ...m.scope, fn: null }, at: m.at, args: m.args }, [prefix, p].filter(Boolean).join('/') || '/', m.methods, fn, { decorator: m.decorator, ctl, mark: m });
  };
  const addController = (r, cls) => {
    placed.add(cls);
    const seen = new Set();
    const prefix = memberOf(cls, 'path');
    const visit = (c, depth = 0) => {
      if (c?.k !== 'class' || depth > 8) return;
      for (const [name, fn] of c.env) if (fn?.k === 'func' && !seen.has(name)) { seen.add(name); if (marksOf(c, name, fn).length) addMarks(r, fn, cls, prefix?.k === 'str' ? prefix.v : ''); }
      for (const b of c.bases) visit(b, depth + 1);
    };
    visit(cls);
  };
  const addLitestar = (r, v, scope, from, depth = 0) => {
    if (!v || depth > 6) return;
    if (v.k === 'list') { for (const x of v.items) addLitestar(r, x, scope, from, depth + 1); return; }
    if (v.k === 'router') { mount(r, v, '', scope, null, from); return; }
    if (v.k === 'func') { addMarks(r, v); return; }
    if (v.k === 'class') { if (/Websocket\w*$/.test(libBase(v) || '')) { placed.add(v); const p = memberOf(v, 'path'); register(r, { scope, at: from, args: null }, p?.v || '/', ['WS'], v, {}); } else addController(r, v); }
  };
  const addTornado = (r, v, scope, from, depth = 0) => {
    if (v?.k !== 'list' || depth > 4) return;
    const [pattern, handler, options] = v.items;
    if (pattern?.k === 'str' && v.items.length > 1 && handler) {
      placed.add(v);
      if (handler.k === 'list') { addTornado(r, handler, scope, from, depth + 1); return; }
      let view = handler;
      if (handler.k === 'str') { const at = handler.v.lastIndexOf('.'); view = moduleOf(handler.v.slice(0, at), scope.file)?.get(handler.v.slice(at + 1)) || null; }
      if (view?.k === 'lib' || view?.k === 'str') return; // StaticFileHandler, RedirectHandler
      register(r, v.site ? { ...v.site, args: null } : { scope, at: from, args: null }, tornadoPath(pattern.v), null, view, { shown: view?.k === 'class', options });
      return;
    }
    for (const x of v.items) addTornado(r, x, scope, from, depth + 1);
  };

  /** What is left when every module and every function has been run. */
  const finish = (modules) => {
    for (const [r, v, scope, at] of lists) (r.lib === 'tornado' ? addTornado : addLitestar)(r, v, scope, at);
    let loose = null;
    const rest = (lib, file) => (loose ||= new Map()).get(lib) || loose.set(lib, newRouter('more', { lib, label: LABELS[lib], steps: [], options: new Map(), loose: true, decl: { file, at: 0, args: null } })).get(lib);
    for (const [file, env] of modules) {
      const scope = { file, env, globals: env, depth: 0, out: [] };
      for (const v of new Set(env.values())) {
        // handlers that a plugin or another program collects
        if (v?.k === 'func' && v.file === file && v.marks && !placed.has(v)) addMarks(rest('litestar', file), v);
        if (v?.k === 'class' && v.file === file && !placed.has(v)) {
          const base = libBase(v) || '';
          if (CONTROLLER.test(base)) addController(rest('litestar', file), v);
          else if (HA_VIEW.test(base) || (v.bases.some(b => b?.name === 'HomeAssistantView') && v.name !== 'HomeAssistantView')) {
            const url = memberOf(v, 'url');
            const more = memberOf(v, 'extra_urls');
            for (const u of [url, ...itemsOf(more)]) if (u?.k === 'str') register(rest('aiohttp', file), { scope, at: v.node.at, args: null }, u.v, null, v, { shown: true, signed: memberOf(v, 'requires_auth')?.v !== 'False', homeAssistant: true });
          }
        }
        // default_handlers = [(r"/x", Handler)], collected by the application at run time
        if (v?.k === 'list' && !placed.has(v)) {
          const loners = v.items.filter(x => x?.k === 'list' && !placed.has(x) && x.items[0]?.k === 'str' && x.items[1]?.k === 'class' && TORNADO_HANDLER.test(libBase(x.items[1]) || ''));
          if (loners.length) addTornado(rest('tornado', file), { k: 'list', items: loners }, scope, 0);
        }
      }
    }
  };

  return { make, call, libCall, onResource, attribute, finish };
}
