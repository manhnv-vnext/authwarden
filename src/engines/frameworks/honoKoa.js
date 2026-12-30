import { getCode, getSkeleton, lineAt, braceBlocks, enclosingBlock, isTestSource } from '../../utils/fileContext.js';
import { firstWrite } from '../helperAuth.js';
import { JS_EXTS, argsOf, chainFrom, escapeRe, functionAt, literalAt, literalsAt, methodAt, paramsOf, propertiesOf, property, skipSpace, skipTypeArgs } from './jsSource.js';
import { RATE_LIMIT_SIGNALS } from '../apiAuthScanner.js';
import { createJsGuards } from './jsGuards.js';
import { createReporter } from './report.js';
import { walkRouters, stateOf } from './routerTree.js';

/**
 * Hono and Koa: routers are objects that middleware and routes are added to, and that are mounted on
 * each other, often across files:
 *
 *   app.use('/admin/*', jwt({ secret }));       orders.delete('/:id', handler);
 *   app.route('/admin/orders', orders);         router.use(auth); app.use(router.routes());
 */

const HONO = /^(?:hono(?:\/(?:tiny|quick|hono-base))?|@hono\/zod-openapi|jsr:@hono\/hono)$/;
const KOA_ROUTER = /^(?:@koa\/router|koa-router|koa-joi-router)$/;
const SIGNAL = /['"](?:hono(?:\/[\w-]+)?|@hono\/[\w-]+|koa|@koa\/router|koa-router|koa-joi-router)['"]/;
const VERBS = new Set(['get', 'post', 'put', 'delete', 'del', 'patch', 'all']);

/** What is known about the middleware that packages export. */
export function honoPackages({ spec, name }, own = '') {
  if (spec === 'hono/combine') return name === 'every' ? 'inner' : name === 'some' ? 'any' : 'open';
  if (/^hono\/(?:jwt|jwk|bearer-auth|basic-auth)$/.test(spec)) return /^(?:jwt|jwk|bearerAuth|basicAuth)$/.test(name) ? 'checked' : null;
  if (spec === 'hono/factory') return name === 'createMiddleware' ? 'inner' : null;
  if (/^@hono\/(?:clerk-auth|auth-js|session)$/.test(spec)) return name === 'verifyAuth' ? 'checked' : 'open';
  if (spec === '@hono/stytch-auth') return /\.\s*authenticate\w*\s*\(/.test(own) ? 'checked' : 'open';
  if (/^@hono\/(?:cloudflare-access|firebase-auth|oidc-auth)$/.test(spec)) return /^(?:cloudflareAccess|verify\w*FirebaseAuth|oidcAuthMiddleware)$/.test(name) ? 'checked' : 'open';
  if (/^koa-(?:jwt|basic-auth)$/.test(spec)) return 'checked';
  if (spec === 'koa-compose') return 'inner';
  if (/^(?:hono\/|@hono\/)/.test(spec) || (/^(?:koa-|@koa\/)/.test(spec) && !/auth|jwt|passport|session|token|permission|role/.test(spec))) return 'open';
  return null;
}

/** True when a Hono middleware pattern covers a route path: '/admin/*' also covers /admin itself. */
export function honoCovers(pattern, path) {
  if (/^\/?\*$/.test(pattern)) return true;
  const want = pattern.replace(/^\/+|\/+$/g, '').split('/');
  const have = path.replace(/^\/+|\/+$/g, '').split('/');
  for (let i = 0; i < want.length; i++) {
    if (want[i] === '*' && i === want.length - 1) return true;
    if (i >= have.length) return want[i].endsWith('?');
    if (want[i] === '*' || want[i] === have[i]) continue;
    if (want[i][0] === ':') { if (want[i].includes('{') && have[i][0] !== ':') return null; continue; }
    return have[i][0] === ':' ? null : false;
  }
  return want.length === have.length;
}

/** new Hono().basePath('/api') is a view of the app that was made first: mounting it mounts that app. */
const wholeApp = (node) => node?.loose ? wholeApp(node.parent) : node;

/** True when a koa-router prefix pattern covers a path. */
const koaCovers = (pattern, path) => honoCovers(pattern.replace(/\(\.\*\)$/, '*').replace(/\/?\*?$/, '/*'), path);

export function scanHonoKoa(files, ctx) {
  const project = ctx.project || null;
  const sources = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative) && !/\.test\w*\.[cm]?[jt]sx?$/i.test(f.relative));
  const own = sources.filter(f => SIGNAL.test(getCode(f) || ''));
  if (!own.length) return [];
  const guards = createJsGuards(project, { packages: honoPackages });
  const { names } = guards;
  const pathAt = names.textOf;
  /** A lone name that is not known to be anything else, in the place of a path: app.get(PATH, handler). */
  const pathName = (file, from, to) => {
    const id = getSkeleton(file).slice(from, to).match(/^(?:[A-Za-z_$][\w$]*\.)?([A-Za-z_$][\w$]*)$/);
    return id && !names.valueOf(file, id[0], from) && (/path|route|url|prefix|pattern/i.test(id[1])) ? `/:${id[1]}` : null;
  };
  const { route, findings } = createReporter(ctx);
  const analysed = new Map(); // file -> { nodes, resolve }
  const all = [];

  const newNode = (file, kind, at, extra = {}) => {
    const node = { file, kind, at, prefix: '', events: [], ordered: true, ...extra };
    all.push(node);
    return node;
  };

  const analyse = (file) => {
    if (analysed.has(file)) return analysed.get(file);
    const skel = getSkeleton(file) || '';
    const code = getCode(file) || '';
    const blocks = braceBlocks(skel);
    const scopeOf = (at) => enclosingBlock(blocks, at, skel.length);
    const info = { byStart: new Map(), named: [], params: [] };
    analysed.set(file, info);
    const kinds = new Map(); // local class name -> 'hono' | 'koa' | 'koa-router'
    for (const [local, { spec, name }] of names.packagesOf(file)) {
      if (HONO.test(spec) && /^(?:Hono|OpenAPIHono)$/.test(name || '')) kinds.set(local, 'hono');
      else if (spec === 'koa' && (name === null || name === 'default')) kinds.set(local, 'koa');
      else if (KOA_ROUTER.test(spec) && (name === null || name === 'Router' || name === 'default')) kinds.set(local, 'koa-router');
    }
    const bind = (start, node) => {
      // const app = ..., export default ..., app = ...
      const head = skel.slice(Math.max(0, start - 300), start).match(/(?:\b(?:const|let|var)\s+|(?<![\w$.]))([A-Za-z_$][\w$]*)\s*(?::[^=;\n]+?)?=\s*(?:await\s+)?$/);
      if (head) info.named.push({ name: head[1], at: start, scope: /\b(?:const|let|var)\s/.test(head[0]) ? scopeOf(start) : [-1, skel.length], node });
    };
    if (kinds.size) {
      const ctor = new RegExp(`(?<![\\w$.])(new\\s+)?(${[...kinds.keys()].map(escapeRe).join('|')})\\s*(?=[<(;\\n])`, 'g');
      for (const m of skel.matchAll(ctor)) {
        const kind = kinds.get(m[2]);
        if (!m[1] && kind !== 'koa-router') continue;
        const open = skipSpace(skel, skipTypeArgs(skel, m.index + m[0].length));
        if (skel[open] !== '(' && !m[1]) continue;
        const node = newNode(file, kind, m.index);
        let end = m.index + m[0].length;
        if (skel[open] === '(') {
          const args = argsOf(skel, open);
          end = args.length ? skel.indexOf(')', args[args.length - 1][1]) + 1 : skel.indexOf(')', open) + 1;
          if (kind === 'koa-router' && args[0] && skel[args[0][0]] === '{') {
            const prefix = property(skel, code, args[0][0], 'prefix');
            if (prefix) node.prefix = literalAt(skel, code, prefix.from, prefix.to) || '';
          }
        }
        info.byStart.set(m.index, { node, end });
        bind(m.index, node);
      }
      // (app: Hono) => { app.get(...) }: a router handed in by a caller that may not be found
      for (const m of skel.matchAll(new RegExp(`[(,]\\s*([A-Za-z_$][\\w$]*)\\s*\\??:\\s*(${[...kinds.keys()].map(escapeRe).join('|')})(?![\\w$])`, 'g'))) {
        const at = m.index + m[0].indexOf(m[1]);
        const open = skel.lastIndexOf('(', at);
        const fn = functionAt(skel, open - skel.slice(0, open).match(/(?:\b(?:async\s+)?function\s*[\w$]*\s*(?:<[^(]*>\s*)?|\basync\s*|)$/)[0].length);
        if (fn) parameterNode(file, info, fn, skel.slice(open + 1, at).split(',').length - 1, kinds.get(m[2]));
      }
    }
    // const app = createApp(): a router made by a function of the project
    for (const m of skel.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;]+?)?=\s*(?:await\s+)?(?=([A-Za-z_$][\w$]*)\s*(?:<[^()]*>\s*)?\()/g)) {
      const start = m.index + m[0].length;
      if (info.byStart.has(start) || !new RegExp(`(?<![\\w$.])${escapeRe(m[1])}\\s*\\.\\s*(?:get|post|put|patch|delete|use|route|openapi|basePath)\\s*[(<]`).test(skel)) continue;
      const made = factoryNode(file, m[2], start);
      if (!made) continue;
      info.byStart.set(start, { node: made, end: argsEndOf(skel, start) });
      info.named.push({ name: m[1], at: start, scope: scopeOf(start), node: made });
    }

    // import { app } from './app'; app.post(...): a router of another file
    for (const name of names.bindingsOf(file).keys()) {
      if (!new RegExp(`(?<![\\w$.])${escapeRe(name)}\\s*\\.\\s*(?:get|post|put|patch|delete|del|use|route|openapi|all|on)\\s*[(<]`).test(skel)) continue;
      const value = names.declaration(file, name);
      if (!value || value.file === file || !own.includes(value.file)) continue;
      const node = nodeOf(value.file, value.from, value.to);
      if (node) info.named.push({ name, at: -1, scope: [-1, skel.length], node });
    }

    const resolveEntry = (name, at) => info.named.filter(n => n.name === name && n.scope[0] < at && at < n.scope[1])
      .sort((a, b) => b.scope[0] - a.scope[0] || b.at - a.at)[0] || null;
    info.resolve = (name, at) => resolveEntry(name, at)?.node || null;
    const conditional = (at) => {
      const [open] = scopeOf(at);
      return open > 0 && /\b(?:if\s*\([^{}]*\)|else)\s*$/.test(skel.slice(Math.max(0, open - 200), open));
    };

    /** Adds the events of the calls chained at `end`; returns the node the chain ends on. */
    const readChain = (node, end) => {
      let current = node;
      for (const call of chainFrom(skel, end).calls) current = readCall(file, current, call, conditional(call.at)) || current;
      return current;
    };
    for (const [start, made] of [...info.byStart].sort((a, b) => a[0] - b[0])) {
      made.last = readChain(made.node, made.end);
      // const app = new Hono().basePath('/api'): the name stands for the end of the chain
      info.named.filter(n => n.at === start).forEach(n => { n.node = made.last; });
    }
    /** Reads the calls on the named routers: app.get(...); const routes = app.route(...).route(...); */
    const known = new Set();
    info.readNamed = () => {
      for (;;) {
        const todo = info.named.filter(n => !known.has(n));
        if (!todo.length) return;
        todo.forEach(n => known.add(n));
        for (const m of skel.matchAll(new RegExp(`(?<![\\w$.])(${[...new Set(todo.map(n => n.name))].map(escapeRe).join('|')})(?=\\s*[.(,)])`, 'g'))) {
          const entry = resolveEntry(m[1], m.index);
          if (!todo.includes(entry)) continue;
          const chain = chainFrom(skel, m.index + m[0].length);
          const last = readChain(entry.node, m.index + m[0].length);
          if (!chain.calls.length) handOver(entry.node, m.index);
          else if (chain.calls.every(c => /^(?:get|post|put|patch|delete|on|all|use|route|openapi|basePath|onError|notFound)$/.test(c.name))) {
            bind(m.index, last);
            info.byStart.set(m.index, { node: last, end: chain.end, last });
          }
        }
      }
    };
    /** registerOrders(app): the function adds routes to the router it is given. */
    const handOver = (node, at) => {
      const head = skel.slice(Math.max(0, at - 300), at).match(/(?<![\w$.])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*\((?:[^(){}]*,)?\s*$/);
      if (!head || /^(?:if|for|while|switch|function|return|serve|handle|createServer|require)$/.test(head[1])) return;
      const start = at - head[0].length + head.index;
      const index = head[0].slice(head[0].indexOf('(') + 1).split(',').length - 1;
      const value = names.valueOf(file, head[1], start);
      const fn = value && (value.method ? methodAt : functionAt)(getSkeleton(value.file), value.from);
      if (!fn || value.file === file && fn.from <= at && at <= fn.to) return;
      const child = parameterNode(value.file, analyse(value.file), fn, index, node.kind);
      if (child && child !== node) node.events.push({ type: 'mount', at: node.file === file ? at : 1e9 + at, prefix: '', child, guards: [], conditional: conditional(at) });
    };
    info.readNamed();
    return info;
  };

  /** The router that a function gets as its parameter number `index`. */
  const parameterNode = (file, info, fn, index, kind) => {
    const known = info.params.find(p => p.index === index && p.from === fn.from);
    if (known) return known.node;
    const name = paramsOf(getSkeleton(file), fn)[index];
    if (!name || !/^[A-Za-z_$][\w$]*$/.test(name)) return null;
    const node = newNode(file, kind, fn.from, { param: true });
    info.params.push({ node, index, from: fn.from });
    info.named.push({ name, at: fn.from, scope: [fn.from - 1, fn.to + 1], node });
    info.readNamed?.();
    return node;
  };

  const argsEndOf = (skel, start) => { const open = skel.indexOf('(', start); const args = argsOf(skel, open); return skel.indexOf(')', args.length ? args[args.length - 1][1] : open) + 1; };

  /** A fresh router from a project function that returns one, with what the function already added to it. */
  const factoryNode = (file, name, at, depth = 0) => {
    const value = names.declaration(file, name, at);
    if (!value || depth > 2) return null;
    const skel = getSkeleton(value.file);
    const fn = functionAt(skel, value.from);
    if (!fn) return null;
    const text = skel.slice(fn.from, fn.to + 1);
    if (!/\bnew\s+(?:Open)?\w*(?:Hono|Router|Koa)\b/.test(text)) return null;
    const info = analyse(value.file);
    let inner = info.byStart.get(fn.from + (text.length - text.trimStart().length));
    for (const r of text.matchAll(/\breturn\s+/g)) {
      const from = fn.from + r.index + r[0].length;
      const id = skel.slice(from).match(/^[A-Za-z_$][\w$]*(?![\w$])/);
      const node = info.byStart.get(from)?.last || (id && info.resolve?.(id[0], from));
      if (node) { inner = { node }; break; }
    }
    if (!inner) return null;
    inner.node.template = true;
    return newNode(file, inner.node.kind, at, { prefix: inner.node.prefix, events: inner.node.events.map((e, i) => ({ ...e, at: i - 1e6 })) });
  };

  /** The router an expression stands for, or null. */
  const nodeOf = (file, from, to, depth = 0, name = null) => {
    if (depth > 4) return null;
    const info = analyse(file);
    if (name) {
      const value = info.resolve?.(name, from) ? null : names.valueOf(file, name, from);
      return info.resolve?.(name, from) || (value ? nodeOf(value.file, value.from, value.to, depth + 1) : null);
    }
    const made = info.byStart.get(from);
    if (made) return made.last || made.node;
    const skel = getSkeleton(file);
    const text = skel.slice(from, to).trim();
    const required = text.match(/^require\s*\(/) && getCode(file).slice(from, to).match(/['"]([^'"]+)['"]/);
    if (required) {
      const target = names.resolveSpec(file, required[1]);
      const value = target ? names.declaration(target, null) : null;
      return value ? nodeOf(value.file, value.from, value.to, depth + 1) : null;
    }
    const head = text.match(/^([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*(\()?/);
    if (!head) return null;
    if (head[2]) {
      if (/\./.test(head[1])) return null;
      const made = factoryNode(file, head[1], from);
      if (made) info.byStart.set(from, { node: made, last: made, end: to });
      return made;
    }
    const local = info.resolve?.(head[1], from);
    if (local) return local;
    const value = names.valueOf(file, head[1], from);
    return value ? nodeOf(value.file, value.from, value.to, depth + 1) : null;
  };

  /** Turns one call on a router into events. Returns the node later calls of the chain belong to. */
  const readCall = (file, node, call, conditional) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const args = argsOf(skel, call.open);
    const at = node.file === file ? call.at : 1e9 + call.at;
    const guard = ([a, b]) => guards.argument(file, a, b);
    const addRoute = (methods, paths, rest, more = []) => {
      const handler = rest[rest.length - 1];
      const list = [...more, ...rest.slice(0, -1).filter(([a]) => !skel.startsWith('...', a)).map(guard)];
      const verdict = () => handler ? guards.handler(file, ...handler) : null;
      for (const method of methods) for (const p of paths) {
        node.events.push({ type: 'route', at, method, path: p, line: lineAt(code, call.at), file, guards: list, verdict, handler });
      }
      node.lastPath = paths[0];
    };
    if (node.kind === 'hono') {
      // app.all('/api/agent/*', (c) => agent.fetch(c.req.raw)): the request goes on to another app, with its whole path
      const target = VERBS.has(call.name) && args.length > 1 ? skel.slice(...args[args.length - 1]).match(/=>\s*(?:\{\s*return\s+)?([A-Za-z_$][\w$]*)\s*\.\s*fetch\s*\(/) : null;
      if (target) {
        const child = wholeApp(nodeOf(file, args[args.length - 1][1], args[args.length - 1][1], 0, target[1]));
        if (child && child !== wholeApp(node)) {
          if (!node.events.some(e => e.type === 'mount' && e.child === child)) node.events.push({ type: 'mount', at, prefix: '', child, whole: true, guards: args.slice(1, -1).map(guard), conditional });
          return null;
        }
      }
      if (VERBS.has(call.name) && call.name !== 'del') {
        const path = args.length ? pathAt(file, ...args[0]) ?? (args.length > 1 ? pathName(file, ...args[0]) : null) : null;
        if (path === null && (args.length === 0 || (node.lastPath === undefined && args.length < 2 && !functionAt(skel, args[0][0])))) return null;
        addRoute([call.name === 'all' ? 'ANY' : call.name.toUpperCase()], [path ?? node.lastPath ?? '/'], path === null ? args : args.slice(1));
      } else if (call.name === 'on') {
        const methods = args[0] && literalsAt(skel, code, ...args[0]);
        const paths = args[1] && literalsAt(skel, code, ...args[1]);
        if (methods && paths) addRoute(methods.map(m => m.toUpperCase()), paths, args.slice(2));
      } else if (call.name === 'openapi') {
        const spec = args[0] && openapiRoute(file, ...args[0]);
        if (spec) addRoute([spec.method.toUpperCase()], [spec.path.replace(/\{(\w+)\}/g, ':$1')], args.slice(1, 2), spec.guards);
      } else if (call.name === 'use') {
        const path = args.length ? pathAt(file, ...args[0]) : null;
        const unread = path === null && args.length > 1 && pathName(file, ...args[0]) !== null;
        for (const arg of path === null && !unread ? args : args.slice(1)) {
          node.events.push({ type: 'use', at, guard: guard(arg), covers: unread ? () => null : path === null ? null : (p) => honoCovers(path, p), conditional });
        }
      } else if (call.name === 'route' && args.length === 2) {
        const child = wholeApp(nodeOf(file, ...args[1]));
        const prefix = pathAt(file, ...args[0]);
        if (child && child !== wholeApp(node)) node.events.push({ type: 'mount', at, prefix: prefix ?? '', child, guards: [], conditional });
      } else if (call.name === 'basePath') {
        const view = newNode(file, 'hono', at, { loose: true, parent: node });
        node.events.push({ type: 'mount', at, prefix: args[0] ? pathAt(file, ...args[0]) ?? '' : '', child: view, guards: [] });
        return view;
      }
      return null;
    }
    // Koa and koa-router
    const router = node.kind === 'koa-router';
    if (router && VERBS.has(call.name)) {
      let paths = args[0] ? literalsAt(skel, code, ...args[0]) : null;
      let rest = args.slice(1);
      // router.get('name', '/path', handler)
      const second = rest[0] ? literalsAt(skel, code, ...rest[0]) : null;
      if (paths && second) { paths = second; rest = rest.slice(1); }
      if (paths && rest.length) addRoute([call.name === 'del' ? 'DELETE' : call.name === 'all' ? 'ANY' : call.name.toUpperCase()], paths, rest);
    } else if (router && call.name === 'prefix') {
      node.prefix = (args[0] && literalAt(skel, code, ...args[0]) || '') + node.prefix;
    } else if (call.name === 'use') {
      const paths = args[0] ? literalsAt(skel, code, ...args[0]) : null;
      const before = [];
      for (const arg of paths ? args.slice(1) : args) {
        const mounted = koaChild(file, ...arg);
        if (mounted) for (const p of paths || ['']) node.events.push({ type: 'mount', at, prefix: p + mounted.prefix, child: mounted.child, guards: [...before], conditional });
        else if (/\.\s*routes\s*\(\s*\)$/.test(skel.slice(...arg))) continue; // a router that could not be found: it is no guard
        else {
          const g = guard(arg);
          before.push(g);
          if (g.state !== 'open') node.events.push({ type: 'use', at, guard: g, covers: paths ? (p) => paths.some(x => koaCovers(x, p) === true) : null, conditional });
        }
      }
    }
    return null;
  };

  /** app.use(router.routes()), app.use(mount('/api', api)): { child, prefix } or null. */
  const koaChild = (file, from, to, depth = 0) => {
    const skel = getSkeleton(file);
    const text = skel.slice(from, to);
    const routes = text.match(/^([\s\S]+?)\s*\.\s*(?:routes|middleware)\s*\(\s*\)$/);
    if (routes) {
      const child = nodeOf(file, from, from + routes[1].length);
      return child ? { child, prefix: '' } : null;
    }
    // const users = require('./users') with module.exports = router.routes()
    if (depth < 4 && /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?$/.test(text)) {
      const value = names.valueOf(file, text, from);
      return value && !value.method && /\.\s*(?:routes|middleware)\s*\(\s*\)$/.test(getSkeleton(value.file).slice(value.from, value.to).trimEnd()) ? koaChild(value.file, value.from, value.from + getSkeleton(value.file).slice(value.from, value.to).trimEnd().length, depth + 1) : null;
    }
    const mount = text.match(/^([A-Za-z_$][\w$]*)\s*\(/);
    if (mount && names.packagesOf(file).get(mount[1])?.spec === 'koa-mount') {
      const args = argsOf(skel, from + mount[0].length - 1);
      const target = args[args.length - 1];
      const child = target && nodeOf(file, ...target);
      return child ? { child, prefix: args.length > 1 ? literalAt(skel, getCode(file), ...args[0]) || '' : '' } : null;
    }
    return null;
  };

  /** createRoute({ method, path, middleware }) of @hono/zod-openapi, inline or by name. */
  const openapiRoute = (file, from, to, depth = 0) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const text = skel.slice(from, to);
    const call = text.match(/^[A-Za-z_$][\w$.]*\s*\(\s*(?=\{)/);
    const open = call ? from + call[0].length : text[0] === '{' ? from : -1;
    if (open === -1) {
      const name = text.match(/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?$/);
      const value = name && depth < 3 ? names.valueOf(file, name[0], from) : null;
      return value ? openapiRoute(value.file, value.from, value.to, depth + 1) : null;
    }
    const props = new Map(propertiesOf(skel, code, open).map(p => [p.key, p]));
    const textOf = (key) => props.has(key) ? literalAt(skel, code, props.get(key).from, props.get(key).to) : null;
    const [method, path] = [textOf('method'), textOf('path')];
    if (!method || !path) return null;
    const mw = props.get('middleware');
    const end = mw ? skel.slice(mw.from, mw.to).replace(/\s+as\s+const\s*$/, '').length + mw.from : 0;
    return { method, path, guards: mw ? [guards.argument(file, mw.from, end)] : [] };
  };

  for (const file of own) analyse(file);
  // Files that only add routes to an imported router do not name the framework themselves
  const made = new Set(all.map(n => n.file));
  for (const file of sources) if (!analysed.has(file) && [...names.bindingsOf(file).values()].some(b => made.has(b.file))) analyse(file);
  for (const file of analysed.keys()) if (isHonoKoaFile(getCode(file)) || all.some(n => n.events.some(e => e.file === file))) ctx.routedFiles?.add(file);
  const limits = own.some(f => RATE_LIMIT_SIGNALS.some(s => s.test(getSkeleton(f))));
  walkRouters(all.filter(n => !n.template), (event, { path, base, node, guards: list }) => {
    const { file } = event;
    if (event.computed === undefined) event.computed = event.verdict();
    const state = stateOf(path, event.method, list, event.computed, { file, base });
    const koa = node.kind !== 'hono';
    const any = event.method === 'ANY' && event.handler ? Boolean(firstWrite(getSkeleton(file).slice(...event.handler))) : undefined;
    route({
      file, line: event.line, framework: koa ? 'Koa' : 'Hono', method: event.method, path, ...state, mutates: any, limited: limits || RATE_LIMIT_SIGNALS.some(s => s.test(getSkeleton(file))),
      fix: koa ? 'Add your authentication middleware before the handler, or router.use(requireAuth) before the route.' : "Add your authentication middleware before the handler, or app.use('/path/*', requireAuth) before the route."
    });
  });
  return findings;
}

/** Files whose routes this engine reads, so the Express reader leaves them alone. */
const isHonoKoaFile = (code) => SIGNAL.test(code) && !/['"](?:express|fastify)['"]/.test(code);
