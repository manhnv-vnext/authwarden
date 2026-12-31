import { getCode, getSkeleton, lineAt, braceBlocks, enclosingBlock, isTestSource } from '../../utils/fileContext.js';
import { RATE_LIMIT_SIGNALS } from '../apiAuthScanner.js';
import { JS_EXTS, argsOf, chainFrom, closeOf, escapeRe, functionAt, methodAt, literalAt, paramsOf, propertiesOf, property, skipSpace, skipTypeArgs } from './jsSource.js';
import { AUTH_WORD, callerNames, createJsGuards } from './jsGuards.js';
import { createReporter } from './report.js';
import { walkRouters, stateOf } from './routerTree.js';

/**
 * Elysia: an instance is a chain of calls, and instances are plugins of each other:
 *
 *   new Elysia({ prefix: '/orders' })
 *     .use(auth)                                   macros, and hooks that say `as: 'scoped' | 'global'`
 *     .onBeforeHandle(requireUser)                 for the routes that come after it
 *     .guard({ beforeHandle }, app => app.get(...))
 *     .post('/', handler, { auth: true })          a macro, or hooks of the route itself
 *
 * A hook is local unless it says otherwise: a plugin does not guard the instance that uses it.
 */

const SIGNAL = /['"]elysia['"]/;
const VERBS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'all', 'connect']);
const CALLS = 'get|post|put|delete|patch|head|options|all|connect|route|ws|use|group|guard|onBeforeHandle|onRequest|onTransform|derive|resolve|macro|as';
/** Hooks that run before the handler and can answer in its place. */
const HOOKS = new Set(['beforeHandle', 'resolve', 'derive', 'transform']);
const HOOK_CALLS = new Set(['onBeforeHandle', 'onTransform', 'derive', 'resolve', 'mapDerive', 'mapResolve']);
/** Options of a route that are no macro. */
const OPTIONS = new Set(['...', 'as', 'schema', 'body', 'query', 'params', 'headers', 'cookie', 'response', 'detail', 'tags', 'type', 'parse', 'error', 'afterHandle', 'mapResponse', 'afterResponse', 'trace', 'config', 'open', 'message', 'close', 'drain', 'ping', 'pong', 'upgrade', 'webSocket', 'seed', 'introspect']);
const CALLER_PARAM = /^(?:(?:current|auth|jwt)_?)?(?:user|userId|session|auth|account|payload|claims|member|principal|viewer|profile)$/i;

/** ({ user, status }) => { if (!user) ... }: an earlier derive() or resolve() has put the caller there. */
const identities = (skel, code, options, file, from) => {
  const names = new Set(callerNames(skel, code, options));
  const head = getSkeleton(file).slice(Math.max(0, from - 600), from).match(/\(\s*\{((?:[^{}]|\{[^{}]*\})*)\}\s*(?::[^()]*)?\)\s*(?:=>\s*)?$/);
  for (const m of (head?.[1] || '').matchAll(/(?:^|[,{])\s*(?:(?!cookie|headers|body|query|params)[\w$]+\s*:\s*)?([A-Za-z_$][\w$]*)\s*(?=[,}]|$)/g)) if (CALLER_PARAM.test(m[1])) names.add(m[1]);
  for (const m of skel.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=\s*(?:await\s+)?\(?\s*(?:await\s+)?[\w$.]+\.lookup\s*\(/g)) names.add(m[1]);
  return [...names];
};

const packages = ({ spec, name }) => {
  if (/^@elysia(?:js)?\//.test(spec)) return 'open'; // jwt(), bearer(), cors(): they only hand tools to the handlers
  if (spec === 'elysia') return 'open';
  return AUTH_WORD.test(`${spec} ${name || ''}`) ? null : 'open';
};

export function scanElysia(files, ctx) {
  const project = ctx.project || null;
  const sources = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative) && !/\.test\w*\.[cm]?[jt]sx?$/i.test(f.relative));
  const own = sources.filter(f => SIGNAL.test(getCode(f) || ''));
  if (!own.length) return [];
  // jwt.verify() of @elysiajs/jwt hands back false for a token that is not valid, it does not throw
  const prepare = (file, skel) => {
    const imported = (name) => guards.names.packagesOf(file).has(name) ? !/^@elysia/.test(guards.names.packagesOf(file).get(name).spec) : guards.names.bindingsOf(file).has(name);
    return skel.replace(/(?<![\w$.])((?:[A-Za-z_$][\w$]*\s*\.\s*)+)verify(?=\s*\()/g, (all, owner) => imported(owner.split('.')[0].trim()) ? all : `${owner}lookup`);
  };
  const guards = createJsGuards(project, { packages, identities, prepare });
  const { names } = guards;
  const { route, findings } = createReporter(ctx);
  const analysed = new Map();
  const all = [];
  const macros = new Map(); // name -> [{ file, from, to, method }]

  const newNode = (file, at, extra = {}) => {
    const node = { file, at, prefix: '', events: [], ordered: true, ...extra };
    all.push(node);
    return node;
  };

  const analyse = (file) => {
    if (analysed.has(file)) return analysed.get(file);
    const skel = getSkeleton(file) || '';
    const code = getCode(file) || '';
    const blocks = braceBlocks(skel);
    const info = { byStart: new Map(), named: [], params: [], read: new Set() };
    analysed.set(file, info);
    const classes = [...names.packagesOf(file)].filter(([, p]) => p.spec === 'elysia' && /^(?:Elysia|default)$/.test(p.name || 'default')).map(([local]) => local);
    if (classes.length) {
      for (const m of skel.matchAll(new RegExp(`(?<![\\w$.])new\\s+(?:${classes.map(escapeRe).join('|')})(?![\\w$])`, 'g'))) {
        const node = newNode(file, m.index);
        let end = m.index + m[0].length;
        const open = skipSpace(skel, skipTypeArgs(skel, end));
        if (skel[open] === '(') {
          const [first] = argsOf(skel, open);
          end = closeOf(skel, open) + 1;
          const options = first && objectOf(file, ...first);
          const prefix = options && property(getSkeleton(options.file), getCode(options.file), options.open, 'prefix');
          if (prefix) node.prefix = names.textOf(options.file, prefix.from, prefix.to) ?? '';
        }
        info.byStart.set(m.index, { node, end });
        const head = skel.slice(Math.max(0, m.index - 300), m.index).match(/(?:\b(const|let|var)\s+|(?<![\w$.]))([A-Za-z_$][\w$]*)\s*(?::[^=;\n]+?)?=\s*(?:await\s+)?$/);
        if (head) info.named.push({ name: head[2], scope: head[1] ? enclosingBlock(blocks, m.index, skel.length) : [-1, skel.length], node });
      }
    }
    // import { app } from './app'; app.post(...)
    for (const name of names.bindingsOf(file).keys()) {
      if (!new RegExp(`(?<![\\w$.])${escapeRe(name)}\\s*\\.\\s*(?:${CALLS})\\s*[(<]`).test(skel)) continue;
      const value = names.declaration(file, name);
      if (!value || value.file === file || !own.includes(value.file)) continue;
      const node = nodeOf(value.file, value.from, value.to);
      if (node) info.named.push({ name, scope: [-1, skel.length], node });
    }
    info.resolve = (name, at) => info.named.filter(n => n.name === name && n.scope[0] < at && at < n.scope[1]).sort((a, b) => b.scope[0] - a.scope[0])[0]?.node || null;
    const readChain = (node, end) => {
      for (const call of chainFrom(skel, end).calls) {
        if (info.read.has(call.at)) continue;
        info.read.add(call.at);
        const [open] = enclosingBlock(blocks, call.at, skel.length);
        readCall(file, node, call, open > 0 && /\b(?:if\s*\([^{}]*\)|else)\s*$/.test(skel.slice(Math.max(0, open - 200), open)));
      }
    };
    for (const { node, end } of [...info.byStart.values()]) readChain(node, end);
    const known = new Set();
    info.readNamed = () => {
      for (;;) {
        const todo = info.named.filter(n => !known.has(n));
        if (!todo.length) return;
        todo.forEach(n => known.add(n));
        for (const m of skel.matchAll(new RegExp(`(?<![\\w$.])(${[...new Set(todo.map(n => n.name))].map(escapeRe).join('|')})(?=\\s*\\.\\s*[\\w$]+\\s*[(<])`, 'g'))) {
          const node = info.resolve(m[1], m.index);
          if (node) readChain(node, m.index + m[0].length);
        }
      }
    };
    info.readNamed();
    return info;
  };

  /** The object literal that an expression stands for: { file, open } or null. */
  const objectOf = (file, from, to, depth = 0) => {
    const skel = getSkeleton(file);
    const at = skipSpace(skel, from);
    if (skel[at] === '{') return { file, open: at };
    const name = skel.slice(from, to).trim().match(/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?(?=$|\s+(?:as|satisfies)\b)/);
    const value = name && depth < 4 ? names.valueOf(file, name[0], from) : null;
    return value && !value.method ? objectOf(value.file, value.from, value.to, depth + 1) : null;
  };

  /** (app) => app.get(...): the instance that the function is given. */
  const givenNode = (file, fn, extra) => {
    const info = analyse(file);
    const known = info.params.find(p => p.from === fn.from);
    if (known) return known.node;
    const name = paramsOf(getSkeleton(file), fn)[0];
    if (!/^[A-Za-z_$][\w$]*$/.test(name || '')) return null;
    const node = newNode(file, fn.from, extra);
    info.params.push({ node, from: fn.from });
    info.named.push({ name, scope: [fn.from - 1, fn.to + 1], node });
    info.readNamed?.();
    return node;
  };

  /** The instance an expression stands for; `same` when it is a function that adds to the instance it is given. */
  const nodeOf = (file, from, to, depth = 0) => {
    if (depth > 5) return null;
    const info = analyse(file);
    const skel = getSkeleton(file);
    from = skipSpace(skel, from);
    const made = info.byStart.get(from);
    if (made) return made.node;
    const fn = functionAt(skel, from);
    if (fn) {
      // ({ secret }) => new Elysia().derive(...), or (app) => app.derive(...)
      const inside = [...info.byStart].filter(([at]) => at >= fn.from && at <= fn.to).sort((a, b) => a[0] - b[0]);
      return paramsOf(skel, fn).length === 1 && new RegExp(`(?<![\\w$.])${escapeRe(paramsOf(skel, fn)[0])}\\s*\\.\\s*(?:${CALLS})\\s*[(<]`).test(skel.slice(fn.from, fn.to + 1))
        ? givenNode(file, fn, { same: true }) : inside[0]?.[1].node || null;
    }
    const text = skel.slice(from, to).trim();
    const dynamic = text.match(/^(?:await\s+)?import\s*\(/) && getCode(file).slice(from, to).match(/['"]([^'"]+)['"]/);
    if (dynamic) {
      const target = names.resolveSpec(file, dynamic[1]);
      const value = target ? names.declaration(target, 'default') || names.declaration(target, null) : null;
      return value ? nodeOf(value.file, value.from, value.to, depth + 1) : null;
    }
    const name = text.match(/^(?:await\s+)?([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)/)?.[1].replace(/\s+/g, '');
    if (!name) return null;
    const local = info.resolve?.(name, from);
    if (local) return local;
    const value = names.valueOf(file, name, from);
    if (!value) return null;
    if (value.method) {
      const method = methodAt(getSkeleton(value.file), value.from);
      return method ? [...analyse(value.file).byStart].find(([at]) => at >= method.from && at <= method.to)?.[1].node || null : null;
    }
    return nodeOf(value.file, value.from, value.to, depth + 1);
  };

  const judge = (file, from, to) => guards.argument(file, from, to, null, { hook: true });

  /** The hooks and macros in { beforeHandle, resolve, auth: true, ...shared }: a list of guards. */
  const guardsIn = (file, from, to, depth = 0) => {
    const object = depth < 5 ? objectOf(file, from, to) : null;
    if (!object) return [];
    const skel = getSkeleton(object.file);
    return propertiesOf(skel, getCode(object.file), object.open).flatMap(p => {
      if (p.key === '...') return guardsIn(object.file, p.from, p.to, depth + 1);
      if (HOOKS.has(p.key)) return p.method ? [methodGuard(object.file, p)] : [judge(object.file, p.from, p.to)];
      if (OPTIONS.has(p.key) || p.method) return [];
      const value = skel.slice(p.from, p.to).trim();
      if (/^(?:false|undefined|null)$/.test(value)) return [];
      const guard = macroGuard(p.key, depth);
      if (!guard) return guards.isAuthName(p.key) ? [{ state: 'other', label: `macro ${p.key}`, line: lineAt(getCode(object.file), p.at), file: object.file }] : [];
      return [/^true$|^['"[{\d]/.test(value) || guard.state === 'open' ? guard : { ...guard, state: 'partly', why: `the macro ${p.key} is on only when ${value.slice(0, 40)} says so` }];
    });
  };
  const methodGuard = (file, p) => {
    const fn = methodAt(getSkeleton(file), p.from);
    return { ...(fn ? guards.hook(file, fn) : { state: 'other' }), label: `${p.key}()`, line: lineAt(getCode(file), p.at), file };
  };

  const judged = new Map();
  /** What a macro does to a route that has it: every definition of that name has to check the caller. */
  const macroGuard = (name, depth) => {
    if (!macros.has(name)) return null;
    if (judged.has(name)) return judged.get(name);
    judged.set(name, null); // a macro that names itself
    const found = macros.get(name).map(m => ofMacro(m, depth + 1));
    const best = found.find(g => g.state === 'checked') || found.find(g => g.state === 'partly') || found.find(g => g.state === 'other') || found[0];
    const guard = { ...best, label: `macro ${name}` };
    if (best.state === 'checked' && !found.every(g => g.state === 'checked')) Object.assign(guard, { state: 'partly', why: `there is more than one macro ${name}, and not all of them check the caller` });
    judged.set(name, guard);
    return guard;
  };
  const ofMacro = ({ file, from, to, method, at }, depth) => {
    const skel = getSkeleton(file);
    const where = { line: lineAt(getCode(file), at), file };
    const fn = method ? methodAt(skel, from) : functionAt(skel, from);
    let list = [];
    if (!fn) list = guardsIn(file, from, to, depth);
    else {
      // (role) => ({ beforeHandle }), (on) => { if (!on) return; return { resolve } }, (on) => { onBeforeHandle(fn) }
      const text = skel.slice(fn.from, fn.to + 1);
      const starts = [...text.matchAll(/(?:^\s*\(\s*|\breturn\s*\(?\s*)(?=\{)/g)].map(m => fn.from + m.index + m[0].length);
      for (const open of starts) list.push(...guardsIn(file, open, closeOf(skel, open) + 1, depth));
      for (const m of text.matchAll(/(?<![\w$])(?:onBeforeHandle|resolve|derive)\s*(?=\()/g)) {
        const open = fn.from + m.index + m[0].length;
        if (starts.some(s => s < open && open < closeOf(skel, s))) continue;
        const args = argsOf(skel, open);
        if (args.length) list.push(judge(file, ...args[args.length - 1]));
      }
    }
    return { ...(list.find(g => g.state === 'checked') || list.find(g => g.state === 'partly') || list.find(g => g.state === 'other') || { state: 'open' }), ...where };
  };

  const readMacros = (file, args) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    if (args.length === 2) {
      const name = literalAt(skel, code, ...args[0]);
      if (name) addMacro(name, { file, from: args[1][0], to: args[1][1], at: args[0][0] });
      return;
    }
    const fn = args[0] && functionAt(skel, args[0][0]);
    const text = fn ? skel.slice(fn.from, fn.to + 1) : '';
    const start = fn ? text.match(/^\s*\(\s*(?=\{)/) || text.match(/\breturn\s*\(?\s*(?=\{)/) : null;
    const object = fn ? start && { file, open: fn.from + start.index + start[0].length } : args[0] && objectOf(file, ...args[0]);
    if (!object) return;
    for (const p of propertiesOf(getSkeleton(object.file), getCode(object.file), object.open)) if (p.key !== '...') addMacro(p.key, { file: object.file, from: p.from, to: p.to, at: p.at, method: p.method });
  };
  const addMacro = (name, macro) => {
    if (!macros.has(name)) macros.set(name, []);
    if (!macros.get(name).some(m => m.file === macro.file && m.from === macro.from)) macros.get(name).push(macro);
  };

  /** Turns one call on an instance into events. Guards are read later, when all macros are known. */
  const readCall = (file, node, call, conditional) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const args = argsOf(skel, call.open);
    const at = node.file === file ? call.at : 1e9 + call.at;
    const push = (event) => node.events.push({ at, conditional, file, ...event });
    const addRoute = (method, path, handler, options) => push({
      type: 'route', method, path, line: lineAt(code, call.at), handler,
      own: () => options ? guardsIn(file, ...options) : [], verdict: () => handler ? guards.handler(file, ...handler) : null
    });
    const scopeIn = (arg) => arg && skel[arg[0]] === '{' ? (property(skel, code, arg[0], 'as') ? literalAt(skel, code, property(skel, code, arg[0], 'as').from, property(skel, code, arg[0], 'as').to) : null) || 'local' : 'local';
    if (VERBS.has(call.name) && args.length > 1) {
      const path = names.textOf(file, ...args[0]);
      if (path !== null) addRoute(call.name === 'all' ? 'ANY' : call.name.toUpperCase(), path, args[1], args[2]);
    } else if (call.name === 'route' && args.length > 2) {
      const [method, path] = [literalAt(skel, code, ...args[0]), names.textOf(file, ...args[1])];
      if (method && path !== null) addRoute(method.toUpperCase(), path, args[2], args[3]);
    } else if (call.name === 'ws' && args.length > 1) {
      const path = names.textOf(file, ...args[0]);
      const open = skel[args[1][0]] === '{' ? property(skel, code, args[1][0], 'open') : null;
      if (path !== null) addRoute('WS', path, open && !open.method ? [open.from, open.to] : null, args[1]);
    } else if (call.name === 'macro') readMacros(file, args);
    else if (call.name === 'as' && args.length) push({ type: 'as', to: literalAt(skel, code, ...args[0]) });
    else if (HOOK_CALLS.has(call.name) && args.length) push({ type: 'use', scope: args.length > 1 ? scopeIn(args[0]) : 'local', read: () => [judge(file, ...args[args.length - 1])] });
    else if (call.name === 'onRequest' && args.length) push({ type: 'use', at: -1, request: true, scope: 'local', read: () => [judge(file, ...args[0])] });
    else if (call.name === 'use') {
      const list = args[0] && skel[args[0][0]] === '[' ? argsOf(skel, args[0][0]) : args.slice(0, 1);
      for (const [from, to] of list) {
        const child = nodeOf(file, from, to);
        if (child === node) continue;
        if (child) push({ type: 'mount', prefix: '', child, plugin: true, guards: [] });
        // a plugin that is not read here: only its name can say that it may check the caller
        else push({ type: 'use', scope: 'local', read: () => { const g = judge(file, from, to); return g.state === 'other' && AUTH_WORD.test(g.label) ? [g] : []; } });
      }
    } else if (call.name === 'group' || call.name === 'guard') {
      const last = args[args.length - 1];
      const prefix = call.name === 'group' ? names.textOf(file, ...args[0]) ?? '' : '';
      const options = args.length === (call.name === 'group' ? 3 : 2) ? args[args.length - 2] : null;
      const value = last && !functionAt(skel, last[0]) ? names.valueOf(file, skel.slice(...last).trim(), last[0]) : null;
      const [where, fn] = value && !value.method ? [value.file, functionAt(getSkeleton(value.file), value.from)] : [file, last && functionAt(skel, last[0])];
      if (fn) {
        const child = givenNode(where, fn, {});
        if (child) push({ type: 'mount', prefix, child, own: () => options ? guardsIn(file, ...options) : [] });
      } else if (call.name === 'guard' && last) push({ type: 'use', scope: scopeIn(last), read: () => guardsIn(file, ...last) });
    }
  };

  for (const file of own) analyse(file);
  const made = new Set(all.map(n => n.file));
  for (const file of sources) if (!analysed.has(file) && [...names.bindingsOf(file).values()].some(b => made.has(b.file))) analyse(file);

  /** Writes out what the plugins of a node leave behind on it: hooks that are not local to them. */
  const settle = (node, trail = []) => {
    if (node.settled) return node.settled;
    if (trail.includes(node)) return [];
    const events = [];
    let kept = [];
    const keep = (at, scope, guard) => { const e = { type: 'use', at, scope, guard }; events.push(e); kept.push(e); };
    for (const e of node.events.sort((a, b) => a.at - b.at)) {
      if (e.type === 'use') e.read().forEach(g => keep(e.at, e.scope, e.request && node.plugged ? { ...g, state: g.state === 'open' ? 'open' : 'partly', why: 'onRequest() of a plugin does not run for the requests of the app that uses it' } : e.conditional ? { ...g, conditional: true } : g));
      else if (e.type === 'as') kept.forEach(k => { if (e.to === 'global' || k.scope === 'local') k.scope = e.to || k.scope; });
      else if (e.type === 'mount') {
        const inner = settle(e.child, [...trail, node]);
        events.push({ ...e, guards: e.own ? e.own() : [] });
        if (e.plugin) for (const k of inner) keep(e.at, e.child.same ? k.scope : k.scope === 'scoped' ? 'local' : 'global', e.conditional ? { ...k.guard, conditional: true } : k.guard);
      } else events.push({ ...e, guards: e.own() });
    }
    // (app) => app.derive(...) works on the instance itself, so all of its hooks stay
    node.settled = kept.filter(k => node.same || k.scope !== 'local').map(k => ({ scope: k.scope, guard: k.guard }));
    node.flat = events;
    return node.settled;
  };
  for (const node of all) for (const e of node.events) if (e.type === 'mount' && e.plugin && !e.child.same) e.child.plugged = true;
  for (const node of all) settle(node);
  for (const node of all) node.events = node.flat || [];
  for (const file of own) ctx.routedFiles?.add(file);
  for (const node of all) if (node.events.some(e => e.type === 'route')) ctx.routedFiles?.add(node.file);

  const limits = own.some(f => RATE_LIMIT_SIGNALS.some(s => s.test(getSkeleton(f))) || /rate-?limit/i.test(getCode(f)));
  walkRouters(all, (event, { path, base, guards: list }) => {
    if (event.computed === undefined) event.computed = event.verdict();
    route({
      file: event.file, line: event.line, framework: 'Elysia', method: event.method, path, ...stateOf(path, event.method, list, event.computed, { file: event.file, base }), limited: limits,
      ...(event.method === 'ANY' ? { mutates: true } : {}),
      fix: 'Add a macro that checks the caller ({ auth: true }), or put .onBeforeHandle(requireAuth) before the route.'
    });
  });
  return findings;
}
