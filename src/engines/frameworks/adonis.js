import { getCode, getSkeleton, isTestSource, lineAt } from '../../utils/fileContext.js';
import { firstWrite } from '../helperAuth.js';
import { RATE_LIMIT_SIGNALS } from '../apiAuthScanner.js';
import { JS_EXTS, argsOf, chainFrom, classesOf, escapeRe, functionAt, literalAt, literalsAt, propertiesOf, relOf, skipSpace } from './jsSource.js';
import { createJsGuards, HARMLESS_NAME } from './jsGuards.js';
import { createReporter, joinUrl } from './report.js';
import { stateOf } from './routerTree.js';

/**
 * AdonisJS: a route file adds routes to one router, and says what guards them after the fact:
 *
 *   router.group(() => {
 *     router.post('/orders', [OrdersController, 'store'])
 *     router.resource('posts', PostsController).apiOnly().use(['store'], middleware.auth())
 *   }).prefix('/api').use(middleware.auth())           version 5: Route..., .middleware('auth')
 *
 * The names of the middleware are given in start/kernel.ts. Controllers are named by a class or by a string.
 */

const SIGNAL = /['"](?:@adonisjs\/core\/services\/router|@ioc:Adonis\/Core\/Route|Route)['"]/;
const VERBS = new Map([['get', ['GET']], ['post', ['POST']], ['put', ['PUT']], ['patch', ['PATCH']], ['delete', ['DELETE']], ['any', ['ANY']]]);
const ACTIONS = [['index', 'GET', ''], ['create', 'GET', '/create'], ['store', 'POST', ''], ['show', 'GET', '/:id'], ['edit', 'GET', '/:id/edit'], ['update', 'PUT', '/:id'], ['update', 'PATCH', '/:id'], ['destroy', 'DELETE', '/:id']];
/** ctx.auth.user, or auth.user of a handler that takes its context apart. */
const CALLERS = ['(?:ctx\\s*\\.\\s*|context\\s*\\.\\s*)?auth\\s*\\??\\.\\s*(?:use\\s*\\([^()]*\\)\\s*\\.\\s*)?(?:user|isAuthenticated|isLoggedIn)(?!\\s*\\()'];
/** These throw for somebody who has not signed in, or may not do it. check() only looks. */
const DEMANDS = /(?<![\w$])(?:auth\s*\.\s*(?:use\s*\((?:[^()]|\([^()]*\))*\)\s*\.\s*)?(?:authenticate(?:Using)?|getUserOrFail)|bouncer\s*\.\s*(?:with\s*\([^()]*\)\s*\.\s*)?(?:forUser\s*\([^()]*\)\s*\.\s*)?authorize)\s*\(/g;

const packages = ({ spec }) => /^@adonisjs\/auth\/auth_middleware$/.test(spec) ? 'checked' : /^(?:@adonisjs|@ioc:|Adonis)\b/.test(spec) ? 'open' : null;

export function scanAdonis(files, ctx) {
  const sources = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative) && !/\.(?:test|spec)\.\w+$/.test(f.relative));
  const own = sources.filter(f => SIGNAL.test(getCode(f) || '') && /['"](?:@adonisjs\/core\/services\/router|@ioc:Adonis\/Core\/Route)['"]|\buse\s*\(\s*['"]Route['"]\s*\)/.test(getCode(f)));
  if (!own.length) return [];
  const guards = createJsGuards(ctx.project || null, { packages });
  const { names } = guards;
  const { route, findings } = createReporter(ctx);
  const classMemo = new Map();
  const classes = (file) => {
    if (!classMemo.has(file)) classMemo.set(file, classesOf(getSkeleton(file) || ''));
    return classMemo.get(file);
  };

  /** The file of '#controllers/orders_controller' or 'App/Controllers/Http/OrdersController', for one application. */
  const fileOf = (file, spec) => {
    const found = names.resolveSpec(file, spec);
    if (found) return found;
    const tail = spec.replace(/^[#@.\/]+/, '').replace(/\.[jt]s$/, '').toLowerCase();
    const rest = tail.split('/').slice(1).join('/');
    const root = relOf(file).replace(/(?:^|\/)(?:start|app|config|providers)\/.*$/, '');
    const list = sources.filter(f => !root || relOf(f).startsWith(`${root}/`));
    const ends = (want) => want && list.find(f => new RegExp(`(?:^|/)${escapeRe(want)}\\.[cm]?[jt]s$`, 'i').test(relOf(f)));
    return ends(tail) || (/^[#@A-Z]/.test(spec) ? ends(rest) : null) || null;
  };

  /** The class that stands for a controller or a middleware: { file, cls }. */
  const mainClass = (file) => {
    const list = file ? classes(file) : [];
    const skel = file ? getSkeleton(file) : '';
    const cls = list.find(c => /\bdefault\s+(?:abstract\s+)?$/.test(skel.slice(Math.max(0, c.at - 30), c.at))) || list[0];
    return cls ? { file, cls } : null;
  };
  const classIn = (file, from, to, depth = 0) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const imported = /\bimport\s*\(/.test(skel.slice(from, to)) && code.slice(from, to).match(/\bimport\s*\(\s*['"]([^'"]+)['"]/);
    if (imported) return mainClass(fileOf(file, imported[1]));
    const spec = literalAt(skel, code, from, to);
    if (spec) return mainClass(fileOf(file, spec) || fileOf(file, `App/Controllers/Http/${spec}`));
    const name = skel.slice(from, to).trim().match(/^[A-Za-z_$][\w$]*(?:\.[\w$]+)*$/);
    if (!name || depth > 3) return null;
    const packaged = code.match(new RegExp(`\\bimport\\s+${escapeRe(name[0])}\\s+from\\s*['"]([^'"]+)['"]`));
    if (packaged) return mainClass(fileOf(file, packaged[1]));
    const value = names.valueOf(file, name[0], from);
    if (value) {
      const cls = classes(value.file).find(c => c.at === value.from || (c.name === value.name && value.from <= c.at));
      return cls ? { file: value.file, cls } : classIn(value.file, value.from, value.to, depth + 1);
    }
    // controllers.Orders of '#generated/controllers'
    const last = name[0].split('.').pop();
    const file2 = /^controllers\./.test(name[0]) ? sources.find(f => /controllers\//i.test(relOf(f)) && classes(f).some(c => c.name === `${last}Controller`)) : null;
    return file2 ? mainClass(file2) : null;
  };

  /** Whether a body asks for the caller in any case: await auth.authenticate(), await this.requireUser(auth). */
  const demands = (file, cls, from, to, depth = 0) => {
    const skel = getSkeleton(file).slice(from, to);
    let nested = 0;
    const plain = skel.split('').map((c, i) => {
      if (c === '{') nested++;
      const inside = nested > 1;
      if (c === '}') nested--;
      return inside && c !== '\n' ? ' ' : c;
    }).join('');
    const stop = plain.search(/(?<![\w$.])next\s*\(/);
    const first = stop === -1 ? plain : plain.slice(0, stop);
    const sure = [...first.matchAll(DEMANDS)].find(m => /(?:^|[;{}\n]|=(?!>)|\breturn)\s*(?:await\s+)?(?:(?:ctx|context|this)\s*\.\s*)?$/.test(first.slice(0, m.index)));
    if (sure) return { checked: true, helper: `${sure[0].replace(/\s+/g, '').replace(/\($/, '')}()` };
    if (!cls || depth > 2) return null;
    for (const call of first.matchAll(/(?:^|[;{}\n]|=(?!>)|\breturn)\s*(?:await\s+)?this\s*\.\s*([A-Za-z_$][\w$]*)\s*\(/g)) {
      const inner = cls.members.find(m => m.name === call[1]);
      if (!inner) continue;
      const verdict = demands(file, cls, inner.body[0], inner.body[1] + 1, depth + 1);
      if (verdict) return { checked: true, helper: `this.${call[1]}()` };
      // The middleware of version 5: if (await auth.use(guard).check()) return true ... throw new AuthenticationException()
      const text = getSkeleton(file).slice(inner.body[0], inner.body[1] + 1);
      if (/\.\s*check\s*\(\s*\)/.test(text) && /\bthrow\s+new\s+\w*(?:Auth|Unauthori[sz]ed|Forbidden)\w*\s*\([\s\S]*?\)\s*;?\s*\}$/.test(text)) return { checked: true, helper: `this.${call[1]}()` };
    }
    return null;
  };

  /** A middleware class by what its handle() does. */
  const judged = new Map();
  const ofClass = (found, label) => {
    const { file, cls } = found;
    const key = `${relOf(file)}:${cls.at}`;
    if (!judged.has(key)) {
      const run = cls.members.find(m => m.name === 'handle');
      let state = { state: 'other' };
      if (run) {
        const [from, to] = [run.body[0], run.body[1] + 1];
        state = demands(file, cls, from, to) ? { state: 'checked' } : guards.asMiddleware(file, { from, to: to - 1, params: run.params }, { more: CALLERS });
      }
      judged.set(key, { ...state, line: lineAt(getCode(file), cls.at), file });
    }
    return { ...judged.get(key), label };
  };

  // router.named({ auth: () => import('#middleware/auth_middleware') }), Server.middleware.registerNamed({ auth: ... })
  const named = new Map();
  for (const file of sources) {
    const skel = getSkeleton(file) || '';
    if (!/\b(?:named|registerNamed)\s*\(\s*\{/.test(skel)) continue;
    for (const m of skel.matchAll(/\.\s*(?:named|registerNamed)\s*\(\s*(?=\{)/g)) {
      for (const p of propertiesOf(skel, getCode(file), m.index + m[0].length)) if (p.key !== '...') named.set(p.key, [...(named.get(p.key) || []), { file, from: p.from, to: p.to }]);
    }
  }
  const appOf = (file) => relOf(file).replace(/(?:^|\/)(?:start|app|config|providers)\/.*$/, '');
  const byName = (name, from) => {
    const list = named.get(name) || [];
    const given = list.find(n => appOf(n.file) === appOf(from)) || list[0];
    if (given) {
      const spec = getCode(given.file).slice(given.from, given.to).match(/['"]([^'"]+)['"]/)?.[1];
      const known = spec && packages({ spec });
      if (known && !fileOf(given.file, spec)) return { state: known, label: name };
      const found = classIn(given.file, given.from, given.to);
      if (found) {
        const guard = ofClass(found, name);
        // it turns away those who have signed in
        return /^guest$/i.test(name) && guard.state !== 'checked' ? { ...guard, state: 'open' } : guard;
      }
    }
    if (name === 'auth') return { state: 'checked', label: name };
    return { state: /^(?:silent_?auth|guest)$/i.test(name) || HARMLESS_NAME.test(name) ? 'open' : 'other', label: name };
  };

  /** middleware.auth(), 'auth:api', [throttle, middleware.auth()], async (ctx, next) => ... */
  const guardsIn = (file, from, to) => {
    const skel = getSkeleton(file);
    const text = skel.slice(from, to).trim();
    if (text[0] === '[') return argsOf(skel, skipSpace(skel, from)).flatMap(([a, b]) => guardsIn(file, a, b));
    const spec = literalAt(skel, getCode(file), from, to);
    if (spec) return [byName(spec.split(':')[0], file)];
    const call = text.match(/^middleware\s*\.\s*([A-Za-z_$][\w$]*)\s*\(/);
    if (call) return [byName(call[1], file)];
    if (/^\(\s*\)\s*=>\s*import\s*\(/.test(text)) {
      const found = classIn(file, from, to);
      return found ? [ofClass(found, found.cls.name)] : [];
    }
    return [guards.argument(file, from, to)];
  };

  const routersOf = (file) => {
    const code = getCode(file);
    return [...code.matchAll(/\bimport\s+(\w+)\s+from\s*['"](?:@adonisjs\/core\/services\/router|@ioc:Adonis\/Core\/Route)['"]|\bconst\s+(\w+)\s*=\s*use\s*\(\s*['"]Route['"]\s*\)/g)].map(m => m[1] || m[2]);
  };

  const groups = new Map(); // file -> [{ range, target, prefix, guards, at }]
  const calls = new Map(); // file -> [{ name, args, rest, at }]
  for (const file of own) {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const routers = routersOf(file);
    groups.set(file, []);
    calls.set(file, []);
    if (!routers.length) continue;
    ctx.routedFiles?.add(file);
    for (const m of skel.matchAll(new RegExp(`(?<![\\w$.])(?:${routers.map(escapeRe).join('|')})(?=\\s*\\.)`, 'g'))) {
      const [first, ...rest] = chainFrom(skel, m.index + m[0].length).calls;
      if (!first) continue;
      const args = argsOf(skel, first.open);
      if (first.name !== 'group') { calls.get(file).push({ name: first.name, args, rest, at: m.index }); continue; }
      const callback = args[args.length - 1];
      if (!callback) continue;
      const fn = functionAt(skel, callback[0]);
      const value = fn ? null : names.valueOf(file, skel.slice(...callback).trim(), callback[0]);
      const target = value && functionAt(getSkeleton(value.file), value.from);
      const prefix = rest.filter(c => c.name === 'prefix').map(c => { const [a] = argsOf(skel, c.open); return a ? names.textOf(file, ...a) ?? '' : ''; }).reverse().reduce((all, p) => joinUrl(all, p), '');
      groups.get(file).push({ at: m.index, file, prefix, rest, range: fn ? [fn.from, fn.to] : null, target: target ? { file: value.file, range: [target.from, target.to] } : null });
    }
  }
  const modifiers = (file, rest) => rest.filter(c => c.name === 'use' || c.name === 'middleware').flatMap(c => {
    const args = argsOf(getSkeleton(file), c.open);
    return args.length ? guardsIn(file, ...args[args.length - 1]) : [];
  });

  /** The groups around a place, from the outside in; one list for each place that calls the function it is in. */
  const around = (file, at, depth = 0) => {
    const inside = (groups.get(file) || []).filter(g => g.range && g.range[0] <= at && at <= g.range[1]).sort((a, b) => a.range[0] - b.range[0]);
    if (depth > 4) return [inside];
    const outer = [];
    // router.group(usersRoutes), or usersRoutes() inside of a group
    for (const list of groups.values()) for (const g of list) if (g.target?.file === file && g.target.range[0] <= at && at <= g.target.range[1]) for (const up of around(g.file, g.at, depth + 1)) outer.push([...up, g]);
    const skel = getSkeleton(file);
    for (const m of skel.matchAll(/(?:\bfunction\s+([A-Za-z_$][\w$]*)\s*(?=\()|\bconst\s+([A-Za-z_$][\w$]*)\s*(?::[^=;]+)?=\s*(?=(?:async\s*)?(?:\(|function\b)))/g)) {
      const fn = functionAt(skel, m[1] ? m.index : m.index + m[0].length);
      if (!fn || at < fn.from || at > fn.to) continue;
      const name = m[1] || m[2];
      for (const other of sources) {
        if (other !== file && !names.bindingsOf(other).has(name)) continue;
        for (const call of (getSkeleton(other) || '').matchAll(new RegExp(`(?<![\\w$.])(?<!function\\s+)${escapeRe(name)}\\s*\\(`, 'g'))) {
          if (other === file && call.index >= fn.from && call.index <= fn.to) continue;
          for (const up of around(other, call.index, depth + 1)) outer.push(up);
        }
      }
    }
    return outer.length ? outer.map(up => [...up, ...inside.filter(g => !up.includes(g))]) : [inside];
  };

  const limits = own.some(f => RATE_LIMIT_SIGNALS.some(s => s.test(getSkeleton(f)))) || named.has('throttle') || own.some(f => /\bthrottle\b/.test(getSkeleton(f)));
  // router.use([() => import('#middleware/...')]) runs for every route
  const everywhere = own.flatMap(file => calls.get(file).filter(c => c.name === 'use').flatMap(c => c.args.flatMap(([a, b]) => guardsIn(file, a, b))).filter(g => g.state !== 'open' && g.state !== 'other').map(g => ({ ...g, app: appOf(file) })));

  /** The verdict on what answers: a function, [OrdersController, 'store'], 'OrdersController.store'. */
  const judge = (file, from, to, action = null) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const text = skel.slice(from, to).trim();
    if (functionAt(skel, from) && !/^\(\s*\)\s*=>\s*import\s*\(/.test(text)) {
      const fn = functionAt(skel, from);
      return demands(file, null, fn.from, fn.to + 1) || guards.handler(file, from, to, { more: CALLERS });
    }
    let found;
    let method = action;
    if (text[0] === '[') {
      const items = argsOf(skel, skipSpace(skel, from));
      method = items[1] ? literalAt(skel, code, ...items[1]) : null;
      found = items[0] && classIn(file, ...items[0]);
    } else {
      const spec = literalAt(skel, code, from, to);
      const dot = spec && !action ? spec.lastIndexOf('.') : -1;
      if (dot > 0) {
        method = spec.slice(dot + 1);
        found = mainClass(fileOf(file, spec.slice(0, dot)) || fileOf(file, `App/Controllers/Http/${spec.slice(0, dot)}`));
      } else found = classIn(file, from, to);
    }
    if (!found) return { checked: false, doubt: 'the controller was not found' };
    // An action class may have a base that calls it by another name: asController(ctx: HttpContext)
    const takesContext = (x) => /\bHttpContext\b/.test(getSkeleton(found.file).slice(x.params[0], x.params[1]));
    const m = found.cls.members.find(x => x.name === (method || 'handle') && (method || !found.cls.parent || takesContext(x))) || (method ? null : found.cls.members.find(takesContext));
    if (!m) return found.cls.parent ? { checked: false, doubt: `${method || 'handle'}() of ${found.cls.name} was not found` } : null;
    const [a, b] = [m.body[0], m.body[1] + 1];
    const verdict = demands(found.file, found.cls, a, b) || guards.body(found.file, a, b, { more: CALLERS });
    return { ...verdict, body: getSkeleton(found.file).slice(a, b) };
  };

  for (const file of own) {
    const skel = getSkeleton(file);
    const code = getCode(file);
    for (const call of calls.get(file)) {
      const { args, rest } = call;
      const line = lineAt(code, call.at);
      const add = (method, path, target, action, extra) => {
        const verdict = target ? judge(file, ...target, action) : null;
        const text = target && functionAt(skel, target[0]) ? skel.slice(...target) : verdict?.body || '';
        for (const list of around(file, call.at)) {
          const full = joinUrl(list.reduce((all, g) => joinUrl(all, g.prefix), ''), path);
          const before = [...everywhere.filter(g => g.app === appOf(file)), ...list.flatMap(g => g.found ||= modifiers(g.file, g.rest)), ...extra];
          route({
            file, line, framework: 'AdonisJS', method, path: full, ...stateOf(full, method === 'ANY' ? 'POST' : method, before, verdict, { file }), limited: limits,
            ...(method === 'ANY' ? { mutates: Boolean(firstWrite(text)) } : {}), fix: 'Add .use(middleware.auth()) to the route or its group.'
          });
        }
      };
      const own2 = () => modifiers(file, rest);
      const prefixed = (path) => rest.filter(c => c.name === 'prefix').reduce((p, c) => { const [a] = argsOf(skel, c.open); return a ? joinUrl(names.textOf(file, ...a) ?? '', p) : p; }, path);
      if (VERBS.has(call.name) && args.length > 1) {
        const path = names.textOf(file, ...args[0]);
        if (path !== null) for (const method of VERBS.get(call.name)) add(method, prefixed(path), args[1], null, own2());
      } else if (call.name === 'route' && args.length > 2) {
        const path = names.textOf(file, ...args[0]);
        for (const method of literalsAt(skel, code, ...args[1]) || []) if (path !== null) add(method.toUpperCase(), prefixed(path), args[2], null, own2());
      } else if (/^(?:resource|shallowResource)$/.test(call.name) && args.length > 1) {
        const path = names.textOf(file, ...args[0]);
        if (path === null) continue;
        const parts = path.replace(/^\/|\/$/g, '').split('.');
        const base = (all) => '/' + parts.map((p, i) => i === parts.length - 1 ? p : all ? `${p}/:${p.split('/').pop().replace(/ies$/, 'y').replace(/s$/, '').replace(/-/g, '_')}_id` : '').filter(Boolean).join('/');
        const listed = (name) => rest.filter(c => c.name === name).flatMap(c => { const [a] = argsOf(skel, c.open); return a ? literalsAt(skel, code, ...a) || [] : []; });
        const [only, except] = [listed('only'), listed('except')];
        const api = rest.some(c => c.name === 'apiOnly');
        const extra = (action) => rest.filter(c => c.name === 'use' || c.name === 'middleware').flatMap(c => {
          const given = argsOf(skel, c.open);
          if (given.length > 1) {
            const to = literalsAt(skel, code, ...given[0]);
            return !to || to.includes('*') || to.includes(action) ? guardsIn(file, ...given[1]).map(g => to ? g : { ...g, conditional: true }) : [];
          }
          // .middleware({ '*': ['auth'], store: ['acl:admin'] })
          if (given[0] && skel[given[0][0]] === '{') return propertiesOf(skel, code, given[0][0]).filter(p => p.key === '*' || p.key.split(',').includes(action)).flatMap(p => guardsIn(file, p.from, p.to));
          return given[0] ? guardsIn(file, ...given[0]) : [];
        });
        for (const [action, method, tail] of ACTIONS) {
          if ((only.length && !only.includes(action)) || except.includes(action) || (api && /^(?:create|edit)$/.test(action))) continue;
          const all = call.name === 'resource' || /^(?:index|create|store)$/.test(action);
          add(method, base(all) + tail, args[1], action, extra(action));
        }
      }
    }
  }
  return findings;
}
