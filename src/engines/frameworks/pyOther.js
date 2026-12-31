import { getCode, getSkeleton } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';
import { pathIs } from './pySteps.js';

/**
 * What stands in front of a route of aiohttp, Sanic, Litestar, Tornado, Falcon, Bottle or Robyn: hooks and
 * middlewares of the applications it goes through, guards that are given as arguments, classes with methods that
 * run first, and the view itself. pyLibraries.js says what was registered, pyRoutes.js reports it.
 */

const REQUESTS = { falcon: ['req', 'request'], litestar: ['request', 'connection'], tornado: ['self.request', 'request'], robyn: ['request', 'req'], aiohttp: ['request', 'self.request', 'req'] };
const NAMED = /(?:^|[._])(?:requires?|protect(?:ed)?|\w*auth\w*|permissions?|token|access|roles?|acl|login|secured?|admin|jwt|session_required)(?:$|[._])/i;
const NOT_A_CHECK = /cors|session_middleware|SessionMiddleware|csrf|identity_policy/i;
const ASKS_WHO = /\b(?:current_(?:user|account)\w*|\w*authenticat\w*|\w*authoriz\w*|\w*(?:credential|bearer|api_key|signature)\w*|login_required|jwt)\b|['"][\w-]*(?:Authorization|Api-Key|Token)['"]/i;
const REFUSES = /\b40[13]\b|\bHTTP_40[13]\w*|\w*(?:Unauthori[sz]ed|Forbidden|NotAuth\w*|PermissionDenied)\w*/;
/** Objects of libraries that turn a stranger away on every path that is not listed in their arguments. */
const GATES = [
  [/^aiohttp_jwt\.(?:\w+\.)*JWTMiddleware$/, { except: ['whitelist'], how: 'regex', off: 'credentials_required' }],
  [/^aiohttp_basicauth\.(?:\w+\.)*BasicAuthMiddleware$/, { off: 'force' }],
  [/^falcon_auth\.(?:\w+\.)*FalconAuthMiddleware$/, { except: ['exempt_routes'], how: 'template' }],
  [/^(?:litestar|starlite)\.(?:\w+\.)*(?:JWTAuth|JWTCookieAuth|OAuth2PasswordBearerAuth|SessionAuth)$/, { except: ['exclude'], how: 'regex', opt: 'exclude_from_auth', optKey: 'exclude_opt_key' }]
];
/** Decorators of libraries. */
const KNOWN = /^(?:tornado\.(?:\w+\.)*authenticated|sanic_jwt\.(?:\w+\.)*(?:protected|scoped)|bottle\.auth_basic|sanic_jwt_extended\.(?:\w+\.)*jwt_required|aiohttp_security\.(?:\w+\.)*(?:login_required|has_permission)|litestar_security\.(?:\w+\.)*(?:required|requires_\w+))$/;

export function createOtherJudge({ deps, steps, memberOf, libBase, evaluate, instance, decoratorsGuard, functionGuard, classGuard, bodyOf, line, once, yes, maybe, first, NONE }) {
  const where = (fn) => `${fn.name}() (${relOf(fn.file)}:${line(fn.file, fn.node.at)})`;
  const itemsOf = (v) => (v?.k === 'list' ? v.items : v ? [v] : []);
  const paramsOf = (fn) => { const skel = getSkeleton(fn.file); const m = /\(([\s\S]*?)\)/.exec(skel.slice(fn.node.word, fn.node.end)); return m ? m[1].split(',').map(p => p.trim().replace(/^\*+/, '').split(/[:=\s]/)[0]).filter(p => p && p !== 'self') : []; };

  /** A function that runs before the view. */
  const byFunction = (fn, lib, { path, method, view = null, self = null, what = 'middleware', requests = null }) => {
    if (fn?.k !== 'func' || !fn.node) return NONE;
    const label = where(fn);
    const above = decoratorsGuard(fn.file, fn.decorators.map(d => getSkeleton(fn.file).slice(d.at, d.end)).filter(d => !/^@(?:[\w.]+\.)?(?:middleware|on_request|hook|before_request)\b/.test(d)), true, `${what} ${label}`);
    if (above.checked) return above;
    const v = steps.judge(fn, { view, self, path, method, requests: requests || [...new Set([paramsOf(fn)[0], ...(REQUESTS[lib] || ['request'])].filter(Boolean))] });
    if (v.checked) return yes(`${what} ${label}`);
    if (v.idle) return NONE;
    const body = bodyOf(fn);
    return v.doubt || (ASKS_WHO.test(body) && REFUSES.test(body)) ? maybe(`${what} ${label}`) : NONE;
  };

  /** An object that a library made: JWTAuth(exclude=[...]) */
  const byLibrary = (v, path, opts) => {
    const gate = GATES.find(([re]) => re.test(v.name))?.[1];
    const short = v.name.split('.').pop();
    if (!gate) return NAMED.test(short.replace(/([a-z])([A-Z])/g, '$1_$2')) && !NOT_A_CHECK.test(short) ? maybe(`middleware ${short}`) : NONE;
    const arg = (n) => v.args.find(a => a.name === n)?.value();
    if (gate.off && arg(gate.off)?.v === 'False') return NONE;
    if (gate.opt) {
      const own = opts?.(v.args.some(a => a.name === gate.optKey) ? arg(gate.optKey)?.v : gate.opt);
      if (own === true) return NONE;
      if (own === null) return maybe(`middleware ${short}`);
    }
    for (const n of gate.except || []) {
      const given = v.args.find(a => a.name === n);
      if (!given) continue;
      const list = itemsOf(given.value());
      if (!list.length && given.value()?.k !== 'list') return maybe(`middleware ${short}`);
      if (!list.every(x => x?.k === 'str') || path === null) return maybe(`middleware ${short}`);
      for (const x of list) {
        if (gate.how === 'template') { if (x.v === path) return NONE; continue; }
        const plain = x.v.replace(/^\^/, '').replace(/\$$/, '');
        const exact = /\$$/.test(x.v);
        if (/^[\w/.-]+$/.test(plain)) {
          const hit = exact ? pathIs(path, 'is', plain) : /^\^/.test(x.v) || /^aiohttp/.test(v.name) ? pathIs(path, 'starts', plain) : path.includes(plain) || pathIs(path, 'starts', plain);
          if (hit) return NONE;
          if (hit === null) return maybe(`middleware ${short}`);
        } else {
          let hit = null;
          try { hit = !/[{<]/.test(path) && new RegExp(x.v.replace(/\(\?P</g, '(?<')).test(path); } catch { hit = null; }
          if (hit) return NONE;
          if (hit === null || /[{<]/.test(path)) return maybe(`middleware ${short}`);
        }
      }
    }
    return yes(`${short}`);
  };

  /** auth_basic(check): the library asks, and check() answers */
  const byName = (value, label) => {
    const arg = /auth_basic$/.test(value.name) ? value.args[0] : null;
    if (!arg) return yes(label);
    const v = arg.value();
    const text = getSkeleton(arg.scope.file).slice(arg.r[0], arg.r[0] + 200);
    const open = /^lambda\b[^:]*:\s*True\s*[,)]/.test(text) || (v?.k === 'func' && v.node && (deps.saysYes(bodyOf(v)) || deps.answersAnything(v.file, v.name, v.node.at)));
    return open ? maybe(`${label}, whose check says yes to everybody`) : yes(label);
  };
  /** def get_current_user(self): return self.get_cookie("user"): anybody can write that cookie */
  const namesAnybody = (cls) => {
    const fn = memberOf(cls, 'get_current_user');
    if (fn?.k !== 'func' || !fn.node) return false;
    const body = bodyOf(fn);
    const calls = [...body.matchAll(/([A-Za-z_][\w.]*)\s*\(/g)].map(m => m[1].split('.').pop());
    return deps.saysYes(body) || (calls.includes('get_cookie') && calls.every(c => /^(?:get_cookie|get_argument|str|int|decode|encode|strip|loads|json_decode|debug|info|if|return|get_current_user)$/.test(c)));
  };

  /** One entry of r.steps, of middlewares=[...] or of guards=[...]. */
  const byValue = (value, lib, at) => {
    const { path, method, opts } = at;
    if (!value) return NONE;
    if (value.k === 'func') {
      if (lib === 'aiohttp') {
        const params = paramsOf(value);
        if (params.length < 2) return byFunction(value, lib, { path, method });
        return byFunction(value, lib, { path, method, view: params[1] });
      }
      if (lib === 'litestar' && at.what === 'middleware') { const body = bodyOf(value); return ASKS_WHO.test(body) && REFUSES.test(body) ? maybe(`middleware ${where(value)}`) : NONE; }
      return byFunction(value, lib, { path, method, what: at.what || 'hook' });
    }
    if (value.k === 'made') {
      if (value.name.endsWith('DefineMiddleware')) {
        const inner = value.args[0]?.value();
        return inner?.k === 'class' ? byObject({ k: 'obj', cls: inner, attrs: new Map() }, lib, at, value.args) : byValue(inner, lib, at);
      }
      if (value.name.endsWith('.before')) return byValue(value.args[0]?.value(), 'falcon', { ...at, what: 'hook' });
      if (KNOWN.test(value.name)) return byName(value, value.name.split('.').pop());
      return byLibrary(value, path, opts);
    }
    if (value.k === 'lib') { const short = value.name.split('.').pop(); return NAMED.test(short.replace(/([a-z])([A-Z])/g, '$1_$2')) && !NOT_A_CHECK.test(short) ? maybe(`middleware ${short}`) : NONE; }
    if (value.k === 'class') return byObject({ k: 'obj', cls: value, attrs: new Map() }, lib, at);
    if (value.k === 'obj') return byObject(value, lib, at);
    return NONE;
  };
  /** An object with a method that runs first. */
  const byObject = (obj, lib, at, args = []) => {
    const { cls } = obj;
    const method = (n) => { const m = memberOf(cls, n); return m?.k === 'func' ? m : null; };
    const base = libBase(cls) || '';
    if (lib === 'falcon') {
      // on_request comes before the router has found a resource; both run in front of every responder
      const all = ['process_request', 'process_resource', 'process_request_async', 'process_resource_async'].map(method).filter(Boolean);
      return first(all.map(fn => byFunction(fn, lib, { ...at, self: obj, requests: ['req', 'request', paramsOf(fn)[0]].filter(Boolean) })));
    }
    if (lib === 'litestar') {
      const fn = method('authenticate_request');
      if (fn) {
        if (at.opts?.('exclude_from_auth') !== false) return at.opts?.('exclude_from_auth') ? NONE : maybe(`middleware ${cls.name}`);
        const except = args.find(a => a.name === 'exclude') || (memberOf(cls, 'exclude') ? { value: () => memberOf(cls, 'exclude') } : null);
        const list = except ? itemsOf(except.value()) : [];
        if (except && (at.path === null || !list.length || !list.every(x => x?.k === 'str' && /^\^?[\w/.-]+\$?$/.test(x.v)))) return maybe(`middleware ${cls.name}`);
        if (list.some(x => at.path.includes(x.v.replace(/^\^|\$$/g, '')))) return NONE;
        return byFunction(fn, lib, { ...at, self: obj, path: at.path });
      }
    }
    if (lib === 'bottle') {
      const fn = method('apply');
      if (fn) { const g = deps.decoratorGuard(fn.file, `@${fn.name}`); return g?.checked || (ASKS_WHO.test(bodyOf(fn)) && REFUSES.test(bodyOf(fn))) ? maybe(`plugin ${cls.name}`) : NONE; }
    }
    const fn = method('__call__') || method('handle') || method('dispatch');
    if (!fn) return NAMED.test(base) ? maybe(`middleware ${cls.name}`) : NONE;
    if (lib === 'aiohttp') return byFunction(fn, lib, { ...at, self: obj, view: paramsOf(fn)[1] || null });
    const body = bodyOf(fn);
    return ASKS_WHO.test(body) && REFUSES.test(body) ? maybe(`middleware ${cls.name}`) : NONE;
  };

  /** Decorators that a library brings, and those of the project that are made with it: @falcon.before(check) */
  const ownDecorators = (thing, lib, at, below = -1) => {
    const out = [];
    const skel = getSkeleton(thing.file);
    for (const d of thing.decorators || []) {
      if (d.at <= below) continue;
      const m = /^@\s*([\w.]+)/.exec(skel.slice(d.at, d.end));
      if (!m || !/before|authenticated|protected|scoped|auth_basic|jwt_required|login_required|has_permission|\./.test(m[1])) continue;
      const v = evaluate({ ...thing.scope, depth: 1 }, d.at + 1, d.end);
      if (v?.k === 'lib' && KNOWN.test(v.name)) out.push(yes(`@${m[1]}`));
      else if (v?.k === 'made' && KNOWN.test(v.name)) out.push(byName(v, `@${m[1]}`));
      else if (v?.k === 'made' && lib === 'falcon' && /\.before$/.test(v.name)) out.push(byValue(v, lib, at));
    }
    return first(out);
  };

  const VERBS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'];
  /** The methods that a class answers: [[method, fn]] */
  const answers = (entry) => {
    const { cls } = entry.view;
    const { lib } = entry.router;
    const { suffix } = entry.more;
    const wanted = entry.methods;
    const names = lib === 'falcon' ? VERBS.map(v => [v.toUpperCase(), `on_${v}${suffix ? `_${suffix}` : ''}`]) : VERBS.map(v => [v.toUpperCase(), v]);
    const own = names.map(([m, n]) => [m, memberOf(cls, n)]).filter(([, fn]) => fn?.k === 'func');
    if (lib === 'tornado' && !own.length) { const open = memberOf(cls, 'open') || memberOf(cls, 'on_message'); if (open?.k === 'func') return [['WS', open]]; }
    // OPTIONS of a base class answers browsers, and says nothing about the route
    if (own.length > 1) own.splice(0, own.length, ...own.filter(([m]) => m !== 'OPTIONS'));
    if (own.length) return wanted?.length ? own.filter(([m]) => wanted.includes(m) || wanted.includes('ANY')) : own;
    return (wanted || []).map(m => [m, null]);
  };

  /** [{ method, fn }] of an entry */
  const methodsOf = (entry) => {
    if (entry.view?.cls && entry.router.lib !== 'litestar') return answers(entry).map(([method, fn]) => ({ method, fn }));
    return (entry.methods || entry.fallback).map(method => ({ method, fn: entry.view?.fn || null }));
  };

  const guardsFor = (entry, place, { method, fn }, path) => {
    const { router, more, view } = entry;
    const { lib } = router;
    const rooted = place.rooted ? path : null;
    const range = (args, n) => args?.find(a => a.name === n);
    // Litestar: exclude_from_auth=True, opt={"exclude_from_auth": True} on the handler or on its controller
    const opts = (key) => {
      for (const args of [more.mark?.args].filter(Boolean)) {
        const direct = range(args, key)?.value();
        if (direct) return direct.v === 'True' ? true : direct.v === 'False' ? false : null;
        const opt = range(args, 'opt')?.value();
        if (opt?.k === 'dict' && opt.items.has(key)) return opt.items.get(key)?.v === 'True' ? true : opt.items.get(key)?.v === 'False' ? false : null;
      }
      const opt = more.ctl && memberOf(more.ctl, 'opt');
      if (opt?.k === 'dict' && opt.items.has(key)) return opt.items.get(key)?.v === 'True';
      return false;
    };
    const at = { path: rooted, method, opts };
    const out = [];
    if (more.signed) out.push(yes(more.homeAssistant ? 'requires_auth of HomeAssistantView' : 'auth_required=True'));
    if (more.homeAssistant) { if (!more.signed && fn) out.push(functionGuard(fn, ['request'])); return out; }

    /* the route itself */
    const flask = REQUESTS[lib] || ['request'];
    if (fn) {
      const below = fn.file === entry.file && entry.decorator !== null ? entry.decorator : -1;
      out.push(ownDecorators(fn, lib, at, view?.cls ? -1 : below));
      if (view?.cls) {
        out.push(ownDecorators(view.cls, lib, at));
        out.push(classGuard(view.cls, method.toLowerCase(), fn, flask));
        if (lib === 'tornado') { const prepare = memberOf(view.cls, 'prepare'); if (prepare?.k === 'func') { out.push(ownDecorators(prepare, lib, at)); out.push(byFunction(prepare, lib, { ...at, what: 'prepare' })); } }
      } else out.push(functionGuard(fn, flask, below));
      if (lib === 'aiohttp' && /^\s*(?:\w+\s*=\s*)?await\s+(?:aiohttp_security\.)?check_(?:authorized|permission)\s*\(/m.test(bodyOf(fn)) && /\baiohttp_security\b/.test(getSkeleton(fn.file))) {
        const lead = bodyOf(fn).split(/\bcheck_(?:authorized|permission)\s*\(/)[0];
        out.push(/\b(?:if|return|try)\b/.test(lead) ? maybe('check_authorized()') : yes('check_authorized() in the view'));
      }
    }
    if (lib === 'tornado' && view?.cls && namesAnybody(view.cls)) out.forEach((g, i) => { if (/authenticated$/.test(g.checked || '')) out[i] = maybe(`${g.checked}, but get_current_user() names somebody for everyone`); });
    if (entry.given?.k === 'made' && /\.before$/.test(entry.given.name)) out.push(byValue(entry.given, lib, at));

    /* arguments: guards=[...] of Litestar, apply=[...] of Bottle */
    const lists = (args) => {
      if (!args) return;
      const get = (n) => (args instanceof Map ? args.get(n) : range(args, n));
      if (lib === 'litestar') {
        for (const [n, what] of [['guards', 'guard'], ['middleware', 'middleware'], ['before_request', 'hook']]) {
          const arg = get(n);
          if (!arg) continue;
          const v = arg.value();
          for (const g of itemsOf(v)) out.push(byValue(g, lib, { ...at, what }));
          // what could not be read, but calls itself a check
          if ((!v || itemsOf(v).includes(null)) && NAMED.test(getSkeleton(arg.scope.file).slice(...arg.r).replace(/[^\w.]+/g, '_'))) out.push(maybe(`${what} ${getSkeleton(arg.scope.file).slice(...arg.r).replace(/\s+/g, ' ').slice(0, 60)}`));
        }
      }
      if (lib === 'bottle') for (const g of itemsOf(get('apply')?.value())) out.push(g?.k === 'func' ? decoratorsGuard(g.file, [`@${g.name}`], true, `apply=[${g.name}]`) : byValue(g, lib, at));
    };
    lists(more.mark?.args);
    if (lib === 'bottle') lists(entry.args);
    if (more.ctl) {
      const of = (n) => { const v = memberOf(more.ctl, n); return v ? { value: () => v, scope: { file: more.ctl.file }, r: [0, 0] } : null; };
      const auth = memberOf(more.ctl, 'auth'); // litestar-security
      if (auth?.k === 'made') out.push(byValue(auth, lib, at));
      else if (/\.SecureController$/.test(libBase(more.ctl) || '')) out.push(maybe('SecureController'));
      lists(new Map([['guards', of('guards')], ['middleware', of('middleware')], ['before_request', of('before_request')]].filter(([, v]) => v)));
      const skel = getSkeleton(more.ctl.file);
      const lost = more.ctl.node.body.find(s => s.type === 'expr' && /^guards\s*(?::[^=]*)?=/.test(skel.slice(s.at, s.end)));
      if (lost && !memberOf(more.ctl, 'guards')) out.push(maybe('guards of the controller'));
    }

    /* the applications and groups around it */
    for (const link of place.chain) {
      const r = link.router;
      if (!r?.lib) continue;
      for (const s of r.steps) {
        if (s.path && !(rooted && pathIs(rooted, 'is', s.path))) { if (s.value) continue; }
        if (s.plugin && s.value?.k === 'func') { const g = decoratorsGuard(s.value.file, [`@${s.value.name}`], true, `plugin ${s.value.name}`); out.push(g.checked ? maybe(`plugin ${s.value.name}`) : g); continue; }
        out.push(byValue(s.value, lib, at));
      }
      if (lib === 'aiohttp') {
        const list = r.attrs.get('middlewares');
        // middlewares=[auth] if AUTH else []
        for (const m of itemsOf(list)) { const g = byValue(m, lib, at); out.push(list.either && g.checked ? maybe(g.checked) : g); }
        const arg = r.options.get('middlewares');
        if (arg && (list?.lost || list?.items.includes(null)) && /auth|jwt|login|token/i.test(getSkeleton(arg.scope.file).slice(...arg.r))) out.push(maybe('middlewares of the application'));
      }
      if (lib === 'litestar') {
        lists(r.options);
        const init = r.options.get('on_app_init')?.value();
        for (const v of itemsOf(init)) if (v?.k === 'made' && v.member === 'on_app_init') out.push(byLibrary(v, rooted, opts));
      }
      if (lib === 'tornado' && r.options.get('default_handler_class')) continue;
    }
    if (router.outside) out.push(NONE);
    return out;
  };

  return { methodsOf, guardsFor, instance };
}
