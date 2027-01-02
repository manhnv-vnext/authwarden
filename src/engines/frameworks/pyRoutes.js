import { balancedRange, getCode, getSkeleton, isTestSource, lineAt } from '../../utils/fileContext.js';
import { pyFunctionBody } from '../authContext.js';
import { createPyDependencies, pyDependencyList } from '../fastapiDependencies.js';
import { split } from './goSource.js';
import { relOf } from './jsSource.js';
import { pyTree, readPyApps } from './pyApps.js';
import { createOtherJudge } from './pyOther.js';
import { createPySteps } from './pySteps.js';
import { createReporter } from './report.js';

/**
 * Flask, Quart, FastAPI and Starlette. pyApps.js says where each route ends up; here every place is judged by
 * what stands in front of the view: the routers it went through with the dependencies given to each, hooks,
 * decorators, the parameters of the view and its body. The judges are those of fastapiDependencies.js.
 */

/** The name of a decorator that nobody in the project wrote. */
const SOUNDS_LIKE_AUTH = /(?:^|[._])(?:requires?|protect(?:ed)?|auth\w*|permissions?|token|access|roles?|acl|login|secured?|admin)(?:$|[._])/i;
const VERBS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace'];
/** A hook that knows about signing in, but not in a way that proves anything. */
const HOOK_ASKS = /\b(?:current_user|get_jwt\w*|verify_\w+|authenticat\w*|authoriz\w*|check_(?:auth|token|permission|login)\w*|login_required|is_authenticated|user_id|api_key|session)\b|['"]Authorization['"]/i;
const ASKS_WHO = /\b(?:current_(?:user|account)\w*|\w*authenticat\w*|\w*authoriz\w*|\w*(?:credential|bearer|api_key|signature)\w*|login_required|jwt)\b|['"][\w-]*(?:Authorization|Api-Key|Token)['"]/i;
const REFUSES = /\b40[13]\b|\bHTTP_40[13]\w*|\w*(?:Unauthorized|Forbidden|NotAuthenticated|PermissionDenied)\w*|\bredirect\s*\(|\bunauthorized\s*\(/;
const LOOKS_AT_PATH = /\brequest\s*\.\s*(?:path|full_path|url|url_rule|endpoint|blueprint|blueprints|method|scope)\b|\bscope\s*\[/;

const FIXES = {
  aiohttp: 'Check the caller in a middleware of the application, or with a decorator on the handler that raises web.HTTPUnauthorized().',
  sanic: 'Check the caller in a request middleware of the application or blueprint, or with a decorator on the handler that raises Unauthorized().',
  litestar: 'Add guards=[...] to the handler, controller or router, or an authentication backend with on_app_init=[auth.on_app_init].',
  tornado: 'Add @tornado.web.authenticated to the method, or check self.current_user in prepare().',
  falcon: 'Check the caller in a middleware (process_request), or with @falcon.before(check) on the resource.',
  bottle: 'Check the caller in a before_request hook, or with a decorator such as @auth_basic(check) below the route.',
  robyn: 'Pass auth_required=True to the route and set up app.configure_authentication().'
};

const NONE = Object.freeze({ checked: null, doubt: null });
const yes = (evidence) => ({ checked: evidence, doubt: null });
const maybe = (evidence) => ({ checked: null, doubt: evidence });

export function scanPyRoutes(files, ctx) {
  const { entries, placesOf, memberOf, libBase, evaluate, instance } = readPyApps(files);
  ctx.pyRead = new Set(); // places the reader in apiAuthScanner.js leaves alone
  if (!entries.length) return [];
  const extraAuth = ctx.project?.extraAuth || null;
  const deps = ctx.project?.pyDependencies || createPyDependencies(files, extraAuth);
  const { route, findings } = createReporter(ctx);
  const steps = createPySteps(deps, evaluate);
  const memo = new Map();
  const once = (key, work) => { if (!memo.has(key)) memo.set(key, work()); return memo.get(key); };
  const line = (file, at) => lineAt(getCode(file), at);

  /** dependencies=[...] in the arguments of a router, of include_router() or of a route */
  const listed = (file, range, what) => {
    if (!range) return NONE;
    return once(`list ${relOf(file)}:${range[0]}`, () => {
      const list = pyDependencyList(getSkeleton(file).slice(range[0], range[1] + 1));
      if (!list) return NONE;
      const by = deps.needsUser(file, list, 'list', range[0]);
      if (by) return yes(`${what}${by === 'direct' ? '' : `: ${by.name}`} (${relOf(file)}:${line(file, range[0])})`);
      const doubt = deps.mayNeedUser(file, list, 'list', range[0]);
      return doubt ? maybe(doubt) : NONE;
    });
  };

  const routerGuard = (r) => once(r, () => {
    const { decl } = r;
    if (!decl?.args) return NONE;
    const known = deps.routersIn(decl.file).find(x => x.args[0] === decl.args[0]);
    if (known?.guarded) return yes(`router dependencies on ${known.name} (${relOf(decl.file)}:${line(decl.file, decl.at)})`);
    const own = listed(decl.file, decl.args, 'router dependencies');
    if (own.checked) return own;
    const built = r.built?.args ? listed(r.built.file, r.built.args, 'router dependencies') : NONE;
    if (built.checked) return built;
    const doubt = own.doubt || built.doubt || known?.doubt;
    return doubt ? maybe(doubt) : NONE;
  });

  const bodyOf = (fn) => pyFunctionBody(getCode(fn.file), fn.node.def) || '';

  /** before_request: { checked, doubt, exempts } */
  const hookGuard = (fn, flask) => once(fn, () => {
    const { file, node } = fn;
    const name = `${fn.name}() (${relOf(file)}:${line(file, node.at)})`;
    const body = bodyOf(fn);
    // what stands above @app.before_request wraps a function that nobody calls
    const texts = fn.decorators.map(d => getSkeleton(file).slice(d.at, d.end));
    const above = texts.slice(texts.findIndex(d => /^@\s*[\w.]+\.before_(?:app_)?request\b/.test(d)) + 1);
    const by = above.length ? decoratorsGuard(file, above, flask, `before_request check in ${name}`) : NONE;
    if (by.checked) return { ...by, exempts: [] };
    const own = flask ? deps.hookGuard(file, node.def) : null;
    if (own?.checked) return { ...yes(`before_request check in ${name}`), exempts: own.exempts };
    return { ...(own?.doubt || by.doubt || (HOOK_ASKS.test(body) && REFUSES.test(body)) ? maybe(name) : NONE), exempts: [] };
  });
  const middlewareGuard = (hook) => once(hook, () => {
    const cls = hook.cls;
    const fn = hook.fn || (cls && ['dispatch', '__call__'].map(n => memberOf(cls, n)).find(m => m?.k === 'func'));
    if (!fn) return NONE;
    const body = bodyOf(fn);
    return REFUSES.test(body.replace(/\bredirect\s*\(/g, '')) && HOOK_ASKS.test(body) ? maybe(`middleware ${cls ? cls.name : fn.name}`) : NONE;
  });

  /** The same hook, read for a route whose path is known: `if request.path in OPEN: return` */
  const forPath = ({ hook, was }, path, method) => {
    const dispatch = hook.cls && memberOf(hook.cls, 'dispatch');
    const fn = hook.fn || (dispatch?.k === 'func' ? dispatch : null);
    if (!fn) return was;
    const names = hook.middleware ? /\(\s*(?:self\s*,\s*)?(\w+)[^,()]*,\s*(\w+)/.exec(getSkeleton(fn.file).slice(fn.node.word, fn.node.end)) : null;
    if (hook.middleware && !names) return was;
    const v = steps.judge(fn, { view: names?.[2] || null, requests: [names?.[1] || 'request'], self: hook.made, path, method });
    const what = `${hook.middleware ? 'middleware' : 'before_request check in'} ${hook.cls ? hook.cls.name : fn.name}${hook.middleware ? '' : '()'} (${relOf(fn.file)}:${line(fn.file, fn.node.at)})`;
    if (v.checked) return yes(what);
    return v.idle && was.doubt && path !== null ? NONE : was;
  };

  const methodsCalled = (name) => {
    const all = once('methods', () => {
      const out = new Map();
      for (const file of files) {
        if (file.ext !== '.py' || isTestSource(relOf(file))) continue;
        for (const m of getSkeleton(file).matchAll(/^[ \t]+(?:async[ \t]+)?def[ \t]+(\w+)/gm)) {
          if (!out.has(m[1])) out.set(m[1], []);
          out.get(m[1]).push({ file, index: m.index + m[0].lastIndexOf('def') });
        }
      }
      return out;
    }).get(name) || [];
    return all.length < 3 ? all : [];
  };
  /** True when a decorator of the project gets to code that asks for the caller, and to code that answers 401 or 403. */
  const turnsAway = (file, name) => once(`away ${relOf(file)}:${name}`, () => {
    const todo = [{ file, name, depth: 0 }];
    const seen = new Set();
    let asks = false;
    let refuses = false;
    while (todo.length && seen.size < 60) {
      const next = todo.shift();
      for (const d of next.index === undefined ? deps.functionsNamed(next.file, next.name) : [next]) {
        const key = `${relOf(d.file)}:${d.index}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const body = (pyFunctionBody(getCode(d.file), d.index) || '').replace(/^\s*[rRbBuU]?["']{3}[\s\S]*?["']{3}/, '');
        asks ||= ASKS_WHO.test(body);
        refuses ||= REFUSES.test((pyFunctionBody(getSkeleton(d.file), d.index) || '').replace(/\bredirect\s*\(/g, '')); // not the words of a log line
        if (asks && refuses) return true;
        // subject_router.guard(spec): a method that only one or two classes have
        if (next.depth < 4) for (const m of body.matchAll(/\w\s*\.\s*((?:guard|admit|authenticat|authori[sz]e|verify|require|ensure|check)\w*)\s*\(/g)) for (const x of methodsCalled(m[1])) todo.push({ ...x, depth: next.depth + 1 });
        if (next.depth < 4) for (const m of body.matchAll(/(?<![\w.])([A-Za-z_]\w*)\s*\(/g)) todo.push({ file: d.file, name: m[1], depth: next.depth + 1 });
      }
    }
    return false;
  });

  /** Decorators below the one that registers a view. */
  const decoratorsGuard = (file, texts, flask, where) => {
    const units = texts.filter(t => !/\boptional\s*=\s*True\b/.test(t));
    const text = units.join('\n');
    if (!text) return NONE;
    const known = deps.namedGuard(file, text);
    if (known?.checked) return yes(where);
    const own = deps.decoratorGuard(file, text);
    if (own?.checked) return yes(`${where}: @${own.checked}`);
    if (known) return maybe(`@${known.doubt}`);
    // @allows.requires(IsAdmin): a library that decides by what it is given
    const named = units.map(t => /^@\s*([\w.]+)/.exec(t)?.[1]).find(n => n && SOUNDS_LIKE_AUTH.test(n));
    if (own?.doubt) return maybe(`@${own.doubt}`);
    if (named && !deps.isFunction(file, named)) return maybe(`@${named}`);
    const far = units.map(t => /^@\s*([\w.]+)/.exec(t)?.[1]).find(n => n && turnsAway(file, n));
    return far ? maybe(`@${far}`) : NONE;
  };

  /** The decorators of a function that say anything about the caller, each text once, where it stands last: a view may carry thousands of routes */
  const distinct = (fn) => once(fn.decorators, () => {
    const byText = new Map();
    for (const d of fn.decorators) { const text = getSkeleton(fn.file).slice(d.at, d.end); byText.delete(text); byText.set(text, { at: d.at, text }); }
    return [...byText.values()].filter(d => decoratorsGuard(fn.file, [d.text], true, '') !== NONE);
  });

  /** What the view function itself asks for. below: only decorators after this place count */
  const functionGuard = (fn, flask, below = -1, where = 'auth decorator on route') => fn.lambda ? NONE : once(`view ${relOf(fn.file)}:${fn.node.at}:${below}:${flask}`, () => {
    const { file, node } = fn;
    const skel = getSkeleton(file);
    const stack = distinct(fn).filter(d => d.at > below).map(d => d.text);
    const guards = [decoratorsGuard(file, stack, flask, where)];
    const open = skel.indexOf('(', node.word);
    if (!flask && open !== -1) {
      const params = skel.slice(open, balancedRange(skel, open)[1] + 1);
      const by = deps.needsUser(file, params, 'params', open);
      if (by) return yes(by === 'direct' ? 'security dependency on route' : `security dependency on route: ${by.name} (${by.file})`);
      const doubt = deps.mayNeedUser(file, params, 'params', open);
      if (doubt) guards.push(maybe(doubt));
    }
    if (!guards[0].checked) {
      const own = deps.viewGuard(file, node.def, flask);
      if (own?.checked) guards.push(yes('auth check in view'));
      else if (own?.doubt) guards.push(maybe('check in the view'));
    }
    return first(guards);
  });

  /** decorators = [login_required], method_decorators = {'get': [...]}, also of a base class */
  const classList = (cls, name, method, depth = 0) => {
    if (cls?.k !== 'class' || depth > 8) return null;
    const skel = getSkeleton(cls.file);
    for (const s of cls.node.body) {
      const m = s.type === 'expr' && new RegExp(`^${name}\\s*(?::[^=]*)?=\\s*`).exec(skel.slice(s.at, s.end));
      if (!m) continue;
      let from = s.at + m[0].length;
      const added = split(skel, from, s.end, '+');
      if (added.length > 1 || /^[\w.]+$/.test(skel.slice(from, s.end))) {
        // BaseResource.decorators + [limiter.limit("3/hour")]
        const texts = added.flatMap(([a, b]) => {
          if (skel[a] === '[' || skel[a] === '(') return split(skel, a + 1, balancedRange(skel, a)[1], ',').map(([x, y]) => `@${skel.slice(x, y)}`);
          const of = new RegExp(`^(\\w+)\\.${name}$`).exec(skel.slice(a, b));
          const base = of && cls.bases.find(x => x.name === of[1]);
          return (base && classList(base, name, method, depth + 1)?.texts) || [];
        });
        return { file: cls.file, texts };
      }
      if (skel[from] === '{') {
        const code = getCode(cls.file);
        const item = split(skel, from + 1, balancedRange(skel, from)[1], ',').find(([a]) => code.slice(a, a + 12).toLowerCase().startsWith(`'${method}'`) || code.slice(a, a + 12).toLowerCase().startsWith(`"${method}"`));
        if (!item) return { file: cls.file, texts: [] };
        from = skel.indexOf('[', item[0]);
        if (from === -1) return null;
      }
      if (skel[from] !== '[' && skel[from] !== '(') return { file: cls.file, texts: [] };
      return { file: cls.file, texts: split(skel, from + 1, balancedRange(skel, from)[1], ',').map(([a, b]) => `@${skel.slice(a, b)}`) };
    }
    for (const b of cls.bases) { const found = classList(b, name, method, depth + 1); if (found) return found; }
    return null;
  };
  const classGuard = (cls, method, fn, flask) => {
    const guards = [];
    for (const name of flask ? ['decorators', 'method_decorators'] : []) {
      const list = classList(cls, name, method);
      if (list) guards.push(decoratorsGuard(list.file, list.texts, flask, `${name} on ${cls.name}`));
    }
    const dispatch = memberOf(cls, 'dispatch_request');
    if (dispatch?.k === 'func' && dispatch !== fn) {
      const g = functionGuard(dispatch, flask);
      guards.push(g.checked ? yes(`${cls.name}.dispatch_request() checks the caller`) : g);
    }
    if (fn) guards.push(functionGuard(fn, flask, -1, `auth decorator on ${cls.name}.${fn.name}`));
    return first(guards);
  };
  /** The methods a class answers: [[method, fn]] */
  const answers = (entry) => {
    const { cls } = entry.view;
    const own = VERBS.map(v => [v.toUpperCase(), memberOf(cls, v)]).filter(([, fn]) => fn?.k === 'func');
    const wanted = entry.methods;
    if (own.length) return wanted?.length && entry.router.kind === 'flask' ? own.filter(([m]) => wanted.includes(m)) : own;
    const given = wanted?.length ? wanted : (memberOf(cls, 'methods')?.items || []).map(x => x?.v?.toUpperCase()).filter(Boolean);
    const run = memberOf(cls, 'dispatch_request');
    return (given.length ? given : ['GET']).map(m => [m, run?.k === 'func' ? run : null]);
  };

  const other = createOtherJudge({ deps, steps, memberOf, libBase, evaluate, instance, decoratorsGuard, functionGuard, classGuard, bodyOf, line, once, yes, maybe, first, NONE });
  /** aiohttp, Sanic, Litestar, Tornado, Falcon, Bottle, Robyn */
  const readOther = (entry) => {
    const { file, router, view, more } = entry;
    ctx.pyRead.add(`${relOf(file)}:${entry.decorator ?? entry.at}`);
    for (const place of placesOf(entry)) {
      let path = place.path.replace(/\/{2,}/g, '/').replace(/^(?!\/)/, '/');
      if (router.lib === 'litestar') path = path.replace(/(.)\/$/, '$1');
      for (const todo of other.methodsOf(entry)) {
        const [placeFile, at] = more.shown && todo.fn && todo.fn.file ? [todo.fn.file, todo.fn.node.at] : more.shown && view?.cls ? [view.cls.file, view.cls.node.at] : [file, entry.decorator ?? entry.at];
        const guards = other.guardsFor(entry, place, todo, path);
        if (place.lost) guards.push(maybe('where the router is included'));
        const verdict = first(guards);
        const unseen = !verdict.checked && !verdict.doubt && !todo.fn;
        route({
          file: placeFile, line: line(placeFile, at), framework: router.label, method: todo.method, path,
          auth: verdict.checked ? 'protected' : verdict.doubt || unseen ? 'unknown' : 'unprotected',
          evidence: verdict.checked || (verdict.doubt ? `${/^middleware /.test(verdict.doubt) ? '' : 'not proven to check the caller: '}${verdict.doubt}` : unseen ? 'the view was not found' : 'no auth check found'),
          fix: FIXES[router.lib]
        });
      }
    }
  };

  for (const entry of entries) {
    if (entry.router.lib) { readOther(entry); continue; }
    const { file, router, view } = entry;
    const flask = router.kind !== 'fastapi';
    const skel = getSkeleton(file);
    const at = entry.decorator ?? entry.at;
    ctx.pyRead.add(`${relOf(file)}:${at}`);
    // register_view(bp, routes, view): the view says more than the one line that registers them all
    const shown = entry.handed && (view?.cls || view?.fn);
    const [placeFile, placeLine] = shown ? [shown.file, line(shown.file, shown.node.at)] : [file, line(file, at)];
    const label = router.label || (flask ? 'Flask' : 'FastAPI');
    const todo = view?.cls ? answers(entry) : (entry.methods?.length ? entry.methods : entry.fallback).map(m => [m, view?.fn || null]);

    const onRoute = [];
    if (!flask && entry.range) {
      const text = skel.slice(entry.range[0], entry.range[1] + 1);
      const by = deps.needsUser(file, text, 'decorator', entry.range[0]);
      if (by) onRoute.push(yes(by === 'direct' ? 'security dependency on route' : `security dependency on route: ${by.name} (${by.file})`));
      onRoute.push(listed(file, entry.range, 'security dependency on route'));
      const doubt = deps.mayNeedUser(file, text, 'decorator', entry.range[0]);
      if (doubt) onRoute.push(maybe(doubt));
      const name = entry.decorator === null ? null : /^@\s*(\w+)\s*\.\s*\w+\s*\(/.exec(skel.slice(at, at + 200));
      if (name && deps.viewNeedsUser(file, at, name[1])) onRoute.push(yes('security dependency on the class of the route'));
    }
    for (const place of placesOf(entry)) {
      const path = place.path.replace(/\/{2,}/g, '/').replace(/^(?!\/)/, '/');
      const front = place.lost ? [maybe('where the router is included')] : [];
      const behind = [];
      const asks = (at, args) => { if (args) behind.push({ file: at, from: args[0], to: args[1] + 1 }); };
      place.chain.forEach((link, n) => {
        if (link.mount) {
          if (link.mount.through) return;
          front.push(listed(link.mount.file, link.mount.range, `${flask ? 'register_blueprint' : 'include_router'} dependencies`));
          asks(link.mount.file, link.mount.range);
          return;
        }
        const r = link.router;
        if (!link.through || n === 0) {
          front.push(routerGuard(r));
          if (r.decl) asks(r.decl.file, r.decl.args);
          if (r.built) asks(r.built.file, r.built.args);
        }
        for (const hook of r.hooks) {
          let g = hook.middleware ? middlewareGuard(hook) : hookGuard(hook.fn, flask);
          if (g.exempts?.some(p => path.startsWith(p) || entry.path.startsWith(p))) continue;
          if (!g.checked) g = null;
          front.push(g || { hook, was: hook.middleware ? middlewareGuard(hook) : hookGuard(hook.fn, flask) });
        }
      });
      // before_app_request on another blueprint of the same application
      const top = place.chain[place.chain.length - 1].router;
      for (const hook of appHooks(top)) { const g = hookGuard(hook.fn, flask); if (!g.exempts?.some(p => path.startsWith(p))) front.push(g.checked ? g : { hook, was: g }); }
      for (const [method, fn] of todo) {
        const own = view?.cls ? classGuard(view.cls, method.toLowerCase(), fn, flask) : fn ? functionGuard(fn, flask, fn.file === file && entry.decorator !== null ? at : -1) : NONE;
        const verdict = first([...onRoute, own, ...front.map(g => (g.hook ? forPath(g, place.rooted ? path : null, method) : g))]);
        const unseen = !verdict.checked && !verdict.doubt && !fn;
        route({
          file: placeFile, line: placeLine, framework: label, method, path, behind,
          auth: verdict.checked ? 'protected' : verdict.doubt || unseen ? 'unknown' : 'unprotected',
          evidence: verdict.checked || (verdict.doubt ? `${/^middleware /.test(verdict.doubt) ? '' : 'not proven to check the caller: '}${verdict.doubt}` : unseen ? 'the view was not found' : flask ? 'no auth check found' : 'no security dependency found'),
          fix: flask ? 'Add @login_required (Flask-Login) or @jwt_required() (Flask-JWT-Extended) below the route decorator.' : 'Add a security dependency: current_user = Depends(get_current_user), or dependencies=[Depends(...)] on the router.'
        });
      }
    }
  }
  return findings;

  function first(guards) {
    return guards.find(g => g.checked) || guards.find(g => g.doubt) || NONE;
  }
  function appHooks(top) {
    return once(`hooks ${top.order}`, () => {
      const routers = new Set(entries.map(e => e.router));
      const below = (r, depth = 0) => depth < 12 && r.mounts.some(m => m.parent === top || below(m.parent, depth + 1));
      return [...routers].filter(r => r !== top && r.hooks.some(h => h.app) && below(r)).flatMap(r => r.hooks.filter(h => h.app));
    });
  }
}
