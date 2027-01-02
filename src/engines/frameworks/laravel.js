import { getCode, isTestSource, lineAt } from '../../utils/fileContext.js';
import { safeRegex } from '../../utils/safeRegex.js';
import { AUTH_WORD, HARMLESS_NAME } from './jsGuards.js';
import { relOf } from './jsSource.js';
import { createPhpCaller } from './phpCaller.js';
import { argAt, classNameIn, phpProject } from './phpSource.js';
import { createReporter, joinUrl } from './report.js';

/**
 * Laravel and Lumen. Follows the route files from bootstrap/app.php and the service providers through
 * groups, prefixes and resources; collects the middleware of the kernel, the groups, the route and the
 * controller; and reads what a middleware of the project does.
 */

const FIX = "Put the route into a group with the auth middleware, e.g. Route::middleware('auth:sanctum')->group(...), or check the user in the controller.";
const VERB = /^(?:get|post|put|patch|delete|options|query|any|match)$/i;
const RESOURCE = /^(?:api)?(?:resources?|singletons?)$/i;
const ACTIONS = { index: ['GET', ''], create: ['GET', '/create'], store: ['POST', ''], show: ['GET', '/{}'], edit: ['GET', '/{}/edit'], update: ['PUT', '/{}'], destroy: ['DELETE', '/{}'] };
const ABILITY = { index: 'viewAny', create: 'create', store: 'create', show: 'view', edit: 'update', update: 'update', destroy: 'delete' }; // of authorizeResource()
const SIGN_IN = /^(?:Log(?:in|out|OutOther)|SignIn|SignUp|Regist(?:er|ration)|ForgotPassword|ResetPassword|TwoFactor|Passkey|MagicLink|SendMagicLink|Saml|Sso|Oidc|Webhook|Locale|Language)|(?:Login|Logout|Webhook)Controller$/; // controllers for somebody who has not signed in
const LARAVEL = /\bRoute::|Illuminate\\Routing|Facades\\Route\b|\bLaravel\\Lumen\b|\$router->(?:group|get|post|put|patch|delete)\s*\(/;

/** Middleware that comes with Laravel and its best-known packages, by class name */
const KNOWN = [
  [/^Illuminate\\Auth\\Middleware\\(?:Authenticate|AuthenticateWithBasicAuth|Authorize|EnsureEmailIsVerified|RequirePassword)$/, 'checked'],
  [/^Illuminate\\Routing\\Middleware\\ValidateSignature$/, 'checked'],
  [/^Laravel\\Sanctum\\Http\\Middleware\\(?:CheckAbilities|CheckForAnyAbility|Authenticate\w*)$/, 'checked'],
  [/^Laravel\\Passport\\Http\\Middleware\\(?:Check\w+|EnsureClient\w*|ValidateToken)$/, 'checked'],
  [/^Spatie\\Permission\\Middlewares?\\\w+$/, 'checked'],
  [/^(?:Tymon|PHPOpenSourceSaver)\\JWTAuth\\Http\\Middleware\\(?:Authenticate|AuthenticateAndRenew)$/, 'checked'],
  [/^Filament\\Http\\Middleware\\Authenticate$/, 'checked'],
  [/^(?:Illuminate|Fruitcake|Barryvdh|Inertia)\\|\\CreateFreshApiToken$/, 'open']
];
const ALIASES = {
  auth: 'Illuminate\\Auth\\Middleware\\Authenticate', 'auth.basic': 'Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth', 'auth.session': 'Illuminate\\Session\\Middleware\\AuthenticateSession',
  'cache.headers': 'Illuminate\\Http\\Middleware\\SetCacheHeaders', can: 'Illuminate\\Auth\\Middleware\\Authorize', guest: 'Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated',
  'password.confirm': 'Illuminate\\Auth\\Middleware\\RequirePassword', precognitive: 'Illuminate\\Foundation\\Http\\Middleware\\HandlePrecognitiveRequests', signed: 'Illuminate\\Routing\\Middleware\\ValidateSignature',
  throttle: 'Illuminate\\Routing\\Middleware\\ThrottleRequests', verified: 'Illuminate\\Auth\\Middleware\\EnsureEmailIsVerified', 'jwt.auth': 'Tymon\\JWTAuth\\Http\\Middleware\\Authenticate', 'jwt.verify': 'Tymon\\JWTAuth\\Http\\Middleware\\Authenticate'
};

const plural = (word) => word.split('/').pop();
const singular = (word) => word.replace(/ies$/, 'y').replace(/(ss|x|ch|sh)es$/, '$1').replace(/([^s])s$/, '$1').replace(/-/g, '_');

export function scanLaravel(files, ctx) {
  const { route, findings } = createReporter(ctx);
  if (!files.some(f => /\.php$/i.test(relOf(f)) && !isTestSource(relOf(f)) && LARAVEL.test(getCode(f) || ''))) return findings;
  const php = phpProject(files);
  const caller = createPhpCaller(php, { extraAuth: ctx.project?.extraAuth || null });
  const lineOf = (file, at) => lineAt(getCode(file), at);
  const byRel = php.files.map(f => ({ file: f, rel: relOf(f).replace(/\\/g, '/') }));

  // ── the kernel ──
  const kernels = new Map(); // folder of the application -> { aliases, groups, all }
  const appOf = (file) => { const rel = relOf(file).replace(/\\/g, '/'); const m = /^(.*?)(?:^|\/)(?:app|bootstrap|routes|src|config|modules)\//i.exec(rel); return m ? m[1] : ''; };
  const kernelOf = (file) => {
    const dir = appOf(file);
    if (!kernels.has(dir)) kernels.set(dir, { aliases: new Map(), groups: new Map([['web', []], ['api', []]]), all: [] });
    return kernels.get(dir);
  };
  /** One middleware as written, with the place it stands at */
  const entry = (file, e, env = null) => ({ file, e, env });
  const entries = (file, e, env) => !e ? [] : e.k === 'arr' ? e.items.flatMap(i => entries(file, i.value, env)) : [entry(file, e, env)];
  const readMap = (file, e, add) => { for (const i of e?.k === 'arr' ? e.items : []) if (i.key?.k === 'str') add(i.key.v, i.value); };
  const readKernel = (file) => {
    const kernel = kernelOf(file);
    for (const list of php.classes.values()) for (const c of list) {
      if (c.file !== file) continue;
      const cls = php.classOf(c.full, file);
      for (const [name, prop] of cls.props) {
        if (name === 'middleware') kernel.all.push(...entries(file, prop.value));
        if (name === 'middlewareGroups') readMap(file, prop.value, (k, v) => kernel.groups.set(k, entries(file, v)));
        if (name === 'middlewareAliases' || name === 'routeMiddleware') readMap(file, prop.value, (k, v) => kernel.aliases.set(k, entry(file, v)));
      }
    }
  };
  for (const { file, rel } of byRel) if (/(?:^|\/)Http\/Kernel\.php$/.test(rel) && !isTestSource(rel)) readKernel(file);

  /** ->withMiddleware(function (Middleware $middleware) { $middleware->alias([...]); $middleware->web(append: [...]); }) */
  const configure = (file, e) => {
    const kernel = kernelOf(file);
    const group = (name) => { if (!kernel.groups.has(name)) kernel.groups.set(name, []); return kernel.groups.get(name); };
    if (e.obj?.k === 'mcall') configure(file, e.obj);
    const { name, args } = e;
    if (name === 'alias') readMap(file, argAt(args, 0, 'aliases'), (k, v) => kernel.aliases.set(k, entry(file, v)));
    else if (name === 'web' || name === 'api') for (const a of args) { if (a.name === 'remove' || a.name === 'replace') continue; group(name).push(...entries(file, a.e)); }
    else if (name === 'group' || name === 'appendToGroup' || name === 'prependToGroup') { const g = argAt(args, 0, 'group'); if (g?.k === 'str') group(g.v).push(...entries(file, argAt(args, 1, 'middleware'))); }
    else if (name === 'append' || name === 'prepend' || name === 'use') kernel.all.push(...entries(file, argAt(args, 0, 'middleware')));
  };

  // ── strings and paths ──
  const text = (e, scope) => {
    if (!e) return null;
    if (e.k === 'str') {
      if (e.v !== null) return e.v;
      return e.raw.replace(/\{\$[^}]*\}|\$\w+/g, (m) => { const v = scope.vars.get(m.replace(/[{}$]/g, '')); return typeof v === 'string' ? v : '{…}'; });
    }
    if (e.k === 'var') { const v = scope.vars.get(e.name); return typeof v === 'string' ? v : null; }
    if (e.k === 'bin' && e.op === '.') { const a = text(e.l, scope); const b = text(e.r, scope); return a === null && b === null ? null : (a ?? '{…}') + (b ?? '{…}'); }
    if (e.k === 'name' && /^__DIR__$/i.test(e.v)) return './' + relOf(scope.file).replace(/\\/g, '/').replace(/\/?[^/]*$/, '');
    if (e.k === 'call' && e.fn.k === 'name') {
      const name = e.fn.v.split('\\').pop().toLowerCase();
      const first = text(e.args[0]?.e, scope);
      if (name === 'sprintf' && first !== null) { let n = 0; return first.replace(/%[sd]/g, () => text(e.args[++n]?.e, scope) ?? '{…}'); }
      if (name === 'dirname') return first === null ? null : first.replace(/\/?[^/]*$/, '');
      if (name === 'base_path') return first ?? '';
      if (name === 'app_path') return `app/${first ?? ''}`;
      if (name === 'module_path') return text(e.args[1]?.e, scope) ?? '';
      if (/^(?:trim|ltrim|rtrim|strtolower|realpath)$/.test(name)) return first;
      if (name === 'env') return e.args[1] ? text(e.args[1].e, scope) : null;
      if (name === 'config') return first === null ? null : text(configured(first, scope.file)?.e, scope);
      if (first !== null && name === 'basename') { const last = first.split('/').pop(); const end = text(e.args[1]?.e, scope); return end && last.endsWith(end) ? last.slice(0, -end.length) : last; }
      if (first !== null && name === 'pathinfo') { const last = first.split('/').pop(); return { PATHINFO_FILENAME: last.replace(/\.[^.]*$/, ''), PATHINFO_BASENAME: last, PATHINFO_DIRNAME: first.replace(/\/?[^/]*$/, '') }[e.args[1]?.e?.v] ?? null; }
    }
    // $file->getPathname() of one of File::files('routes')
    if (e.k === 'mcall' && /^(?:getPathname|getRealPath|__toString)$/.test(e.name)) return text(e.obj, scope);
    if (e.k === 'mcall' && /^(?:getFilename|getBasename|getFilenameWithoutExtension)$/.test(e.name)) {
      const last = text(e.obj, scope)?.split('/').pop();
      const end = e.name === 'getFilenameWithoutExtension' ? '.php' : text(e.args[0]?.e, scope);
      return last === undefined ? null : end && last.endsWith(end) ? last.slice(0, -end.length) : last;
    }
    if (e.k === 'mcall' && /^(?:basePath|path)$/.test(e.name)) return text(e.args[0]?.e, scope) ?? '';
    if (e.k === 'tern') return e.a ? text(e.a, scope) ?? text(e.b, scope) : null;
    if (e.k === 'un' && e.op === 'cast') return text(e.e, scope);
    return null;
  };
  /** What config('api.prefix') was set to in config/api.php */
  const configured = (key, near) => {
    const [name, ...rest] = key.split('.');
    const file = byRel.find(x => /(?:^|\/)config\//.test(x.rel) && x.rel.endsWith(`config/${name}.php`) && appOf(x.file) === appOf(near))?.file;
    let e = file && php.statements(file).find(s => s.s === 'return')?.e;
    for (const part of rest) e = e?.k === 'arr' ? e.items.find(i => i.key?.v === part)?.value : null;
    return e ? { e, file } : null;
  };
  /** What a loop goes over, [{ key, value }]: glob(), File::files(), a list as written; null when it cannot be told */
  const itemsOf = (e, scope, depth = 0) => {
    if (!e || depth > 5) return null;
    const matching = (path, deep) => {
      if (path === null || path.includes('{…}')) return null;
      const parts = [];
      for (const p of path.split('/')) { if (p === '..') parts.pop(); else if (p && p !== '.') parts.push(p); }
      const re = parts.map(p => p.replace(/[.+^$()|\\]/g, '\\$&').replace(/\{([^}]*)\}/g, (all, one) => `(?:${one.replace(/,/g, '|')})`).replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]')).join('/') + (deep === undefined ? '' : deep ? '/.+' : '/[^/]+');
      const root = path.startsWith('./') ? '' : appOf(scope.file);
      const exact = safeRegex(`^${root ? `${root}/` : ''}${re}$`, 'i');
      const found = byRel.filter(x => exact.test(x.rel)).slice(0, 300).map(x => ({ value: `./${x.rel}` }));
      return found.length ? found.sort((a, b) => (a.value < b.value ? -1 : 1)) : null;
    };
    if (e.k === 'arr') { const out = e.items.map(i => ({ key: text(i.key, scope), value: text(i.value, scope) })); return out.length && out.some(i => i.value !== null) ? out : null; }
    if (e.k === 'var') { const v = scope.vars.get(e.name); return v?.e ? itemsOf(v.e, { ...scope, file: v.file }, depth + 1) : null; }
    const name = (e.k === 'call' && e.fn.k === 'name' ? e.fn.v.split('\\').pop() : e.name || '').toLowerCase();
    const first = e.args?.[0]?.e;
    if (e.k === 'call' && name === 'glob') return matching(text(first, scope));
    if (e.k === 'call' && name === 'config') { const c = configured(text(first, scope) || '', scope.file); return c ? itemsOf(c.e, { ...scope, file: c.file }, depth + 1) : null; }
    if (e.k === 'call' && /^(?:collect|array_filter|array_unique|array_values|array_reverse)$/.test(name)) return itemsOf(first, scope, depth + 1);
    if (e.k === 'call' && name === 'array_merge') { const all = e.args.map(a => itemsOf(a.e, scope, depth + 1)); return all.every(Boolean) ? all.flat() : null; }
    if ((e.k === 'mcall' || e.k === 'scall') && name === 'glob') return matching(text(first, scope));
    if ((e.k === 'mcall' || e.k === 'scall') && /^(?:all)?files$/.test(name)) return matching(text(first, scope), name === 'allfiles');
    return null;
  };
  /** True or false where the condition is about the text of a file's name, null otherwise */
  const holds = (e, scope) => {
    if (e?.k === 'un' && e.op === '!') { const v = holds(e.e, scope); return v === null ? null : !v; }
    if (e?.k === 'bin' && /^[!=]==?$/.test(e.op)) { const a = text(e.l, scope); const b = text(e.r, scope); return a === null || b === null || (a + b).includes('{…}') ? null : (a === b) === (e.op[0] === '='); }
    if (e?.k === 'bin' && /^(?:&&|and|\|\||or)$/i.test(e.op)) {
      const both = /^(?:&&|and)$/i.test(e.op);
      const [a, b] = [holds(e.l, scope), holds(e.r, scope)];
      return a === !both || b === !both ? !both : a === null || b === null ? null : both;
    }
    if (e?.k !== 'call' || e.fn.k !== 'name') return null;
    const [a, b] = e.args.map(x => text(x.e, scope));
    const name = e.fn.v.replace(/^\\/, '').toLowerCase();
    if (a === null || a === undefined || a.includes('{…}')) return null;
    if (name === 'in_array') { const list = itemsOf(e.args[1]?.e, scope); return list?.every(i => i.value !== null) ? list.some(i => i.value === a) : null; }
    if (typeof b !== 'string') return null;
    return name === 'str_contains' ? a.includes(b) : name === 'str_starts_with' ? a.startsWith(b) : name === 'str_ends_with' ? a.endsWith(b) : null;
  };

  /** The project file a path such as base_path('routes/api.php') or __DIR__.'/../routes/api.php' stands for */
  const fileFor = (path, near) => {
    if (!path || path.includes('{…}') || !/\.php$/i.test(path)) return null;
    const exact = path.startsWith('./');
    const parts = [];
    for (const p of path.split('/')) { if (p === '..') parts.pop(); else if (p && p !== '.') parts.push(p); }
    const want = parts.join('/').toLowerCase();
    if (exact) return byRel.find(x => x.rel.toLowerCase() === want)?.file || null;
    const root = appOf(near);
    const all = byRel.filter(x => ('/' + x.rel.toLowerCase()).endsWith('/' + want));
    return (all.find(x => x.rel.toLowerCase() === (root ? `${root}/${want}`.toLowerCase() : want)) || all.find(x => appOf(x.file) === root) || all[0])?.file || null;
  };

  // ── routes ──
  const routes = [];
  const seen = new Set();
  const BARE = { prefix: '', uses: [], without: [], controller: null, namespace: null, known: true };

  /** Runs statements; true when `continue` ended them for this turn of a loop */
  const statements = (list, scope) => {
    for (const s of list || []) {
      if (s.s === 'continue' && scope.turn) return true;
      if (s.s === 'expr' || s.s === 'return') { if (s.e) expression(s.e, scope); } else if (s.s === 'if') {
        const is = scope.turn ? holds(s.cond, scope) : null;
        const ended = is === false ? false : statements(s.then, scope);
        if (is !== true && statements(s.other, scope) && is === false) return true;
        if (ended && is === true) return true;
      } else if (s.s === 'try') { statements(s.body, scope); statements(s.last, scope); } else if (s.s === 'loop') {
        const items = s.as?.k === 'var' ? itemsOf(s.head[0], scope) : null;
        if (items) {
          for (const i of items) statements(s.body, { ...scope, turn: true, vars: new Map(scope.vars).set(s.as.name, i.value).set(s.key?.name || '', i.key ?? null) });
          continue;
        }
        // foreach ($this->names() as $x): the name stands for whichever it is
        statements(s.body, s.as?.k === 'var' ? { ...scope, vars: new Map(scope.vars).set(s.as.name, null) } : scope);
      } else if (s.s === 'block') statements(s.body, scope);
      else if (s.s === 'switch') for (const c of s.cases) statements(c.body, scope);
    }
  };
  const runFile = (file, group) => {
    const id = `${relOf(file)}|${group.prefix}|${group.uses.map(u => `${relOf(u.file)}:${u.e.at}`)}`;
    if (!file || seen.has(id) || group.depth > 12) return;
    seen.add(id);
    seen.add(file);
    statements(php.statements(file), { file, cls: null, vars: new Map(), group: { ...group, depth: (group.depth || 0) + 1 } });
  };
  const runBody = (e, scope, group) => {
    if (e?.k === 'fn') return statements(e.body, { ...scope, vars: new Map(scope.vars), group });
    const path = text(e, scope);
    if (path !== null) { const file = fileFor(path, scope.file); if (file) runFile(file, group); return undefined; }
    // ->group(function () {...}) by the name of a class with __invoke
    const cls = classNameIn(php, scope.file, e);
    if (cls) { const found = php.methodOf(php.classOf(cls, scope.file), '__invoke'); if (found.method) method(found, [], { ...scope, group }); }
    return undefined;
  };
  const method = (found, args, scope) => {
    const id = `${found.cls.full}::${found.method.name}|${scope.group.prefix}|${args.map(a => text(a.e, scope))}|${scope.group.uses.length}`;
    if (seen.has(id)) return;
    seen.add(id);
    const vars = new Map();
    found.method.params.forEach((p, i) => vars.set(p.name, text(args.find(a => a.name === p.name)?.e || args[i]?.e || p.value, scope)));
    statements(php.bodyOf(found.cls.file, found.method), { file: found.cls.file, cls: found.cls, vars, group: scope.group });
  };

  /** Route::prefix('x')->middleware('auth')->get(...): the calls from left to right, or null when it is not about routes */
  const routeCalls = (e, scope) => {
    const calls = [];
    for (let x = e; x;) {
      if (x.k === 'mcall') { calls.unshift(x); x = x.obj; continue; }
      if (x.k === 'scall') { const full = x.cls.k === 'name' ? php.resolve(scope.file, x.cls.v) : ''; if (!/(?:^|\\)Route$/.test(full)) return null; calls.unshift(x); return calls; }
      const router = (x.k === 'var' && /^(?:router|api|route|r)$/i.test(x.name)) || (x.k === 'prop' && x.name === 'router') || (x.k === 'idx' && x.i?.v === 'router') || (x.k === 'call' && x.fn.k === 'name' && x.fn.v === 'app' && x.args[0]?.e.v === 'router');
      return router && scope.group && calls.length ? calls : null;
    }
    return null;
  };

  const names = (e) => e?.k === 'arr' ? e.items.map(i => i.value.v).filter(Boolean) : e?.k === 'str' ? [e.v] : [];
  const listed = (args) => args.length > 1 ? args.flatMap(a => names(a.e)) : names(args[0]?.e);
  /** 'prefix' => 'x', 'middleware' => [...]: the attributes of a group or a route given as an array */
  const attributesOf = (e, scope) => {
    const out = {};
    for (const i of e?.k === 'arr' ? e.items : []) if (i.key?.k === 'str') out[i.key.v] = i.value; else if (!i.key) out.uses = out.uses || i.value;
    return { ...out, ...(out.prefix ? { path: text(out.prefix, scope) ?? '{…}' } : {}), uses: out.uses, mws: entries(scope.file, out.middleware, scope), off: entries(scope.file, out.excluded_middleware || out.withoutMiddleware, scope) };
  };
  const apply = (group, { name, args }, scope) => {
    const mws = () => args.flatMap(a => entries(scope.file, a.e, scope));
    switch (name) {
      case 'prefix': return { ...group, prefix: joinUrl(group.prefix, text(args[0]?.e, scope) ?? '{…}') };
      case 'middleware': return { ...group, uses: [...group.uses, ...mws()] };
      case 'withoutMiddleware': return { ...group, without: [...group.without, ...mws()] };
      case 'can': return { ...group, uses: [...group.uses, { file: scope.file, e: { k: 'str', v: `can:${args.map(a => a.e.v ?? '').join()}`, at: args[0]?.e.at }, env: scope }] };
      case 'controller': return { ...group, controller: classNameIn(php, scope.file, args[0]?.e) || group.controller };
      case 'namespace': { const ns = text(args[0]?.e, scope); return ns === null ? group : { ...group, namespace: ns[0] === '\\' || !group.namespace ? ns.replace(/^\\/, '') : `${group.namespace}\\${ns}` }; }
      default: return group;
    }
  };

  const expression = (e, scope) => {
    if (!e) return;
    if (e.k === 'include') { const file = fileFor(text(e.e, scope), scope.file); if (file) runFile(file, scope.group || BARE); return; }
    if (e.k === 'assign') { if (e.l.k === 'var') scope.vars.set(e.l.name, text(e.r, scope) ?? { e: e.r, file: scope.file }); expression(e.r, scope); return; }
    const calls = routeCalls(e, scope);
    if (calls) { routing(calls, scope); return; }
    if (packaged(e, scope)) return;
    if (e.k === 'mcall' || e.k === 'scall' || e.k === 'call') {
      if (e.k === 'mcall') expression(e.obj, scope);
      if (e.name === 'withRouting') return withRouting(e, scope);
      if (e.name === 'withBroadcasting') { broadcast(e, e.args[1]?.e, { ...scope, group: BARE }); return; }
      if (e.name === 'withMiddleware') { const f = e.args[0]?.e; if (f?.k === 'fn') for (const s of f.body) if (s.e?.k === 'mcall') configure(scope.file, s.e); return; }
      if (e.name === 'withExceptions' || e.name === 'macro') return;
      if (/^(?:routeMiddleware|aliasMiddleware|middlewareGroup|pushMiddlewareToGroup|prependMiddlewareToGroup)$/.test(e.name || '')) { register(e, scope); return; }
      if (e.name === 'middleware' && e.obj?.k === 'var' && e.obj.name === 'app') { kernelOf(scope.file).all.push(...entries(scope.file, e.args[0]?.e)); return; }
      if (e.name === 'loadRoutesFrom') { const file = fileFor(text(e.args[0]?.e, scope), scope.file); if (file) runFile(file, scope.group || BARE); return; }
      // $this->mapApiRoutes(), RouteServiceProvider::load('api')
      const cls = e.k === 'mcall' && e.obj.k === 'var' && e.obj.name === 'this' ? scope.cls : e.k === 'scall' && e.cls.k === 'name' ? (/^(?:self|static)$/i.test(e.cls.v) ? scope.cls : php.classOf(php.resolve(scope.file, e.cls.v), scope.file)) : null;
      const found = cls && e.name ? php.methodOf(cls, e.name) : null;
      if (found?.method && /Route|require|include|router/.test(php.open(found.cls.file).text)) method(found, e.args, { ...scope, group: scope.group || BARE });
      // collect(File::files($dir))->each(fn ($file) => require $file)
      if (e.name === 'each' && e.args[0]?.e.k === 'fn') {
        let from = e.obj;
        while (from?.k === 'mcall' && /^(?:reject|filter|sort\w*|values|unique)$/.test(from.name)) from = from.obj;
        const items = itemsOf(from, scope);
        const fn = e.args[0].e;
        if (items) { for (const i of items) statements(fn.body, { ...scope, turn: true, vars: new Map(scope.vars).set(fn.params[0]?.name || '', i.value).set(fn.params[1]?.name || '', i.key ?? null) }); return; }
      }
      for (const a of e.args) if (a.e.k === 'fn') statements(a.e.body, { ...scope, vars: new Map(scope.vars) });
    }
  };
  const register = (e, scope) => {
    const kernel = kernelOf(scope.file);
    if (e.name === 'routeMiddleware') { readMap(scope.file, e.args[0]?.e, (k, v) => kernel.aliases.set(k, entry(scope.file, v))); return; }
    const name = text(e.args[0]?.e, scope);
    if (!name) return;
    if (e.name === 'aliasMiddleware') { if (e.args[1]) kernel.aliases.set(name, entry(scope.file, e.args[1].e)); } else kernel.groups.set(name, [...(e.name === 'middlewareGroup' ? [] : kernel.groups.get(name) || []), ...entries(scope.file, e.args[1]?.e)]);
  };
  /** The routes that Broadcast::routes(['prefix' => 'ws']) adds. Broadcast::auth() itself refuses callers without a user. */
  const broadcast = (e, options, scope, path = '/broadcasting/auth') => {
    const a = attributesOf(options, scope);
    const outer = scope.group || BARE;
    const group = { ...outer, prefix: joinUrl(outer.prefix, a.path || ''), uses: [...outer.uses, ...a.mws] };
    for (const verb of ['GET', 'POST']) add(e, scope, group, verb, path, { k: 'checked', by: 'Broadcast::auth() refuses callers without a user' });
  };
  const add = (e, scope, group, verb, path, action) => routes.push({ file: scope.file, line: lineOf(scope.file, e.on || e.at), method: verb, path: joinUrl(group.prefix, path), group, action, name: null });
  /** Routes that a package adds with one call: Auth::routes(), Broadcast::routes(), Mcp::web(). True when it was one of them. */
  const packaged = (e, scope) => {
    const after = [];
    let x = e;
    while (x?.k === 'mcall') { after.unshift(x); x = x.obj; }
    if (x?.k !== 'scall' || x.cls.k !== 'name') return false;
    const facade = /^(?:Illuminate\\Support\\Facades\\|Laravel\\Mcp\\(?:Server\\)?Facades\\)?(Auth|Broadcast|Mcp)$/.exec(php.resolve(scope.file, x.cls.v))?.[1];
    if (facade === 'Broadcast' && /^(?:routes|channelRoutes|userRoutes)$/.test(x.name)) {
      if (x.name !== 'userRoutes') broadcast(x, x.args[0]?.e, scope);
      if (x.name === 'userRoutes') broadcast(x, x.args[0]?.e, scope, '/broadcasting/user-auth');
      return true;
    }
    if (facade === 'Mcp' && x.name === 'web') {
      let group = scope.group || BARE;
      for (const c of after) group = apply(group, c, scope);
      add(x, scope, group, 'POST', text(x.args[0]?.e, scope) ?? '{…}', { k: 'page' });
      return true;
    }
    if (facade !== 'Auth' || x.name !== 'routes') return false;
    const given = attributesOf(x.args[0]?.e, scope);
    const wants = (name, otherwise) => given[name] ? !/^(?:false|null|0)$/i.test(String(given[name].v)) : otherwise;
    const base = 'App\\Http\\Controllers\\Auth\\';
    const made = (name) => Boolean(php.classOf(base + name, scope.file));
    const each = (controller, page, list) => { for (const [verb, path, name] of list) add(x, scope, scope.group || BARE, verb, path, { k: 'action', controller: { k: 'str', v: `\\${base}${controller}` }, name, page }); };
    if (wants('login', true)) each('LoginController', true, [['GET', '/login', 'showLoginForm'], ['POST', '/login', 'login']]);
    if (wants('logout', true)) each('LoginController', true, [['POST', '/logout', 'logout']]);
    if (wants('register', true)) each('RegisterController', true, [['GET', '/register', 'showRegistrationForm'], ['POST', '/register', 'register']]);
    if (wants('reset', true)) {
      each('ForgotPasswordController', true, [['GET', '/password/reset', 'showLinkRequestForm'], ['POST', '/password/email', 'sendResetLinkEmail']]);
      each('ResetPasswordController', true, [['GET', '/password/reset/{token}', 'showResetForm'], ['POST', '/password/reset', 'reset']]);
    }
    if (wants('confirm', made('ConfirmPasswordController'))) each('ConfirmPasswordController', false, [['GET', '/password/confirm', 'showConfirmForm'], ['POST', '/password/confirm', 'confirm']]);
    if (wants('verify', false)) each('VerificationController', false, [['GET', '/email/verify', 'show'], ['GET', '/email/verify/{id}/{hash}', 'verify'], ['POST', '/email/resend', 'resend']]);
    return true;
  };
  const withRouting = (e, scope) => {
    const each = (x) => x?.k === 'arr' ? x.items.map(i => i.value) : x ? [x] : [];
    const given = (n, name) => argAt(e.args, n, name);
    const inGroup = (name, prefix = '') => ({ ...BARE, prefix, uses: [{ file: scope.file, e: { k: 'str', v: name, at: e.at } }] });
    if (given(0, 'using')?.k === 'fn') return statements(given(0, 'using').body, { ...scope, group: BARE });
    for (const f of each(given(1, 'web'))) runBody(f, scope, inGroup('web'));
    for (const f of each(given(2, 'api'))) runBody(f, scope, inGroup('api', text(e.args.find(a => a.name === 'apiPrefix')?.e, scope) ?? 'api'));
    const health = text(e.args.find(a => a.name === 'health')?.e, scope);
    if (health) add(e, scope, BARE, 'GET', health, { k: 'page', away: true });
    if (e.args.find(a => a.name === 'channels')) broadcast(e, null, { ...scope, group: BARE });
    const then = e.args.find(a => a.name === 'then')?.e;
    if (then) runBody(then, scope, BARE);
    return undefined;
  };

  const routing = (calls, scope) => {
    let group = scope.group || BARE;
    const at = calls.findIndex(c => VERB.test(c.name || '') || RESOURCE.test(c.name || '') || /^(?:group|view|redirect|permanentRedirect|fallback|livewire|inertia)$/.test(c.name || ''));
    for (const c of at === -1 ? calls : calls.slice(0, at)) {
      if (/^(?:aliasMiddleware|middlewareGroup|pushMiddlewareToGroup|prependMiddlewareToGroup)$/.test(c.name || '')) return register(c, scope);
      group = apply(group, c, scope);
    }
    if (at === -1) return undefined;
    const c = calls[at];
    // Route::prefix('v2')->get('/x') in a group with the prefix 'api' is /v2/api/x: the prefix is put before the whole
    if (VERB.test(c.name) && at > 0 && scope.group?.prefix && scope.group.prefix !== '/') {
      const own = calls.slice(0, at).reduce((g, x) => (x.name === 'prefix' ? apply(g, x, scope) : g), { ...BARE }).prefix;
      if (own) group = { ...group, prefix: joinUrl(own, scope.group.prefix) };
    }
    const after = calls.slice(at + 1);
    if (c.name === 'group') {
      const [first, second] = c.args.map(a => a.e);
      if (second) {
        const a = attributesOf(first, scope);
        group = { ...group, prefix: joinUrl(group.prefix, a.path || ''), uses: [...group.uses, ...a.mws], without: [...group.without, ...a.off] };
        if (a.namespace) group = apply(group, { name: 'namespace', args: [{ e: a.namespace }] }, scope);
        if (a.controller) group = apply(group, { name: 'controller', args: [{ e: a.controller }] }, scope);
      }
      return runBody(second || first, scope, group);
    }
    for (const x of after) if (x.name !== 'name') group = apply(group, x, scope);
    const where = c.k === 'scall' ? c.at : c.on || c.at;
    const line = lineOf(scope.file, where);
    const called = after.find(x => x.name === 'name');
    const push = (method, path, action, name = null) => routes.push({ file: scope.file, line, method, path: joinUrl(group.prefix, path), group, action, name: called ? text(called.args[0]?.e, scope) ?? undefined : name });
    if (VERB.test(c.name)) {
      const match = /^match$/i.test(c.name);
      const args = c.args.map(a => a.e);
      const path = text(args[match ? 1 : 0], scope) ?? '{…}';
      let action = args[match ? 2 : 1];
      if (action?.k === 'arr' && action.items.some(i => i.key)) {
        const a = attributesOf(action, scope);
        group = { ...group, uses: [...group.uses, ...a.mws], without: [...group.without, ...a.off] };
        action = a.uses;
      }
      for (const m of match ? names(args[0]) : [c.name]) push(m.toUpperCase(), path, action);
      return undefined;
    }
    if (RESOURCE.test(c.name)) {
      const all = /s$/i.test(c.name) && c.args[0]?.e.k === 'arr' ? c.args[0].e.items.map(i => [i.key, i.value]) : [[c.args[0]?.e, c.args[1]?.e]];
      const options = attributesOf(c.args[2]?.e || (all.length > 1 ? c.args[1]?.e : null), scope);
      const only = [...names(options.only), ...after.filter(x => x.name === 'only').flatMap(x => listed(x.args))];
      const except = [...names(options.except), ...after.filter(x => x.name === 'except').flatMap(x => listed(x.args))];
      group = { ...group, uses: [...group.uses, ...options.mws], without: [...group.without, ...options.off] };
      for (const [name, controller] of all) {
        const full = text(name, scope) ?? '{…}';
        const parts = full.split('.');
        const base = parts.map((p, n) => n < parts.length - 1 ? `${p}/{${singular(plural(p))}}` : p).join('/');
        const cls = classNameIn(php, scope.file, controller);
        const found = cls ? php.classOf(cls, scope.file) : null;
        for (const [action, [method, path]] of Object.entries(ACTIONS)) {
          if (/^api/i.test(c.name) && /^(?:create|edit)$/.test(action)) continue;
          if (/singleton/i.test(c.name) && /^(?:index|store|create|destroy)$/.test(action)) continue;
          if ((only.length && !only.includes(action)) || except.includes(action)) continue;
          if (found && !php.methodOf(found, action).method) continue;
          push(method, base + path.replace('{}', `{${singular(plural(parts[parts.length - 1]))}}`), { k: 'action', controller, name: action }, `${full}.${action}`);
        }
      }
      return undefined;
    }
    if (/^(?:view|redirect|permanentRedirect|livewire|inertia)$/.test(c.name)) push('GET', text(c.args[0]?.e, scope) ?? '{…}', { k: 'page', away: /redirect/i.test(c.name) });
    else if (c.name === 'fallback') push('GET', '/{fallback}', c.args[0]?.e);
    return undefined;
  };

  // ── where the routes are loaded from ──
  const usable = byRel.filter(x => !isTestSource(x.rel));
  for (const { file, rel } of usable) if (/(?:^|\/)bootstrap\/app\.php$/.test(rel)) statements(php.statements(file), { file, cls: null, vars: new Map(), group: null });
  for (const { file, rel } of usable) {
    const code = getCode(file) || '';
    if (!(/Provider\.php$/.test(rel) || /\bclass\s+\w+\s+extends\s+[\w\\]*Provider\b/.test(code)) || !/\bRoute::|Facades\\Route\b|\b(?:Broadcast|Auth)::(?:routes|userRoutes)|\bMcp::web|loadRoutesFrom|->routes\(|aliasMiddleware|MiddlewareToGroup/.test(code)) continue;
    for (const list of php.classes.values()) for (const c of list) {
      if (c.file !== file) continue;
      const cls = php.classOf(c.full, file);
      for (const name of ['register', 'boot', 'map']) { const own = cls.methods.get(name); if (own) method({ cls, method: own }, [], { file, cls, vars: new Map(), group: BARE }); }
    }
  }
  // A route file nobody was seen to load: by its name, as Laravel does
  for (const { file, rel } of usable) {
    if (seen.has(file) || !/(?:^|\/)routes\/(?:[\w.-]+\/)*[\w.-]+\.php$/i.test(rel) || /(?:^|\/)(?:console|channels)\.php$/.test(rel) || !LARAVEL.test(getCode(file) || '')) continue;
    const kind = /(?:^|\/)(web|api)\b[\w.-]*\.php$/i.exec(rel)?.[1].toLowerCase();
    runFile(file, kind ? { ...BARE, prefix: kind === 'api' ? 'api' : '', uses: [{ file, e: { k: 'str', v: kind, at: 0 } }] } : { ...BARE, known: false });
  }

  // ── middleware ──
  const nameOf = (m) => { const src = (getCode(m.file) || '').slice(m.e.at, m.e.at + 60).split(/[\n,)\]]/)[0].trim(); return m.e.k === 'str' ? `'${m.e.v}'` : src || 'middleware'; };
  /** The classes a middleware as written stands for: [{ full, params, closure, name }] */
  const expand = (m, kernel, depth = 0) => {
    const { file, e } = m;
    if (depth > 6 || !e) return [];
    const label = m.label || nameOf(m);
    const named = (value) => {
      const [name, rest] = [value.split(':')[0], value.includes(':') ? value.slice(value.indexOf(':') + 1).split(',') : []];
      if (kernel.groups.has(name)) return kernel.groups.get(name).flatMap(x => expand({ ...x, label: `'${name}' (${nameOf(x)})` }, kernel, depth + 1));
      const alias = kernel.aliases.get(name);
      if (alias) return expand({ ...alias, label }, kernel, depth + 1).map(x => ({ ...x, params: rest, alias: name }));
      if (ALIASES[name]) return [{ full: ALIASES[name], params: rest, label, alias: name }];
      return [{ full: name.includes('\\') ? name : null, name, params: rest, label, alias: name }];
    };
    if (e.k === 'str' && e.v !== null) return named(e.v);
    if (e.k === 'str') return named(e.raw.replace(/\{?\$.*$/, ''));
    if (e.k === 'fn') return [{ closure: e, file, label: 'closure' }];
    if (e.k === 'arr') return e.items.flatMap(i => expand({ ...m, e: i.value }, kernel, depth + 1));
    if (e.k === 'bin' && e.op === '.') return expand({ ...m, e: e.l, label }, kernel, depth + 1).map(x => (e.r.k === 'str' && e.r.v?.[0] === ':' ? { ...x, params: e.r.v.slice(1).split(',') } : x));
    const cls = classNameIn(php, file, e) || (e.k === 'scall' && e.cls.k === 'name' ? php.resolve(file, e.cls.v) : e.k === 'new' && e.cls?.k === 'name' ? php.resolve(file, e.cls.v) : null);
    if (cls) return [{ full: cls, params: e.k === 'scall' && e.name === 'using' ? e.args.map(a => a.e.v ?? '') : [], label, near: file }];
    // $middleware of the surrounding code
    const known = e.k === 'var' && m.env?.vars.get(e.name);
    if (typeof known === 'string') return named(known);
    if (known?.e) return entries(known.file, known.e, m.env).flatMap(x => expand({ ...x, label }, kernel, depth + 1));
    if (e.k === 'tern') return [{ unread: true, label }];
    return [{ unread: true, label }];
  };
  const memo = new Map();
  const judge = (x, r) => {
    if (x.unread) return { state: 'partly', why: 'which middleware this is depends on code that could not be read' };
    if (x.closure) return caller.middleware(x.file, null, x.closure.params, x.closure.body, r);
    if (/^Illuminate\\Auth\\Middleware\\Authorize$/.test(x.full || '') && x.params?.[0] && caller.allowsGuests(x.params[0])) return { state: 'partly', why: `the policy or gate for '${x.params[0]}' answers for guests as well` };
    const cls = x.full ? php.classOf(x.full, x.near || r.file) : null;
    if (!cls) {
      const known = x.full && KNOWN.find(([re]) => re.test(x.full));
      if (known) return { state: known[1] };
      const name = (x.full || x.name || '').split('\\').pop();
      return AUTH_WORD.test(name) && !HARMLESS_NAME.test(name) && !/guest/i.test(name) ? { state: 'partly', why: 'its code is not in this project' } : { state: 'open' };
    }
    const found = php.methodOf(cls, 'handle');
    if (!found.method) { const known = found.outside && KNOWN.find(([re]) => re.test(found.outside)); return known ? inherited(cls, known[1], r) : { state: AUTH_WORD.test(cls.name) ? 'partly' : 'open', why: 'its code is not in this project' }; }
    const body = php.bodyOf(found.cls.file, found.method);
    const src = php.open(found.cls.file).text;
    const key = `${cls.full}|${relOf(cls.file)}|${x.params}${/path|->is\(|routeIs|ethod\(/i.test(src) ? `|${r.method}|${r.path}` : ''}${/getName|->named\(|currentRouteName/.test(src) ? `|${r.name}` : ''}`;
    if (!memo.has(key)) memo.set(key, caller.middleware(found.cls.file, cls, found.method.params, body, r, (x.params || []).map(v => ({ truth: v !== '' && v !== '0', known: true, v }))));
    return memo.get(key);
  };
  /** class Authenticate extends Middleware: the framework's check, unless the project has rewritten its parts */
  const inherited = (cls, state, r) => {
    const own = ['unauthenticated', 'shouldpassthrough'].map(n => cls.methods.get(n)).find(Boolean);
    const check = cls.methods.get('authenticate');
    if (state === 'checked' && check) { const v = caller.before(cls.file, cls, check.params, php.bodyOf(cls.file, check), r, caller.request); if (v.state !== 'checked') return v; }
    if (state !== 'checked' || !own) return { state };
    const text = php.open(cls.file).text;
    return /parent::unauthenticated|\bthrow\b|abort\(/.test(text) ? { state } : { state: 'partly', why: 'it replaces a part of the check that comes with Laravel' };
  };

  /** What a controller adds: attributes, middleware() and $this->middleware() in its constructor */
  const ofController = (cls, action, depth = 0) => {
    if (!cls || depth > 6) return [];
    const out = [];
    const { file } = cls;
    const literal = (e) => (e.k === 'arr' ? e.items.every(i => literal(i.value)) : e.k === 'str' && e.v !== null);
    /** Whether only() and except() leave the action in: null when their lists could not be read */
    const applies = (calls) => {
      let ok = true;
      for (const c of calls) {
        if (c.name !== 'only' && c.name !== 'except') continue;
        const there = listed(c.args).some(n => n.toLowerCase() === action.toLowerCase());
        if (there ? c.name === 'except' : c.name === 'only' && c.args.every(a => literal(a.e))) return false;
        if (!c.args.every(a => literal(a.e))) ok = null;
      }
      return ok;
    };
    const perhaps = (list, maybe) => (maybe ? list.map(m => ({ ...m, maybe })) : list);
    const UNREAD = 'the actions it is for could not be told';
    const attribute = (a) => {
      const short = a.name.split('\\').pop();
      const only = names(a.args.find(x => x.name === 'only')?.e);
      const except = names(a.args.find(x => x.name === 'except')?.e);
      if ((only.length && !only.includes(action)) || except.includes(action)) return;
      if (short === 'Middleware') out.push(...entries(file, argAt(a.args, 0, 'middleware')));
      else if (short === 'Authorize') out.push({ file, e: { k: 'str', v: `can:${argAt(a.args, 0, 'ability')?.v || ''}`, at: a.at }, label: '#[Authorize]' });
    };
    cls.attributes.forEach(attribute);
    cls.methods.get(action.toLowerCase())?.attributes.forEach(attribute);
    const list = cls.methods.get('middleware');
    if (list?.static) for (const s of php.bodyOf(file, list)) for (const i of s.s === 'return' && s.e?.k === 'arr' ? s.e.items : []) {
      const chain = [];
      let x = i.value;
      while (x.k === 'mcall') { chain.unshift(x); x = x.obj; }
      if (x.k === 'new' && x.cls?.v?.split('\\').pop() === 'Middleware') {
        const on = applies([...chain, ...['only', 'except'].map(n => ({ name: n, args: x.args.filter(a => a.name === n) })).filter(c => c.args.length)]);
        if (on !== false) out.push(...perhaps(entries(file, argAt(x.args, 0, 'middleware')), on === null && UNREAD));
      } else out.push(...entries(file, x));
    }
    const made = cls.methods.get('__construct');
    const adds = (body, maybe) => { for (const s of body || []) {
      const inside = [s.then, s.other, s.s === 'if' ? null : s.body, ...(s.cases || []).map(c => c.body)].filter(Boolean);
      if (inside.length) { for (const b of inside) adds([b].flat(), s.s === 'block' ? maybe : 'it is only added under a condition'); continue; }
      const chain = [];
      let x = s.e;
      while (x?.k === 'mcall') { chain.unshift(x); x = x.obj; }
      if (x?.k !== 'var' || x.name !== 'this' || !/^(?:middleware|authorizeResource)$/.test(chain[0]?.name || '')) continue;
      // $this->middleware('auth', ['except' => ['index']])
      const options = chain[0].args[chain[0].name === 'middleware' ? 1 : 2]?.e;
      const on = applies([...chain, ...(options?.k === 'arr' ? options.items : []).map(i => ({ name: i.key?.v, args: [{ e: i.value }] }))]);
      if (on === false) continue;
      const doubt = maybe || ((on === null || (options && options.k !== 'arr')) && UNREAD);
      if (chain[0].name === 'middleware') out.push(...perhaps(chain[0].args.slice(0, 1).flatMap(a => entries(file, a.e)), doubt));
      else if (ABILITY[action]) out.push(...perhaps([{ file, e: { k: 'str', v: `can:${ABILITY[action]}`, at: s.at }, label: 'authorizeResource()' }], doubt));
    } };
    if (made) adds(php.bodyOf(file, made), false);
    for (const t of cls.traits) out.push(...ofController(php.classOf(t, file), action, depth + 1));
    if (cls.parent && (!made || /parent::__construct/.test(php.open(file).text))) out.push(...ofController(php.classOf(cls.parent, file), action, depth + 1));
    return out;
  };

  /** The code a route runs: { cls, action, found } for a controller, { closure } or { page } */
  const target = (r) => {
    const { action, file, group } = r;
    const byName = (name) => { const full = name.includes('\\') && !group.namespace ? name.replace(/^\\/, '') : name[0] === '\\' ? name.slice(1) : group.namespace ? `${group.namespace}\\${name}` : name; return php.classOf(full, file) || php.classOf(name.replace(/^\\/, ''), file) || ((php.classes.get(name.split('\\').pop().toLowerCase()) || []).length === 1 ? php.classOf(php.classes.get(name.split('\\').pop().toLowerCase())[0].full, file) : null); };
    const make = (cls, name, label) => ({ page: Boolean(action?.page), cls, name, label, found: cls ? php.methodOf(cls, name) : {} });
    if (!action) return {};
    if (action.k === 'checked') return { page: true, checked: action.by };
    if (action.k === 'page') return { page: true, away: action.away };
    if (action.k === 'fn') return { closure: action };
    if (action.k === 'str' && action.v) {
      const [name, m] = action.v.split('@');
      if (m) return make(byName(name), m, action.v);
      return group.controller ? make(php.classOf(group.controller, file), name, action.v) : make(byName(name), '__invoke', action.v);
    }
    const controller = action.k === 'action' ? action.controller : action.k === 'arr' ? action.items[0]?.value : action;
    const name = action.k === 'action' ? action.name : action.k === 'arr' ? action.items[1]?.value.v : '__invoke';
    const full = classNameIn(php, file, controller);
    return full ? make(php.classOf(full, file), name || '', full.split('\\').pop()) : controller?.k === 'str' && controller.v ? make(byName(controller.v), name || '', controller.v) : {};
  };

  for (const r of routes) {
    const kernel = kernelOf(r.file);
    const run = target(r);
    // Without 'auth' the check of 'auth:api' stays; without a class the classes that extend it go as well
    const without = r.group.without.flatMap(m => expand(m, kernel));
    const said = (x) => `${x.full || x.name}:${x.params || ''}`;
    const taken = (x) => !x.unread && !x.closure && without.some(w => !w.unread && (said(w) === said(x) || (w.full && x.full && !w.params?.length && !x.params?.length && php.isA(php.classOf(x.full, x.near || r.file), { test: (full) => full === w.full }))));
    const all = [...kernel.all, ...r.group.uses, ...(run.cls ? ofController(run.cls, run.name) : [])];
    let state = null;
    let other = null;
    let limited = false;
    let harmless = Boolean(run.away);
    for (const m of all) {
      for (const x of expand(m, kernel)) {
        if (taken(x)) continue;
        if (/throttle|limit/i.test(`${x.alias || ''}${x.full || ''}`)) limited = true;
        let v = judge(x, r);
        const doubt = m.maybe || (without.some(w => w.unread) && 'which middleware the route is without could not be told');
        if (v.state === 'checked' && doubt) v = { state: 'partly', why: doubt };
        if (v.state === 'checked') { state = { auth: 'protected', evidence: `middleware ${x.label}` }; break; }
        if (v.state === 'partly') other = other || { auth: 'unknown', evidence: `middleware ${x.label}: ${v.why || 'it could not be shown to turn callers away'}` };
      }
      if (state) break;
    }
    if (!state) {
      let v = { state: 'open' };
      if (run.closure) v = caller.handler(r.file, null, run.closure.params, run.closure.body, r);
      else if (run.found?.method) v = caller.handler(run.found.cls.file, run.cls, run.found.method.params, php.bodyOf(run.found.cls.file, run.found.method), r);
      else if (!run.page) v = { state: 'unread' };
      if (v.away && r.method === 'GET') harmless = true;
      if (run.checked) state = { auth: 'protected', evidence: run.checked };
      else if (v.state === 'stop') state = { auth: 'protected', evidence: 'auth check in the controller' };
      else if (v.state === 'late') state = { auth: 'unknown', evidence: `the check in the controller comes after the change on line ${v.line}` };
      else if (v.state === 'maybe') other = other || { auth: 'unknown', evidence: `the controller asks about the caller, but ${v.why}` };
      else if (v.state === 'unread') other = other || { auth: 'unknown', evidence: `the code of ${run.label || 'the controller'} is not in this project` };
    }
    state = state || other || (r.group.known ? { auth: 'unprotected', evidence: 'no auth check found' } : { auth: 'unknown', evidence: 'this route file is loaded by code that could not be read, and may get its middleware there' });
    // Laravel's login controllers count the attempts themselves
    const counts = !run.cls || /ThrottlesLogins|RateLimiter|tooManyAttempts/.test(php.open(run.cls.file).text);
    route({ file: r.file, line: r.line, framework: 'Laravel', method: r.method, path: r.path, ...state, fix: FIX, harmless, limited: limited || counts || state.auth === 'protected', open: /^\/livewire\//.test(r.path) || SIGN_IN.test(run.cls?.name || (run.label || '').split('@')[0].split('\\').pop()) });
  }
  return findings;
}
