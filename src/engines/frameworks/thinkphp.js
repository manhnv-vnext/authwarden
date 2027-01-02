import { getCode, isTestSource, lineAt, readText } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';
import { createPhpCaller } from './phpCaller.js';
import { outsideGuard } from './phpGuards.js';
import { classNameIn, phpProject } from './phpSource.js';
import { createPhpValues } from './phpValues.js';
import { createReporter, joinUrl } from './report.js';

/**
 * ThinkPHP 5, 6 and 8: Route::get() and its groups, annotations, and /module/controller/action for the public
 * methods of controllers unless url_route_must is on. Judged by middleware (global, of the module, the group, the
 * route, the controller), by the constructor, initialize() and $beforeActionList, and by the action.
 */
const FIX = 'Put a middleware that refuses requests without a valid credential on the route, its group or the controller, or check the caller in initialize() or in the action.';
const GAP = '{…}';
const RESOURCE = [['index', 'GET', ''], ['create', 'GET', '/create'], ['save', 'POST', ''], ['read', 'GET', '/{id}'], ['edit', 'GET', '/{id}/edit'], ['update', 'PUT', '/{id}'], ['delete', 'DELETE', '/{id}']];
const VERBS = /^(?:get|post|put|patch|delete|any|rule|head|options)$/;
const HIDDEN = /^(?:__\w+|_\w*|initialize)$/i;

const snake = (s) => s.replace(/([a-z\d])([A-Z])|([A-Z])([A-Z][a-z])/g, (m, a, b, c, d) => `${a || c}_${b || d}`).toLowerCase();
/** 'blog/:id', 'blog/<id>', 'new/[:year]', 'item-<name?>$' */
export const thinkPath = (rule) => rule.replace(/\$$/, '').replace(/\[:(\w+)\]|:(\w+)|<(\w+)\??>/g, (m, a, b, c) => `{${a || b || c}}`);

export function scanThinkphp(files, ctx) {
  const { route, findings } = createReporter(ctx);
  const isPhp = (f) => /\.php$/i.test(relOf(f)) && !isTestSource(relOf(f));
  const rel = (f) => relOf(f).replace(/\\/g, '/');
  if (!files.some(f => isPhp(f) && /\bthink\\(?:facade|Controller|Route|App|Request|Model|admin|Db|exception|Response)\b/.test(getCode(f) || ''))) return findings;
  const php = phpProject(files.filter(f => !isTestSource(relOf(f))));
  const values = createPhpValues(php);
  const { follow, text, list } = values;
  const caller = createPhpCaller(php, { extraAuth: ctx.project?.extraAuth || null, think: true });

  // ── controllers: app/controller/Order.php, app/shop/controller/v1/Order.php, application/admin/controller/... ──
  const controllers = [];
  const byPath = new Map();
  for (const c of [...php.classes.values()].flat()) {
    const m = /^(.*?(?:^|\/)(?:app|application)\/)(?:([\w/]+?)\/)?controller\/(.+)\.php$/.exec(rel(c.file));
    if (!m || c.kind !== 'class' || !isPhp(c.file) || c.name !== m[3].split('/').pop()) continue;
    const one = { c, root: m[1], app: (m[2] || '').toLowerCase(), id: m[3].split('/').join('.'), abstract: /\babstract\s+class\s+$/.test((getCode(c.file) || '').slice(Math.max(0, c.at - 40), c.at)) };
    controllers.push(one);
    for (const id of [one.id, one.id.replace(/Controller$/, '')]) byPath.set(`${one.root}|${one.app}|${id.replace(/_/g, '').toLowerCase()}`, one);
  }
  const clsOf = (one) => php.classOf(one.c.full, one.c.file);
  const roots = [...new Set(controllers.map(c => c.root))];

  // ── configuration ──
  const config = (name) => php.files.some(f => /(?:^|\/)(?:config|conf)\/\w+\.php$|(?:^|\/)application\/(?:\w+\/)?config\.php$/.test(rel(f)) && new RegExp(`['"]${name}['"]\\s*=>\\s*true\\b`).test(getCode(f) || ''));
  const aliases = new Map();
  for (const f of php.files) if (/(?:^|\/)config\/middleware\.php$/.test(rel(f))) for (const s of php.statements(f)) if (s.s === 'return') {
    const scope = { file: f, cls: null, vars: new Map() };
    for (const i of list(s.e, scope) || []) if (i.key === 'alias') for (const a of list(i.e, i.scope) || []) if (a.key) aliases.set(a.key, a);
      else if (i.key && !/^(?:priority|default_namespace)$/.test(i.key)) aliases.set(i.key, i); // ThinkPHP 5.1
  }
  /** app/middleware.php and app/shop/middleware.php: what every request goes through */
  const global = [];
  for (const f of php.files) {
    const m = /^(.*?(?:^|\/)(?:app|application)\/)(?:(\w+)\/)?middleware\.php$/.exec(rel(f));
    if (!m) continue;
    for (const s of php.statements(f)) if (s.s === 'return') for (const i of list(s.e, { file: f, cls: null, vars: new Map() }) || []) global.push({ app: m[2]?.toLowerCase() || null, e: i.e, scope: i.scope });
  }

  // ── registered routes ──
  const routes = [];
  const passed = new Set();
  const uses = (args, scope) => {
    const [first, ...rest] = args;
    if (!first) return [];
    const items = follow(first.e, scope).e.k === 'arr' ? list(first.e, scope) || [] : [{ e: first.e, scope }];
    return items.map(i => { const own = follow(i.e, i.scope); const pair = own.e.k === 'arr' ? list(own.e, own.scope) : null; return pair?.length ? { ...pair[0], params: pair.slice(1) } : { ...i, params: rest.map(a => ({ e: a.e, scope })) }; });
  };
  const visitor = (group, depth) => (e, scope) => {
    const calls = [];
    let x = e;
    while (x.k === 'mcall') { calls.unshift(x); x = x.obj; }
    if (x.k === 'scall' && x.cls.k === 'name' && /(?:^|\\)Route$/.test(php.resolve(scope.file, x.cls.v))) calls.unshift(x);
    else if (!(calls.length && x.k === 'var' && /^(?:route|router)$/.test(x.name))) return false;
    if (/\bIlluminate\\/.test(getCode(scope.file) || '')) return false;
    register(calls, group, scope, depth);
    return true;
  };
  const register = (calls, group, scope, depth) => {
    const at = calls.findIndex(c => /^(?:get|post|put|patch|delete|any|rule|head|options|resource|group|view|redirect|domain)$/.test((c.name || '').toLowerCase()));
    if (at < 0 || depth > 10) return;
    const [main, rest] = [calls[at], [...calls.slice(0, at), ...calls.slice(at + 1)]];
    const name = main.name.toLowerCase();
    const args = main.args.map(a => a.e);
    const own = { ...group, uses: [...group.uses] };
    let methods = null;
    const option = (key, args, s) => {
      if (key === 'middleware') own.uses.push(...uses(args, s));
      else if (key === 'prefix') own.target = (group.target || '') + (text(args[0]?.e, s) ?? GAP);
      else if (key === 'method') { const t = text(args[0]?.e, s); if (t) methods = t.toUpperCase().split('|'); }
    };
    const options = (e) => { for (const i of (e && follow(e, scope).e.k === 'arr' && list(e, scope)) || []) if (i.key) option(i.key.toLowerCase(), [{ e: i.e }], i.scope); };
    let only = null;
    let except = [];
    const words = (a) => a.flatMap(v => (list(v.e, scope) || [{ e: v.e, scope }]).map(i => text(i.e, i.scope)));
    for (const c of rest) {
      const low = (c.name || '').toLowerCase();
      if (/^(?:middleware|prefix|method)$/.test(low)) option(low, c.args, scope);
      else if (low === 'only') only = words(c.args);
      else if (low === 'except') except = words(c.args);
      else if (low === 'append' || low === 'option') options(c.args[0]?.e);
    }
    if (name === 'group' || name === 'domain') {
      const inner = args.find(a => /^(?:fn|arr)$/.test(follow(a, scope).e.k) && a !== args[0]) || (follow(args[0], scope).e?.k === 'fn' ? args[0] : null);
      const first = args[0] !== inner ? follow(args[0], scope) : null;
      if (first?.e.k === 'arr') { options(args[0]); const n = list(args[0], scope)?.find(i => i.key === 'name' || i.key === 'prefix'); if (n && n.key === 'name') own.path = joinUrl(own.path, thinkPath(text(n.e, n.scope) ?? GAP)); } else if (first && name === 'group') own.path = joinUrl(own.path, thinkPath(text(args[0], scope) ?? GAP));
      if (args[2]) options(args[2]);
      const f = inner && values.callable(inner, scope);
      if (f?.body) values.walk(f.body, { file: f.file, cls: f.cls, vars: new Map(follow(inner, scope).scope?.vars || []) }, visitor(own, depth + 1));
      else if (inner && follow(inner, scope).e.k === 'arr') for (const i of list(inner, scope) || []) if (i.key) add(own, i.scope, main, null, i.key, i.e);
      return;
    }
    options(args[name === 'rule' ? 3 : 2]);
    if (name === 'resource') {
      const base = text(args[0], scope) ?? GAP;
      const parts = base.split('.'); // blog.comment -> blog/:blog_id/comment
      const path = parts.map((p, i) => (i < parts.length - 1 ? `${p}/{${p}_id}` : p)).join('/');
      for (const [action, method, tail] of RESOURCE) if (!(only && !only.includes(action)) && !except.includes(action)) add(own, scope, main, [method], path + tail, args[1], action);
      return;
    }
    const verb = name === 'rule' ? text(args[2], scope) : null;
    if (name === 'rule') methods = methods || (args[2] && verb === null ? ['ANY'] : (verb || '*').toUpperCase().split('|').map(v => (v === '*' ? 'ANY' : v)));
    else if (VERBS.test(name)) methods = [name === 'any' ? 'ANY' : name.toUpperCase()];
    else methods = ['GET'];
    if (!args[0]) return;
    add(own, scope, main, methods, text(args[0], scope) ?? GAP, name === 'view' || name === 'redirect' ? null : args[1] || args[0], null, name);
  };
  const add = (group, scope, call, methods, rule, target, action = null, kind = '') => {
    let to = target;
    let verbs = methods;
    // 'hello/:name' => ['index/hello', ['method' => 'get']]
    if (!verbs) { const pair = list(target, scope); if (pair) { to = pair[0]?.e; const m = pair[1] && list(pair[1].e, pair[1].scope)?.find(i => i.key === 'method'); verbs = m ? (text(m.e, m.scope) || 'ANY').toUpperCase().split('|') : ['ANY']; } else verbs = ['ANY']; }
    passed.add(scope.file);
    for (const method of verbs) routes.push({ file: scope.file, at: call.on ?? call.at, method, path: joinUrl(group.path, thinkPath(rule)), uses: group.uses, prefix: group.target || '', target: to, scope, action, page: kind === 'view' || kind === 'redirect' });
  };
  const multi = controllers.some(c => c.app);
  for (const file of php.files) {
    const code = getCode(file) || '';
    if (!isPhp(file) || !(/\bthink\\/.test(code) || /(?:^|\/)(?:route\/\w+|application\/route\w*)\.php$/.test(rel(file))) || /\bIlluminate\\/.test(code)) continue;
    const m = /(?:^|\/)(?:app|application)\/(\w+)\/route\/[^/]+\.php$/.exec(rel(file));
    const top = { path: m ? `/${m[1]}` : '', uses: [], app: m ? m[1].toLowerCase() : null, target: '' };
    if (/\bRoute::|\$route->/.test(code)) {
      values.walk(php.statements(file), { file, cls: null, vars: new Map() }, visitor(top, 0));
      for (const c of [...php.classes.values()].flat().filter(c => c.file === file && /Service$|Provider$/.test(c.name))) { const cls = php.classOf(c.full, file); for (const k of cls?.methods.values() || []) values.walk(php.bodyOf(file, k), { file, cls, vars: new Map() }, visitor({ ...top, path: '' }, 0)); }
    }
    // ThinkPHP 5: return ['hello/:name' => 'index/index/hello', '[blog]' => [':id' => [...]]]
    if (/(?:^|\/)(?:route\/\w+|application\/route\w*)\.php$/.test(rel(file))) for (const s of php.statements(file)) if (s.s === 'return' && s.e) {
      const scope = { file, cls: null, vars: new Map() };
      const read = (e, sc, group) => { for (const i of list(e, sc) || []) { if (!i.key || /^__/.test(i.key)) continue; const g = /^\[(.+)\]$/.exec(i.key); if (g) read(i.e, i.scope, { ...group, path: joinUrl(group.path, g[1]) }); else add(group, i.scope, i.e, null, i.key, i.e); } };
      read(s.e, scope, top);
    }
  }

  // ── where a route leads ──
  const appOf = (file) => /(?:^|\/)(?:app|application)\/(\w+)\/(?:route|controller)\//.exec(rel(file))?.[1].toLowerCase() || '';
  const found = (cls, name, one = null) => { const f = cls ? php.methodOf(cls, name) : {}; return { one: one || controllers.find(c => c.c.file === cls?.file && c.c.name === cls.name) || null, cls, name, method: f.method || null, in: f.cls || null }; };
  const named = (said, r) => {
    const plain = said.replace(/\?.*$/, '').replace(/^@/, '');
    if (/^\\|@|::/.test(plain) || (plain.includes('\\') && !plain.includes('/'))) { const [c, a = r.action || 'index'] = plain.replace(/^\\/, '').split(/@|::|\/(?=\w+$)/); return found(php.classOf(c, null), a); }
    const parts = plain.split('/').filter(Boolean);
    const action = r.action || (parts.length > 1 ? parts.pop() : null) || 'index';
    const name = parts;
    const app = appOf(r.file);
    for (const root of [...roots].sort((a, b) => Number(rel(r.file).startsWith(b.replace(/(?:app|application)\/$/, ''))) - Number(rel(r.file).startsWith(a.replace(/(?:app|application)\/$/, ''))))) {
      const key = (n) => n.join('.').replace(/_/g, '').toLowerCase();
      const one = byPath.get(`${root}|${app}|${key(name)}`) || byPath.get(`${root}|${(name[0] || '').toLowerCase()}|${key(name.slice(1))}`) || byPath.get(`${root}||${key(name)}`);
      if (one) return found(clsOf(one), action, one);
    }
    return { cls: null, name: action, label: plain };
  };
  const leads = (r) => {
    if (r.to) return r.to;
    if (r.page || !r.target) return {};
    const { e, scope } = follow(r.target, r.scope);
    if (e.k === 'fn') return { closure: { ...e, file: scope.file, cls: scope.cls } };
    const full = classNameIn(php, scope.file, e);
    if (full) return found(php.classOf(full, scope.file), r.action || '__invoke');
    if (e.k === 'arr') { const items = e.items.map(i => i.value); const c = classNameIn(php, scope.file, items[0]) || text(items[0], scope); return c ? { label: c.split('\\').pop(), ...found(php.classOf(c.replace(/^\\/, ''), scope.file), text(items[1], scope) || 'index') } : {}; }
    const said = text(e, scope);
    return said === null || said.includes(GAP) ? {} : named(r.prefix + said, r);
  };

  // ── annotations: #[Route('x', 'GET')], #[Get('x')], @Route("x", "GET|POST"), with #[Group] and #[Middleware] ──
  const mapped = new Set();
  const note = (one, m, cls) => {
    const out = [];
    const scope = { file: cls.file, cls, vars: new Map() };
    const said = (as) => (as || []).filter(a => /(?:^|\\)(?:Route|Get|Post|Put|Patch|Delete|Any)$/.test(a.name));
    const group = (cls.attributes || []).find(a => /(?:^|\\)Group$/.test(a.name));
    const front = group ? text(group.args?.[0]?.e, scope) || '' : '';
    const uses = [...cls.attributes || [], ...m.attributes || []].filter(a => /(?:^|\\)Middleware$/.test(a.name)).flatMap(a => { const all = a.args?.[0] && (list(a.args[0].e, scope) || [{ e: a.args[0].e, scope }]); return (all || []).map(i => ({ ...i, params: [] })); });
    for (const a of said(m.attributes)) { const kind = a.name.split('\\').pop(); out.push({ rule: text(a.args?.[0]?.e, scope), verbs: kind === 'Route' ? text(a.args?.[1]?.e, scope) || '*' : kind }); }
    const before = (readText(cls.file) || '').slice(0, m.at);
    const doc = /\/\*\*(?:(?!\*\/)[\s\S])*\*\/\s*(?:#\[[^\n]*\]\s*)*(?:(?:public|final|static)\s+)*function\s+&?$/.exec(before)?.[0] || '';
    for (const a of doc.matchAll(/@(Route|Get|Post|Put|Patch|Delete|Any)\(\s*"([^"]*)"(?:\s*,\s*(?:method\s*=\s*)?"([^"]*)")?/g)) out.push({ rule: a[2], verbs: a[1] === 'Route' ? a[3] || '*' : a[1] });
    return { doc, out: out.filter(o => o.rule !== null).map(o => ({ path: joinUrl(front, thinkPath(o.rule)), verbs: o.verbs.toUpperCase().split('|').map(v => (/^(?:\*|ANY)$/.test(v) ? 'ANY' : v)), uses })) };
  };

  const resolved = routes.map(r => ({ r, to: leads(r) }));
  for (const { to } of resolved) if (to.cls && to.method) mapped.add(`${to.cls.full}::${to.name}`.toLowerCase());
  const must = config('url_route_must');
  const known = controllers.length && (routes.length || php.files.some(f => /\bthink\\/.test(getCode(f) || '')));
  if (known) for (const one of controllers) {
    if (one.abstract || /^(?:Base(?:Controller)?|Common|Error|Backend|Frontend|Api)$/.test(one.c.name) && controllers.some(o => o !== one && php.isA(clsOf(o), new RegExp(`(?:^|\\\\)${one.c.full.replace(/\\/g, '\\\\')}$`)))) continue;
    const cls = clsOf(one);
    const all = new Map();
    const collect = (c, depth = 0) => {
      if (!c || depth > 8) return;
      for (const m of c.methods.values()) if (m.open && !m.static && !m.abstract && !HIDDEN.test(m.name) && !all.has(m.name.toLowerCase())) all.set(m.name.toLowerCase(), { m, c });
      for (const t of [...c.traits, c.parent]) if (t) collect(php.classOf(t, c.file), depth + 1);
    };
    collect(cls);
    const front = [multi ? one.app : '', one.id.replace(/Controller$/, '').split('.').map(snake).join('.')].filter(Boolean).join('/');
    for (const { m, c } of all.values()) {
      const to = { one, cls, name: m.name, method: m, in: c };
      const notes = c === cls ? note(one, m, cls) : { out: [] };
      for (const n of notes.out) for (const method of n.verbs) resolved.push({ r: { file: c.file, at: m.at, method, path: n.path, uses: n.uses }, to });
      if (must || notes.out.length || mapped.has(`${cls.full}::${m.name}`.toLowerCase())) continue;
      resolved.push({ r: { file: cls.file, at: c === cls ? m.at : cls.at ?? one.c.at, method: 'ANY', path: joinUrl(front, m.name === 'index' ? '' : snake(m.name)), uses: [] }, to });
    }
  }
  if (!resolved.length) return findings;

  // ── what stands before a route ──
  const judge = (use, r) => {
    let { e, scope } = follow(use.e, use.scope);
    if (e.k === 'fn') return { label: 'closure', ...caller.middleware(scope.file, scope.cls, e.params, e.body, r) };
    let full = classNameIn(php, scope.file, e) || (e.k === 'str' ? e.v : null);
    const label = full?.split('\\').pop() || 'a middleware';
    if (full && aliases.has(full)) { const a = aliases.get(full); const group = list(a.e, a.scope); if (group) { const all = group.map(i => judge({ ...i, params: [] }, r)); return all.find(v => v.state === 'checked') || all.find(v => v.state === 'partly') || { label, state: 'open' }; } ({ e, scope } = follow(a.e, a.scope)); full = classNameIn(php, scope.file, e) || (e.k === 'str' ? e.v : null); }
    if (!full) return { label, state: 'partly', why: 'which class this is could not be told' };
    const [name, extra] = full.split(':');
    const cls = php.classOf(name.replace(/^\\/, ''), scope.file);
    if (!cls) return { label, ...outsideGuard(name) };
    const f = php.methodOf(cls, 'handle');
    if (!f.method) return { label, ...outsideGuard(cls.parent || name) };
    const given = [...use.params || [], ...(extra ? [{ e: { k: 'str', v: extra }, scope }] : [])].map(p => caller.value(p.e, p.scope.file, p.scope.cls));
    return { label, ...caller.middleware(f.cls.file, cls, f.method.params, php.bodyOf(f.cls.file, f.method), r, given) };
  };
  const names = (e, scope) => { const x = follow(e, scope); const all = x.e.k === 'arr' ? (list(x.e, x.scope) || []).map(i => text(i.e, i.scope)) : (text(x.e, x.scope) ?? GAP).split(','); return all.map(n => (n ?? GAP).trim().toLowerCase()); };
  /** ['only' => [...], 'except' => 'a,b']: whether it is for this action */
  const covers = (rule, action) => { for (const i of rule || []) { if (i.key !== 'only' && i.key !== 'except') continue; const all = names(i.e, i.scope); if (all.includes(GAP)) return null; if (all.includes(action) !== (i.key === 'only')) return false; } return true; };
  const ofController = (to) => {
    const out = [];
    const action = to.name.toLowerCase();
    const prop = php.propOf(to.cls, 'middleware');
    if (prop?.value) for (const i of list(prop.value, { file: prop.cls.file, cls: to.cls, vars: new Map() }) || []) {
      const rule = i.key ? list(i.e, i.scope) : null;
      if (i.key && !rule) continue;
      const on = i.key ? covers(rule, action) : true;
      if (on !== false) out.push({ use: i.key ? { e: { k: 'str', v: i.key }, scope: i.scope, params: [] } : { ...i, params: [] }, unsure: on === null });
    }
    return out;
  };
  const say = (v, where) => (v.state === 'stop' ? { auth: 'protected', evidence: `auth check in ${where}` } : v.state === 'late' ? { auth: 'unknown', evidence: `the check in ${where} comes after the change on line ${v.line}` } : v.state === 'maybe' ? { auth: 'unknown', evidence: `${where} asks about the caller, but ${v.why}` } : null);
  const decide = (r, to) => {
    let other = null;
    const app = to.one?.app || '';
    const list_ = [...global.filter(g => !g.app || g.app === app).map(g => ({ use: { ...g, params: [] } })), ...r.uses.map(use => ({ use })), ...(to.cls ? ofController(to) : [])];
    for (const { use, unsure } of list_) {
      const v = judge(use, r);
      if (v.state === 'checked' && !unsure) return { auth: 'protected', evidence: `middleware ${v.label}` };
      if (v.state !== 'open') other = other || { auth: 'unknown', evidence: `middleware ${v.label}: ${v.why || 'which actions it is for could not be told'}` };
    }
    if (r.page) return other || { auth: 'unprotected', evidence: 'no auth check found' };
    if (to.closure) return say(caller.handler(to.closure.file, to.closure.cls, to.closure.params, to.closure.body, r), 'the closure') || other || { auth: 'unprotected', evidence: 'no auth check found' };
    if (!to.cls) return other || { auth: 'unknown', evidence: `its controller ${to.label || ''} was not found` };
    // ThinkAdmin: the library refuses by what the comment of the action says
    if (to.method && php.isA(to.cls, /^think\\admin\\Controller$/)) {
      const doc = /\/\*\*(?:(?!\*\/)[\s\S])*\*\/\s*(?:(?:public|final|static)\s+)*function\s+&?$/.exec((readText(to.in.file) || '').slice(0, to.method.at))?.[0] || '';
      const m = /@(auth|login)\s+true\b/.exec(doc);
      if (m) return { auth: 'protected', evidence: `@${m[1]} true, which ThinkAdmin checks` };
    }
    for (const name of ['__construct', 'initialize', '_initialize']) {
      const f = php.methodOf(to.cls, name);
      if (!f.method) continue;
      const v = caller.before(f.cls.file, to.cls, f.method.params, php.bodyOf(f.cls.file, f.method), r);
      if (v.state === 'checked') return { auth: 'protected', evidence: `auth check in ${f.cls.name}::${name}()` };
      if (v.state === 'partly') other = other || { auth: 'unknown', evidence: `${f.cls.name}::${name}(): ${v.why}` };
    }
    // $beforeActionList = ['check' => ['except' => 'login']]
    const first = php.propOf(to.cls, 'beforeActionList');
    for (const i of (first?.value && list(first.value, { file: first.cls.file, cls: to.cls, vars: new Map() })) || []) {
      const name = i.key || text(i.e, i.scope);
      const on = i.key ? covers(list(i.e, i.scope), to.name.toLowerCase()) : true;
      const f = name && on !== false ? php.methodOf(to.cls, name) : {};
      if (!f.method) continue;
      const v = caller.before(f.cls.file, to.cls, f.method.params, php.bodyOf(f.cls.file, f.method), r);
      if (v.state === 'checked' && on) return { auth: 'protected', evidence: `auth check in ${f.cls.name}::${name}()` };
      if (v.state !== 'open') other = other || { auth: 'unknown', evidence: `${f.cls.name}::${name}(): ${v.why || 'which actions it is for could not be told'}` };
    }
    if (!to.method) return other || { auth: 'unknown', evidence: `${to.cls.name}::${to.name}() was not found` };
    return say(caller.handler(to.in.file, to.cls, to.method.params, php.bodyOf(to.in.file, to.method), r), 'the action') || other || { auth: 'unprotected', evidence: 'no auth check found' };
  };
  const seen = new Set();
  for (const { r, to } of resolved) {
    const line = lineAt(getCode(r.file), r.at);
    const id = `${rel(r.file)}:${line}:${r.method}:${r.path}`;
    if (seen.has(id)) continue;
    seen.add(id);
    ctx.routedFiles?.add(r.file);
    const one = { ...r, action: to.name || null };
    route({ file: r.file, line, framework: 'ThinkPHP', method: r.method, path: r.path, ...decide(one, to), ...(r.method === 'ANY' ? { mutates: one.writes } : {}), fix: FIX });
  }
  return findings;
}
