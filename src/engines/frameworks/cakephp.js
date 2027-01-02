import { getCode, isTestSource, lineAt } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';
import { createPhpCaller } from './phpCaller.js';
import { outsideGuard } from './phpGuards.js';
import { phpProject } from './phpSource.js';
import { createPhpValues } from './phpValues.js';
import { createReporter, joinUrl } from './report.js';

/**
 * CakePHP 2 to 5: the routes of config/routes.php, of plugins and of their routes() methods with scopes,
 * prefixes and resources; the routes controllers get by their names (fallbacks). Once a controller has loaded the
 * Auth or the Authentication component every action asks for a user, but for those named by allow() or
 * allowUnauthenticated(). beforeFilter(), the middlewares of scopes and the action itself are read as well.
 */
const FIX = "Load the Authentication component in initialize() and leave the action out of allowUnauthenticated() (CakePHP 2 and 3: the Auth component and $this->Auth->allow()).";
const GAP = '{…}';
const VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'options', 'head']);
const REGISTERS = /(?:->|\bRouter\s*::)\s*(?:scope|prefix|plugin|connect|get|post|put|patch|delete|resources|mapResources|fallbacks)\s*\(/;
const RESOURCE = [['index', 'GET', ''], ['add', 'POST', ''], ['view', 'GET', '/{id}'], ['edit', 'PUT', '/{id}'], ['edit', 'PATCH', '/{id}'], ['delete', 'DELETE', '/{id}']];
const LIFECYCLE = /^(?:_|initialize$|before(?:Filter|Render|Redirect|Scaffold)$|after\w*(?:Filter|Scaffold\w*)$|implementedEvents$|isAuthorized$|constructClasses$|viewClasses$|(?:startup|shutdown)Process$|invokeAction$|setRequest$|loadComponent$)/;
const COMPONENT = /(?:^|[.\\])(?:Auth|Authentication)(?:Component)?$/;

const dashed = (s) => s.replace(/([a-z\d])([A-Z])/g, '$1-$2').replace(/_/g, '-').toLowerCase();
const scored = (s) => s.replace(/([a-z\d])([A-Z])/g, '$1_$2').toLowerCase();
const camel = (s) => s.split('/').map(p => p.replace(/(?:^|[-_\s])(\w)/g, (m, l) => l.toUpperCase())).filter(Boolean).join('/');
const single = (s) => s.replace(/ies$/, 'y').replace(/(ss|x|ch|sh)es$/, '$1').replace(/([^s])s$/, '$1');
const pathOf = (p) => joinUrl(p.replace(/(^|\/|-):(\w+)/g, '$1{$2}').replace(/\{(\w+):[^{}]*\}/g, '{$1}'));

export function scanCakephp(files, ctx) {
  const { route, findings } = createReporter(ctx);
  const rel = (f) => relOf(f).replace(/\\/g, '/');
  const isPhp = (f) => /\.php$/i.test(rel(f)) && !isTestSource(rel(f)) && !/(?:^|\/)(?:Console|lib\/Cake)\//.test(rel(f));
  const isCake = (f) => { const code = getCode(f) || ''; return /\bCake\\(?:Routing|Controller)\\/.test(code) || (/\bclass\s+\w*AppController\s+extends\s+Controller\b/.test(code) && /\bApp::uses\s*\(/.test(code)); };
  if (!files.some(f => isPhp(f) && isCake(f))) return findings;
  const php = phpProject(files);
  const values = createPhpValues(php);
  const { follow, text, list } = values;
  const caller = createPhpCaller(php, { extraAuth: ctx.project?.extraAuth || null, plain: true, lenient: true, cake: true });
  const usable = php.files.filter(isPhp);
  const each = (e, scope) => (e ? list(e, scope) || (text(e, scope) !== null ? [{ key: null, e, scope }] : []) : []);
  const words = (e, scope) => { const all = each(e, scope); return all.length || !e || follow(e, scope).e.k === 'arr' ? all.map(i => text(i.e, i.scope) ?? GAP) : [GAP]; };

  // ── controllers ──
  const controllers = [];
  for (const all of php.classes.values()) for (const c of all) {
    if (c.kind !== 'class' || !/.Controller$/.test(c.name) || !usable.includes(c.file) || /AppController$/.test(c.name)) continue;
    const at = /(?:^|\/)Controller\/(.*)$/.exec(rel(c.file));
    const cls = at && php.classOf(c.full, c.file);
    if (!cls || !php.isA(cls, /(?:^|\\)(?:Controller|\w*AppController)$/)) continue;
    const abstract = /\babstract\s+(?:\w+\s+)*class\s+$/.test((getCode(c.file) || '').slice(Math.max(0, c.at - 40), c.at));
    const plugin = /(?:^|\/)[Pp]lugins?\/(?:[A-Z]\w+\/)?(\w+)\/(?:src\/)?Controller\//.exec(rel(c.file))?.[1] || null;
    controllers.push({ cls, abstract, plugin, name: c.name.replace(/Controller$/, ''), prefix: at[1].split('/').slice(0, -1).join('/'), root: rel(c.file).replace(/(?:^|\/)(?:src\/)?Controller\/.*$/, '') });
  }
  const old = usable.some(f => /\bApp::uses\s*\(/.test(getCode(f) || ''));

  // ── routes ──
  const routes = [];
  const fallbacks = [];
  const named = new Map(); // middlewares by the names given with registerMiddleware()
  const start = (file) => ({ path: '', prefix: '', plugin: /(?:^|\/)[Pp]lugins?\/(?:[A-Z]\w+\/)?(\w+)\/(?:src|config|Config)\//.exec(rel(file))?.[1] || null, guards: [] });
  const optionsOf = (e, scope) => new Map(e ? each(e, scope).filter(i => i.key).map(i => [i.key, i]) : []);
  const word = (map, key) => { const i = map.get(key); return i ? text(i.e, i.scope) : null; };
  /** ['controller' => 'Orders', 'action' => 'view'], 'Admin/Orders::view' */
  const targetOf = (e, scope, group) => {
    const said = e && follow(e, scope).e.k !== 'arr' ? text(e, scope) : null;
    if (said) { const m = /^(?:([\w/]+)\.)?(?:([\w/]+)\/)?(\w+)::(\w+)$/.exec(said); return m ? { plugin: m[1] || group.plugin, prefix: m[2] || group.prefix, controller: m[3], action: m[4], map: new Map() } : null; }
    const map = optionsOf(e, scope);
    const admin = [...map.keys()].find(k => /^(?:admin|manager|api)$/.test(k));
    const prefix = map.has('prefix') ? (word(map, 'prefix') ?? '') : group.prefix;
    return { plugin: map.has('plugin') ? word(map, 'plugin') : group.plugin, prefix: camel(prefix === 'false' ? '' : prefix), controller: word(map, 'controller') || group.controller, action: word(map, 'action') || 'index', admin: old ? admin : null, map };
  };
  const methodsOf = (calls, target, options) => {
    for (const c of calls) if (/^setMethods$/i.test(c.name || '')) return words(c.args[0]?.e, c.scope);
    const said = target?.map.get('_method') || options.get('_method') || target?.map.get('[method]');
    return said ? words(said.e, said.scope) : null;
  };
  const visitor = (group, depth) => (e, scope) => {
    const calls = [];
    let x = e;
    while (x.k === 'mcall') { calls.unshift({ ...x, scope }); x = x.obj; }
    if (x.k === 'scall') { if (!/(?:^|\\)Router$/.test(x.cls.v || '')) return false; calls.unshift({ ...x, scope }); } else if (x.k !== 'var' || !calls.length || !/^(?:routes?|builder|router|\w*Routes?|\w*Builder)$/i.test(x.name)) return false;
    const { e: held } = x.k === 'var' ? follow(x, scope) : { e: {} };
    one(calls[0], calls.slice(1), held.k === 'router' ? held.group : group, scope, depth);
    return true;
  };
  const inside = (e, group, scope, depth) => {
    const f = e && values.callable(e, scope);
    if (!f?.body || depth > 10) return;
    const vars = new Map(follow(e, scope).scope?.vars || []);
    vars.set(f.params[0]?.name || 'routes', { e: { k: 'router', group }, scope: null });
    values.walk(f.body, { file: f.file, cls: f.cls, vars }, visitor(group, depth + 1));
  };
  const add = (c, group, scope, method, path, target) => routes.push({ file: scope.file, at: c.on ?? c.at, method: method === GAP ? 'ANY' : method.toUpperCase(), path: pathOf(`${group.path}/${path}`), target, guards: group.guards });
  const one = (c, chain, group, scope, depth) => {
    const name = (c.name || '').toLowerCase();
    const arg = (n) => c.args[n]?.e || null;
    const last = [...c.args].reverse().find(a => follow(a.e, scope).e.k === 'fn')?.e || (c.args.length > 1 && /^(?:scope|prefix|plugin)$/.test(name) ? c.args.at(-1).e : null);
    const second = arg(1) && arg(1) !== last ? optionsOf(arg(1), scope) : new Map();
    if (name === 'scope') inside(last, { ...group, path: `${group.path}/${text(arg(0), scope) ?? GAP}`, prefix: second.has('prefix') ? camel(word(second, 'prefix') || '') : group.prefix, plugin: word(second, 'plugin') || group.plugin, controller: word(second, 'controller') || group.controller, guards: [...group.guards] }, scope, depth);
    else if (name === 'prefix') { const said = text(arg(0), scope) ?? GAP; inside(last, { ...group, path: `${group.path}/${word(second, 'path') ?? said.split('/').map(dashed).join('/')}`, prefix: [group.prefix, camel(said)].filter(Boolean).join('/'), guards: [...group.guards] }, scope, depth); } else if (name === 'plugin') { const said = text(arg(0), scope) ?? GAP; inside(last, { ...group, path: `${group.path}/${word(second, 'path') ?? dashed(said.split('/').pop())}`, plugin: said, guards: [...group.guards] }, scope, depth); } else if (name === 'registermiddleware') { const what = follow(arg(1), scope); named.set(text(arg(0), scope), what.e.k === 'new' && what.e.cls?.k === 'name' ? php.resolve(what.scope.file, what.e.cls.v) : text(arg(1), scope)); } else if (name === 'applymiddleware') group.guards.push(...c.args.flatMap(a => words(a.e, scope)));
    else if (name === 'fallbacks') fallbacks.push({ group: { ...group, guards: [...group.guards] } });
    else if (name === 'connect') {
      const path = text(arg(0), scope) ?? GAP;
      const target = targetOf(arg(1), scope, group);
      if (/\{controller\}|:controller\b/.test(path)) { fallbacks.push({ group: { ...group, path: `${group.path}/${path.replace(/\/?(?:\{controller\}|:controller\b).*$/, '')}`, prefix: target?.prefix || group.prefix, guards: [...group.guards] } }); return; }
      if (!target?.controller) return;
      for (const m of methodsOf(chain, target, optionsOf(arg(2), scope)) || ['ANY']) add(c, group, scope, m, path, target);
    } else if (VERBS.has(name)) { const target = targetOf(arg(1), scope, group); if (target?.controller) add(c, group, scope, name, text(arg(0), scope) ?? GAP, target); } else if (name === 'resources' || name === 'mapresources') {
      const options = optionsOf(arg(1) === last ? null : arg(1), scope);
      const only = options.has('only') ? words(options.get('only').e, options.get('only').scope) : null;
      const except = options.has('except') ? words(options.get('except').e, options.get('except').scope) : [];
      const actions = options.has('actions') ? optionsOf(options.get('actions').e, options.get('actions').scope) : new Map();
      for (const said of words(arg(0), scope)) {
        const base = word(options, 'path') ?? (old ? scored(said) : dashed(said));
        const controller = camel(said);
        const target = (action) => ({ plugin: group.plugin, prefix: word(options, 'prefix') ? camel(word(options, 'prefix')) : group.prefix, controller, action });
        for (const [action, method, tail] of RESOURCE) if (!(only && !only.includes(action) && !(action === 'add' && only.includes('create')) && !(action === 'edit' && only.includes('update'))) && !except.includes(action)) add(c, group, scope, method, base + tail, target(word(actions, action) || action));
        if (options.has('map')) for (const i of each(options.get('map').e, options.get('map').scope)) { const o = optionsOf(i.e, i.scope); for (const m of o.has('method') ? words(o.get('method').e, o.get('method').scope) : ['GET']) add(c, group, scope, m, `${base}/${word(o, 'path') ?? i.key}`, target(word(o, 'action') || i.key)); }
        const callback = last && follow(last, scope).e.k === 'fn' ? last : null;
        if (callback) inside(callback, { ...group, path: `${group.path}/${base}/{${single(scored(said))}_id}`, guards: [...group.guards] }, scope, depth);
      }
    }
  };
  for (const file of usable) {
    const code = getCode(file) || '';
    if (!REGISTERS.test(code) || !/\bCake\\|\bRouter::|RouteBuilder|\$routes\b/.test(code)) continue;
    const group = start(file);
    if (/(?:^|\/)[Cc]onfig\/(?:.*\/)?\w*routes\w*\.php$/i.test(rel(file)) || /\bRouter::(?:connect|scope|plugin|prefix)\s*\(/.test(code)) for (const s of php.statements(file)) {
      if (s.s === 'return' && s.e?.k === 'fn') inside(s.e, group, { file, cls: null, vars: new Map() }, 0);
    }
    if (/(?:^|\/)[Cc]onfig\//.test(rel(file))) values.walk(php.statements(file).filter(s => !(s.s === 'return' && s.e?.k === 'fn')), { file, cls: null, vars: new Map() }, visitor(group, 0));
    for (const c of [...php.classes.values()].flat().filter(c => c.file === file && /(?:Application|Plugin)$/.test(c.name))) {
      const cls = php.classOf(c.full, file);
      const m = cls?.methods.get('routes');
      if (m) values.walk(php.bodyOf(file, m), { file, cls, vars: new Map() }, visitor(group, 0));
    }
  }
  if (old && !fallbacks.length) fallbacks.push({ group: { path: '', prefix: '', plugin: null, guards: [] } });

  const find = (t, file) => {
    const want = `${t.prefix ? `${t.prefix}/` : ''}`.toLowerCase();
    const all = controllers.filter(c => c.name.toLowerCase() === camel(t.controller || '').toLowerCase());
    const right = all.filter(c => (c.prefix ? `${c.prefix}/` : '').toLowerCase() === want);
    const short = t.plugin && t.plugin !== 'false' ? t.plugin.split('/').pop() : null;
    const near = (list) => list.find(c => short && c.plugin === short) || list.find(c => rel(file).startsWith(`${c.root}/`) && c.root) || list.find(c => !c.plugin) || list[0];
    return near(right) || null;
  };
  const seenActions = new Set();
  for (const f of [...fallbacks].sort((a, b) => b.group.prefix.length - a.group.prefix.length)) for (const c of controllers) {
    if (c.abstract || c.prefix.toLowerCase() !== f.group.prefix.toLowerCase() || (f.group.plugin ? c.plugin !== f.group.plugin.split('/').pop() : c.plugin && !old)) continue;
    const own = (cls, depth = 0) => (!cls || depth > 5 || /(?:^|\\)\w*AppController$/.test(cls.full) ? [] : [...[...cls.methods.values()].map(m => ({ cls, m })), ...cls.traits.flatMap(t => own(php.classOf(t, cls.file), depth + 1)), ...(cls.parent && controllers.some(x => x.abstract && x.cls.full === cls.parent) ? own(php.classOf(cls.parent, cls.file), depth + 1) : [])]);
    for (const { cls, m } of own(c.cls)) {
      const key = `${c.cls.full}:${m.name}`;
      if (!m.open || m.static || m.abstract || LIFECYCLE.test(m.name) || seenActions.has(key)) continue;
      seenActions.add(key);
      const admin = old && /^(admin|manager|api)_(\w+)$/.exec(m.name);
      const action = admin ? admin[2] : m.name;
      const front = old ? [admin?.[1], c.plugin && scored(c.plugin), scored(c.name)] : [dashed(c.name)];
      routes.push({ file: cls.file, at: m.at, method: 'ANY', path: joinUrl(f.group.path, ...front, action === 'index' ? '' : old ? action : dashed(action)), guards: f.group.guards, found: { c, name: m.name } });
    }
  }
  if (!routes.length) return findings;

  // ── the components, and which actions they leave open ──
  const states = new Map();
  const stateOf = (cls) => {
    if (states.has(cls)) return states.get(cls);
    const st = { on: false, open: new Set(), all: false, maybe: new Set(), unsure: false };
    const load = (item, maybe) => {
      const name = item.key !== null && !/^\d+$/.test(item.key) ? item.key : text(item.e, item.scope);
      if (!name || !COMPONENT.test(name)) return;
      const off = item.key !== null || item.options ? optionsOf(item.options || item.e, item.scope).get('requireIdentity') : null;
      if (off && /^false$/i.test(off.e.v ?? '')) return;
      if (off || maybe) st.unsure = true; else st.on = true;
    };
    // $components of the class and of its parents are put together
    for (let c = cls, n = 0; c && n < 8; n++) { const prop = c.props.get('components'); if (prop?.value) for (const i of each(prop.value, { file: c.file, cls: c, vars: new Map() })) load(i, false); c = c.parent ? php.classOf(c.parent, c.file) : null; }
    const opens = (args, scope, maybe, replace) => {
      const all = args.length ? args.flatMap(a => words(a.e, scope)) : [];
      if (replace && !maybe) { st.open.clear(); st.all = false; }
      if (!args.length || all.includes('*')) { if (maybe) st.maybe.add('*'); else st.all = true; return; }
      for (const a of all) (maybe || a === GAP ? st.maybe : st.open).add(a === GAP ? '*' : a.toLowerCase());
      // $open = ['login']; if (...) $open[] = 'register'; $this->Auth->allow($open);
      for (const a of args) for (const p of scope.pushed || []) if (a.e.k === 'var' && a.e.name === p.name) { const said = text(p.e, scope); (maybe || p.maybe || !said || said.includes(GAP) ? st.maybe : st.open).add(!said || said.includes(GAP) ? '*' : said.toLowerCase()); }
    };
    const call = (e, scope, maybe, depth) => {
      const low = (e.name || '').toLowerCase();
      if (e.k === 'scall' && /^parent$/i.test(e.cls.v || '')) { enter(low, php.classOf(php.classOf(scope.at, scope.file)?.parent, scope.file), maybe, depth); return; }
      if (e.k !== 'mcall') return;
      const own = e.obj.k === 'var' && e.obj.name === 'this';
      if (own && low === 'loadcomponent') { load({ key: null, e: e.args[0]?.e, options: e.args[1]?.e, scope }, maybe); return; }
      if (own) { enter(low, cls, maybe, depth); return; }
      if (e.obj.k !== 'prop' || !/^Auth(?:entication)?$/.test(e.obj.name || '')) return;
      if (low === 'allow') opens(e.args, scope, maybe, false);
      else if (low === 'allowunauthenticated') { if (e.args.length) opens(e.args.slice(0, 1), scope, maybe, true); } else if (low === 'addunauthenticatedactions') opens(e.args.slice(0, 1), scope, maybe, false);
      else if (low === 'deny') { if (!e.args.length) { st.open.clear(); st.all = false; } else for (const a of e.args.flatMap(x => words(x.e, scope))) st.open.delete(a.toLowerCase()); } else if (low === 'setconfig' && /requireIdentity/.test(text(e.args[0]?.e, scope) || '') && !/^true$/i.test(e.args[1]?.e.v ?? '')) { if (maybe) st.unsure = true; else st.on = false; } else if (low === 'requireidentity') st.on = true;
    };
    const busy = new Set();
    const enter = (name, from, maybe, depth = 0) => {
      const found = from ? php.methodOf(from, name) : {};
      if (!found.method || depth > 6 || busy.has(found.method)) return;
      busy.add(found.method);
      go(php.bodyOf(found.cls.file, found.method), { file: found.cls.file, cls, at: found.cls.full, vars: new Map(), pushed: [] }, maybe, depth + 1);
      busy.delete(found.method);
    };
    const go = (body, scope, maybe, depth) => {
      for (const s of body || []) {
        if (s.s === 'if') { go([{ s: 'expr', e: s.cond }], scope, maybe, depth); go(s.then, scope, true, depth); go(s.other, scope, true, depth); } else if (s.s === 'block' || s.s === 'try') go(s.body, scope, maybe, depth);
        else if (s.s === 'switch') for (const c of s.cases) go(c.body, scope, true, depth);
        else if (s.s === 'loop') go(s.body, scope, true, depth);
        else {
          // $this->Auth->allowedActions = ['index']
          if (s.e?.k === 'assign' && s.e.l.k === 'prop' && s.e.l.name === 'allowedActions') opens([{ e: s.e.r }], scope, maybe, true);
          if (s.e?.k === 'assign' && s.e.l.k === 'idx' && !s.e.l.i && s.e.l.obj.k === 'var') scope.pushed.push({ name: s.e.l.obj.name, e: s.e.r, maybe });
          const seen = [];
          values.walk([s], scope, (e) => { seen.push(e); let x = e.obj; while (x?.k === 'mcall') { seen.push(x); x = x.obj; } return false; });
          for (const e of seen) call(e, scope, maybe, depth);
        }
      }
    };
    enter('initialize', cls, false);
    enter('beforefilter', cls, false);
    states.set(cls, st);
    return st;
  };

  // ── middlewares ──
  const queue = [];
  for (const c of [...php.classes.values()].flat().filter(c => /^(?:Application|Plugin|\w+Plugin)$/.test(c.name) && usable.includes(c.file))) {
    const cls = php.classOf(c.full, c.file);
    const m = cls?.methods.get('middleware');
    if (m) values.walk(php.bodyOf(c.file, m), { file: c.file, cls, vars: new Map() }, (e, scope) => { if (e.k === 'mcall' && /^(?:add|prepend|insert\w+)$/.test(e.name || '')) for (const a of e.args) { const w = follow(a.e, scope); const full = w.e.k === 'new' && w.e.cls?.k === 'name' ? php.resolve(w.scope.file, w.e.cls.v) : w.e.k === 'const' ? text(a.e, scope) : null; if (full && !(/^insert/.test(e.name) && a === e.args[0])) queue.push(full); } return false; });
  }
  const memo = new Map();
  const judge = (full, r) => {
    const cls = php.classOf((full || '').replace(/^\\/, ''), r.file);
    if (!cls) return /^(?:Cake|Authentication|Authorization)\\/.test(full || '') ? { state: 'open' } : outsideGuard(full);
    const own = php.methodOf(cls, 'process').method ? php.methodOf(cls, 'process') : php.methodOf(cls, '__invoke');
    if (!own.method) return { state: 'open' };
    const key = `${cls.full}|${/path|uri|param/i.test(php.open(own.cls.file).text) ? `${r.method} ${r.path}` : ''}`;
    if (!memo.has(key)) memo.set(key, caller.middleware(own.cls.file, cls, own.method.params, php.bodyOf(own.cls.file, own.method), r));
    return memo.get(key);
  };

  const decide = (r) => {
    let other = null;
    let doubt = null;
    const label = (full) => (full || '').split('\\').pop();
    for (const full of [...new Set(queue)]) { const v = judge(full, r); if (v.state === 'checked') return { auth: 'protected', evidence: `middleware ${label(full)}` }; if (v.state === 'partly' && !v.why?.includes('setting') && !/mfa|2fa|two_?factor|otp/i.test(full)) doubt = doubt || { auth: 'unknown', evidence: `middleware ${label(full)}: ${v.why}` }; }
    for (const name of r.guards) {
      const full = named.get(name) || (name.includes('\\') ? name : null);
      const v = full ? judge(full, r) : outsideGuard(name);
      if (v.state === 'checked') return { auth: 'protected', evidence: `middleware '${name}'` };
      if (v.state === 'partly') other = { auth: 'unknown', evidence: `middleware '${name}': ${v.why}` };
    }
    const c = r.found?.c || find(r.target, r.file);
    const action = r.found?.name || (r.target.admin ? `${r.target.admin}_${r.target.action}` : r.target.action);
    if (!c) return other || doubt || { auth: 'unknown', evidence: `its controller ${[r.target.prefix, r.target.controller].filter(Boolean).join('/')} was not found` };
    const st = stateOf(c.cls);
    const has = (set) => set.has('*') || set.has(action.toLowerCase());
    if (st.on && !st.all && !has(st.open)) { if (!has(st.maybe) && !st.unsure) return { auth: 'protected', evidence: `the authentication component of ${c.cls.name}` }; other = { auth: 'unknown', evidence: `${c.cls.name} leaves the action open under a condition` }; } else if (st.unsure && !st.all && !has(st.open)) other = other || { auth: 'unknown', evidence: `${c.cls.name} asks for a user under a condition` };
    if (!(st.on && (st.all || has(st.open)))) other = other || doubt; // the actions named in allow() are meant to be open
    const say = (v, where) => (v.state === 'stop' ? { auth: 'protected', evidence: `auth check in ${where}` } : v.state === 'late' ? { auth: 'unknown', evidence: `the check in ${where} comes after the change on line ${v.line}` } : v.state === 'maybe' ? { auth: 'unknown', evidence: `${where} asks about the caller, but ${v.why}` } : null);
    const inner = { ...r, action };
    const before = php.methodOf(c.cls, 'beforeFilter');
    if (before.method) {
      const v = caller.filter(before.cls.file, c.cls, before.method.params, php.bodyOf(before.cls.file, before.method), inner);
      if (v.state === 'checked') return { auth: 'protected', evidence: `auth check in ${before.cls.name}::beforeFilter()` };
      if (v.state === 'partly' && !(st.on && (st.all || has(st.open)))) other = other || { auth: 'unknown', evidence: `${before.cls.name}::beforeFilter(): ${v.why}` };
    }
    const found = php.methodOf(c.cls, action);
    if (!found.method) return other || { auth: 'unknown', evidence: `${c.cls.name}::${action}() was not found` };
    const end = caller.handler(found.cls.file, c.cls, found.method.params, php.bodyOf(found.cls.file, found.method), inner);
    r.writes = inner.writes;
    return say(end, 'the action') || other || { auth: 'unprotected', evidence: 'no auth check found' };
  };
  const seen = new Set();
  for (const r of routes) {
    const line = lineAt(getCode(r.file), r.at);
    const id = `${rel(r.file)}:${line}:${r.method}:${r.path}`;
    if (seen.has(id)) continue;
    seen.add(id);
    ctx.routedFiles?.add(r.file);
    route({ file: r.file, line, framework: 'CakePHP', method: r.method, path: r.path, ...decide(r), ...(r.method === 'ANY' ? { mutates: r.writes } : {}), fix: FIX });
  }
  return findings;
}
