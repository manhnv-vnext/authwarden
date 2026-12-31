import { getCode, isTestSource, lineAt } from '../../utils/fileContext.js';
import { safeRegex } from '../../utils/safeRegex.js';
import { relOf } from './jsSource.js';
import { createPhpCaller } from './phpCaller.js';
import { outsideGuard } from './phpGuards.js';
import { classNameIn, phpProject } from './phpSource.js';
import { createPhpValues } from './phpValues.js';
import { createReporter, joinUrl } from './report.js';

/**
 * CodeIgniter 4: app/Config/Routes.php and the Routes.php of modules, with groups and resources; the filters
 * of app/Config/Filters.php by path, of groups and of routes; constructors and initController() of the
 * controllers; and the routes a controller gets by its name when auto-routing is on.
 */
const FIX = "Add a filter that refuses callers without a session or token, e.g. $routes->group('admin', ['filter' => 'session'], ...), or check the user in the controller.";
const VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'options', 'head']);
const REGISTERS = /\$routes\s*->\s*(?:get|post|put|patch|delete|add|match|group|resource|presenter|view)\s*\(/;
const registers = (code) => REGISTERS.test(code) && !/\b(?:Illuminate|Cake|Symfony)\\|\bRoutingConfigurator\b/.test(code);
const RESOURCE = [['index', 'GET', ''], ['new', 'GET', '/new'], ['edit', 'GET', '/{id}/edit'], ['show', 'GET', '/{id}'], ['create', 'POST', ''], ['update', 'PUT', '/{id}'], ['update', 'PATCH', '/{id}'], ['delete', 'DELETE', '/{id}']];
const PRESENTER = [['index', 'GET', ''], ['show', 'GET', '/show/{id}'], ['new', 'GET', '/new'], ['create', 'POST', '/create'], ['create', 'POST', ''], ['edit', 'GET', '/edit/{id}'], ['update', 'POST', '/update/{id}'], ['remove', 'GET', '/remove/{id}'], ['delete', 'POST', '/delete/{id}'], ['show', 'GET', '/{id}']];
/** The names CodeIgniter Shield gives to its filters */
const SHIELD = { session: 'SessionAuth', tokens: 'TokenAuth', hmac: 'HmacAuth', chain: 'ChainAuth', jwt: 'JWTAuth', group: 'GroupFilter', permission: 'PermissionFilter' };
const BUILT_IN = /^(?:csrf|toolbar|honeypot|invalidchars|secureheaders|cors|forcehttps|pagecache|performance|auth-rates|force-reset)$/;
const GAP = '{…}';

const pathOf = (pattern) => joinUrl(pattern.replace(/\(:(\w+)\)/g, '{$1}').replace(/\((?:[^()\\]|\\.|\([^)]*\))*\)/g, GAP));
/** 'admin/*' of a filter against the path of a route, whose parts in braces may be anything; null when it cannot be told */
const matches = (pattern, path) => {
  if (pattern === GAP) return null;
  const p = pattern.replace(/^\/|\/$/g, '');
  const at = path.replace(/^\//, '');
  if (p === at || (p === '/' && !at)) return true;
  return safeRegex(`^${p.replace(/[.+?^${}|[\]\\]/g, '\\$&').replace(/\(:\w+\)/g, '[^/]+').replace(/\/\*$/, '(?:/.*)?').replace(/(?<!\.)\*/g, '.*')}$`, 'i').test(at);
};

export function scanCodeigniter(files, ctx) {
  const { route, findings } = createReporter(ctx);
  const isPhp = (f) => /\.php$/i.test(relOf(f)) && !isTestSource(relOf(f));
  if (!files.some(f => isPhp(f) && registers(getCode(f) || ''))) return findings;
  const php = phpProject(files);
  const values = createPhpValues(php);
  const { follow, text, list } = values;
  const caller = createPhpCaller(php, { extraAuth: ctx.project?.extraAuth || null, plain: true });
  const rel = (f) => relOf(f).replace(/\\/g, '/');
  const usable = php.files.filter(isPhp);

  // ── filters ──
  const filtersFile = usable.filter(f => /(?:^|\/)Config\/Filters\.php$/i.test(rel(f))).sort((a, b) => rel(a).length - rel(b).length)[0];
  const config = { aliases: new Map(), globals: [], methods: new Map(), paths: [], partly: false };
  const each = (e, scope) => (e ? list(e, scope) || (text(e, scope) !== null ? [{ key: null, e, scope }] : []) : []);
  const words = (e, scope) => each(e, scope).map(i => text(i.e, i.scope) ?? GAP);
  if (filtersFile) {
    const found = [...php.classes.values()].flat().find(c => c.file === filtersFile);
    const cls = found && php.classOf(found.full, filtersFile);
    const prop = (name) => cls?.props.get(name)?.value || null;
    const scope = { file: filtersFile, cls, vars: new Map() };
    for (const i of each(prop('aliases'), scope)) if (i.key) config.aliases.set(i.key, words(i.e, i.scope).length > 1 || follow(i.e, i.scope).e.k === 'arr' ? each(i.e, i.scope).map(x => classNameIn(php, x.scope.file, x.e)) : [classNameIn(php, i.scope.file, i.e)]);
    for (const part of ['required', 'globals']) for (const i of each(prop(part), scope)) if (i.key === 'before') for (const f of each(i.e, i.scope)) {
      if (f.key === null || /^\d+$/.test(f.key)) { const name = text(f.e, f.scope); if (name) config.globals.push({ name, except: [] }); } else { const except = each(f.e, f.scope).find(x => x.key === 'except'); const said = except ? words(except.e, except.scope) : []; config.globals.push({ name: f.key, except: said.length || !except || follow(except.e, except.scope).e.k === 'arr' ? said : [GAP] }); }
    }
    for (const i of each(prop('methods'), scope)) if (i.key) config.methods.set(i.key.toUpperCase(), words(i.e, i.scope));
    for (const i of each(prop('filters'), scope)) if (i.key) for (const w of each(i.e, i.scope)) if (w.key === 'before') config.paths.push({ name: i.key, on: words(w.e, w.scope) });
  }

  // ── routes ──
  const routes = [];
  const passed = new Set();
  const root = { prefix: '', namespace: null, filters: [] };
  const optionsOf = (e, scope) => {
    const all = each(e, scope);
    const get = (key) => all.filter(i => i.key === key).pop();
    const word = (key) => { const i = get(key); return i ? text(i.e, i.scope) : null; };
    const some = (key) => { const i = get(key); return i ? words(i.e, i.scope).flatMap(w => w.split(',')).map(w => w.trim()) : null; };
    const filter = get('filter');
    return { namespace: word('namespace'), controller: word('controller'), only: some('only'), except: some('except'), websafe: word('websafe') || get('websafe'), filters: filter ? words(filter.e, filter.scope) : [], unread: Boolean(e) && !all.length && follow(e, scope).e.k !== 'arr' };
  };
  const within = (group, o) => ({ prefix: group.prefix, namespace: o.namespace?.replace(/^\\|\\$/g, '') || group.namespace, filters: [...group.filters, ...o.filters, ...(o.unread ? [null] : [])] });
  const visitor = (group, depth) => (e, scope) => {
    const calls = [];
    let x = e;
    while (x.k === 'mcall') { calls.unshift(x); x = x.obj; }
    if (x.k !== 'var' || !calls.length || !/^routes?$/i.test(x.name)) return false;
    const { e: held } = follow(x, scope);
    const own = held.k === 'router' ? held.group : group;
    for (const c of calls) one(c, own, scope, depth);
    return true;
  };
  const add = (c, group, scope, method, path, handler, o = {}, more = {}) => routes.push({ file: scope.file, at: c.on, method, path: pathOf(`${group.prefix}/${path}`), group: within(group, { filters: [], ...o }), handler, scope, ...more });
  const one = (c, group, scope, depth) => {
    const arg = (n, name) => c.args.find(a => a.name === name)?.e || (c.args[n] && !c.args[n].name ? c.args[n].e : null);
    const name = (c.name || '').toLowerCase();
    if (name === 'group') {
      const callback = c.args.find(a => a.name === 'callback')?.e || [...c.args].reverse().find(a => { const { e } = follow(a.e, scope); return e.k === 'fn'; })?.e;
      const options = c.args.length > 2 || c.args.some(a => a.name === 'options') ? arg(1, 'options') : null;
      const inner = within(group, optionsOf(options, scope));
      inner.prefix = `${group.prefix}/${text(arg(0, 'name'), scope) ?? GAP}`;
      inside(callback, inner, scope, depth);
    } else if (name === 'environment') inside(arg(1, 'callback'), group, scope, depth);
    else if (VERBS.has(name) || name === 'add') add(c, group, scope, name === 'add' ? 'ANY' : name.toUpperCase(), text(arg(0, 'from'), scope) ?? GAP, arg(1, 'to'), optionsOf(arg(2, 'options'), scope));
    else if (name === 'match' || name === 'map') {
      if (name === 'map') { for (const i of each(arg(0, 'routes'), scope)) if (i.key) add(c, group, scope, 'ANY', i.key, i.e, optionsOf(arg(1, 'options'), scope)); return; }
      for (const m of words(arg(0, 'verbs'), scope)) add(c, group, scope, m === GAP ? 'ANY' : m.toUpperCase(), text(arg(1, 'from'), scope) ?? GAP, arg(2, 'to'), optionsOf(arg(3, 'options'), scope));
    } else if (name === 'view') add(c, group, scope, 'GET', text(arg(0, 'from'), scope) ?? GAP, null, optionsOf(arg(2, 'options'), scope), { page: true });
    else if (name === 'addredirect') add(c, group, scope, 'GET', text(arg(0, 'from'), scope) ?? GAP, null, {}, { page: true, away: true });
    else if (name === 'resource' || name === 'presenter') {
      const base = text(arg(0, 'name'), scope) ?? GAP;
      const o = optionsOf(arg(1, 'options'), scope);
      const short = base.replace(/\(.*?\)|\{…\}/g, '').split('/').filter(Boolean).pop() || '';
      const controller = o.controller || short.replace(/(?:^|[-_])(\w)/g, (m, l) => l.toUpperCase());
      for (const [action, method, tail] of name === 'resource' ? RESOURCE : PRESENTER) {
        if ((o.only && !o.only.includes(action)) || o.except?.includes(action)) continue;
        add(c, group, scope, method, base + tail, null, o, { action: { controller, name: action } });
      }
    }
  };
  const inside = (e, group, scope, depth) => {
    const f = e && values.callable(e, scope);
    if (!f?.body || depth > 10) return;
    const outer = follow(e, scope).scope;
    const vars = new Map(outer?.vars || []);
    vars.set(f.params[0]?.name || 'routes', { e: { k: 'router', group }, scope: null });
    values.walk(f.body, { file: f.file, cls: f.cls, vars }, visitor(group, depth + 1));
    passed.add(f.file);
  };
  for (const file of usable) {
    const code = getCode(file) || '';
    if (!registers(code)) continue;
    values.walk(php.statements(file), { file, cls: null, vars: new Map() }, visitor(root, 0));
    // service('auth')->routes($routes); a class that is handed the collection
    for (const c of [...php.classes.values()].flat().filter(c => c.file === file)) {
      const cls = php.classOf(c.full, file);
      for (const m of cls?.methods.values() || []) if (m.params.some(p => p.name === 'routes')) values.walk(php.bodyOf(file, m), { file, cls, vars: new Map() }, visitor(root, 0));
    }
  }
  if (!routes.length) return findings;

  // ── auto-routing: /controller/method ──
  const setting = (name) => usable.map(f => (/(?:^|\/)Config\/(?:Routing|Routes|Feature)\.php$/i.test(rel(f)) ? getCode(f) || '' : '')).some(code => new RegExp(`\\b${name}\\s*=\\s*true|set${name}\\s*\\(\\s*true`, 'i').test(code));
  if (setting('autoRoute')) {
    const improved = setting('autoRoutesImproved');
    for (const all of php.classes.values()) for (const c of all) {
      const at = /(?:^|\/)Controllers\/(.+)\.php$/.exec(rel(c.file));
      if (!at || c.kind !== 'class' || isTestSource(rel(c.file)) || /^BaseController$/.test(c.name) || /\babstract\s+class\s+$/.test((getCode(c.file) || '').slice(Math.max(0, c.at - 40), c.at))) continue;
      const cls = php.classOf(c.full, c.file);
      const front = at[1].split('/').map(p => p[0].toLowerCase() + p.slice(1)).join('/');
      for (const m of cls?.methods.values() || []) {
        if (!m.open || m.static || /^(?:__\w+|_\w+|initController)$/i.test(m.name)) continue;
        const verb = improved ? /^(get|post|put|patch|delete|head|options)([A-Z]\w*)?$/.exec(m.name) : null;
        if (improved && !verb) continue;
        const name = improved ? (verb[2] || 'index').replace(/^\w/, l => l.toLowerCase()) : m.name;
        const path = `${front}${name === 'index' ? '' : `/${name}`}${m.params.map(p => `/{${p.name}}`).join('')}`;
        routes.push({ file: c.file, at: m.at, method: improved ? verb[1].toUpperCase() : 'ANY', path: joinUrl(path), group: root, scope: { file: c.file, cls, vars: new Map() }, found: { cls, name: m.name } });
      }
    }
  }

  // ── what stands before a route ──
  const memo = new Map();
  const judgeFilter = (said, r) => {
    if (said === null) return [{ label: 'filter', state: 'partly', why: 'which filters the group has could not be told' }];
    const name = said.split(':')[0];
    const own = config.aliases.get(name) || (name.includes('\\') ? [name] : null);
    if (!own) {
      if (BUILT_IN.test(name)) return [];
      if (SHIELD[name]) return [{ label: `'${name}'`, state: 'checked' }];
      return [{ label: `'${name}'`, ...(outsideGuard(name).state === 'open' && !name.includes(GAP) ? { state: 'open' } : { state: 'partly', why: 'it was not found in Config/Filters.php' }) }];
    }
    return own.map(full => {
      const cls = full && php.classOf(full.replace(/^\\/, ''), filtersFile || r.file);
      if (!cls) return { label: `'${name}'`, ...outsideGuard(full || name) };
      const before = php.methodOf(cls, 'before');
      if (!before.method) return { label: `'${name}'`, ...outsideGuard(before.outside || '') };
      const src = php.open(before.cls.file).text;
      const key = `${cls.full}|${said}${/uri|path|segment|method/i.test(src) ? `|${r.method}|${r.path}` : ''}`;
      if (!memo.has(key)) memo.set(key, caller.filter(before.cls.file, cls, before.method.params, php.bodyOf(before.cls.file, before.method), r, [said.includes(':') ? { truth: true, items: said.split(':')[1].split(',').map(v => ({ key: null, value: { k: 'str', v } })) } : { truth: false, nul: true, known: true }]));
      return { label: `'${name}'`, ...memo.get(key) };
    });
  };
  const controllerOf = (r) => {
    if (r.found) return { ...r.found, label: `${r.found.cls.name}::${r.found.name}` };
    const base = r.group.namespace ?? 'App\\Controllers';
    const byName = (name) => { const plain = name.replace(/^\\/, ''); return php.classOf(plain, r.file) || php.classOf(`${base}\\${plain}`, r.file) || (r.group.namespace ? null : (php.classes.get(plain.split('\\').pop().toLowerCase()) || []).filter(c => /(?:^|\/)Controllers\//.test(rel(c.file))).map(c => php.classOf(c.full, c.file))[0]) || null; };
    if (r.action) return { cls: byName(r.action.controller), name: r.action.name, label: `${r.action.controller}::${r.action.name}` };
    if (!r.handler) return null;
    const { e, scope } = follow(r.handler, r.scope);
    if (e.k === 'fn') return { closure: { ...e, file: scope.file } };
    const said = e.k === 'arr' ? null : text(e, scope);
    if (said?.includes('::')) { const [c, rest] = said.split('::'); const name = rest.split('/')[0]; return { cls: byName(c), name, label: `${c}::${name}`, open: name.includes('$') }; }
    if (e.k === 'arr') { const items = e.items.map(i => i.value); const full = classNameIn(php, scope.file, items[0]) || text(items[0], scope); const name = (text(items[1], scope) || '').split('/')[0]; return full ? { cls: php.classOf(full, r.file), name, label: `${full.split('\\').pop()}::${name}` } : null; }
    return said ? { cls: byName(said), name: 'index', label: said } : null;
  };
  const decide = (r) => {
    let other = null;
    const uses = [
      ...config.globals.filter(g => !g.except.some(p => matches(p, r.path))).map(g => ({ name: g.name, maybe: g.except.some(p => matches(p, r.path) === null) })),
      ...[...(config.methods.get(r.method) || []),
        ...r.group.filters].map(name => ({ name })),
      ...config.paths.map(p => ({ name: p.name, on: p.on.map(x => matches(x, r.path)) })).filter(p => p.on.some(x => x !== false)).map(p => ({ name: p.name, maybe: !p.on.includes(true) }))
    ];
    for (const { name, maybe } of uses) for (let v of judgeFilter(name, r)) {
      // a path that could not be read may be the one of this route
      if (v.state === 'checked' && maybe) v = { ...v, state: 'partly', why: 'the paths it is for could not be told' };
      if (v.state === 'checked') return { auth: 'protected', evidence: `filter ${v.label}` };
      if (v.state === 'partly') other = other || { auth: 'unknown', evidence: `filter ${v.label}: ${v.why}` };
    }
    if (r.page) return other || { auth: 'unprotected', evidence: 'no auth check found' };
    const c = controllerOf(r);
    const say = (v, where) => (v.state === 'stop' ? { auth: 'protected', evidence: `auth check in ${where}` } : v.state === 'late' ? { auth: 'unknown', evidence: `the check in ${where} comes after the change on line ${v.line}` } : v.state === 'maybe' ? { auth: 'unknown', evidence: `${where} asks about the caller, but ${v.why}` } : null);
    if (c?.closure) return say(caller.handler(c.closure.file, null, c.closure.params, c.closure.body, r), 'the closure') || other || { auth: 'unprotected', evidence: 'no auth check found' };
    if (c?.cls) for (const name of ['__construct', 'initController']) {
      const made = php.methodOf(c.cls, name);
      if (!made.method) continue;
      // What it returns is dropped, a redirect as well: only an exception or exit ends the request
      const v = caller.before(made.cls.file, c.cls, made.method.params, php.bodyOf(made.cls.file, made.method), r);
      if (v.state === 'checked') return { auth: 'protected', evidence: `auth check in ${made.cls.name}::${name}()` };
      if (v.state === 'partly') other = other || { auth: 'unknown', evidence: `${made.cls.name}::${name}() asks about the caller, but ${v.why}` };
    }
    const found = c?.cls ? php.methodOf(c.cls, c.name) : {};
    if (!found.method) return other || { auth: 'unknown', evidence: `its controller ${c?.label || ''} was not found` };
    return say(caller.handler(found.cls.file, c.cls, found.method.params, php.bodyOf(found.cls.file, found.method), r), 'the controller') || other || { auth: 'unprotected', evidence: 'no auth check found' };
  };
  const seen = new Set();
  for (const r of routes) {
    const line = lineAt(getCode(r.file), r.at);
    const id = `${rel(r.file)}:${line}:${r.method}:${r.path}`;
    if (seen.has(id)) continue;
    seen.add(id);
    ctx.routedFiles?.add(r.file);
    route({ file: r.file, line, framework: 'CodeIgniter', method: r.method, path: r.path, ...decide(r), ...(r.method === 'ANY' ? { mutates: r.writes } : {}), fix: FIX, harmless: Boolean(r.away) });
  }
  return findings;
}
