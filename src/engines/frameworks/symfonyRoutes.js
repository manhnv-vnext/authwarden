import { isTestPath, readText } from '../../utils/fileContext.js';
import { parseYaml } from '../../utils/miniYaml.js';
import { safeRegex } from '../../utils/safeRegex.js';
import { relOf } from './jsSource.js';
import { joinUrl } from './report.js';

/**
 * The routing files of a Symfony application, read the way its kernel does: config/routes/*.{yaml,php} and
 * config/routes/prod/*, then config/routes.{yaml,php} (config/routing.yml before Symfony 4), and every
 * file, directory and bundle those import, with the prefixes on the way. What only exists in the
 * environments dev and test is left out.
 *
 *   routes   declared in these files: { file, line, path, verbs, controller, requirements, defaults }
 *   of(rel)  how the routes of a controller file are imported: [{ prefixes, verbs }], [] when nothing was seen
 *   text(s)  a text with %parameters% filled in
 */
export function readSymfonyRoutes(files, php) {
  const byRel = new Map(files.map(f => [relOf(f).replace(/\\/g, '/'), f]));
  const rels = [...byRel.keys()].filter(r => !isTestPath(r));
  const under = (root) => rels.filter(r => r.startsWith(root));
  const parsed = new Map();
  const yaml = (rel) => {
    if (!parsed.has(rel)) { let doc = null; try { doc = parseYaml(readText(byRel.get(rel)) || ''); } catch { /* not readable */ } parsed.set(rel, doc && typeof doc === 'object' ? doc : {}); }
    return parsed.get(rel);
  };
  /** when@prod: holds here too, when@dev: does not */
  const live = (doc) => Object.entries(doc).flatMap(([k, v]) => k === 'when@prod' && v && typeof v === 'object' ? Object.entries(v) : /^when@/.test(k) ? [] : [[k, v]]);

  // ── parameters ──
  const parameters = new Map();
  // What a bundle sets, the application may set again; config/services.yaml has the last word
  const rank = (r) => (/(?:^|\/)Resources\/|Bundle\//.test(r) ? 0 : /services\.ya?ml$/.test(r) ? 2 : 1);
  for (const rel of rels.filter(r => /(?:^|\/)config\/(?:[\w-]+\/)*[\w-]+\.ya?ml$/.test(r) && /^(?:parameters|when@prod)\s*:/m.test(readText(byRel.get(r)) || '')).sort((a, b) => rank(a) - rank(b))) {
    for (const [k, v] of live(yaml(rel))) if (k === 'parameters' && v && typeof v === 'object') for (const [name, value] of Object.entries(v)) parameters.set(name, value);
  }
  const fill = (value, depth = 0) => String(value).replace(/%%|%env\((?:[^%)]*:)?([^%):]*)\)%|%([\w.-]+)%/g, (all, env, name) => {
    if (all === '%%') return '%';
    // env(NAME) as a parameter holds what is used when the variable is not set
    if (!name) { const d = parameters.get(`env(${env})`); return typeof d === 'string' ? d : '{…}'; }
    const v = parameters.get(name);
    return depth > 8 || v === null || v === undefined || typeof v === 'object' ? all : fill(v, depth + 1);
  });

  const routes = [];
  const imports = [];
  const loading = [];
  // framework.enabled_locales: the router takes no other {_locale}
  let locales = null;
  for (const rel of rels.filter(r => /(?:^|\/)config\/packages\/[\w-]+\.ya?ml$/.test(r))) for (const [k, v] of live(yaml(rel))) {
    let own = k === 'framework' ? v?.enabled_locales : null;
    if (typeof own === 'string') own = parameters.get(/^%([\w.-]+)%$/.exec(own)?.[1]);
    if (Array.isArray(own) && own.length) locales = own.map(String);
  }
  const NONE = { prefixes: [{ path: '' }], verbs: null, name: '', requirements: locales ? { _locale: locales.join('|') } : {}, defaults: {} };
  const object = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
  const listOf = (v) => v === null || v === undefined ? [] : Array.isArray(v) ? v : String(v).split(/\s*[,|]\s*/);
  const verbsOf = (v) => { const out = listOf(v).map(x => String(x).toUpperCase()).filter(x => /^[A-Z]+$/.test(x)); return out.length ? out : null; };
  /** '/x' or { en: '/x', de: '/y' }: one path for each language */
  const pathsOf = (v) => v && typeof v === 'object' && !Array.isArray(v) ? Object.entries(v).filter(([, p]) => typeof p === 'string').map(([lang, p]) => ({ lang, path: fill(p) })) : [{ path: fill(v ?? '') }];
  const under_ = (context, more) => ({
    prefixes: context.prefixes.flatMap(a => more.prefixes.filter(b => !a.lang || !b.lang || a.lang === b.lang).map(b => ({ lang: a.lang || b.lang, path: joinUrl(a.path, b.path) }))),
    // What the outer import says replaces what the inner one said
    verbs: context.verbs || more.verbs,
    name: context.name + more.name,
    requirements: { ...more.requirements, ...context.requirements },
    defaults: { ...more.defaults, ...context.defaults }
  });

  const normal = (path) => { const out = []; for (const p of path.split('/')) { if (p === '..') out.pop(); else if (p && p !== '.') out.push(p); } return out.join('/'); };
  const pattern = (path) => safeRegex(`^${path.replace(/[.+^$()|\\]/g, '\\$&').replace(/\{([^}]*)\}/g, (all, one) => `(?:${one.replace(/,/g, '|')})`).replace(/\*\*\/?|\*|\?/g, m => (m[1] === '*' ? '.*' : m === '*' ? '[^/]*' : '[^/]'))}`);
  /** The place a resource names: '../src/Controller/', '@AcmeBundle/Resources/config/routes.yaml', '%kernel.project_dir%/src' */
  const placesOf = (resource, dir, root) => {
    const text = String(resource).replace(/^%kernel\.(?:project|root)_dir%/, (all) => (all.includes('root') ? `/${root}app` : `/${root}`));
    if (text[0] === '@') {
      const [, bundle, rest] = /^@(\w+)\/?(.*)$/.exec(text) || [];
      return (bundle ? rels.filter(r => r === `${bundle}.php` || r.endsWith(`/${bundle}.php`)) : []).flatMap(r => { const at = r.replace(/\/?[^/]*$/, ''); return [normal(`${at}/${rest}`), normal(`${at}/../${rest}`)]; });
    }
    return [normal(text[0] === '/' ? text : `${dir}/${text}`)];
  };

  const platform = []; // where the operations of API Platform are put
  const include = (resource, type, dir, root, context, exclude = [], depth = 0) => {
    if (type === 'api_platform') platform.push(context);
    if (!resource || depth > 10 || /^(?:service|fos_js_routing|api_platform|crud|resource|sylius\.\w+)$/.test(type || '')) return;
    if (Array.isArray(resource)) { for (const r of resource) include(r, type, dir, root, context, exclude, depth); return; }
    for (const place of placesOf(fill(resource), dir, root)) {
      if (!place) continue;
      let re;
      try { re = pattern(place); } catch { continue; }
      const own = rels.filter(r => { const m = re.exec(r); return m && (m[0].length === r.length || r[m[0].length] === '/' || place.endsWith('/')); });
      const isConfig = (r) => /\.ya?ml$/.test(r) || (/\.php$/.test(r) && !/^\s*(?:(?:abstract|final|readonly)\s+)*class\s/m.test(readText(byRel.get(r)) || ''));
      const written = own.filter(r => isConfig(r) && (r.length === re.exec(r)[0].length || type === 'directory'));
      if (written.length && !/^(?:attribute|annotation)$/.test(type || '')) for (const r of written) load(r, root, context, depth + 1);
      else if (own.length) imports.push({ covers: (r) => re.test(r) && own.includes(r) && !exclude.some(x => x.test(r)), context });
    }
  };

  const load = (rel, root, context, depth = 0) => {
    if (depth > 10 || loading.includes(rel)) return;
    loading.push(rel);
    if (/\.php$/.test(rel)) loadPhp(rel, root, context, depth); else declare(live(yaml(rel)), rel, root, context, depth, null);
    loading.pop();
  };

  /** Entries of a routing file, as YAML and the arrays of PHP write them */
  const declare = (entries, rel, root, context, depth, lineFor) => {
    const file = byRel.get(rel);
    const dir = rel.replace(/\/?[^/]*$/, '');
    const lines = (readText(file) || '').split('\n');
    for (const [name, r] of entries) {
      if (!r || typeof r !== 'object') continue;
      const line = lineFor?.(name) || Math.max(1, lines.findIndex(l => l.replace(/^\s*['"]?/, '').startsWith(name) && /^['"]?\s*(?::|=>)/.test(l.replace(/^\s*['"]?/, '').slice(name.length))) + 1);
      if (r.resource) {
        const resource = typeof r.resource === 'object' && !Array.isArray(r.resource) ? r.resource.path : r.resource;
        const more = { prefixes: pathsOf(r.prefix), verbs: verbsOf(r.methods), name: String(r.name_prefix ?? ''), requirements: object(r.requirements), defaults: object(r.defaults) };
        if (/^sylius\.resource/.test(r.type || '')) { resources(String(resource), name, file, line, r.type, under_(context, more)); continue; }
        include(resource, r.type, dir, root, under_(context, more), listOf(r.exclude).flatMap(x => placesOf(x, dir, root)).map(pattern), depth);
        continue;
      }
      if (r.path === undefined && r.pattern === undefined) continue;
      const controller = typeof r.controller === 'string' ? r.controller : r.defaults?._controller;
      push({ name: context.name + name, file, line, paths: pathsOf(r.path ?? r.pattern).map(p => (r.locale ? { ...p, lang: r.locale } : p)), verbs: verbsOf(r.methods), controller, requirements: object(r.requirements), defaults: object(r.defaults) }, context);
    }
  };
  /** type: sylius.resource adds the pages to list, create, change and delete one kind of thing */
  const resources = (text, name, file, line, type, context) => {
    let o;
    try { o = parseYaml(text); } catch { return; }
    if (typeof o?.alias !== 'string') return;
    const api = /api$/.test(type);
    const thing = o.alias.split('.').pop();
    const at = o.path || `/${thing.replace(/_/g, '-').replace(/([^aeiou])y$/, '$1ie').replace(/(s|x|ch|sh)$/, '$1e')}s`;
    const id = `${at}/{${o.identifier || 'id'}}`;
    const all = api
      ? { show: [['GET'], id], index: [['GET'], at], create: [['POST'], at], update: [['PUT', 'PATCH'], id], delete: [['DELETE'], id] }
      : { show: [['GET'], id], index: [['GET'], at], create: [['GET', 'POST'], `${at}/new`], update: [['GET', 'PUT', 'PATCH'], `${id}/edit`], bulkDelete: [['DELETE'], `${at}/bulk-delete`], delete: [['DELETE'], id] };
    const only = listOf(o.only);
    const not = listOf(o.except);
    for (const [action, [verbs, path]] of Object.entries(all)) {
      if ((only.length && !only.includes(action)) || not.includes(action)) continue;
      const [app] = o.alias.split('.');
      push({ name: `${context.name}${app}_${o.section ? `${o.section}_` : ''}${thing}_${action}`, file, line, paths: [{ path }], verbs, controller: `${app}.controller.${thing}::${action}Action`, requirements: {}, defaults: {} }, context);
    }
  };
  const push = ({ name, paths, verbs, controller, ...rest }, context) => {
    const all = under_(context, { prefixes: paths, verbs, name: '', requirements: rest.requirements, defaults: rest.defaults });
    // The last route of a name is the only one
    const before = name ? routes.findIndex(x => x.name === name && x.root === context.root) : -1;
    if (before !== -1) routes.splice(before, 1);
    routes.push({ ...rest, requirements: all.requirements, defaults: all.defaults, root: context.root, name, controller: typeof controller === 'string' ? controller : null, paths: [...new Set(all.prefixes.map(p => p.path))], verbs: all.verbs || ['ANY'] });
  };

  // ── routes in PHP ──
  const loadPhp = (rel, root, context, depth) => {
    const file = byRel.get(rel);
    for (const s of php.statements(file)) {
      if (s.s !== 'return' || !s.e) continue;
      if (s.e.k === 'fn') { configure(file, s.e.params[0]?.name, s.e.body, root, context, depth); return; }
      const list = s.e.k === 'scall' && s.e.name === 'config' ? s.e.args[0]?.e : s.e;
      const at = new Map((list?.k === 'arr' ? list.items : []).map(i => [i.key?.v, i.key?.at]));
      const doc = plain(list, { file, vars: new Map() });
      const code = readText(file) || '';
      if (doc && typeof doc === 'object' && !Array.isArray(doc)) declare(live(doc), rel, root, context, depth, (name) => at.get(name) && code.slice(0, at.get(name)).split('\n').length);
    }
  };
  /** A PHP value as a value of this language; undefined where it cannot be told */
  const plain = (e, scope) => {
    if (!e) return undefined;
    if (e.k === 'str') return e.v ?? undefined;
    if (e.k === 'num') return e.v;
    if (e.k === 'var') return scope.vars.get(e.name);
    if (e.k === 'name') return /^__DIR__$/i.test(e.v) ? `/${relOf(scope.file).replace(/\\/g, '/').replace(/\/?[^/]*$/, '')}` : /^true$/i.test(e.v) ? true : /^false$/i.test(e.v) ? false : null;
    if (e.k === 'const') {
      if (e.name === 'class') return e.cls.k === 'name' ? php.resolve(scope.file, e.cls.v) : undefined;
      const cls = e.cls.k === 'name' ? php.classOf(php.resolve(scope.file, e.cls.v), scope.file) : null;
      return /^METHOD_[A-Z]+$/.test(e.name) ? e.name.slice(7) : cls ? plain(cls.consts.get(e.name), { file: cls.file, vars: new Map() }) : undefined;
    }
    if (e.k === 'bin' && e.op === '.') { const [a, b] = [plain(e.l, scope), plain(e.r, scope)]; return a === undefined || b === undefined || typeof a === 'object' || typeof b === 'object' ? undefined : `${a}${b}`; }
    if (e.k === 'call' && e.fn.k === 'name' && /^\\?dirname$/i.test(e.fn.v)) {
      let at = plain(e.args[0]?.e, scope);
      for (let n = plain(e.args[1]?.e, scope) ?? 1; n > 0 && typeof at === 'string'; n--) at = at.replace(/\/?[^/]*$/, '');
      return at;
    }
    if (e.k === 'mcall' && /^get(?:Project|Root|Config)Dir$/.test(e.name)) return `%kernel.project_dir%${e.name === 'getConfigDir' ? '/config' : ''}`;
    if (e.k !== 'arr') return undefined;
    if (e.items.every(i => !i.key)) {
      const all = e.items.map(i => plain(i.value, scope));
      return e.items.length === 2 && e.items[0].value.name === 'class' && typeof all[1] === 'string' ? all.join('::') : all.filter(x => x !== undefined);
    }
    // An entry with a path, prefix or resource that cannot be told is left out as a whole
    const out = {};
    for (const i of e.items) { const k = plain(i.key, scope); const v = plain(i.value, scope); if (k === undefined) continue; if (v === undefined && /^(?:path|prefix|resource)$/.test(k)) return undefined; if (v !== undefined) out[k] = v; }
    return out;
  };

  /** return static function (RoutingConfigurator $routes) { $routes->import(...)->prefix(...); $routes->add('x', '/x')->controller(...); } */
  const configure = (file, param, body, root, context, depth) => {
    const rel = relOf(file).replace(/\\/g, '/');
    const dir = rel.replace(/\/?[^/]*$/, '');
    const made = [];
    const collection = (up, name) => ({ kind: 'collection', up, name: name || '', prefixes: [{ path: '' }], verbs: null, requirements: {}, defaults: {} });
    const top = collection(null, '');
    const value = (e, scope) => {
      if (!e) return null;
      if (e.k === 'var') return scope.objects.get(e.name) || null;
      if (e.k === 'assign' && e.l.k === 'var') {
        const o = value(e.r, scope);
        if (o) { scope.objects.set(e.l.name, o); scope.vars.delete(e.l.name); } else { scope.objects.delete(e.l.name); scope.vars.set(e.l.name, plain(e.r, scope)); }
        return o;
      }
      if (e.k !== 'mcall') return null;
      const on = value(e.obj, scope);
      if (!on) return null;
      const arg = (n, name) => plain((e.args.find(a => a.name === name) || (e.args[n]?.name ? null : e.args[n]))?.e, scope);
      const given = (n) => Boolean(e.args[n]);
      if (e.name === 'add') {
        const paths = arg(1, 'path');
        const r = { kind: 'route', of: on.kind === 'route' ? on.of : on, name: arg(0, 'name'), paths: paths === undefined ? null : pathsOf(paths), verbs: on.kind === 'route' ? null : on.verbs, controller: null, requirements: {}, defaults: {}, at: e.on || e.at, unread: false };
        made.push(r);
        return r;
      }
      if (e.name === 'collection') return collection(on.kind === 'collection' ? on : on.of, arg(0, 'name'));
      if (e.name === 'import') {
        const i = { kind: 'import', of: on.kind === 'collection' ? on : on.of, resource: arg(0, 'resource'), type: arg(1, 'type'), exclude: listOf(arg(3, 'exclude')), prefixes: [{ path: '' }], verbs: null, name: '', requirements: {}, defaults: {} };
        made.push(i);
        return i;
      }
      if (e.name === 'controller') { on.controller = arg(0) ?? null; if (typeof on.controller === 'object') on.controller = null; }
      if (e.name === 'methods') { const v = arg(0); if (v === undefined && given(0)) on.unread = true; on.verbs = verbsOf(v); }
      if (e.name === 'prefix' && on.kind !== 'route') { const v = arg(0); if (v === undefined) on.unread = true; else on.prefixes = pathsOf(v); }
      if (e.name === 'namePrefix') on.name = String(arg(0) ?? '');
      if (e.name === 'requirements' || e.name === 'defaults') { const v = arg(0); if (v && typeof v === 'object' && on[e.name]) { Object.assign(on[e.name], v); if (typeof v._controller === 'string') on.controller = v._controller; } }
      return on;
    };
    const run = (list, scope) => {
      for (const s of list || []) {
        if (s.s === 'expr' || s.s === 'return') value(s.e, scope);
        else if (s.s === 'if') {
          // if ('dev' === $routes->env()): not in production
          const only = s.cond?.k === 'bin' && /^===?$/.test(s.cond.op) ? [s.cond.l, s.cond.r].find(x => x.k === 'str')?.v : null;
          if (!/^(?:dev|test)$/.test(only || '')) run(s.then, scope);
          run(s.other, scope);
        } else if (s.s === 'block') run(s.body, scope);
        else if (s.s === 'loop' && s.as?.k === 'var') {
          const over = plain(s.head[0], scope);
          for (const [k, v] of over && typeof over === 'object' ? Object.entries(over).slice(0, 200) : []) { scope.vars.set(s.as.name, v); if (s.key?.k === 'var') scope.vars.set(s.key.name, k); run(s.body, scope); }
        }
      }
    };
    run(body, { file, vars: new Map(), objects: new Map([[param, top]]) });
    // The prefix of a collection may be set after its routes
    const around = (c) => c ? under_(around(c.up), { prefixes: c.prefixes, verbs: null, name: c.name, requirements: c.requirements, defaults: c.defaults }) : context;
    const unread = (c) => Boolean(c) && (c.unread || unread(c.up));
    const code = readText(file) || '';
    for (const o of made) {
      if (o.unread || unread(o.of)) continue;
      const where = { ...around(o.of), root: context.root };
      if (o.kind === 'import') include(o.resource, o.type, dir, root, { ...under_(where, { prefixes: o.prefixes, verbs: o.verbs, name: o.name, requirements: o.requirements, defaults: o.defaults }), root: context.root }, o.exclude.flatMap(x => placesOf(x, dir, root)).map(pattern), depth);
      else if (o.paths) push({ name: typeof o.name === 'string' ? where.name + o.name : null, file, line: code.slice(0, o.at).split('\n').length, paths: o.paths, verbs: o.verbs, controller: o.controller, requirements: o.requirements, defaults: o.defaults }, where);
    }
  };

  // ── the applications ──
  const roots = new Map();
  for (const rel of rels) {
    const m = /^(.*?)((?:app\/)?config\/)(?:routes|routing)(?:\.(?:ya?ml|php)|\/(?:prod\/)?[\w.-]+\.(?:ya?ml|php))$/.exec(rel);
    if (!m) continue;
    const [, root, config] = m;
    const own = under(root).map(r => r.slice(root.length));
    if (root && !own.some(r => /^(?:composer\.json|bin\/console|(?:src|app)\/\w*Kernel\.php)$/.test(r))) continue;
    if (own.some(r => /^(?:src\/)?\w+Bundle\.php$/.test(r))) continue; // a bundle, which only an application imports
    roots.set(root + config, root);
  }
  for (const [config, root] of roots) {
    const context = { ...NONE, root };
    const here = (re) => rels.filter(r => r.startsWith(config) && re.test(r.slice(config.length))).sort();
    for (const r of here(/^routes\/prod\/[\w.-]+\.(?:ya?ml|php)$/)) load(r, root, context);
    for (const r of here(/^(?:routes|routing)\/[\w.-]+\.(?:ya?ml|php)$/)) load(r, root, context);
    // The kernel reads routes.php only when there is no routes.yaml
    for (const r of here(/^(?:routes|routing)\.ya?ml$/).concat(here(/^routes\.php$/)).slice(0, 1)) load(r, root, context);
    const kernel = rels.find(r => r === `${root}src/Kernel.php`);
    const cls = kernel && [...php.classes.values()].flat().find(c => c.file === byRel.get(kernel));
    const method = cls && php.classOf(cls.full, cls.file)?.methods.get('configureroutes');
    if (method) {
      const mark = [imports.length, routes.length];
      configure(cls.file, method.params[0]?.name, php.bodyOf(cls.file, method), root, context, 0);
      // The files the kernel names are most often those that were read above
      if (mark[0]) imports.splice(mark[0]);
      const twice = new Set(routes.slice(0, mark[1]).map(r => `${relOf(r.file)}:${r.line}`));
      const added = routes.splice(mark[1]).filter(r => !twice.has(`${relOf(r.file)}:${r.line}`));
      routes.push(...added);
    }
  }

  /** The settings of an extension in config/packages/*.php: App::config(), ->extension('security', [...]), or SecurityConfig $security */
  const settings = (file, name) => {
    const scope = { file, vars: new Map() };
    for (const s of php.statements(file)) {
      if (s.s !== 'return' || !s.e) continue;
      if (s.e.k !== 'fn') return plain(s.e.k === 'scall' ? s.e.args[0]?.e : s.e, scope)?.[name] ?? null;
      const typed = new RegExp(`^\\\\?(?:[\\w\\\\]+\\\\)?${name}Config$`, 'i').test(s.e.params[0]?.type || '');
      const out = { firewalls: {}, access_control: [] };
      let read = false;
      for (const st of s.e.body || []) {
        const calls = [];
        let e = st.e;
        while (e?.k === 'mcall') { calls.unshift(e); e = e.obj; }
        // A loop or a condition may add a rule that lets everybody in
        if (!calls.length) { if (st.e?.k === 'assign' || st.s === 'return') continue; return null; }
        const args = (c) => c.args.map(a => plain(a.e, scope));
        if (calls[0].name === 'extension') { const [on, set] = args(calls[0]); if (on === name) { if (!set) return null; Object.assign(out, set); read = true; } continue; }
        if (!typed) continue;
        read = true;
        const what = calls[0].name;
        if (what !== 'accessControl' && what !== 'firewall') continue;
        const set = {};
        const [given] = args(calls[0]);
        if (what === 'accessControl' && given && typeof given === 'object') Object.assign(set, given);
        for (const c of calls.slice(1)) {
          const v = args(c);
          if (v[0] === undefined && /^(?:path|roles|pattern|security|methods)$/.test(c.name)) return null;
          set[c.name.replace(/[A-Z]/g, x => `_${x.toLowerCase()}`)] = c.name === 'roles' && v.length > 1 ? v : v[0] ?? true;
        }
        if (what === 'accessControl') out.access_control.push(set); else out.firewalls[String(given)] = { ...out.firewalls[String(given)], ...set };
      }
      return read ? out : null;
    }
    return null;
  };

  return {
    routes,
    settings,
    platform,
    locale: NONE.requirements,
    text: (value) => (typeof value === 'string' && value.includes('%') ? fill(value) : value),
    of(rel) {
      const last = new Map();
      // The same routes imported twice under the same names: the later import counts
      for (const i of imports) if (i.covers(rel)) { last.delete(i.context.name); last.set(i.context.name, i.context); }
      return [...last.values()];
    }
  };
}

/**
 * @Route("/users/{id}", methods={"GET"}) and @IsGranted("ROLE_ADMIN") in the comment before a class or a method,
 * in the form of #[...] attributes: a Map from the offset of the name to its list.
 */
export function commentAttributes(text) {
  const out = new Map();
  if (!/^\s*\*?\s*@(?:\w+\\)?(?:Route|Get|Post|Put|Patch|Delete|IsGranted|Security|ApiResource)\b/m.test(text)) return out;
  for (const m of text.matchAll(/\/\*\*((?:(?!\*\/)[\s\S])*)\*\/\s*(?:#\[[^\n]*\]\s*)*(?:(?:public|protected|private|final|abstract|static|readonly)\s+)*(?:class|function)\s+&?(\w+)/g)) {
    const list = [];
    const body = m[1].replace(/^[ \t]*\*/gm, x => ' '.repeat(x.length));
    for (const a of body.matchAll(/(?<![\w@])@((?:\w+\\)?(?:Route|Get|Post|Put|Patch|Delete|IsGranted|Security|ApiResource))\b\s*(?=\(|$|\s)/g)) {
      const from = a.index + a[0].length;
      list.push({ name: a[1], at: m.index + 3 + a.index, args: body[from] === '(' ? readArguments(body, from + 1) : [] });
    }
    if (list.length) out.set(m.index + m[0].length - m[2].length, list);
  }
  return out;
}

/** "/x", name="a", methods={"GET"}, requirements={"id"="\d+"} */
function readArguments(text, start) {
  let i = start;
  const space = () => { while (/[\s,]/.test(text[i] || '')) i++; };
  const value = () => {
    space();
    if (text[i] === '"') {
      let out = '';
      for (i++; i < text.length; i++) { if (text[i] === '"') { if (text[i + 1] !== '"') break; i++; } out += text[i]; }
      i++;
      return { k: 'str', v: out, raw: out, at: 0 };
    }
    if (text[i] === '{') {
      i++;
      const items = [];
      for (space(); i < text.length && text[i] !== '}'; space()) {
        const from = i;
        const first = value();
        const eq = /^\s*[=:]/.exec(text.slice(i, i + 20));
        if (eq) { i += eq[0].length; items.push({ key: first, value: value() }); } else items.push({ key: null, value: first });
        if (i === from) i++;
      }
      i++;
      return { k: 'arr', items, at: 0 };
    }
    const word = /^[\w\\:.@-]+/.exec(text.slice(i, i + 200))?.[0] || '';
    i += word.length || 1;
    return { k: 'name', v: word, at: 0 };
  };
  const args = [];
  for (space(); i < text.length && text[i] !== ')'; space()) {
    const name = /^(\w+)\s*=(?!=)/.exec(text.slice(i, i + 60));
    if (name) i += name[0].length;
    args.push({ name: name ? name[1] : null, e: value() });
  }
  return args;
}
