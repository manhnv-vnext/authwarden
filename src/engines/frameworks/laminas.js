import { getCode, isTestSource, lineAt } from '../../utils/fileContext.js';
import { matchesStars, safeRegex } from '../../utils/safeRegex.js';
import { relOf } from './jsSource.js';
import { createPhpCaller } from './phpCaller.js';
import { phpProject } from './phpSource.js';
import { createPhpValues } from './phpValues.js';
import { createReporter, joinUrl } from './report.js';

/**
 * Laminas MVC and Zend Framework 2 and 3: the tree of 'router' => ['routes' => ...] in the configuration of the modules.
 * [/:action] and /:controller are filled in with the actions and controllers there are. Judged by the guards of
 * LmcRbac, ZfcRbac and BjyAuthorize, the listeners of the modules, onDispatch() and the action itself.
 */
const FIX = 'Refuse callers without an identity in the action or in a listener on MvcEvent::EVENT_ROUTE, or name the route in the guards of LmcRbacMvc or BjyAuthorize.';
const GAP = '{…}';
const GUEST = /^(?:guest|anonymous|visitor|everyone|public|\*)$/i;
const REST = { get: 'GET', getlist: 'GET', create: 'POST', update: 'PUT', replacelist: 'PUT', patch: 'PATCH', patchlist: 'PATCH', delete: 'DELETE', deletelist: 'DELETE' };
const ONE = new Set(['get', 'update', 'patch', 'delete']);

const dashed = (s) => s.replace(/([a-z\d])([A-Z])/g, '$1-$2').toLowerCase();
const camel = (s) => s.replace(/(?:^|[-_. ])(\w)/g, (m, l) => l.toUpperCase());

/** '/users[/:id]' -> '/users[/{id}]'; '/x/:locale{-}-:slug' */
const params = (route) => route.replace(/:([A-Za-z][\w-]*)(?:\{[^}]*\})?/g, '{$1}').replace(/\\([[\]:])/g, '$1');
const whole = (route) => route.replace(/[[\]]/g, '');

export function scanLaminas(files, ctx) {
  const { route, findings } = createReporter(ctx);
  const isPhp = (f) => /\.php$/i.test(relOf(f)) && !isTestSource(relOf(f));
  if (!files.some(f => isPhp(f) && /\b(?:Laminas|Zend)\\+(?:Router|Mvc)\b|['"](?:Laminas|Zend)\\+Mvc/.test(getCode(f) || ''))) return findings;
  const php = phpProject(files.filter(f => !isTestSource(relOf(f))));
  const values = createPhpValues(php);
  const { follow, text, list } = values;
  const caller = createPhpCaller(php, { extraAuth: ctx.project?.extraAuth || null, plain: true, lenient: true, laminas: true });
  const rel = (f) => relOf(f).replace(/\\/g, '/');

  // ── the configuration files, and what is in them ──
  const configs = [];
  for (const file of php.files) {
    const code = getCode(file) || '';
    if (!/['"](?:router|controllers|\w*rbac\w*|bjyauthorize)['"]\s*=>/.test(code) || !isPhp(file)) continue;
    const vars = new Map();
    const scope = { file, cls: null, vars };
    values.walk(php.statements(file).filter(s => s.s === 'expr'), scope, () => false);
    for (const s of php.statements(file)) if (s.s === 'return' && s.e) configs.push({ e: s.e, scope });
    // Module::getConfig() { return [...]; }
    for (const c of [...php.classes.values()].flat().filter(c => c.file === file && /Module$|ConfigProvider$/.test(c.name))) {
      const cls = php.classOf(c.full, file);
      const m = cls?.methods.get('getconfig') || cls?.methods.get('getConfig');
      for (const s of m ? php.bodyOf(file, m) : []) if (s.s === 'return' && s.e) configs.push({ e: s.e, scope: { file, cls, vars: new Map() } });
    }
  }
  const at = (node, ...keys) => {
    let here = [node];
    for (const key of keys) here = here.flatMap(n => (list(n.e, n.scope) || []).filter(i => i.key === key));
    return here;
  };
  const items = (node) => (node ? list(node.e, node.scope) || [] : []);
  const last = (all) => all[all.length - 1] || null;
  const said = (node) => (node ? text(node.e, node.scope) : null);
  const words = (node) => { if (!node) return []; const own = list(node.e, node.scope); return own ? own.map(said) : [said(node)]; };

  // ── controllers by the names they are registered under ──
  const controllers = new Map();
  const classOf = (name) => (name ? php.classOf(name.replace(/^\\/, ''), null) : null);
  for (const c of configs) for (const kind of ['invokables', 'factories', 'aliases']) for (const i of at(c, 'controllers', kind).flatMap(items)) {
    if (!i.key || i.key === GAP) continue;
    const target = said(i);
    let cls = kind === 'invokables' ? classOf(target) : classOf(i.key);
    if (!cls && kind === 'factories') {
      const made = classOf(target);
      const code = made ? getCode(made.file).slice(made.at) : follow(i.e, i.scope).e.k === 'fn' ? getCode(i.scope.file).slice(i.e.at, i.e.at + 1500) : '';
      const name = /\bnew\s+(\\?[\w\\]*Controller)\b/.exec(code)?.[1];
      if (name) cls = classOf(php.resolve(made ? made.file : i.scope.file, name));
    }
    if (kind === 'aliases') { controllers.set(i.key, { alias: target }); continue; }
    if (cls || !controllers.has(i.key)) controllers.set(i.key, { cls });
  }
  const controller = (name, depth = 0) => {
    const c = controllers.get(name);
    if (c?.alias && depth < 5) return controller(c.alias, depth + 1);
    return c?.cls || classOf(name) || classOf(`${name}Controller`);
  };
  const actionsOf = (cls) => { const out = new Map(); for (let c = cls, n = 0; c && n < 8; c = c.parent ? php.classOf(c.parent, c.file) : null, n++) for (const m of c.methods.values()) if (/.Action$/.test(m.name) && m.open && !m.static && !m.abstract && !/^(?:notFound|getMethodFrom)/.test(m.name) && !out.has(m.name.toLowerCase())) out.set(m.name.toLowerCase(), m.name.slice(0, -6)); return [...out.values()]; };
  const isRest = (cls) => { for (let c = cls, n = 0; c && n < 8; c = c.parent ? php.classOf(c.parent, c.file) : null, n++) if (/AbstractRestfulController$/.test(c.parent || '')) return true; return false; };

  // ── the tree of routes ──
  const routes = [];
  const enter = (name, node, up, depth = 0) => {
    if (depth > 10) return;
    const kind = (said(last(at(node, 'type'))) || 'Segment').split('\\').pop().toLowerCase();
    const inner = kind === 'part' ? last(at(node, 'route')) : null;
    if (inner) { enter(name, { ...inner, children: at(node, 'child_routes'), ends: last(at(node, 'may_terminate')) }, up, depth + 1); return; }
    const option = (key) => last(at(node, 'options', key));
    const own = { ...up, name: up.name ? `${up.name}/${name}` : name, defaults: { ...up.defaults } };
    for (const i of at(node, 'options', 'defaults').flatMap(items)) if (i.key) { const { e } = follow(i.e, i.scope); own.defaults[i.key] = e.k === 'name' && /^(?:true|false|null)$/i.test(e.v) ? e.v.toLowerCase() : said(i); }
    if (kind === 'method') own.verbs = (said(option('verb')) || '').split(/\s*,\s*/).filter(Boolean).map(v => v.toUpperCase());
    else if (kind === 'regex') own.path += (said(option('spec')) || GAP).replace(/%([\w-]+)%/g, '{$1}');
    else if (!/^(?:hostname|scheme)$/.test(kind)) { const r = said(option('route')); own.path += r === null ? GAP : kind === 'literal' ? r : params(r); }
    own.constraints = { ...up.constraints };
    for (const i of at(node, 'options', 'constraints').flatMap(items)) if (i.key) own.constraints[i.key] = said(i);
    const children = [...node.children || [], ...at(node, 'child_routes')].flatMap(items);
    const ends = node.ends || last(at(node, 'may_terminate'));
    if (!children.length || (ends && /^true$/i.test(follow(ends.e, ends.scope).e.v ?? ''))) routes.push({ ...own, file: node.scope.file, at: node.key_at ?? node.e.at });
    for (const c of children) if (c.key) enter(c.key, c, own, depth + 1);
  };
  const merged = new Map(); // a module may add child_routes to a route of another one
  for (const c of configs) for (const i of at(c, 'router', 'routes').flatMap(items)) { if (!i.key) continue; if (!merged.has(i.key)) merged.set(i.key, []); merged.get(i.key).push(i); }
  for (const [name, all] of merged) {
    const first = all.find(i => at(i, 'type').length || at(i, 'options').length) || all[0];
    const children = all.filter(i => i !== first).flatMap(i => at(i, 'child_routes'));
    enter(name, { ...first, children }, { path: '', name: '', defaults: {}, verbs: null, constraints: {} });
  }
  if (!routes.length) return findings;

  // ── guards of LmcRbacMvc, ZfcRbac and BjyAuthorize ──
  const guards = [];
  let closed = false;
  for (const c of configs) for (const key of ['lmc_rbac', 'zfc_rbac']) {
    if (/deny$/i.test(said(last(at(c, key, 'protection_policy'))) || '') || /POLICY_DENY/.test(at(c, key, 'protection_policy').map(i => i.e.name || '').join())) closed = true;
    for (const g of at(c, key, 'guards').flatMap(items)) for (const rule of items(g)) {
      const guard = (g.key || '').split('\\').pop();
      if (guard === 'RouteGuard' && rule.key) guards.push({ kind: guard, route: rule.key, roles: words(rule) });
      else if (guard === 'RoutePermissionsGuard' && rule.key) guards.push({ kind: guard, route: rule.key, roles: words(rule).map(w => (w === '*' ? '*' : `permission ${w}`)) });
      else if (guard === 'ControllerGuard') for (const n of words(last(at(rule, 'controller')))) guards.push({ kind: guard, controller: n, actions: at(rule, 'actions').flatMap(words).map(a => a?.toLowerCase()), roles: at(rule, 'roles').flatMap(words) });
    }
  }
  let bjy = false;
  for (const c of configs) for (const g of at(c, 'bjyauthorize', 'guards').flatMap(items)) {
    const guard = (g.key || '').split('\\').pop();
    for (const rule of items(g)) {
      bjy = bjy || /^(?:Route|Controller)$/.test(guard);
      const roles = at(rule, 'roles').flatMap(words);
      if (guard === 'Route') guards.push({ kind: guard, route: said(last(at(rule, 'route'))), roles });
      else if (guard === 'Controller') for (const n of at(rule, 'controller').flatMap(words)) guards.push({ kind: guard, controller: n, actions: at(rule, 'action').flatMap(words).map(a => a?.toLowerCase()), roles });
    }
  }
  const byGuards = (r) => {
    let open = false;
    let doubt = null;
    // Every kind of guard has to agree. In LmcRbac the first rule that fits the route decides, and one for the action before one for the controller; in BjyAuthorize every rule lets more in.
    for (const kind of new Set(guards.map(g => g.kind))) {
      const fits = guards.filter(g => g.kind === kind && (g.route ? matchesStars(g.route.toLowerCase(), r.name.toLowerCase()) : g.controller === r.defaults.controller && (!g.actions.length || g.actions.includes((r.action || '').toLowerCase()))));
      if (!fits.length) continue;
      const g = fits.find(x => x.actions?.length) || fits[0];
      const roles = /^(?:Route|Controller)$/.test(kind) ? fits.flatMap(x => x.roles) : g.roles;
      const label = `the guard for ${g.route || g.controller}`;
      // No role: LmcRbac lets nobody in, BjyAuthorize as well
      if (roles.some(x => GUEST.test(x || ''))) open = true;
      else if (roles.some(x => x === null || x === GAP)) doubt = doubt || { auth: 'unknown', evidence: `${label} names roles that could not be read` };
      else return { auth: 'protected', evidence: `${label} asks for ${roles.join(' or ') || 'a role'}` };
    }
    return doubt || (open ? { auth: 'unprotected', evidence: 'a guard lets everybody in' } : closed || bjy ? { auth: 'protected', evidence: 'the guards refuse every route that they do not name' } : null);
  };

  // ── listeners of the modules ──
  const REFUSES = /\bDenied|Unauthori[sz]ed|Forbidden|\b40[13]\b|['"/]login\b|->toRoute\s*\(\s*['"][\w/-]*(?:login|auth)/i;
  const listeners = [];
  const attached = (e, scope) => {
    if (e.k !== 'mcall' || e.name !== 'attach') return false;
    // attach(event, callback, priority), attach(identifier, event, callback, priority)
    const at = e.args.findIndex(a => (a.e.k === 'const' && /^EVENT_(?:ROUTE|DISPATCH)$/.test(a.e.name)) || (a.e.k === 'str' && /^(?:route|dispatch)$/.test(a.e.v)));
    if (at < 0 || at > 1) return false;
    const event = (e.args[at].e.name || e.args[at].e.v).toLowerCase().replace('event_', '');
    const by = e.args[at + 1]?.e;
    const priority = Number(text(e.args[at + 2]?.e, scope) ?? 1);
    const target = at === 1 ? e.args[0].e : null;
    const own = target && !/^Abstract\w*Controller$/.test(target.cls?.v?.split('\\').pop() || '') ? target.k === 'name' && /^__NAMESPACE__$/i.test(target.v) ? (scope.cls?.full || '').split('\\').slice(0, -1).join('\\') : text(target, scope) ?? GAP : null;
    const l = { own: own === '*' ? null : own, late: event === 'dispatch' && !(priority > 1), label: `the listener in ${rel(scope.file)}` };
    if (by?.k === 'fn') listeners.push({ ...l, cls: scope.cls, file: scope.file, params: by.params, body: by.body, code: getCode(scope.file).slice(by.at, by.at + 1500) });
    else {
      const pair = by?.k === 'arr' ? by.items.map(i => i.value) : by?.k === 'mcall' ? [by.obj, { k: 'str', v: by.name }] : [];
      const name = pair[1]?.k === 'str' ? pair[1].v : null;
      const on = pair[0] && (pair[0].name === 'this' ? scope.cls : (() => { const { e: x, scope: s } = follow(pair[0], scope); return x.k === 'new' && x.cls?.k === 'name' ? php.classOf(php.resolve(s.file, x.cls.v), s.file) : null; })());
      const found = name && on ? php.methodOf(on, name) : {};
      if (found.method) listeners.push({ ...l, label: `the listener ${on.name}::${name}()`, cls: on, file: found.cls.file, params: found.method.params, body: php.bodyOf(found.cls.file, found.method), code: null });
      else if (/auth|acl|login|permission|access|rbac/i.test(name || '')) listeners.push({ ...l, label: `the listener ${name}()` });
    }
    return false;
  };
  for (const file of php.files) {
    const code = getCode(file) || '';
    if (!isPhp(file) || !/->\s*attach\s*\(/.test(code) || !/\bEVENT_(?:ROUTE|DISPATCH)\b|['"](?:route|dispatch)['"]/.test(code)) continue;
    for (const c of [...php.classes.values()].flat().filter(c => c.file === file)) {
      // A listener that nobody registers does nothing
      if (c.name !== 'Module' && !php.files.some(f => f !== file && new RegExp(`\\b${c.name}\\b`).test(getCode(f) || ''))) continue;
      const cls = php.classOf(c.full, file);
      for (const m of cls?.methods.values() || []) values.walk(php.bodyOf(file, m), { file, cls, vars: new Map() }, attached);
    }
  }
  const byListeners = (r) => {
    let doubt = null;
    for (const l of listeners) {
      if (l.own && r.cls && l.own !== GAP && ![r.cls.full, r.cls.full.split('\\')[0], r.cls.full.split('\\').slice(0, -1).join('\\')].includes(l.own)) continue;
      const v = l.body ? caller.filter(l.file, l.cls, l.params, l.body, r) : { state: 'partly', why: 'it could not be read' };
      if (v.state === 'open') continue;
      if (l.late) doubt = doubt || { auth: 'unknown', evidence: `${l.label} runs after the action: its priority has to be above 1` };
      else if (v.state === 'checked' && (!l.own || (l.own !== GAP && r.cls))) return { auth: 'protected', evidence: l.label };
      else if (l.code === undefined || REFUSES.test(l.code ?? sourceOf(l))) doubt = doubt || { auth: 'unknown', evidence: `${l.label} refuses some callers${v.why ? `: ${v.why}` : ''}` };
    }
    return doubt;
  };
  const sourceOf = (l) => { const code = getCode(l.file); const from = code.search(new RegExp(`function\\s+${/(\w+)\(\)$/.exec(l.label)[1]}\\b`)); return code.slice(from, from + 4000).split(/\n {4}\}|\n\t\}/)[0]; };

  const judge = (r) => {
    const guard = byGuards(r);
    if (guard?.auth === 'protected') return guard;
    const heard = byListeners(r);
    if (heard?.auth === 'protected') return heard;
    let other = heard || (guard?.auth === 'unknown' ? guard : null);
    if (!r.cls) return other || { auth: 'unknown', evidence: r.defaults.controller ? `its controller ${r.defaults.controller} was not found` : 'no controller is named for it' };
    const first = php.methodOf(r.cls, 'onDispatch');
    if (first.method) {
      const v = caller.filter(first.cls.file, r.cls, first.method.params, php.bodyOf(first.cls.file, first.method), r);
      if (v.state === 'checked') return { auth: 'protected', evidence: `auth check in ${first.cls.name}::onDispatch()` };
      if (v.state === 'partly') other = other || { auth: 'unknown', evidence: `${first.cls.name}::onDispatch(): ${v.why}` };
    }
    const found = php.methodOf(r.cls, r.fn);
    if (!found.method) return other || { auth: 'unknown', evidence: `${r.cls.name}::${r.fn}() was not found` };
    const v = caller.handler(found.cls.file, r.cls, found.method.params, php.bodyOf(found.cls.file, found.method), r);
    if (v.state === 'stop') return { auth: 'protected', evidence: `auth check in ${r.fn}()` };
    if (v.state === 'late') return { auth: 'unknown', evidence: `the check in ${r.fn}() comes after the change on line ${v.line}` };
    if (v.state === 'maybe') return other || { auth: 'unknown', evidence: `${r.fn}() asks about the caller, but ${v.why}` };
    return other || { auth: 'unprotected', evidence: 'no auth check found' };
  };

  /** The controllers and actions a route can lead to */
  const reached = (r) => {
    const space = r.defaults.__NAMESPACE__;
    const full = (name) => (space && name && !controllers.has(name) && !classOf(name) ? `${space}\\${name}` : name);
    const out = [];
    const open = /\{controller\}/.test(r.path) && [...controllers.keys()].filter(k => (space ? k.startsWith(`${space}\\`) && !k.slice(space.length + 1).includes('\\') : false) && within(r.constraints.controller, dashed(k.slice(space.length + 1))));
    for (const name of open && open.length ? open : [full(r.defaults.controller)]) {
      const cls = controller(name);
      const path = open && open.length ? r.path.replace('{controller}', dashed(name.split('\\').pop())) : r.path;
      const target = { ...r, cls, defaults: { ...r.defaults, controller: name } };
      if (cls && isRest(cls) && !r.defaults.action && !/\{action\}/.test(path)) {
        const id = /\{\w*id\}/i.test(path);
        for (const m of Object.keys(REST)) {
          const found = php.methodOf(cls, m);
          if (!found.method || (ONE.has(m) && !id)) continue;
          out.push({ ...target, many: true, verb: REST[m], fn: found.method.name, path: ONE.has(m) ? whole(path) : path.replace(/\[[^[\]]*\{\w*id\}[^[\]]*\]/gi, '').replace(/[[\]]/g, '') });
        }
        if (out.length) continue;
      }
      if (cls && /\{action\}/.test(path)) {
        for (const a of actionsOf(cls)) if (within(r.constraints.action, dashed(a))) out.push({ ...target, many: true, action: a, fn: `${a}Action`, path: a === r.defaults.action && /\[[^[\]]*\{action\}[^[\]]*\]/.test(path) ? whole(path.replace(/\[[^[\]]*\{action\}[^[\]]*\]/, '')) : whole(path.replace('{action}', dashed(a))) });
        if (out.length) continue;
      }
      const action = r.defaults.action || 'index';
      out.push({ ...target, action, fn: `${camel(action).replace(/^./, x => x.toLowerCase())}Action`, path: whole(path) });
    }
    return out;
  };
  const within = (constraint, word) => !constraint || safeRegex(`^(?:${constraint})$`).test(word) !== false;

  for (const r of routes) for (const t of reached(r)) {
    // [/:action] stands for many: the place is the action, not the line of the route
    const own = t.many ? php.methodOf(t.cls, t.fn) : null;
    const file = own?.method ? own.cls.file : r.file;
    const line = own?.method ? lineAt(getCode(file), own.method.at) : t.at === undefined ? 1 : lineAt(getCode(file), t.at);
    ctx.routedFiles?.add(file);
    for (const method of t.verb ? [t.verb] : r.verbs?.length ? r.verbs : ['ANY']) {
      const one = { ...t, path: joinUrl(t.path || '/'), action: t.action, method };
      route({ file, line, framework: 'Laminas', method, path: one.path, ...judge(one), ...(method === 'ANY' ? { mutates: one.writes } : {}), fix: FIX });
    }
  }
  return findings;
}
