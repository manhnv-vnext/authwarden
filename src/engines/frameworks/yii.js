import { getCode, isTestSource, lineAt } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';
import { createPhpCaller } from './phpCaller.js';
import { outsideGuard } from './phpGuards.js';
import { classNameIn, phpProject } from './phpSource.js';
import { createPhpValues } from './phpValues.js';
import { createReporter, joinUrl } from './report.js';

/**
 * Yii 2, and HumHub and Craft CMS, which are built on it: the public actionX() methods of controllers, the
 * classes of actions(), the ready-made actions of ActiveController; paths and methods of urlManager rules,
 * VerbFilter and verbs(). Judged by AccessControl and the authenticators in behaviors() of the controller, of its
 * module and of the application ('as access'), by beforeAction(), and by what the action does itself.
 */
const FIX = "Let behaviors() return an AccessControl filter whose rules ask for the role '@', or an authenticator such as HttpBearerAuth for an API.";
const GAP = '{…}';
const WEB = /^yii\\web\\Controller$|^yii\\rest\\(?:Active)?Controller$|^craft\\web\\Controller$|^humhub\\(?:components|modules\\\w+\\components)\\\w*Controller$/;
const CONSOLE = /^yii\\console\\|^craft\\(?:console|commerce\\console)\\|^humhub\\components\\console\\/;
const REST = { index: 'GET', view: 'GET', create: 'POST', update: 'PUT', delete: 'DELETE' };
const REST_RULES = [['index', 'GET', ''], ['view', 'GET', '/{id}'], ['create', 'POST', ''], ['update', 'PUT', '/{id}'], ['update', 'PATCH', '/{id}'], ['delete', 'DELETE', '/{id}']];
/** Filters that say nothing about who is calling */
const PLAIN_FILTER = /^yii\\(?:filters\\(?:VerbFilter|Cors|ContentNegotiator|RateLimiter|HttpCache|PageCache|HostControl|AjaxFilter)|behaviors\\\w+)$/;
/** Actions of Yii and its packages that show an error, a captcha or a static page */
const PLAIN_ACTION = /^yii\\(?:web\\(?:Error|View)Action|captcha\\CaptchaAction|rest\\OptionsAction)$/;
const HUMHUB_RULES = { RULE_LOGGED_IN_ONLY: 'login', RULE_ADMIN_ONLY: 'admin', RULE_PERMISSION: 'permission', RULE_STRICT: 'strict', RULE_USER_GROUP_ONLY: 'userGroup' };

const idOf = (name) => name.replace(/([a-z\d])([A-Z])|([A-Z])([A-Z][a-z])/g, '$1$3-$2$4').toLowerCase();
const plural = (w) => (/[^aeiou]y$/.test(w) ? `${w.slice(0, -1)}ies` : /(?:s|x|z|ch|sh)$/.test(w) ? `${w}es` : `${w}s`);
const pathOf = (pattern) => joinUrl(pattern.replace(/<(\w+)(?::(?:[^<>\\]|\\.)*)?>/g, '{$1}'));
const wild = (pattern, id) => new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`).test(id);

export function scanYii(files, ctx) {
  const { route, findings } = createReporter(ctx);
  const rel = (f) => relOf(f).replace(/\\/g, '/');
  const isPhp = (f) => /\.php$/i.test(rel(f)) && !isTestSource(rel(f));
  if (!files.some(f => isPhp(f) && /\bfunction\s+actions?[A-Z(]|ActiveController\b/.test(getCode(f) || '') && /\byii\\|\bcraft\\|\bhumhub\\|\bYii::/.test(getCode(f) || ''))) return findings;
  const php = phpProject(files);
  const values = createPhpValues(php);
  const { follow, text } = values;
  const caller = createPhpCaller(php, { extraAuth: ctx.project?.extraAuth || null, yii: true });

  // ── arrays that methods put together: $behaviors = parent::behaviors(); $behaviors['auth'] = [...]; return $behaviors; ──
  /** The items of an array: [{ key, e, scope, more, maybe }]; `unread` when something in it could not be told */
  const itemsOf = (e, scope, held = null, depth = 0) => {
    if (!e || depth > 12) return Object.assign([], { unread: Boolean(e) });
    if (e.k === 'var' && held?.has(e.name)) return held.get(e.name);
    const { e: x, scope: s } = follow(e, scope);
    const join = (parts) => {
      const out = [];
      for (const p of parts) for (const i of p) { const at = i.key === null ? -1 : out.findIndex(o => o.key === i.key); if (at < 0) out.push(i); else out[at] = i; }
      return Object.assign(out, { unread: parts.some(p => p.unread) });
    };
    if (x.k === 'arr') return join(x.items.map(i => i.spread ? itemsOf(i.value, s, held, depth + 1) : [{ key: i.key ? text(i.key, s) ?? GAP : null, name: i.key, e: i.value, scope: s }]));
    if ((x.k === 'call' && /^\\?array_(?:merge|merge_recursive|replace|replace_recursive|filter)$/i.test(x.fn.v || '')) || (x.k === 'scall' && x.name === 'merge')) return join(x.args.map(a => itemsOf(a.e, s, held, depth + 1)));
    if (x.k === 'bin' && x.op === '+') return join([itemsOf(x.r, s, held, depth + 1), itemsOf(x.l, s, held, depth + 1)]);
    if (x.k === 'tern') return join([x.a, x.b].map(p => itemsOf(p, s, held, depth + 1).map(i => ({ ...i, maybe: true }))));
    if ((x.k === 'scall' && x.cls.k === 'name' && /^(?:parent|self|static)$/i.test(x.cls.v)) || (x.k === 'mcall' && x.obj.name === 'this')) {
      const up = /^parent$/i.test(x.cls?.v || '');
      const from = up ? php.classOf(php.classOf(s.at || s.cls?.full, s.file)?.parent, s.file) : s.cls;
      return from ? made(from, x.name, s.cls, depth + 1) : Object.assign([], { unread: !up });
    }
    if (x.k === 'include') { const file = values.fileOf(text(x.e, s)); const back = file && php.statements(file).find(t => t.s === 'return'); return back?.e ? itemsOf(back.e, { file, cls: null, vars: new Map() }, null, depth + 1) : Object.assign([], { unread: true }); }
    return Object.assign([], { unread: !(x.k === 'name' && /^null$/i.test(x.v)) });
  };
  /** What a method that returns an array returns; [] when no class in the project has it */
  const made = (cls, name, self = cls, depth = 0) => {
    const found = php.methodOf(cls, name);
    if (!found.method || depth > 12) return Object.assign([], { outside: found.outside });
    const scope = { file: found.cls.file, cls: self, at: found.cls.full, vars: new Map() };
    const held = new Map();
    let back = null;
    const run = (list, maybe) => {
      for (const s of list || []) {
        if (s.s === 'if') { run(s.then, true); run(s.other, true); } else if (s.s === 'block' || s.s === 'try') run(s.body, maybe);
        else if (s.s === 'unset') {
          for (const { e } of s.args) if (e.k === 'idx' && e.obj.k === 'var' && held.has(e.obj.name)) { const all = held.get(e.obj.name); const key = text(e.i, scope); held.set(e.obj.name, Object.assign(maybe ? all.map(i => (i.key === key ? { ...i, maybe } : i)) : all.filter(i => i.key !== key), { unread: all.unread })); }
        } else if (s.s === 'return') { const got = itemsOf(s.e, scope, held, depth + 1); back = back ? Object.assign([...back, ...got].map(i => ({ ...i, maybe: true })), { unread: back.unread || got.unread }) : maybe ? Object.assign(got.map(i => ({ ...i, maybe: true })), { unread: got.unread }) : got; if (!maybe) return; } else if (s.s === 'expr') change(s.e, maybe);
      }
    };
    const change = (e, maybe) => {
      if (e?.k !== 'assign') return;
      if (e.l.k === 'var') { const got = itemsOf(e.r, scope, held, depth + 1); if (got.length || !got.unread || held.has(e.l.name)) held.set(e.l.name, maybe ? Object.assign([...(held.get(e.l.name) || []), ...got.map(i => ({ ...i, maybe }))], { unread: got.unread }) : got); scope.vars.set(e.l.name, { e: e.r, scope: { ...scope, vars: new Map(scope.vars) } }); return; }
      const keys = [];
      let on = e.l;
      while (on.k === 'idx') { keys.unshift(on.i ? text(on.i, scope) ?? GAP : null); on = on.obj; }
      if (on.k !== 'var' || !keys.length) return;
      const all = held.get(on.name) || [];
      const value = { key: keys[keys.length - 1], e: e.r, scope: { ...scope, vars: new Map(scope.vars) }, maybe };
      if (keys.length === 1) held.set(on.name, Object.assign([...all.filter(i => i.key === null || i.key !== value.key || maybe), value], { unread: all.unread }));
      else held.set(on.name, Object.assign(all.map(i => (i.key === keys[0] ? { ...i, more: [...(i.more || []), { ...value, key: keys[1], maybe: maybe || keys.length > 2 }] } : i)), { unread: all.unread }));
    };
    run(php.bodyOf(found.cls.file, found.method), false);
    return back || Object.assign([], { unread: true });
  };
  /** The settings of a filter: { class, only, rules, ... } */
  const settings = (item) => {
    const all = itemsOf(item.e, item.scope);
    const map = new Map(all.filter(i => i.key).map(i => [i.key, i]));
    for (const i of item.more || []) if (!i.maybe) map.set(i.key, i); else map.set(i.key, { ...i, maybe: true });
    const cls = map.get('class') || map.get('__class');
    map.full = cls ? fullName(cls.e, cls.scope) : all.length ? null : fullName(item.e, item.scope);
    map.unread = all.unread && !map.full;
    return map;
  };
  const fullName = (e, scope) => {
    const { e: x, scope: s } = follow(e, scope);
    if (x.k === 'scall' && /^class(?:Name)?$/i.test(x.name) && x.cls.k === 'name') return php.resolve(s.file, x.cls.v);
    if (x.k === 'new' && x.cls?.k === 'name') return php.resolve(s.file, x.cls.v);
    return (classNameIn(php, s.file, x) || text(x, s))?.replace(/^\\/, '') || null;
  };
  const words = (item) => { if (!item) return null; const one = text(item.e, item.scope); if (one !== null) return [one]; const all = itemsOf(item.e, item.scope); return all.unread && !all.length ? [GAP] : all.map(i => text(i.e, i.scope) ?? GAP); };

  // ── configuration: urlManager rules, and filters on the application and its modules ──
  const appOf = (path) => path.replace(/(?:^|\/)(?:controllers|modules|config)\/.*$/, '');
  const rules = [];
  const wide = []; // { app, module, item }
  const addRules = (all, app, file, group = '', via = '') => {
    for (const i of all) {
      const at = i.e.at;
      if (i.key && i.key !== GAP) {
        const said = /^((?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)(?:\s*,\s*(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS))*)\s+(.*)$/s.exec(i.key);
        const to = text(i.e, i.scope);
        if (to !== null) { for (const m of said ? said[1].split(/\s*,\s*/).filter((x, n, a) => x !== 'HEAD' || a.length === 1) : [null]) rules.push({ app, file, at, method: m, path: pathOf(`${group}/${said ? said[2] : i.key}`), to: `${via}${to}`.replace(/^\//, '') }); continue; }
      }
      const set = settings(i);
      if (/(?:^|\\)rest\\UrlRule$/.test(set.full || '') && set.get('controller')) {
        const c = set.get('controller');
        const list = itemsOf(c.e, c.scope);
        const only = words(set.get('only'));
        const except = words(set.get('except')) || [];
        const flat = set.get('pluralize');
        for (const one of list.length ? list : [c]) {
          const to = text(one.e, one.scope);
          if (!to) continue;
          const parts = to.split('/');
          const own = one !== c && one.key && one.key !== GAP ? one.key : [...parts.slice(0, -1), flat && /^(?:false|0)$/i.test(flat.e.v ?? '') ? parts.at(-1) : plural(parts.at(-1))].join('/');
          const base = `${group}/${words(set.get('prefix'))?.[0] || ''}/${own}`;
          for (const [action, method, tail] of REST_RULES) if ((!only || only.includes(action)) && !except.includes(action)) rules.push({ app, file, at, method, path: pathOf(base + tail), to: `${to}/${action}`, rest: true });
          for (const x of set.get('extraPatterns') ? itemsOf(set.get('extraPatterns').e, set.get('extraPatterns').scope) : []) {
            const [, verbs, tail] = /^([A-Z, ]+?)(?:\s+(.*))?$/.exec(x.key || '') || [null, null, x.key || ''];
            const action = text(x.e, x.scope);
            if (action) for (const m of verbs ? verbs.split(/\s*,\s*/).filter(v => v !== 'HEAD' && v !== 'OPTIONS') : [null]) rules.push({ app, file, at, method: m, path: pathOf(`${base}/${(tail || '').replace(/\{(\w+)\}/g, '<$1>')}`), to: `${to}/${action}` });
          }
        }
      } else if (/GroupUrlRule$/.test(set.full || '') && set.get('rules')) {
        const prefix = words(set.get('prefix'))?.[0] || '';
        const to = words(set.get('routePrefix'))?.[0] ?? prefix;
        addRules(itemsOf(set.get('rules').e, set.get('rules').scope), app, file, `${group}/${prefix}`, `${via}${to}/`);
      } else if (set.get('pattern') && set.get('route')) {
        const verbs = words(set.get('verb')) || [null];
        for (const m of verbs) rules.push({ app, file, at, method: m && m !== GAP ? m.toUpperCase() : null, path: pathOf(`${group}/${words(set.get('pattern'))[0]}`), to: `${via}${words(set.get('route'))[0]}`.replace(/^\//, '') });
      }
    }
  };
  const visit = (e, scope, app, module, depth = 0) => {
    if (!e || depth > 9) return;
    for (const i of itemsOf(e, scope)) {
      if (i.key === 'urlManager') { const r = settings(i).get('rules'); if (r) addRules(itemsOf(r.e, r.scope), app, scope.file); } else if (i.key === 'urlManagerRules') addRules(itemsOf(i.e, i.scope), app, scope.file);
      else if (/^as \w/.test(i.key || '')) wide.push({ app, module, item: i });
      else if (i.key === 'modules' && i.e.k === 'arr') { for (const m of itemsOf(i.e, i.scope)) if (m.key && m.e.k === 'arr') visit(m.e, m.scope, app, [...module, m.key], depth + 1); } else if (i.key === 'components' && i.e.k !== 'str') visit(i.e, i.scope, app, module, depth + 1);
    }
  };
  for (const file of php.files.filter(isPhp)) {
    const code = getCode(file) || '';
    if (!/['"](?:urlManager|urlManagerRules)['"]|['"]as \w+['"]/.test(code) || /^[ \t]*(?:abstract |final )?class /m.test(code)) continue;
    const vars = new Map();
    for (const s of php.statements(file)) {
      const scope = { file, cls: null, vars };
      const one = s.s === 'return' ? s.e : s.e?.k === 'assign' && s.e.l.k === 'var' ? s.e.r : null;
      if (one) visit(one, scope, appOf(rel(file)), []);
      if (s.e?.k === 'assign' && s.e.l.k === 'var') vars.set(s.e.l.name, { e: s.e.r, scope: { ...scope, vars: new Map(vars) } });
    }
  }

  // ── controllers ──
  const outsideBase = (cls) => { let c = cls; for (let n = 0; c && n < 9; n++) { const up = c.parent && php.classOf(c.parent, c.file); if (!up) return c.parent; c = up; } return null; };
  const controllers = [];
  for (const all of php.classes.values()) for (const c of all) {
    if (c.kind !== 'class' || !/Controller$/.test(c.name) || isTestSource(rel(c.file)) || /(?:^|\/)(?:commands|console)\//.test(rel(c.file)) || /\babstract\s+(?:\w+\s+)*class\s+$/.test((getCode(c.file) || '').slice(Math.max(0, c.at - 40), c.at))) continue;
    const cls = php.classOf(c.full, c.file);
    if (!cls || php.isA(cls, CONSOLE)) continue;
    const base = outsideBase(cls);
    const known = php.isA(cls, WEB);
    if (!known && !(/Controller$/.test(base || '') && /(?:^|\/)controllers\//.test(rel(c.file)) && [...cls.methods.values()].some(m => /^action[A-Z]/.test(m.name)))) continue;
    const path = rel(c.file);
    const modules = [...path.matchAll(/(?:^|\/)modules\/([^/]+)(?=\/)/g)].map(m => m[1]).filter(m => m !== 'controllers');
    const under = /(?:^|\/)controllers\/(.*\/)?[^/]+$/.exec(path)?.[1] || '';
    controllers.push({ cls, known, base, app: appOf(path), modules, id: [...modules, under.replace(/\/$/, ''), idOf(c.name.replace(/Controller$/, ''))].filter(Boolean).join('/') });
  }
  if (!controllers.length) return findings;

  // ── filters ──
  const names = (item) => words(item) || [];
  const has = (list, ids) => list.some(p => p !== GAP && ids.some(id => wild(p, id)));
  /** What the rules of yii\filters\AccessControl say to somebody who has not signed in */
  const byRules = (set, a) => {
    const said = set.get('rules');
    const all = said ? itemsOf(said.e, said.scope) : [];
    if (all.unread) return { state: 'partly', why: 'its rules could not be read' };
    let doubt = null;
    for (const item of all) {
      const r = settings(item);
      const actions = r.get('actions') && names(r.get('actions'));
      if (actions?.length && !actions.includes(GAP) && !has(actions, [a.action])) continue;
      const on = r.get('controllers') && names(r.get('controllers'));
      if (on?.length && !on.includes(GAP) && !has(on, [a.id])) continue;
      const verbs = r.get('verbs') && names(r.get('verbs')).map(v => v.toUpperCase());
      if (verbs?.length && a.method !== 'ANY' && !verbs.includes(a.method)) continue;
      const roles = [...(r.get('roles') ? names(r.get('roles')) : []), ...(r.get('permissions') ? names(r.get('permissions')) : [])];
      if (roles.length && !roles.includes('?') && !roles.includes(GAP)) continue;
      const allow = r.get('allow')?.e;
      const yes = allow?.k === 'name' ? /^true$/i.test(allow.v) : allow?.k === 'num' ? allow.v !== 0 : allow ? null : false;
      const unsure = item.maybe || roles.includes(GAP) || actions?.includes(GAP) || on?.includes(GAP) || r.get('matchCallback') || r.get('ips') || yes === null;
      if (!unsure) return yes ? (doubt === 'deny' ? { state: 'partly', why: 'a rule depends on more than who is calling' } : { state: 'open' }) : doubt === 'allow' ? { state: 'partly', why: 'a rule depends on more than who is calling' } : { state: 'checked' };
      doubt = yes === false && doubt !== 'allow' ? 'deny' : 'allow';
    }
    return doubt === 'allow' ? { state: 'partly', why: 'a rule depends on more than who is calling' } : { state: 'checked' };
  };
  const judgeFilter = (item, a, ids) => {
    const set = settings(item);
    const full = set.full || '';
    const label = `${full.split('\\').pop() || item.key || 'filter'}`;
    const only = set.get('only') ? names(set.get('only')) : [];
    if (only.length && !only.includes(GAP) && !has(only, ids)) return null;
    const except = set.get('except') ? names(set.get('except')) : [];
    if (has(except, ids)) return null;
    const cls = php.classOf(full, a.cls.file);
    const isOne = (re) => re.test(full) || php.isA(cls, re);
    let v;
    if (!full) return set.unread ? { label: item.key || 'a filter', state: 'partly', why: 'it could not be read' } : null;
    if (isOne(PLAIN_FILTER)) return null;
    if (isOne(/^yii\\filters\\auth\\|(?:^|\\)(?:Http(?:Bearer|Basic|Header)|QueryParam|Composite|Jwt\w*)Auth$/)) {
      const optional = set.get('optional') ? names(set.get('optional')) : [];
      const methods = set.get('authMethods') && itemsOf(set.get('authMethods').e, set.get('authMethods').scope);
      if (has(optional, ids)) return null;
      // CompositeAuth without a method lets everybody through
      v = (/CompositeAuth$/.test(full) && (!methods || (!methods.length && !methods.unread))) ? { state: 'open' } : optional.includes(GAP) ? { state: 'partly', why: 'which actions it leaves open could not be told' } : { state: 'checked' };
    } else if (/^humhub\\components\\behaviors\\AccessControl$/.test(full)) return null;
    else if (/^mdm\\admin\\components\\AccessControl$/.test(full)) { if (has(set.get('allowActions') ? names(set.get('allowActions')).map(n => n.replace(/^\//, '')) : [], [a.route])) return null; v = { state: 'checked' }; } else if (isOne(/^yii\\filters\\AccessControl$/) && !php.methodOf(cls, 'beforeAction').method) v = byRules(set, a);
    else if (cls) {
      const before = php.methodOf(cls, 'beforeAction');
      if (!before.method) return null;
      const got = caller.gate(before.cls.file, cls, before.method.params, php.bodyOf(before.cls.file, before.method), a);
      v = got.state === 'refuses' ? { state: 'checked' } : got;
    } else v = outsideGuard(full);
    if (v.state === 'open') return null;
    if (v.state === 'checked' && (item.maybe || only.includes(GAP) || except.includes(GAP))) return { label, state: 'partly', why: item.maybe ? 'it is only added under a condition' : 'the actions it is for could not be told' };
    return { label, ...v };
  };

  /** HumHub: getAccessRules() and the class in $access. Without a rule guests get in when guest access is switched on. */
  const humhub = (a) => {
    const all = made(a.cls, 'getAccessRules');
    const said = php.propOf(a.cls, 'access')?.value;
    const access = said ? fullName(said, { file: php.propOf(a.cls, 'access').cls.file, cls: a.cls, vars: new Map() }) : null;
    const plain = /^humhub\\components\\access\\ControllerAccess$/.test(access || '');
    let other = null;
    for (const item of all) {
      const fields = itemsOf(item.e, item.scope);
      const first = fields[0];
      if (!first) continue;
      const const_ = (first.key === null ? first.e : first.name);
      const name = (const_?.k === 'const' && HUMHUB_RULES[const_.name]) || (first.key === null ? text(first.e, first.scope) : first.key);
      const about = fields.find(f => f.key === 'actions') || (first.key !== null && !/^(?:permissions?|userGroup)$/.test(name) ? first : null);
      const on = about ? names(about) : [];
      if (on.length && !on.includes(GAP) && !on.includes(a.action)) continue;
      if (/^(?:login|admin|permissions?)$/.test(name)) { if (!on.includes(GAP) && !item.maybe) return { state: 'checked', label: `the access rule '${name}'` }; } else if (name === 'userGroup') { const groups = itemsOf(first.e, first.scope); if (!(groups.length ? groups : [first]).some(g => /guest/i.test(g.e.name || text(g.e, g.scope) || ''))) return { state: 'checked', label: "the access rule 'userGroup'" }; } else if (/^(?:json|post|ajax|disabledUser|unapprovedUser|denyImpersonated|guestAccess|strict)$/.test(name)) continue;
      else {
        const own = php.methodOf(a.cls, name || '');
        const got = own.method ? caller.gate(own.cls.file, a.cls, own.method.params, php.bodyOf(own.cls.file, own.method), a) : null;
        if (got?.state === 'refuses') return { state: 'checked', label: `${name}()` };
        if (got?.state === 'open') continue;
      }
      other = { state: 'partly', label: `the access rule '${name || GAP}'`, why: 'what it asks for could not be told' };
    }
    return other || (all.unread ? { state: 'partly', label: 'getAccessRules()', why: 'it could not be read' } : plain ? null : { state: 'partly', label: 'the access control of HumHub', why: 'guests are let in when guest access is switched on' });
  };

  /** Craft CMS: every action needs a session, unless $allowAnonymous names it */
  const craft = (a) => {
    const prop = php.propOf(a.cls, 'allowAnonymous');
    const scope = { file: prop?.cls.file || a.cls.file, cls: a.cls, vars: new Map() };
    const opens = (e) => {
      if (!e) return false;
      if (e.k === 'arr') return itemsOf(e, scope).some(i => (i.key === null ? [text(i.e, i.scope)] : [i.key]).some(n => n === GAP || n === null || n === '*' || idOf(n) === a.action) && (i.key === null || opens(i.e)));
      if (e.k === 'bin') return opens(e.l) || opens(e.r);
      if (e.k === 'const') return !/_NEVER$/.test(e.name);
      return e.k === 'num' ? e.v !== 0 : !/^false$/i.test(e.v ?? '');
    };
    if (prop?.value && opens(prop.value)) return null;
    const changed = ['init', 'beforeAction'].map(n => php.methodOf(a.cls, n)).some(m => m.method && !/^craft\\web\\/.test(m.cls.full) && /allowAnonymous/.test(bodyText(m)));
    return changed ? { state: 'partly', label: '$allowAnonymous', why: 'it is changed before the action runs' } : { state: 'checked', label: 'Craft asks for a session unless $allowAnonymous names the action' };
  };
  const bodyText = (found) => { const code = getCode(found.cls.file) || ''; const next = [...found.cls.methods.values()].map(m => m.at).filter(at => at > found.method.at).sort((x, y) => x - y)[0]; return code.slice(found.method.at, next ?? code.length); };

  const moduleClass = new Map();
  const moduleOf = (c, n) => {
    const root = rel(c.cls.file).split(/(?=(?:^|\/)modules\/)/).slice(0, n + 2).join('').replace(/\/controllers\/.*$/, '');
    if (!moduleClass.has(root)) { const own = [...php.classes.values()].flat().find(x => rel(x.file).replace(/\/[^/]+$/, '') === root && /Module$/.test(x.name)); moduleClass.set(root, own ? php.classOf(own.full, own.file) : null); }
    return moduleClass.get(root);
  };

  const decide = (a) => {
    let other = null;
    const take = (v, where = 'filter') => {
      if (!v || v.state === 'open') return null;
      if (v.state === 'checked') return { auth: 'protected', evidence: v.label.startsWith('Craft') ? v.label : `${where} ${v.label}`.trim() };
      other = other || { auth: 'unknown', evidence: `${where} ${v.label}: ${v.why}`.trim() };
      return null;
    };
    const mine = [a.action];
    for (const w of wide) if (w.app === a.app || !controllers.some(c => c.app === w.app)) if (w.module.every((m, i) => a.modules[i] === m)) { const got = take(judgeFilter(w.item, a, [a.route, a.route.split('/').slice(w.module.length).join('/')]), 'application filter'); if (got) return got; }
    for (let n = 0; n < a.modules.length; n++) {
      const cls = moduleOf(a, n);
      if (!cls) continue;
      const inner = a.route.split('/').slice(n + 1).join('/');
      for (const i of made(cls, 'behaviors')) { const got = take(judgeFilter(i, a, [inner, a.route]), 'module filter'); if (got) return got; }
      const before = php.methodOf(cls, 'beforeAction');
      if (before.method) { const v = caller.gate(before.cls.file, cls, before.method.params, php.bodyOf(before.cls.file, before.method), a); const got = take(v.state === 'refuses' ? { state: 'checked', label: `${cls.name}::beforeAction()` } : { ...v, label: `${cls.name}::beforeAction()` }, ''); if (got) return got; }
    }
    const all = made(a.cls, 'behaviors');
    const isHumhub = php.isA(a.cls, /^humhub\\/);
    const isCraft = php.isA(a.cls, /^craft\\web\\Controller$/);
    for (const i of [...all, ...(isCraft ? made(a.cls, 'defineBehaviors') : [])]) { const got = take(judgeFilter(i, a, mine)); if (got) return got; }
    const got = (isHumhub && take(humhub(a), '')) || (isCraft && take(craft(a), ''));
    if (got) return got;
    if (all.unread && !isCraft && !isHumhub) other = other || { auth: 'unknown', evidence: 'behaviors() could not be read as a whole' };
    const before = php.methodOf(a.cls, 'beforeAction');
    if (before.method && !/^(?:craft\\web|humhub\\components)\\/.test(before.cls.full)) {
      const v = caller.gate(before.cls.file, a.cls, before.method.params, php.bodyOf(before.cls.file, before.method), a);
      const said = take(v.state === 'refuses' ? { state: 'checked', label: `${before.cls.name}::beforeAction()` } : { ...v, label: `${before.cls.name}::beforeAction()` }, 'auth check in');
      if (said) return said;
    }
    const say = (v, where) => (v.state === 'stop' ? { auth: 'protected', evidence: `auth check in ${where}` } : v.state === 'late' ? { auth: 'unknown', evidence: `the check in ${where} comes after the change on line ${v.line}` } : v.state === 'maybe' ? { auth: 'unknown', evidence: `${where} asks about the caller, but ${v.why}` } : null);
    for (const name of ['__construct', 'init']) {
      const found = php.methodOf(a.cls, name);
      if (!found.method || /^(?:craft\\web|humhub\\components)\\/.test(found.cls.full)) continue;
      const v = say(caller.handler(found.cls.file, a.cls, [], php.bodyOf(found.cls.file, found.method), a), `${found.cls.name}::${name}()`);
      if (v?.auth === 'protected') return v;
      other = other || v;
    }
    const open = other || (a.known ? null : { auth: 'unknown', evidence: `its base class ${a.base} is not in this project` });
    if (a.method_) return say(caller.handler(a.method_.cls.file, a.cls, a.method_.method.params, php.bodyOf(a.method_.cls.file, a.method_.method), a), 'the action') || open || { auth: 'unprotected', evidence: 'no auth check found' };
    if (a.own) {
      const run = php.methodOf(php.classOf(a.own, a.cls.file), 'run');
      if (run.method) return say(caller.handler(run.cls.file, run.cls, run.method.params, php.bodyOf(run.cls.file, run.method), a), `${a.own.split('\\').pop()}::run()`) || open || { auth: 'unprotected', evidence: 'no auth check found' };
      if (!/^yii\\/.test(a.own)) return open || { auth: 'unknown', evidence: `its class ${a.own} is not in this project` };
    }
    return open || { auth: 'unprotected', evidence: 'no auth check found' };
  };

  // ── routes ──
  const seen = new Set();
  const emit = (c, action, more, at) => {
    const target = `${c.id}/${action}`;
    const verbs = (() => {
      for (const i of made(c.cls, 'behaviors')) { const set = settings(i); if (!/VerbFilter$/.test(set.full || '') || !set.get('actions')) continue; const all = itemsOf(set.get('actions').e, set.get('actions').scope); const one = all.find(x => x.key === action) || all.find(x => x.key === '*'); if (one) return names(one).map(v => v.toUpperCase()).filter(v => /^[A-Z]+$/.test(v) && v !== 'HEAD' && v !== 'OPTIONS'); }
      const own = made(c.cls, 'verbs').find(x => x.key === action);
      if (own) return names(own).map(v => v.toUpperCase()).filter(v => /^[A-Z]+$/.test(v) && v !== 'HEAD' && v !== 'OPTIONS');
      if (more.method_ && /->\s*(?:requirePostRequest|forcePostRequest)\s*\(/.test(bodyText(more.method_))) return ['POST'];
      return c.rest && REST[action] ? [REST[action]] : [];
    })();
    const mapped = rules.filter(r => r.to === target && (r.app === c.app || !controllers.some(x => x.app === r.app && `${x.id}/${action}` === target)));
    const file = more.method_?.cls.file || c.cls.file;
    const craft = php.isA(c.cls, /^craft\\web\\Controller$/);
    const ways = mapped.length ? mapped.flatMap(r => (r.method ? [r.method] : verbs.length ? verbs : ['ANY']).map(m => [m, r.path])) : (verbs.length ? verbs : ['ANY']).map(m => [m, joinUrl(craft ? 'actions' : '', target)]);
    for (const [method, path] of ways) {
      const line = lineAt(getCode(file), at);
      const id = `${c.cls.full}:${rel(file)}:${line}:${method}:${path}`;
      if (seen.has(id)) continue;
      seen.add(id);
      ctx.routedFiles?.add(file);
      const a = { ...c, ...more, action, method, path, route: target };
      route({ file, line, framework: craft ? 'Craft CMS' : php.isA(c.cls, /^humhub\\/) ? 'HumHub' : 'Yii', method, path, ...decide(a), ...(method === 'ANY' ? { mutates: a.writes } : {}), fix: craft ? 'Leave the action out of $allowAnonymous, or call $this->requireLogin() or $this->requirePermission() in it.' : FIX });
    }
  };
  for (const c of controllers) {
    c.rest = php.isA(c.cls, /^yii\\rest\\ActiveController$/);
    const done = new Set();
    // the actions of the class, of its traits and of the parents that are in the project
    const gather = (cls, depth = 0) => {
      if (!cls || depth > 8 || WEB.test(cls.full)) return;
      for (const m of cls.methods.values()) {
        const name = /^action([A-Z]\w*)$/.exec(m.name)?.[1];
        if (!name || !m.open || m.static || m.abstract || done.has(idOf(name))) continue;
        done.add(idOf(name));
        emit(c, idOf(name), { method_: { cls, method: m } }, m.at);
      }
      for (const t of cls.traits) gather(php.classOf(t, cls.file), depth + 1);
      if (cls.parent) gather(php.classOf(cls.parent, cls.file), depth + 1);
    };
    gather(c.cls);
    const listed = php.methodOf(c.cls, 'actions').method;
    const own = listed ? made(c.cls, 'actions') : [];
    if (c.rest) {
      const src = listed ? bodyText(php.methodOf(c.cls, 'actions')) : '';
      const gone = new Set([...src.matchAll(/\bunset\s*\(([^;]*)\)\s*;/g)].flatMap(m => [...m[1].matchAll(/\[\s*['"]([\w-]+)['"]\s*\]/g)].map(x => x[1])));
      const kept = !listed || /parent\s*::\s*actions/.test(src);
      if (kept) for (const action of Object.keys(REST)) if (!gone.has(action) && !done.has(action)) { done.add(action); emit(c, action, {}, c.cls.at); }
    }
    for (const i of own) {
      if (!i.key || i.key === GAP || done.has(i.key)) continue;
      const full = settings(i).full;
      if (!full || PLAIN_ACTION.test(full)) continue;
      done.add(i.key);
      emit(c, i.key, { own: full }, i.e.at ?? c.cls.at);
    }
  }
  return findings;
}
