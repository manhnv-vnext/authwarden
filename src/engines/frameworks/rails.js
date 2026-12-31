import { getCode, isTestSource, lineAt, readText } from '../../utils/fileContext.js';
import { AUTH_WORD } from './jsGuards.js';
import { relOf } from './jsSource.js';
import { createReporter, joinUrl } from './report.js';
import { createRubyCaller, nameIn, singular } from './rubyCaller.js';
import { rubyProject } from './rubySource.js';

/**
 * Ruby on Rails. Runs config/routes.rb (namespaces, scopes, resources, concerns, drawn files, engines) to
 * get the routes; collects the callbacks of a controller the way Rails does, from the parents down,
 * through concerns and through class methods of the project; and follows a request that is not signed in
 * through the callbacks and the action.
 */

const FIX = 'Add a before_action that signs the caller in, e.g. before_action :authenticate_user!, to the controller, or check the user in the action.';
const DRAW = /\.routes(?:\(\))?\s*\.\s*(?:draw|append|prepend)\b/;
const VERB = /^(?:get|post|put|patch|delete|options|head|match)$/;
const ACTIONS = { index: ['GET', ''], create: ['POST', ''], new: ['GET', '/new'], show: ['GET', '/:id'], edit: ['GET', '/:id/edit'], update: ['PATCH', '/:id'], destroy: ['DELETE', '/:id'] };
const BEFORE = /^(?:(append|prepend)_)?(before|around)_(?:action|filter)$/;
const SKIP = /^skip_(?:before|around)_(?:action|filter)$|^skip_(?:action_callback|filter)$/;
const FRAMEWORK = /^(?:::)?(?:ActionController::(?:Base|API|Metal)|AbstractController::Base)$/;
/** Controllers for somebody who has not signed in */
const SIGN_IN = /(?:^|\/)(?:sessions?|log_?ins?|sign_?ins?|sign_?ups?|registrations?|passwords?|password_resets?|confirmations?|unlocks?|omniauth\w*|oauth\w*|sso|saml|two_factor\w*|magic_links?|webhooks?|\w+_webhooks?|\w+_login|hooks|callbacks?|invitations?|locales?)$/;
/** Dashboards that come as an engine and let everybody in unless they are told not to */
const DASHBOARD = /^(?:Sidekiq::Web|Resque::Server|PgHero::Engine|Flipper::UI|GoodJob::Engine|MissionControl::Jobs::Engine|Blazer::Engine|RailsAdmin::Engine|Coverband::Reporters::Web|Delayed(?:JobWeb|::Web::Engine)|SolidErrors::Engine|RailsPerformance::Engine|ExceptionTrack::Engine|Rollout::UI::Web|Split::Dashboard|Searchjoy::Engine)/;

/** What an option of get, post, resources ... can be called; everything else is a parameter for the action */
const OPTION = /^(?:to|via|as|on|controller|action|constraints?|defaults|format|module|path|only|except|param|anchor|internal|at|shallow|concerns)$/;
const plural = (s) => (/[^aeiou]y$/.test(s) ? s.replace(/y$/, 'ies') : /(?:ss|us|is|x|ch|sh)$/.test(s) ? `${s}es` : /s$/.test(s) ? s : `${s}s`);
const under = (s) => s.replace(/::/g, '/').replace(/([a-z\d])([A-Z])|([A-Z]+)([A-Z][a-z])/g, (_, a, b, c, d) => (a ? `${a}_${b}` : `${c}_${d}`)).toLowerCase();
/** '(/locale/:locale)/orders(.:format)': the shortest URL it stands for */
const required = (path) => { let p = path; for (let q = null; q !== p;) { q = p; p = p.replace(/\([^()]*\)/g, ''); } return p; };

export function scanRails(files, ctx) {
  const drawers = files.filter(f => f.ext === '.rb' && !isTestSource(relOf(f)) && DRAW.test(readText(f)) && !/(?:^|\/)(?:spec|test)\//.test(relOf(f)));
  if (!drawers.length) return [];
  const { route, findings } = createReporter(ctx);
  const ruby = rubyProject(files);
  const gems = new Set(files.filter(f => /^(?:Gemfile(?:\.lock)?|\w[\w.-]*\.gemspec)$/.test(f.name || relOf(f).split('/').pop())).flatMap(f => [...readText(f).matchAll(/^\s*(?:gem\s*\(?\s*|\w+\.add_\w*dependency\s*\(?\s*)["']([\w-]+)["']/gm)].map(m => m[1])));
  const everything = files.filter(f => f.ext === '.rb' && !isTestSource(relOf(f)));
  const scopes = new Set();
  const caller = createRubyCaller(ruby, { extraAuth: ctx.project?.extraAuth || null, gems, scopes });
  const throttled = gems.has('rack-attack') || everything.some(f => /\bRack::Attack\b/.test(readText(f)));

  // ── config/routes.rb ──
  const routes = [];
  const drawn = new Set();
  const concerns = new Map();
  const defs = new Map();
  const drawCalls = new Map(drawers.map(f => [f, []]));
  const seek = (list, f) => {
    for (const n of list || []) {
      if (!n || typeof n !== 'object') continue;
      if (n.k === 'call' && /^(?:draw|append|prepend)$/.test(n.name) && n.block && n.obj?.k === 'call' && n.obj.name === 'routes') { drawCalls.get(f).push(n); continue; }
      for (const key of ['body', 'then', 'other', 'last', 'whens']) if (Array.isArray(n[key])) seek(n[key], f);
      if (n.block) seek(n.block.body, f);
      if (n.k === 'def') defs.set(n.name, { node: n, file: f });
      for (const a of n.args || []) if (a.e?.k === 'lambda') seek(a.e.body, f);
    }
  };
  for (const f of drawers) seek(ruby.open(f).body, f);

  /** config.api_path = '/api' in config/application.rb, or what config/environments/production.rb says instead */
  const settings = new Map();
  for (const file of ['config/application.rb', 'config/environments/production.rb']) {
    const f = everything.filter(x => relOf(x) === file || relOf(x).endsWith(`/${file}`)).sort((a, b) => relOf(a).length - relOf(b).length)[0];
    for (const m of f ? readText(f).matchAll(/^\s*config\.((?:x\.)?\w+(?:\.\w+)*)\s*=\s*(?:(["'])([^"'#]*)\2\s*(?:#.*)?$)?/gm) : []) settings.set(m[1], m[2] ? m[3] : undefined);
  }
  /** Rails.configuration.x.y or Rails.application.config.x.y: 'x.y', or null */
  const settingAt = (e) => {
    const path = [];
    for (let x = e; x?.k === 'call'; x = x.obj) { path.unshift(x.name); if (x.obj?.k === 'const') { path.unshift(x.obj.v); break; } }
    return (path.join('.').match(/^Rails\.(?:configuration|application\.config)\.(.+)$/) || [])[1] || null;
  };
  /** The name to put into a path for a part that only a running application knows: ENV['BASE'] -> :base */
  const nameless = (e) => `:${((e?.k === 'idx' ? e.args?.[0]?.e?.v : e?.k === 'const' ? e.v : e?.args?.[0]?.e?.k === 'str' ? e.args[0].e.v : e?.name) || 'value').toString().replace(/\W+/g, '_').toLowerCase()}`;

  /** The plain value of an expression in a routes file: a string, a list, a Map, or undefined */
  const lit = (e, c) => {
    switch (e?.k) {
      case 'str': case 'sym': return e.parts ? e.parts.map(p => { const v = typeof p === 'string' ? p : lit(p, c); return v === undefined ? nameless(p) : v ?? ''; }).join('') : e.v;
      case 'num': return e.v;
      case 'nil': return null;
      case 'true': return true;
      case 'false': return false;
      case 'arr': return e.items.map(x => lit(x, c));
      case 'hash': return new Map(e.items.map(a => [a.key ?? lit(a.keyE, c), lit(a.e, c)]));
      case 'call': {
        if (!e.obj && c.vars.has(e.name)) return c.vars.get(e.name);
        if (e.obj && /^(?:to_s|to_sym|freeze|to_a|dup|html_safe|strip|uniq|sort|compact)$/.test(e.name)) return lit(e.obj, c);
        if (e.obj?.k === 'const' && e.obj.v === 'ENV' && e.name === 'fetch') return e.args[1] ? lit(e.args[1].e, c) : undefined;
        if (e.obj && !e.args.length && /^(?:upcase|downcase|capitalize|pluralize|singularize|dasherize|underscore|keys|values)$/.test(e.name)) {
          const v = lit(e.obj, c);
          if (v instanceof Map) return /^(?:keys|values)$/.test(e.name) ? [...v[e.name]()] : undefined;
          const change = { upcase: (s) => s.toUpperCase(), downcase: (s) => s.toLowerCase(), capitalize: (s) => s[0].toUpperCase() + s.slice(1).toLowerCase(), pluralize: plural, singularize: singular, dasherize: (s) => s.replace(/_/g, '-'), underscore: under }[e.name];
          return typeof v === 'string' && v && change ? change(v) : undefined;
        }
        const setting = e.obj && settingAt(e);
        if (setting) return settings.get(setting);
        const own = !e.obj && defs.get(e.name);
        return own && own.node.body.length === 1 ? lit(own.node.body[0], c) : undefined;
      }
      case 'const': {
        if (c.vars.has(`::${e.v}`)) return c.vars.get(`::${e.v}`);
        const cls = c.file && ruby.open(c.file).body.find(n => n.k === 'assign' && n.l.k === 'const' && n.l.v === e.v);
        if (cls) return lit(cls.r, c);
        const parts = e.v.split('::');
        const last = parts.pop();
        const at = parts.length && ruby.classAt(parts.join('::'), c.file)?.consts.get(last);
        return at ? lit(at, c) : undefined;
      }
      case 'range': { const [a, b] = [lit(e.l, c), lit(e.r, c)]; return Number.isInteger(a) && Number.isInteger(b) && b - a < 50 ? Array.from({ length: b - a + 1 }, (_, i) => a + i) : undefined; }
      case 'bin': {
        // ENV['BASE'] || '/base'
        if (e.op === '||' || e.op === 'or') { const v = lit(e.l, c); return v === undefined || v === null || v === false ? lit(e.r, c) : v; }
        if (e.op !== '+') return undefined; const [l, r] = [lit(e.l, c), lit(e.r, c)]; return Array.isArray(l) && Array.isArray(r) ? [...l, ...r] : typeof l === 'string' && typeof r === 'string' ? l + r : typeof r === 'string' && l === undefined ? nameless(e.l) + r : typeof l === 'string' && r === undefined ? l + nameless(e.r) : undefined;
      }
      default: return undefined;
    }
  };
  const names = (v) => (v === undefined || v === null ? [] : [v].flat().filter(x => typeof x === 'string'));
  /** if Rails.env.development?: not in production, so not here */
  const inProduction = (e) => {
    if (e.k === 'un' && e.op === '!') { const v = inProduction(e.e); return v === null ? null : !v; }
    if (e.k === 'bin') { const [l, r] = [inProduction(e.l), inProduction(e.r)]; return e.op === '||' ? (l || r || (l === false && r === false ? false : null)) : e.op === '&&' ? (l === false || r === false ? false : l && r) : null; }
    return e.k === 'call' && e.obj?.k === 'call' && e.obj.name === 'env' && e.obj.obj?.v === 'Rails' && e.name.endsWith('?') ? e.name === 'production?' : null;
  };

  const optionsOf = (n, c) => {
    const out = new Map(c.with || []);
    for (const a of n.args) if (a.key !== undefined && a.key !== null) out.set(a.key, a.e); else if (a.splat === '**') { const v = a.e.k === 'hash' ? a.e : null; for (const x of v?.items || []) out.set(x.key, x.e); }
    return out;
  };
  const inScope = (c, module) => ({ ...c, module: joinUrl(c.module, module).slice(1) });

  /** Whether a constraint in front of routes only lets a signed-in user through */
  const guard = (e, c, label) => {
    if (!e || e.k === 'hash') return null;
    const v = caller.constraint(e, c.file);
    if (v.truth === false && v.why === 'caller' && !v.weak) return { state: 'checked', label };
    if (v.truth === false && v.env) return { state: 'closed', label };
    return v.why === 'unsure' ? { state: 'partly', label } : null;
  };
  const guarded = (c, g) => (g ? { ...c, guards: [...c.guards, g] } : c);
  const constrained = (c, o) => { const e = o.get('constraints') || o.get('constraint'); return e ? guarded(c, guard(e, c, 'constraints')) : c; };

  const emit = (c, n, method, path, target) => routes.push({ file: c.file, line: lineAt(getCode(c.file), n.at), method, path: joinUrl(required(joinUrl(c.base, path))), guards: c.guards, ...target });
  /** 'orders#index' seen from the scopes around it */
  const to = (c, text) => {
    const [controller, action] = text.split('#');
    return { controller: controller[0] === '/' ? controller.slice(1) : joinUrl(c.module, controller).slice(1), action };
  };

  const verb = (n, c) => {
    const o = optionsOf(n, c);
    c = constrained(c, o);
    const on = lit(o.get('on'), c);
    const at = on === 'member' && c.resource ? { ...c, base: c.resource.member } : on === 'collection' && c.resource ? { ...c, base: c.resource.collection } : on === 'new' && c.resource ? { ...c, base: `${c.resource.collection}/new` } : c;
    const methods = n.name === 'match' ? names(lit(o.get('via'), c)).map(m => (m === 'all' ? 'ANY' : m.toUpperCase())) : [n.name.toUpperCase()];
    if (!methods.length) methods.push('ANY');
    const paths = [];
    for (const a of n.args) {
      if (a.key === undefined && !a.splat) { const v = lit(a.e, c); for (const p of v === undefined ? [] : [v].flat()) paths.push([p === null ? '' : String(p), o.get('to')]); } else if (a.keyE && !OPTION.test(a.key || '')) paths.push([lit(a.keyE, c), a.e]);
    }
    const controller = o.has('controller') ? to(c, `${names(lit(o.get('controller'), c))[0] || ''}#`).controller : c.controller;
    for (const [path, target] of paths) {
      if (typeof path !== 'string') continue;
      const where = o.has('path') ? names(lit(o.get('path'), c))[0] ?? path : path;
      // get 'inbox', to: 'orders#index', filter: 'new': params[:filter] is 'new'
      const fixed = [...(o.has('defaults') ? lit(o.get('defaults'), c) || [] : []), ...[...o].filter(([k]) => !OPTION.test(k)).map(([k, e]) => [k, lit(e, c)])].filter(([, v]) => typeof v === 'string');
      const add = (t) => { for (const m of methods) emit(at, n, m, where, fixed.length ? { ...t, defaults: new Map(fixed) } : t); };
      const text = target ? lit(target, c) : undefined;
      if (typeof text === 'string') { add(text.includes('#') ? to(c, text) : { controller, action: text }); continue; }
      if (target?.k === 'call' && (target.name === 'redirect' || (!target.obj && defs.has(target.name)))) { add({ away: true }); continue; }
      if (target?.k === 'lambda') { add({ page: true }); continue; }
      if (target) { add({ app: target.k === 'const' ? target.v : 'the target' }); continue; }
      const action = names(lit(o.get('action'), c))[0];
      const plain = path.replace(/^\//, '');
      // delete :destroy in a collection or member block: the path of the resource itself
      if (!action && c.resource && !o.has('path') && /^(?:index|create|new|show|update|destroy)$/.test(path) && (on || c.level || c.resource.single)) {
        const spot = on || c.level || 'member';
        for (const m of methods) emit({ ...c, base: spot === 'new' ? `${c.resource.collection}/new` : c.resource[spot] }, n, m, '', { controller, action: path });
        continue;
      }
      if (action) add({ controller, action });
      else if (controller && !(plain.includes('/') && !c.resource && !c.controller)) add({ controller, action: plain.replace(/[-/]/g, '_') });
      else if (plain.includes('/')) add(to(c, plain.replace(/\/([^/]*)$/, '#$1')));
      // get 'dashboard' in namespace :admin: AdminController
      else if (c.module) add({ controller: c.module, action: plain.replace(/-/g, '_') });
    }
  };

  const resources = (n, c) => {
    const o = optionsOf(n, c);
    c = constrained(c, o);
    const single = n.name === 'resource';
    if (o.has('module')) c = inScope(c, names(lit(o.get('module'), c))[0] || '');
    for (const a of n.args) {
      if (a.key !== undefined || a.splat) continue;
      for (const name of names(lit(a.e, c))) {
        const path = o.has('path') ? lit(o.get('path'), c) ?? name : name;
        const param = names(lit(o.get('param'), c))[0] || 'id';
        const controller = to(c, `${o.has('controller') ? names(lit(o.get('controller'), c))[0] ?? '' : single ? plural(name) : name}#`).controller;
        const collection = joinUrl(c.base, path);
        const member = single ? collection : `${collection}/:${param}`;
        const nested = single ? collection : `${collection}/:${singular(name.split('/').pop())}_${param}`;
        const only = o.has('only') ? names(lit(o.get('only'), c)) : null;
        const except = names(lit(o.get('except'), c));
        for (const [action, [method, tail]] of Object.entries(ACTIONS)) {
          if ((single && action === 'index') || (only && !only.includes(action)) || except.includes(action)) continue;
          emit({ ...c, base: collection }, n, method, single ? tail.replace('/:id', '') : tail.replace(':id', `:${param}`), { controller, action, implied: !only, other: single && !o.has('controller') ? to(c, `${name}#`).controller : null });
        }
        const inner = { ...c, base: nested, controller, with: null, resource: { collection, member, nested, single }, level: null };
        for (const x of names(lit(o.get('concerns'), c))) if (concerns.has(x)) walk(concerns.get(x).body, inner);
        if (n.block) walk(n.block.body, inner);
      }
    }
  };

  const mount = (n, c) => {
    const o = optionsOf(n, c);
    let app = n.args.find(a => a.key === undefined && !a.splat)?.e;
    let at = o.has('at') ? lit(o.get('at'), c) : null;
    const pair = n.args.find(a => a.keyE);
    if (!app && pair) { app = pair.keyE; at = lit(pair.e, c); }
    const base = app;
    while (app?.k === 'call' && app.obj) app = app.obj;
    const name = app?.k === 'const' ? app.v.replace(/^::/, '') : null;
    if (!name || typeof at !== 'string') return;
    c = constrained(c, o);
    const inner = { ...c, base: joinUrl(c.base, at), module: '', controller: null, resource: null, with: null };
    const engine = [...drawCalls].flatMap(([f, calls]) => calls.map(x => [f, x])).filter(([, x]) => x.obj.obj?.k === 'const' && (x.obj.obj.v === name || x.obj.obj.v.endsWith(`::${name}`)));
    // The same engine can be mounted at several places
    if (engine.length) { for (const [f, x] of engine) if (!(c.engines || []).includes(x)) { drawn.add(x); walk(x.block.body, { ...inner, file: f, module: moduleOf(name, f), engines: [...(c.engines || []), x] }); } return; }
    (ctx.rackMounts ||= []).push({ name, base: joinUrl(c.base, at), file: c.file, guards: c.guards });
    if (DASHBOARD.test(name) || DASHBOARD.test(base?.v || '')) emit({ ...c, base: '' }, n, 'ANY', joinUrl(c.base, at), { dashboard: name });
    // mount LetterOpenerWeb::Engine, mount ActionCable.server: it answers there, and its code is in a gem
    else if (!ruby.classAt(name, c.file)) emit({ ...c, base: '' }, n, 'ANY', joinUrl(c.base, at), { app: name });
  };
  /** isolate_namespace Shop: the controllers of the engine are in Shop:: */
  const moduleOf = (name, f) => {
    const engine = ruby.classAt(name, f);
    const call = engine?.calls.find(x => x.e.name === 'isolate_namespace');
    return call?.e.args[0]?.e.v ? under(call.e.args[0].e.v.replace(/^::/, '')) : '';
  };

  const devise = (n, c) => {
    const o = optionsOf(n, c);
    const scope = names(lit(n.args[0]?.e, c))[0];
    if (!scope) return;
    scopes.add(singular(scope.split('/').pop()));
    const mine = lit(o.get('controllers'), c);
    const path = joinUrl(c.base, lit(o.get('path'), c) ?? lit(o.get('at'), c) ?? scope.toLowerCase());
    const table = { sessions: [['POST', '/sign_in', 'create'], ['DELETE', '/sign_out', 'destroy']], registrations: [['POST', '', 'create'], ['PATCH', '', 'update'], ['DELETE', '', 'destroy']], passwords: [['POST', '/password', 'create'], ['PATCH', '/password', 'update']], confirmations: [['POST', '/confirmation', 'create']], unlocks: [['POST', '/unlock', 'create']] };
    const called = o.has('path_names') ? lit(o.get('path_names'), c) : null;
    const renamed = (tail) => tail.replace(/^\/(\w+)/, (all, x) => { const v = called instanceof Map ? called.get(x) : undefined; return typeof v === 'string' ? `/${v}` : all; });
    const skip = names(lit(o.get('skip'), c));
    const only = o.has('only') ? names(lit(o.get('only'), c)) : null;
    for (const [part, list] of Object.entries(table)) {
      if (skip.includes(part) || skip.includes('all') || (only && !only.includes(part))) continue;
      const own = mine instanceof Map ? mine.get(part) : undefined;
      if (part !== 'sessions' && !own) continue;
      const controller = typeof own === 'string' ? to(c, own).controller : c.module ? `${c.module}/${part}` : `devise/${part}`;
      for (const [method, tail, action] of list) emit({ ...c, base: '' }, n, method, `${path}${renamed(tail)}`, { controller: ruby.classAtPath(`${controller}_controller`, c.file) ? controller : `devise/${part}`, action });
    }
  };

  const walk = (body, c) => { for (const n of body || []) statement(n, c); };
  const statement = (n, c) => {
    if (n.k === 'if') { const v = inProduction(n.cond); if (v !== false) walk(n.then, c); if (v !== true) walk(n.other, c); return; }
    if (n.k === 'begin' || n.k === 'seq') return walk(n.body, c);
    if (n.k === 'def') { defs.set(n.name, { node: n, file: c.file }); return; }
    if (n.k === 'assign') { if ((n.l.k === 'call' && !n.l.obj) || n.l.k === 'const') c.vars.set(n.l.k === 'const' ? `::${n.l.v}` : n.l.name, lit(n.r, c)); return; }
    // names << 'x'
    if (n.k === 'bin' && n.op === '<<' && n.l.k === 'call' && !n.l.obj && c.vars.has(n.l.name)) {
      const [l, r] = [c.vars.get(n.l.name), lit(n.r, c)];
      c.vars.set(n.l.name, Array.isArray(l) && r !== undefined ? [...l, r] : typeof l === 'string' && typeof r === 'string' ? l + r : undefined);
      return;
    }
    if (n.k !== 'call') return;
    const inside = (more = {}) => walk(n.block?.body, { ...c, with: null, ...more });
    const first = () => lit(n.args.find(a => a.key === undefined && !a.splat)?.e, c);
    if (n.obj) {
      if (/^each(?:_with_index|_pair)?$/.test(n.name) && n.block) {
        const over = lit(n.obj, c);
        const params = (n.block.params || []).flatMap(p => (p.items ? p.items : [p]));
        const items = over instanceof Map ? [...over] : Array.isArray(over) ? over.map((x, i) => (n.name === 'each_with_index' ? [x, i] : params.length > 1 && Array.isArray(x) ? x : [x])) : [[]];
        for (const item of items) { const vars = new Map(c.vars); params.forEach((p, i) => { if (item[i] !== undefined) vars.set(p.name, item[i]); }); walk(n.block.body, { ...c, vars }); }
        return;
      }
      // mapper.get, or the parameter of with_options
      if (!(n.obj.k === 'call' && !n.obj.args.length && !n.obj.obj) && n.obj.k !== 'self') { if (n.block) inside(); return; }
    }
    const own = !n.obj && defs.get(n.name);
    if (own) {
      const vars = new Map(c.vars);
      own.node.params.forEach((p, i) => { const a = p.key ? n.args.find(x => x.key === p.name) : n.args[i]; if (a) vars.set(p.name, lit(a.e, c)); });
      walk(own.node.body, { ...c, vars });
      if (n.block) inside();
      return;
    }
    if (VERB.test(n.name)) return verb(n, c);
    switch (n.name) {
      case 'resources': case 'resource': return resources(n, c);
      case 'namespace': {
        const o = optionsOf(n, c);
        const name = names(first())[0] || '';
        const d = constrained(c, o);
        return walk(n.block?.body, { ...inScope(d, o.has('module') ? lit(o.get('module'), c) || '' : name), base: joinUrl(c.base, o.has('path') ? lit(o.get('path'), c) || '' : name), controller: null, resource: null, with: null });
      }
      case 'scope': {
        const o = optionsOf(n, c);
        const parts = n.args.filter(a => a.key === undefined && !a.splat).map(a => lit(a.e, c)).flat().filter(x => typeof x === 'string');
        if (o.has('path')) parts.push(lit(o.get('path'), c) || '');
        let d = constrained(c, o);
        if (o.has('module')) d = inScope(d, lit(o.get('module'), c) || '');
        return walk(n.block?.body, { ...d, base: joinUrl(c.base, ...parts), with: null, ...(o.has('controller') ? { controller: to(d, `${lit(o.get('controller'), c)}#`).controller } : {}) });
      }
      case 'controller': return inside({ controller: to(c, `${names(first())[0]}#`).controller });
      case 'constraints': { const a = n.args[0]; return walk(n.block?.body, a && a.key === undefined ? guarded(c, guard(a.e, c, 'constraints')) : c); }
      case 'authenticate': return inside({ guards: [...c.guards, { state: 'checked', label: 'authenticate' }] });
      case 'authenticated': return inside({ guards: [...c.guards, { state: 'checked', label: 'authenticated' }] });
      case 'member': return c.resource ? inside({ base: c.resource.member, level: 'member' }) : inside();
      case 'collection': return c.resource ? inside({ base: c.resource.collection, level: 'collection' }) : inside();
      case 'new': return c.resource ? inside({ base: `${c.resource.collection}/new`, level: 'new' }) : inside();
      case 'concern': { const name = names(first())[0]; if (name && n.block) concerns.set(name, n.block); return undefined; }
      case 'concerns': for (const a of n.args) if (a.key === undefined) for (const x of names(lit(a.e, c))) if (concerns.has(x)) walk(concerns.get(x).body, c); return undefined;
      case 'with_options': return walk(n.block?.body, { ...c, with: optionsOf(n, c) });
      case 'draw': {
        // draw :admin, draw 'admin/users', draw [:admin, :users]: under config/routes of the application, also from a drawn file
        const list = first();
        const name = names(list).join('/');
        const dir = relOf(c.file).replace(/[^/]*$/, '');
        const root = dir.replace(/(^|\/)config\/routes\/.*$/, '$1config/');
        const f = name && [`${root}routes/${name}.rb`, `${dir}routes/${name}.rb`, `${dir}${name}.rb`].map(p => files.find(x => relOf(x) === p)).find(Boolean);
        const chain = c.chain || [];
        return f && !chain.includes(f) ? walk(ruby.open(f).body, { ...c, file: f, chain: [...chain, f], vars: new Map() }) : undefined;
      }
      case 'root': { const o = optionsOf(n, c); const text = o.has('to') ? lit(o.get('to'), c) : first(); if (typeof text === 'string' && text.includes('#')) emit(c, n, 'GET', '', to(c, text)); return undefined; }
      case 'mount': return mount(n, c);
      case 'devise_for': case 'mount_devise_token_auth_for': return devise(n, c);
      case 'use_doorkeeper': {
        const o = optionsOf(n, c);
        const at = joinUrl(c.base, names(lit(o.get('scope'), c))[0] ?? 'oauth');
        for (const [method, tail, action] of [['POST', 'token', 'create'], ['POST', 'revoke', 'revoke'], ['POST', 'introspect', 'introspect']]) emit({ ...c, base: at }, n, method, tail, { controller: 'doorkeeper/tokens', action });
        for (const method of ['GET', 'POST', 'DELETE']) emit({ ...c, base: at }, n, method, 'authorize', { app: 'Doorkeeper' });
        return undefined;
      }
      case 'direct': case 'resolve': case 'use_doorkeeper_openid_connect': return undefined;
      default: return n.block ? inside() : undefined;
    }
  };
  const top = (f) => ({ file: f, base: '', module: '', controller: null, resource: null, with: null, guards: [], vars: new Map() });
  const isEngine = (x) => x.obj.obj?.k === 'const' && /Engine$/.test(x.obj.obj.v);
  // The application first: it says where the engines are mounted
  for (const engines of [false, true]) for (const [f, calls] of drawCalls) for (const x of calls) {
    if (isEngine(x) !== engines || drawn.has(x)) continue;
    drawn.add(x);
    walk(x.block.body, { ...top(f), module: engines ? moduleOf(x.obj.obj.v, f) : '' });
  }

  // ── the callbacks of a controller ──
  const listOf = (v) => (!v || v.nul ? [] : v.items || [v]);
  const namesOf = (v) => { if (!v) return null; const all = listOf(v).map(nameIn); return all.some(x => x === null) || (v.items && !v.known) ? 'unread' : all; };
  const options = (kw) => ({ only: namesOf(kw.get('only')), except: namesOf(kw.get('except')), ifs: listOf(kw.get('if')), unlesses: listOf(kw.get('unless')) });
  const covers = (o, action) => (o.only === 'unread' || o.except === 'unread' ? null : (!o.only || o.only.includes(action)) && !(o.except || []).includes(action));

  /** Adds what one macro says to the callbacks; true when it was one */
  const apply = (list, name, args, cls, line) => {
    const o = options(args.kw);
    o.ifs = [...o.ifs, ...(args.conds || []).filter(x => x[1]).map(x => x[0])];
    o.unlesses = [...o.unlesses, ...(args.conds || []).filter(x => !x[1]).map(x => x[0])];
    const base = { ...o, skips: [], file: cls.file, line };
    const add = (cb, first) => {
      if (cb.name) { const old = list.findIndex(x => x.name === cb.name && x.around === cb.around); if (old >= 0) list.splice(old, 1); }
      if (first) list.unshift(cb); else list.push(cb);
    };
    const m = BEFORE.exec(name);
    if (m) {
      const around = m[2] === 'around';
      const what = [...args.pos, ...(args.block?.fn ? [args.block] : [])];
      for (const w of what) {
        const named = nameIn(w);
        if (named) add({ ...base, name: named, around, label: `${name} :${named}` }, m[1] === 'prepend');
        else if (w.fn) add({ ...base, fn: w.fn, env: w.env, around, label: `${name} with a block` }, m[1] === 'prepend');
        else if (w.klass) add({ ...base, klass: w.klass, around, label: `${name} ${w.klass.name}` }, m[1] === 'prepend');
        else if (AUTH_WORD.test(w.name || '')) add({ ...base, name: w.name, around, label: `${name} ${w.name}` }, m[1] === 'prepend');
      }
      return true;
    }
    if (SKIP.test(name)) {
      for (const w of args.pos) { const named = nameIn(w); list.forEach((cb, i) => { if (named && cb.name === named) list[i] = { ...cb, skips: [...cb.skips, o] }; }); }
      return true;
    }
    if (name === 'http_basic_authenticate_with') { add({ ...base, stops: true, label: name }); return true; }
    if (name === 'load_and_authorize_resource' || name === 'authorize_resource') { add({ ...base, cancan: nameIn(args.kw.get('class')) || args.kw.get('class')?.name || (nameIn(args.pos[0]) || '').replace(/(?:^|_)([a-z])/g, (_, x) => x.toUpperCase()) || cls.name.replace(/Controller$/, '').replace(/ies$/, 'y').replace(/s$/, ''), label: name }); return true; }
    if (name === 'rate_limit') { list.limits = [...(list.limits || []), o]; return true; }
    return /^(?:after|append_after|prepend_after|skip_after)_(?:action|filter)$|^(?:helper_method|helper|layout|rescue_from|private|protected|public|attr_\w+|include|extend|prepend|protect_from_forgery|class_attribute|delegate|respond_to|skip_forgery_protection)$/.test(name);
  };
  const conditions = (conds, cls) => {
    const out = [];
    for (const [e, held] of conds) {
      const v = inProduction(e) === null ? caller.macro(cls, e, null) : { truth: inProduction(e), known: true };
      if (v.truth === null) out.push([{ ...v, known: false, fn: null }, held]); else if (v.truth !== held) return null;
    }
    return out;
  };
  const body = (list, calls, cls, extra = null) => {
    for (const { e, conds = [] } of calls) {
      const when = conditions(conds, cls);
      if (!when) continue;
      if (e.k === 'assign') { caller.macro(cls, e, null); continue; }
      const { name } = e;
      if ((name === 'include' || name === 'prepend') && !e.obj) { for (const a of [...e.args].reverse()) if (a.e.k === 'const') mixin(list, ruby.classOf(a.e.v, cls.scopes, cls.file), cls, 0); continue; }
      if (name === 'with_options' && e.block) { body(list, e.block.body.filter(x => x.k === 'call').map(x => ({ e: { ...x, obj: null }, conds })), cls, caller.argsOf(cls, e).kw); continue; }
      if (e.obj && !(e.obj.k === 'self')) continue;
      const line = lineAt(getCode(cls.file), e.at);
      if (BEFORE.test(name) || SKIP.test(name) || /^(?:http_basic_authenticate_with|load_and_authorize_resource|authorize_resource|rate_limit)$/.test(name)) {
        const args = caller.argsOf(cls, e);
        if (extra) for (const [k, v] of extra) if (!args.kw.has(k)) args.kw.set(k, v);
        apply(list, name, { ...args, conds: when }, cls, line);
      } else if (caller.classMethodOf(cls, name)) caller.macro(cls, e, (n, args) => apply(list, n, { ...args, conds: when }, cls, line));
    }
  };
  /** include Authentication: its `included do ... end`, or def self.included(base) */
  const mixin = (list, mod, cls, depth) => {
    if (!mod || depth > 6) return;
    for (const { e } of mod.calls) {
      if (e.name === 'include' && !e.obj) for (const a of e.args) if (a.e.k === 'const') mixin(list, ruby.classOf(a.e.v, mod.scopes, mod.file), cls, depth + 1);
      if (e.name === 'included' && e.block) inBase(list, e.block.body, mod, cls);
    }
    const old = mod.own.get('included');
    if (old) for (const n of old.body) if (n.k === 'call' && n.obj?.k === 'call' && n.obj.name === old.params[0]?.name) {
      if (/^(?:class_eval|instance_eval|class_exec)$/.test(n.name) && n.block) inBase(list, n.block.body, mod, cls);
      else if (n.name === 'send') inBase(list, [{ ...n, obj: null, name: n.args[0]?.e.v || '', args: n.args.slice(1) }], mod, cls);
      else inBase(list, [{ ...n, obj: null }], mod, cls);
    }
  };
  const inBase = (list, nodes, mod, cls) => {
    const calls = [];
    const flat = (ns, conds) => { for (const n of ns) if (n.k === 'if') { flat(n.then, [...conds, [n.cond, true]]); flat(n.other || [], [...conds, [n.cond, false]]); } else if (n.k === 'call') calls.push({ e: n, conds }); };
    flat(nodes, []);
    // The names in it are looked up from the module, the class methods from the class that includes it
    body(list, calls, { ...mod, own: new Map([...cls.own, ...mod.own]), parent: cls.parent, calls: [...mod.calls, ...cls.calls] });
  };
  const callbacks = new Map();
  const callbacksOf = (cls) => {
    if (!callbacks.has(cls)) {
      const parent = caller.parentOf(cls);
      const above = parent ? callbacksOf(parent) : [];
      const list = above.slice();
      list.limits = above.limits;
      callbacks.set(cls, list);
      body(list, cls.calls, cls);
    }
    return callbacks.get(cls);
  };
  const UNREAD = { truth: null, why: 'unsure' };
  /** The callbacks that run before an action */
  const before = (cls, action) => callbacksOf(cls).flatMap(cb => {
    const on = covers(cb, action);
    if (on === false) return [];
    if (on && !cb.skips.length) return [cb];
    const out = { ...cb, ifs: [...cb.ifs], unlesses: [...cb.unlesses] };
    if (on === null) out.ifs.push(UNREAD);
    for (const s of cb.skips) {
      const skipped = covers(s, action);
      if (skipped === false) continue;
      if (skipped === null) out.ifs.push(UNREAD); else if (!s.ifs.length && !s.unlesses.length) return [];
      out.unlesses.push(...s.ifs);
      out.ifs.push(...s.unlesses);
    }
    if (out.ifs.length === cb.ifs.length && out.unlesses.length === cb.unlesses.length) return [cb];
    // The same callback under the same conditions is the same object, whatever the action
    const same = (cb.made = cb.made || []).find(x => ['ifs', 'unlesses'].every(k => x[k].length === out[k].length && x[k].every((y, i) => y === out[k][i])));
    if (!same) cb.made.push(out);
    return [same || out];
  });

  // ── the verdict on each route ──
  const memo = new Map();
  const judge = (r) => {
    const cls = (r.controller && ruby.classAtPath(`${r.controller}_controller`, r.file)) || (r.other && ruby.classAtPath(`${r.other}_controller`, r.file)) || null;
    const name = `${r.controller}#${r.action}`;
    if (!cls) return /^(?:devise|devise_token_auth|doorkeeper|devise_invitable)\//.test(r.controller || '') ? { auth: 'unprotected', evidence: 'comes with Devise', open: true } : /^(?:rails|active_storage|action_mailbox)\//.test(r.controller || '') ? { auth: 'unprotected', evidence: 'comes with Rails', harmless: true } : { auth: 'unknown', evidence: `the code of ${name} is not in this project` };
    const key = `${cls.full}|${relOf(cls.file)}|${r.action}|${r.method}|${r.defaults ? [...r.defaults] : ''}`;
    if (memo.has(key)) return memo.get(key);
    const m = caller.methodOf(cls, r.action);
    const parents = caller.ancestors(cls).outside.filter(x => /Controller$|^Devise/.test(x) && !FRAMEWORK.test(x));
    let v;
    // An action that is not there answers 404, or shows a page
    if (!m && !parents.length && r.implied) v = null;
    else {
      const run = caller.request(cls, before(cls, r.action), m, { method: r.method, path: r.path, action: r.action, controller: r.controller, defaults: r.defaults });
      const by = run.by?.label;
      if (run.state === 'stop') v = { auth: 'protected', evidence: by || 'auth check in the action' };
      else if (run.state === 'late') v = { auth: 'unknown', evidence: run.after ? `the action goes on after it has refused the caller, and makes a change on line ${lineAt(getCode(run.file), run.at)}` : `the check in the action comes after the change on line ${lineAt(getCode(run.file), run.at)}` };
      else if (run.state === 'maybe') v = { auth: 'unknown', evidence: `${by ? `${by}:` : run.why.startsWith('the action') ? '' : 'the action asks about the caller, but'} ${run.why}`.trim() };
      else if (!m && parents.some(x => /^Devise|DeviseTokenAuth/.test(x))) v = /registrations?$/.test(r.controller) && /^(?:edit|update|destroy)$/.test(r.action) ? { auth: 'protected', evidence: 'authenticate_scope! of Devise' } : { auth: 'unprotected', evidence: 'comes with Devise', open: true };
      else if (!m && parents.length) v = { auth: 'unknown', evidence: `the code of ${parents[0]} is not in this project` };
      else if (parents.length && !parents.some(x => /^Devise|DeviseTokenAuth/.test(x)) && run.state === 'open') v = { auth: 'unknown', evidence: `it inherits from ${parents[0]}, which is not in this project and may check the caller` };
      else v = { auth: 'unprotected', evidence: 'no auth check found', harmless: !m || (run.away && r.method === 'GET') };
      const limits = callbacksOf(cls).limits || [];
      v.limited = limits.some(o => covers(o, r.action) !== false);
    }
    memo.set(key, v);
    return v;
  };

  // /groups/:name/settings of a single-page application, answered by the same action as /groups/:name
  const pages = new Map();
  for (const r of routes) if (r.method === 'GET' && r.controller) { const key = `${r.controller}#${r.action}`; if (!pages.has(key)) pages.set(key, []); pages.get(key).push(r.path); }
  const samePage = (r) => r.method === 'GET' && (pages.get(`${r.controller}#${r.action}`) || []).some(p => p !== '/' && r.path.startsWith(`${p}/`));

  /** config.mission_control.jobs.base_controller_class = "AdminController": the callbacks of that controller run before a dashboard */
  const bases = new Map();
  const told = new Map();
  const mentioned = (name, look) => { if (!told.has(name)) told.set(name, look()); return told.get(name); };
  const baseOf = (short) => { if (!bases.has(short)) bases.set(short, findBase(short)); return bases.get(short); };
  const findBase = (short) => {
    const snake = under(short);
    for (const f of everything) {
      const m = new RegExp(`\\b(?:${short}\\b[\\w:.]*|${snake}(?:\\.\\w+)*)\\.(?:base|parent)_controller(?:_class)?(?:_name)?\\s*=\\s*["']:{0,2}([\\w:]+)["']`).exec(readText(f));
      if (m) return ruby.classOf(m[1]);
    }
    return null;
  };

  for (const r of routes) {
    if (r.guards.some(g => g.state === 'closed')) continue; // only there in development or in tests
    const checked = r.guards.find(g => g.state === 'checked');
    const partly = r.guards.find(g => g.state === 'partly');
    let v;
    if (checked) v = { auth: 'protected', evidence: `${checked.label} in the routes` };
    else if (r.dashboard) {
      const short = r.dashboard.split('::')[0];
      const base = baseOf(short);
      const run = base && caller.request(base, before(base, 'index'), null, { method: 'GET', path: r.path, action: 'index', controller: null });
      const known = mentioned(r.dashboard, () => everything.some(f => new RegExp(`\\b${r.dashboard.replace(/::Engine$/, '')}\\b[\\s\\S]{0,40}?(?:\\.use|\\.config|\\.register|\\.setup|_controller|authenticat)|\\b${short}[\\w:]*(?:\\.configure|\\.base_controller_class|\\.set\\s)`).test(readText(f))));
      v = run?.state === 'stop' ? { auth: 'protected', evidence: `${run.by?.label || 'a callback'} of ${base.full}` } : known ? { auth: 'unknown', evidence: `${r.dashboard} is configured elsewhere in the project, and may ask for a password there` } : { auth: 'unprotected', evidence: `${r.dashboard} is mounted without a check` };
    } else if (r.away || r.page) v = { auth: 'unprotected', evidence: r.away ? 'redirect' : 'answered in the routes file', harmless: true };
    else if (r.app || !r.controller || !r.action) v = r.app ? { auth: 'unknown', evidence: `${r.app} is a Rack application of its own` } : null;
    else v = judge(r);
    if (!v) continue;
    if (partly && v.auth === 'unprotected') v = { ...v, auth: 'unknown', evidence: `${partly.label} in the routes: it could not be shown to turn callers away` };
    route({ file: r.file, line: r.line, framework: 'Rails', method: r.method, path: r.path, auth: v.auth, evidence: v.evidence, fix: FIX, harmless: v.harmless || Boolean(r.app) || (v.auth === 'unprotected' && samePage(r)), limited: throttled || v.limited || v.auth === 'protected', open: v.open || (r.controller ? SIGN_IN.test(r.controller) || SIGN_IN.test(r.action) : false), ...(r.dashboard ? { mutates: true } : {}) });
  }
  return findings;
}
