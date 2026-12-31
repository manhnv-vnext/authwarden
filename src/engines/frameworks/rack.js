import { getCode, isTestSource, lineAt, readText } from '../../utils/fileContext.js';
import { safeRegex } from '../../utils/safeRegex.js';
import { relOf } from './jsSource.js';
import { createReporter, joinUrl } from './report.js';
import { createRubyCaller, singular } from './rubyCaller.js';
import { rubyProject } from './rubySource.js';

/**
 * Ruby without Rails: Sinatra, Padrino, Grape, Roda and Hanami. The body of an application is run to get
 * its routes, with the filters, namespaces and mounts around each of them; config.ru and the routes of a Rails
 * application say where an application is served. Whether a caller who has not signed in gets to the end of
 * a route is a question for rubyCaller.js, as it is for a controller of Rails.
 */

const FIX = {
  Sinatra: 'Add a before filter that signs the caller in, e.g. before { halt 401 unless current_user }, or check the user in the route.',
  Padrino: 'Add a before filter that signs the caller in, e.g. before { halt 401 unless current_account }, or check the account in the route.',
  Grape: 'Call the helper that signs the caller in before the route, e.g. before { authenticate! }, or in the route itself.',
  Roda: 'Check the caller in the routing tree before this route, e.g. rodauth.require_authentication.',
  Hanami: 'Add a before callback that signs the caller in, e.g. before :authenticate_user!, to the action.'
};
const VERB = /^(?:get|post|put|patch|delete|options|head|link|unlink)$/;
const PRODUCTION = /^production$/;
const BASES = [
  ['Sinatra', /^(?:::)?Sinatra::(?:Base|Application)$/],
  ['Padrino', /^(?:::)?Padrino::Application$/],
  ['Grape', /^(?:::)?Grape::API(?:::Instance)?$/],
  ['Roda', /^(?:::)?Roda$/],
  ['Hanami', /^(?:::)?Hanami::(?:Routes|Application::Routes)$/]
];
const AUTH_MIDDLEWARE = /auth|jwt|token|session_guard|protect(?!ion$)|login|doorkeeper|warden|saml|oauth|cas\b|api_?key/i;
/** Prepares a session or a protocol, and lets everybody through */
const NOT_A_CHECK = /^(?:::)?(?:Rack::(?:Session|Protection|Attack|MethodOverride|OAuth2::Server)\b|OmniAuth|Warden::(?:Manager|JWTAuth)|ActionDispatch)/;
const HANAMI_ACTIONS = { index: ['GET', ''], new: ['GET', '/new'], create: ['POST', ''], show: ['GET', '/:id'], edit: ['GET', '/:id/edit'], update: ['PATCH', '/:id'], destroy: ['DELETE', '/:id'] };
const UNREAD = { truth: null, why: 'unsure' };

const callNode = (name, args = [], obj = null, at = 0) => ({ k: 'call', obj, name, args: args.map(e => ({ e })), at });
const setNode = (name, r) => ({ k: 'assign', op: '=', at: r.at || 0, l: callNode(name, [], null, r.at || 0), r });
const strNode = (v) => ({ k: 'str', at: 0, v, parts: null });
const under = (s) => s.replace(/::/g, '/').replace(/([a-z\d])([A-Z])|([A-Z]+)([A-Z][a-z])/g, (_, a, b, c, d) => (a ? `${a}_${b}` : `${c}_${d}`)).toLowerCase();
const camel = (s) => s.replace(/(?:^|_)([a-z0-9])/g, (_, c) => c.toUpperCase());

export function scanRack(files, ctx) {
  const wanted = /\b(?:Sinatra|Padrino|Grape::API|Roda|Hanami)\b|\brequire\s*\(?\s*["']sinatra/;
  const isRuby = (f) => /^\.r[bu]$/.test(f.ext) && !isTestSource(relOf(f)) && !/(?:^|\/)(?:spec|test)\//.test(relOf(f));
  if (!files.some(f => isRuby(f) && wanted.test(readText(f)))) return [];
  const { route, findings } = createReporter(ctx);
  const ruby = rubyProject(files);
  const nameOf = (f) => relOf(f).split('/').pop();
  const dirOf = (f) => relOf(f).replace(/[^/]*$/, '');
  const gemfiles = files.filter(f => /^(?:Gemfile(?:\.lock)?|gems\.rb|\w[\w.-]*\.gemspec)$/.test(nameOf(f)));
  const gems = new Set(gemfiles.flatMap(f => [...readText(f).matchAll(/^\s*(?:gem\s*\(?\s*|\w+\.add_\w*dependency\s*\(?\s*)["']([\w-]+)["']/gm)].map(m => m[1])));
  const caller = createRubyCaller(ruby, { extraAuth: ctx.project?.extraAuth || null, gems, rack: true });
  const all = files.filter(isRuby);
  const throttled = gems.has('rack-attack') || all.some(f => /\bRack::Attack\b/.test(readText(f)));

  const roots = gemfiles.map(dirOf).concat(files.filter(f => nameOf(f) === 'config.ru').map(dirOf)).sort((a, b) => b.length - a.length);
  const rootOf = (f) => roots.find(r => dirOf(f).startsWith(r)) ?? '';

  // ── the applications ──
  const apps = new Map(); // class -> application
  const kinds = new Map();
  const kindOf = (cls) => {
    if (!kinds.has(cls)) {
      kinds.set(cls, null);
      const line = caller.ancestors(cls);
      // class Sinatra::Base; def self.x ... : a project can add to the class of the framework
      const above = [...line.outside, ...line.list.filter(x => x !== cls).map(x => x.full)];
      const hit = BASES.some(([, re]) => re.test(cls.full)) ? null : BASES.find(([, re]) => above.some(x => re.test(x)));
      kinds.set(cls, hit ? hit[0] : null);
    }
    return kinds.get(cls);
  };
  const appOf = (cls, kind = kindOf(cls)) => {
    if (!cls || !kind) return null;
    if (!apps.has(cls)) apps.set(cls, { cls, kind, bodies: [{ file: cls.file, body: cls.body, scopes: cls.scopes }], places: [], filters: [], routes: [], conditions: new Map(), run: false, children: [], parent: null });
    return apps.get(cls);
  };
  for (const f of all) {
    if (!/\bclass\b|\bnew\b/.test(readText(f))) continue;
    for (const cls of ruby.open(f).classes) if (cls.kind === 'class') appOf(cls);
  }
  // One class in several files: class Api < Grape::API here, class Api there
  const mains = new Map();
  const merge = (app, c) => {
    app.bodies.push({ file: c.file, body: c.body, scopes: c.scopes });
    for (const k of ['methods', 'own', 'consts']) for (const [n, m] of c[k]) if (!app.cls[k].has(n)) app.cls[k].set(n, m);
    app.cls.calls.push(...c.calls.filter(x => /^(?:include|extend|prepend)$/.test(x.e.name)));
  };
  for (const app of [...apps.values()].sort((a, b) => relOf(a.cls.file).split('/').length - relOf(b.cls.file).split('/').length)) {
    const key = `${rootOf(app.cls.file)}|${app.cls.full}`;
    if (!mains.has(key)) { mains.set(key, app); continue; }
    apps.delete(app.cls);
    merge(mains.get(key), app.cls);
  }
  const byName = new Map();
  for (const app of mains.values()) byName.set(app.cls.full, [...(byName.get(app.cls.full) || []), app]);
  if (apps.size) for (const f of all) for (const c of ruby.open(f).classes) if (c.kind === 'class' && !c.parent && byName.has(c.full) && !kindOf(c)) { const app = mains.get(`${rootOf(f)}|${c.full}`) || byName.get(c.full)[0]; if (app.cls !== c) merge(app, c); }
  caller.changed();
  /** The application a class belongs to, whichever of its files it was found in */
  const mainOf = (cls) => (cls && !apps.has(cls) && mains.get(`${rootOf(cls.file)}|${cls.full}`)) || null;
  /** An application without a class of its own: get '/' at the top of a file, or Foo = Sinatra.new { ... } */
  const nameless = (name, kind, file) => {
    const cls = { full: name, name: name.split('::').pop(), kind: 'class', file, at: 0, parent: null, scopes: [], body: [], methods: new Map(), own: new Map(), consts: new Map(), calls: [] };
    kinds.set(cls, kind);
    return Object.assign(appOf(cls, kind), { bodies: [] });
  };
  const named = new Map(); // constant -> application made by Sinatra.new
  const classic = new Map(); // directory of the project -> application
  const flat = (body) => (body || []).flatMap(n => (n.k === 'if' ? [...flat(n.then), ...flat(n.other)] : [n]));
  const routing = (n) => n.k === 'call' && !n.obj && ((/^(?:get|post|put|patch|delete|route|namespace|before)$/.test(n.name) && Boolean(n.block) && (n.name === 'before' || n.args.length > 0)));
  for (const f of all) {
    const text = readText(f);
    if (f.ext === '.rb' && /\b(?:Sinatra|Roda|Grape::API)\b[\w:]*(?:\.new\b)/.test(text)) {
      for (const n of flat(ruby.open(f).body)) if (n.k === 'assign' && n.l.k === 'const' && n.r.k === 'call' && n.r.name === 'new' && n.r.block && n.r.obj?.k === 'const') {
        const kind = n.r.obj.v === 'Sinatra' ? 'Sinatra' : (BASES.find(([, re]) => re.test(n.r.obj.v)) || [])[0];
        if (kind) { const app = nameless(n.l.v, kind, f); app.bodies.push({ file: f, body: n.r.block.body, scopes: [] }); named.set(n.l.v, app); }
      }
    }
  }
  const classicRoots = new Set(all.filter(f => /^\s*(?:require\s*\(?\s*["']sinatra(?:\/reloader)?["']|Sinatra::Application\b)|\brun\s+Sinatra::Application\b/m.test(readText(f))).map(rootOf));
  if (classicRoots.size) for (const f of all) {
    const root = rootOf(f);
    if (!classicRoots.has(root) || !/\b(?:get|post|put|patch|delete|route|namespace|before|helpers|def)\b/.test(readText(f)) || nameOf(f) === 'Rakefile') continue;
    const o = ruby.open(f);
    const top = flat(o.body);
    if (!top.some(n => routing(n) || (n.k === 'call' && n.name === 'helpers') || n.k === 'def')) continue;
    if (!classic.has(root)) classic.set(root, nameless('Sinatra::Application', 'Sinatra', f));
    const app = classic.get(root);
    app.bodies.push({ file: f, body: o.body, scopes: [] });
    for (const n of top) if (n.k === 'def') app.cls.methods.set(n.name, { name: n.name, params: n.params, body: n.body, at: n.at, end: n.end, cls: { ...app.cls, file: f } }); else if (n.k === 'assign' && n.l.k === 'const') app.cls.consts.set(n.l.v, n.r);
  }

  const findApp = (name, scopes, file) => {
    if (!name) return null;
    const plain = name.replace(/^::/, '');
    if (plain === 'Sinatra::Application') return classic.get(rootOf(file)) || null;
    const cls = ruby.classOf(plain, name.startsWith('::') ? [] : scopes, file);
    return mainOf(cls) || (cls && appOf(cls)) || named.get(plain) || named.get(plain.split('::').pop()) || null;
  };
  for (const app of apps.values()) {
    const above = caller.parentOf(app.cls);
    const parent = above && (apps.get(above) || mainOf(above));
    if (parent && parent !== app) { app.parent = parent; app.parent.children.push(app); }
  }

  // ── plain values ──
  let constants = null;
  /** PREFIX = '/api' at the top of some other file */
  const topConstant = (name) => {
    if (!constants) {
      constants = new Map();
      for (const f of ruby.files) if (/^[A-Z]\w*\s*=(?!=)/m.test(readText(f))) for (const n of ruby.open(f).body) if (n.k === 'assign' && n.l.k === 'const') constants.set(n.l.v, constants.has(n.l.v) ? null : { r: n.r, file: f });
    }
    return constants.get(name) || null;
  };
  const lit = (e, c, depth = 0) => {
    if (depth > 8) return undefined;
    const go = (x) => lit(x, c, depth + 1);
    switch (e?.k) {
      case 'str': case 'sym': { if (!e.parts) return e.v; const parts = e.parts.map(p => (typeof p === 'string' ? p : go(p))); return parts.map((p, i) => (['string', 'number'].includes(typeof p) ? p : `:${e.parts[i].name && !e.parts[i].obj ? e.parts[i].name : 'param'}`)).join(''); }
      case 'num': return e.v;
      case 'nil': return null;
      case 'true': return true;
      case 'false': return false;
      case 'arr': return e.items.flatMap(x => (x.k === 'splat' ? [go(x.e)].flat() : [go(x)]));
      case 'hash': return new Map(e.items.map(a => [a.key ?? go(a.keyE), go(a.e)]));
      case 'bin': { if (e.op !== '+') return undefined; const [l, r] = [go(e.l), go(e.r)]; return Array.isArray(l) && Array.isArray(r) ? [...l, ...r] : typeof l === 'string' && typeof r === 'string' ? l + r : undefined; }
      case 'const': {
        const parts = e.v.split('::');
        const last = parts.pop();
        const from = parts.length ? [ruby.classOf(parts.join('::'), c.scopes, c.file)] : [...(c.scopes || []).map(s => ruby.classAt(s, c.file)).reverse(), c.app?.cls, ...caller.ancestors(c.app?.cls).list];
        for (const cls of from) if (cls?.consts.has(last)) return lit(cls.consts.get(last), { ...c, file: cls.file, scopes: cls.scopes }, depth + 1);
        const top = ruby.open(c.file).body.find(n => n.k === 'assign' && n.l.k === 'const' && n.l.v === e.v);
        if (top) return go(top.r);
        const far = e.v.includes('::') ? null : topConstant(e.v);
        return far ? lit(far.r, { ...c, file: far.file, scopes: [] }, depth + 1) : undefined;
      }
      case 'call': {
        if (!e.obj && c.vars.has(e.name)) return c.vars.get(e.name);
        if (e.obj?.k === 'const' && e.obj.v === 'File' && e.name === 'join') { const p = e.args.map(a => go(a.e)); return p.every(x => typeof x === 'string') ? joinUrl(...p).slice(p[0]?.startsWith('/') ? 0 : 1) : undefined; }
        if (e.obj && /^(?:to_s|to_sym|freeze|dup|uniq|compact|keys|to_a)$/.test(e.name)) { const v = go(e.obj); return e.name === 'keys' && v instanceof Map ? [...v.keys()] : v; }
        if (!e.obj && !e.args.length && c.app) { const m = caller.classMethodOf(c.app.cls, e.name); if (m?.body.length === 1) return lit(m.body[0], { ...c, file: m.cls?.file || c.file, vars: new Map() }, depth + 1); }
        return undefined;
      }
      default: return undefined;
    }
  };
  const plain = (n) => n.args.filter(a => a.key === undefined && !a.keyE && !a.splat && !a.pass);
  const optionsOf = (n, c = null) => {
    const out = new Map(n.args.filter(a => a.key !== undefined && a.key !== null).map(a => [a.key, a.e]));
    if (c) for (const a of n.args) if (a.splat === '**') { const v = lit(a.e, c); if (v instanceof Map) for (const [k, x] of v) if (typeof x === 'string') out.set(k, strNode(x)); }
    return out;
  };
  const strings = (v) => [v].flat(3).filter(x => typeof x === 'string');
  /** Sinatra paths: '/a/?', %r{/a/(\d+)}, '/a.?:format?' */
  const pathOf = (e, c) => {
    if (e?.k === 're') {
      const text = readText(c.file).slice(e.at).match(/^(?:%?r?([{(\[|!\/])|\/)/);
      let p = e.v;
      if (text) { const from = e.at + text[0].length; const close = { '{': '}', '(': ')', '[': ']' }[text[1]] || text[1] || '/'; const until = readText(c.file).indexOf(close, from + Math.max(0, e.v.length - 1)); if (until > 0 && until - from < 300) p = readText(c.file).slice(from, until); }
      return p.replace(/^\\A|^\^|\\[zZ]$|\$$/g, '').replace(/\\\//g, '/').replace(/\/\?$/, '');
    }
    const v = lit(e, c);
    return typeof v === 'string' ? v : Array.isArray(v) ? strings(v) : v === null || v instanceof Map ? '' : undefined; // namespace(provides: :json)
  };
  const tidy = (p) => p.replace(/\/\?$/, '').replace(/\(\/\)$/, '').replace(/\(\.:format\)$|\.\?:format\?$/, '');
  /** Whether the pattern of a filter covers a route: true, false, or null when it could be either */
  const covers = (pattern, path) => {
    if (pattern === undefined || pattern === null) return null;
    if (/[()[\]|\\+]/.test(pattern)) {
      // A regular expression: only sure of what it does with a path that has no parameters
      if (/[:*({\\]/.test(path)) return null;
      return safeRegex(pattern).test(path);
    }
    const a = tidy(pattern).split('/').filter(Boolean);
    const b = tidy(path).split('/').filter(Boolean);
    const vague = (s) => /[:*?(]/.test(s);
    for (let i = 0; i < a.length; i++) {
      if (a[i] === '*') return i === a.length - 1 && b.length < i ? false : i === a.length - 1 ? (b.length > i || (b.length === i && /\*$/.test(pattern) ? b.length > i : false)) : null;
      if (i >= b.length) return false;
      if (/^:\w+$/.test(a[i])) continue;
      if (/^[^:*?(]+\*$/.test(a[i]) && i === a.length - 1 && !vague(b[i])) return b[i].startsWith(a[i].slice(0, -1));
      if (vague(a[i])) return null;
      if (vague(b[i])) return b[i].includes(a[i]) ? null : /^:/.test(b[i]) ? null : false;
      if (a[i] !== b[i]) return false;
    }
    return a.length === b.length ? true : false;
  };

  /** 'production?', :development: null when it says nothing about the environment */
  const inProduction = (e) => {
    if (e.k === 'un' && e.op === '!') { const v = inProduction(e.e); return v === null ? null : !v; }
    if (e.k === 'call' && /^(?:development|test|production)\?$/.test(e.name)) return e.name === 'production?';
    if (e.k === 'bin' && /^(?:==|!=)$/.test(e.op) && e.r.k === 'str' && /_ENV['"]?\]?$|RACK_ENV|APP_ENV|RAILS_ENV/.test(e.l.k === 'idx' ? e.l.args[0]?.e.v || '' : e.l.v || '')) return (e.r.v === 'production') === (e.op === '==');
    if (e.k === 'bin') { const [l, r] = [inProduction(e.l), inProduction(e.r)]; return e.op === '||' ? (l || r || (l === false && r === false ? false : null)) : e.op === '&&' ? (l === false || r === false ? false : l && r) : null; }
    return null;
  };

  // ── running the body of an application ──
  const params = (block, from) => (block.params || []).flatMap((p, i) => (p.name ? [setNode(p.name, from ? from(i, p) : callNode('params'))] : []));
  const ownerOf = (c) => (c.file === c.app.cls.file && c.scopes === c.app.cls.scopes ? c.app.cls : { ...c.app.cls, file: c.file, scopes: c.scopes?.length ? c.scopes : c.app.cls.scopes });
  /** A filter for rubyCaller.js. `at` limits it to paths; `seq` is when it was added */
  const filterOf = (c, n, block, label, more = {}) => ({ fn: { params: [], body: [...params(block, more.from), ...block.body] }, env: { owner: ownerOf(c), file: c.file }, ifs: [], unlesses: [], label, line: lineAt(getCode(c.file), n.at), ...more });
  const named_ = (c, n, name, label) => ({ name, ifs: [], unlesses: [], label, line: lineAt(getCode(c.file), n.at) });
  /** get '/x', &method(:show); a block that comes from somewhere else cannot be judged */
  const blockOf = (n) => {
    if (n.block) return n.block;
    const given = n.args.find(a => a.pass)?.e;
    if (!given) return null;
    const name = given.k === 'call' && given.name === 'method' ? given.args[0]?.e.v : null;
    return { params: [], body: name ? [callNode(name, [], null, n.at)] : [], opaque: !name };
  };
  const addRoute = (c, n, method, path, block, more = {}) => {
    if (block?.opaque) more = { ...more, missing: 'the route' };
    c.app.routes.push({ file: c.file, line: lineAt(getCode(c.file), n.at), at: n.at, method, path: tidy(path), owner: ownerOf(c), body: block ? [...params(block), ...block.body] : null, scope: c.scope, ...more });
  };
  let seq = 0;

  const middleware = (n, c) => {
    const name = plain(n)[0]?.e.k === 'const' ? plain(n)[0].e.v : null;
    if (!name) return;
    const other = findApp(name, c.scopes, c.file);
    if (other && other !== c.app) { (c.app.within ||= []).push({ app: other, base: c.base, seq: ++seq, scope: c.scope }); return; }
    c.app.filters.push(...guardOfMiddleware(n, name, c).map(x => ({ ...x, seq: ++seq, scope: c.scope, first: true })));
  };
  /** use Rack::Auth::Basic: nobody without the password gets past it */
  const guardOfMiddleware = (n, name, c) => {
    const o = optionsOf(n);
    for (const a of plain(n)) if (a.e.k === 'hash') for (const x of a.e.items) if (x.key) o.set(x.key, x.e);
    const except = ['exclude', 'except', 'skip', 'skip_paths', 'exclude_paths', 'public_paths', 'unless', 'whitelist'].find(k => o.has(k));
    const only = ['only', 'paths', 'path', 'include'].find(k => o.has(k));
    const limits = except ? { but: strings(lit(o.get(except), c)) } : only ? { only: strings(lit(o.get(only), c)) } : {};
    const unread = (except && (!limits.but.length)) || (only && !limits.only.length);
    const label = `use ${name}`;
    if (/^(?:::)?Rack::Auth::(?:Basic|Digest::MD5|AbstractHandler)$|^Rack::JWT::Auth$|^JWT::Auth::\w+$|^Rack::(?:Jwt|JWT)Auth$/.test(name)) return [{ stops: true, ifs: unread ? [UNREAD] : [], unlesses: [], label, middleware: true, ...limits }];
    if (NOT_A_CHECK.test(name)) return [];
    const cls = ruby.classOf(name, c.scopes, c.file);
    const call = cls && (cls.methods.get('call') || cls.methods.get('_call') || cls.methods.get('call!'));
    const text = call ? readText(cls.file).slice(cls.at, cls.at + 6000) : '';
    if (cls ? /\b40[13]\b|unauthori[sz]ed|forbidden/i.test(text) : AUTH_MIDDLEWARE.test(name)) return [{ vague: true, ifs: [UNREAD], unlesses: [], stops: true, label, middleware: true }];
    return [];
  };

  const inScope = (c, more) => ({ ...c, scope: { parent: c.scope, ...more } });
  const each = (n, c, walk) => {
    const over = lit(n.obj, c);
    const names = (n.block.params || []).flatMap(p => (p.items ? p.items : [p]));
    const items = over instanceof Map ? [...over] : Array.isArray(over) ? over.map((x, i) => (n.name === 'each_with_index' ? [x, i] : names.length > 1 && Array.isArray(x) ? x : [x])) : null;
    if (!items) { if (c.vars.size < 40) walk(n.block.body, { ...c, vars: new Map(c.vars) }); return; }
    for (const item of items.slice(0, 200)) { const vars = new Map(c.vars); names.forEach((p, i) => { if (item[i] !== undefined) vars.set(p.name, item[i]); }); walk(n.block.body, { ...c, vars }); }
  };
  /** The parts every walk has in common; true when the statement was one of them */
  const common = (n, c, walk) => {
    if (n.k === 'if') { const v = inProduction(n.cond); if (v !== false) walk(n.then, c); if (v !== true) walk(n.other || [], c); return true; }
    if (n.k === 'begin' || n.k === 'seq') { walk(n.body, c); return true; }
    if (n.k === 'assign' && n.l.k === 'call' && !n.l.obj) { c.vars.set(n.l.name, lit(n.r, c)); return true; }
    if (n.k !== 'call') return true;
    if (n.obj && n.block && /^each(?:_with_index|_pair)?$/.test(n.name)) { each(n, c, walk); return true; }
    if (n.name === 'configure' && mine(n, c) && n.block) {
      const envs = strings(plain(n).map(a => lit(a.e, c)));
      if (!envs.length || envs.some(x => PRODUCTION.test(x))) walk(n.block.body, c);
      return true;
    }
    return false;
  };
  const byParam = (n, c) => Boolean(c.param) && n.obj?.k === 'call' && !n.obj.obj && !n.obj.args.length && n.obj.name === c.param && !c.vars.has(c.param);
  const mine = (n, c) => (c.param && !c.bare ? byParam(n, c) : !n.obj || n.obj.k === 'self' || byParam(n, c));
  const helpers = (n, c) => {
    caller.changed();
    for (const a of plain(n)) if (a.e.k === 'const') c.app.cls.calls.push({ e: { ...callNode('include', [{ ...a.e, v: ruby.classOf(a.e.v.replace(/^::/, ''), a.e.top ? [] : c.scopes, c.file)?.full || a.e.v }]) }, conds: [] });
    const cls = ownerOf(c);
    const own = new Map();
    const read = (body) => { for (const x of body || []) if (x.k === 'def') own.set(x.name, { name: x.name, params: x.params, body: x.body, at: x.at, end: x.end, cls }); else if (x.k === 'call' && x.name === 'include' && !x.obj) helpers(x, c); else if (x.k === 'if') { read(x.then); read(x.other); } else if (x.k === 'call' && x.name === 'define_method' && x.block && plain(x)[0]?.e.v) own.set(plain(x)[0].e.v, { name: plain(x)[0].e.v, params: x.block.params || [], body: x.block.body, at: x.at, cls }); };
    if (n.block) read(n.block.body);
    for (const [k, m] of own) c.app.cls.methods.set(k, m);
  };
  /** module Auth; def self.registered(app); app.before { ... } */
  const extension = (name, c, walk, hook = 'registered') => {
    const mod = ruby.classOf(name, c.scopes, c.file);
    const m = mod && caller.classMethodOf(mod, hook);
    if (!m || (c.deep || 0) > 4) return;
    const file = m.cls?.file || mod.file;
    walk(m.body, { ...c, file, scopes: mod.scopes, param: m.params[0]?.name, bare: false, vars: new Map(), deep: (c.deep || 0) + 1 });
  };

  /** register Auth: its hook runs, and its methods become methods of the application's class */
  const register = (name, c) => {
    name = name.replace(/^::/, '');
    const mod = ruby.classOf(name, c.scopes, c.file);
    if (!mod) return;
    caller.changed();
    c.app.cls.calls.push({ e: callNode('extend', [{ k: 'const', at: 0, v: mod.full, top: true }]), conds: [] });
    extension(name, c, sinatra);
  };
  /** Sinatra::Base.register Auth: for every application */
  const everywhere = all.flatMap(f => (/\bSinatra(?:::Base)?\.(?:register|helpers)\b|^\s*module Sinatra\b/m.test(readText(f)) ? [...readText(f).matchAll(/^\s*(?:::)?Sinatra(?:::Base)?\.(register|helpers)\s*\(?\s*([\w:]+)/gm)].map(m => [m[1], m[2], f]) : []));

  // ── Sinatra and Padrino ──
  const sinatra = (body, c) => { for (const n of body || []) sinatraStatement(n, c); };
  const sinatraStatement = (n, c) => {
    if (n.k === 'sclass' || common(n, c, sinatra)) return;
    const { app } = c;
    if (!mine(n, c)) {
      if (n.obj?.k === 'const' && n.block && (n.name === 'controllers' || n.name === 'controller')) { const other = findApp(n.obj.v, c.scopes, c.file); if (other && other !== app) sinatraStatement({ ...n, obj: null }, { ...c, app: other, scope: null, base: '' }); }
      return;
    }
    // Inside app.namespace, get is for the namespace and app.get for the application
    if (c.bare && byParam(n, c)) c = { ...c, base: c.home, scope: c.homeScope };
    if (c.param && !c.bare) c = { ...c, home: c.base, homeScope: c.scope };
    const within = c.param ? { bare: true } : {};
    if (/^(?:class_eval|instance_eval|class_exec)$/.test(n.name)) { sinatra(n.block?.body, { ...c, ...within }); return; }
    if (VERB.test(n.name) && blockOf(n)) return sinatraRoute(n, c, [n.name], plain(n));
    switch (n.name) {
      case 'route': {
        const args = plain(n).map(a => a.e);
        const verbs = args.filter(e => e.k === 'sym').map(e => e.v);
        const multi = args.find(e => e.k === 'arr');
        const rest = args.filter(e => e.k !== 'sym' && e !== multi);
        if (blockOf(n)) sinatraRoute(n, c, verbs.concat(multi ? strings(lit(multi, c)) : []), rest.map(e => ({ e })));
        return;
      }
      case 'before': {
        if (!n.block) return;
        const at = plain(n).map(a => (a.e.k === 'sym' && app.kind === 'Padrino' ? { action: a.e.v } : { path: pathOf(a.e, c), re: a.e.k === 're' }));
        const o = optionsOf(n);
        const except = o.has('except') ? strings(lit(o.get('except'), c)) : null;
        app.filters.push({ ...filterOf(c, n, n.block, at.length ? `before ${at.map(x => x.path ?? `:${x.action}`).join(', ')}` : 'before filter'), at: at.length ? at.map(x => (x.path === undefined ? x : { ...x, path: x.re ? x.path : joinUrl(c.base, String(x.path)) })) : null, except, base: c.base, seq: ++seq, scope: c.scope });
        return;
      }
      case 'namespace': {
        const p = plain(n).length ? pathOf(plain(n)[0].e, c) : '';
        for (const one of [p].flat()) sinatra(n.block?.body, inScope({ ...c, ...within, base: joinUrl(c.base, one ?? ':param'), vars: new Map(c.vars) }, {}));
        return;
      }
      case 'controllers': case 'controller': {
        const o = optionsOf(n);
        const names = strings(plain(n).map(a => lit(a.e, c)));
        const map = o.has('map') ? strings(lit(o.get('map'), c))[0] : null;
        const parents = o.has('parent') ? strings([lit(o.get('parent'), c)]) : [];
        const prefix = map ?? joinUrl(...parents.flatMap(p => [p, `:${singular(p)}_id`]), ...names);
        sinatra(n.block?.body, inScope({ ...c, base: joinUrl(c.base, prefix), vars: new Map(c.vars) }, {}));
        return;
      }
      case 'helpers': return helpers(n, c);
      case 'register': for (const a of plain(n)) if (a.e.k === 'const') register(a.e.v, c); return;
      case 'include': if (c.deep) helpers({ ...n, block: null }, c); for (const a of plain(n)) if (a.e.k === 'const') extension(a.e.v, c, sinatra, 'included'); return;
      case 'use': return middleware(n, c);
      case 'set': case 'register_condition': { const name = strings([lit(plain(n)[0]?.e, c)])[0]; if (name && n.block) app.conditions.set(name, { block: n.block, c }); return; }
      default: {
        if (n.block && /^(?:with_options|scope)$/.test(n.name)) { sinatra(n.block.body, c); return; }
        const own = caller.classMethodOf(app.cls, n.name);
        if (!own || (c.deep || 0) > 4) return;
        const vars = new Map();
        own.params.forEach((p, i) => { const a = p.key ? n.args.find(x => x.key === p.name) : plain(n)[i]; if (a) vars.set(p.name, lit(a.e, c)); });
        // def self.protected_get(path, &block); before...; get(path, &block)
        const block = own.params.find(p => p.splat === '&')?.name;
        sinatra(block && n.block ? own.body.map(x => (x.k === 'call' && x.args.some(a => a.pass) ? { ...x, block: n.block, args: x.args.filter(a => !a.pass) } : x)) : own.body, { ...c, file: own.cls?.file || c.file, scopes: own.cls?.scopes || c.scopes, vars, param: null, deep: (c.deep || 0) + 1 });
      }
    }
  };
  const sinatraRoute = (n, c, verbs, args) => {
    const { app } = c;
    const o = optionsOf(n);
    const paths = [args.length ? pathOf(args[0].e, c) : app.kind === 'Padrino' ? '' : undefined].flat();
    // get '/x', auth: :admin: the condition runs before the route
    const conds = [];
    for (const [k, e] of o) {
      const own = app.conditions.get(k) || app.parent?.conditions.get(k);
      if (!own) { if (/^(?:auth|protect|require|roles?|login|perm)/i.test(k)) conds.push({ stops: true, ifs: [UNREAD], unlesses: [], label: `${k}:` }); continue; }
      const inner = own.block.body.flatMap(x => (x.k === 'call' && x.name === 'condition' && x.block ? [{ k: 'bin', op: '||', at: x.at, l: { k: 'seq', body: x.block.body, at: x.at }, r: callNode('halt', [{ k: 'num', v: 404, at: x.at }], null, x.at) }] : [x]));
      const values = own.block.params || [];
      const from = values.map((p, i) => setNode(p.name, p.splat === '*' ? { k: 'arr', at: e.at, items: e.k === 'arr' ? e.items : [e] } : i ? { k: 'nil' } : e));
      conds.push({ fn: { params: [], body: [...from, ...inner] }, env: { owner: ownerOf(own.c), file: own.c.file }, ifs: [], unlesses: [], label: `${k}: ${strings([lit(e, c)])[0] || ''}`.trim() });
    }
    for (const given of paths) {
      if (typeof given !== 'string') continue;
      const action = args[0]?.e.k === 'sym';
      const map = o.has('map') ? strings([lit(o.get('map'), c)])[0] : null;
      const more = o.has('with') ? strings([lit(o.get('with'), c)]).map(x => `:${x}`) : [];
      const path = map !== null && map !== undefined ? joinUrl(map) : action ? joinUrl(c.base, given === 'index' ? '' : given, ...more) : /^[^/]/.test(given) && !c.base && app.kind === 'Sinatra' && args[0]?.e.k !== 're' ? null : joinUrl(c.base, given, ...more);
      if (path === null && !/^\*|^:/.test(given)) continue;
      for (const v of verbs) if (VERB.test(v.toLowerCase())) addRoute(c, n, v.toUpperCase(), path ?? joinUrl(given), blockOf(n), { conds, action: action ? given : null });
    }
  };

  // ── Grape ──
  const grape = (body, c) => { for (const n of body || []) grapeStatement(n, c); };
  const grapeStatement = (n, c) => {
    if (n.k === 'sclass' || common(n, c, grape)) return;
    if (!mine(n, c)) return;
    const { app } = c;
    const inside = (parts, more = {}) => { (app.spaces ||= []).push(joinUrl(c.base, ...parts)); return grape(n.block?.body, inScope({ ...c, base: joinUrl(c.base, ...parts), set: { ...c.set, ...more }, vars: new Map(c.vars) }, {})); };
    const first = plain(n)[0]?.e;
    if (VERB.test(n.name) || n.name === 'route') {
      const args = plain(n).map(a => a.e);
      const verbs = n.name === 'route' ? strings([lit(args.shift(), c)]) : [n.name];
      const paths = args.length ? [args.map(e => lit(e, c))].flat(2) : [''];
      const methods = verbs.some(v => /^(?:any|\*)$/i.test(v)) ? ['ANY'] : verbs.map(v => v.toUpperCase());
      for (const p of paths) for (const m of methods) if (typeof p === 'string') addRoute(c, n, m, joinUrl(c.base, p.replace(/\((?:\.:format|\.json)\)$/, '')), blockOf(n), { seq: ++seq, set: { ...c.set } });
      return;
    }
    switch (n.name) {
      case 'namespace': case 'group': case 'resource': case 'resources': case 'segment': {
        const v = first ? lit(first, c) : '';
        return inside([typeof v === 'string' ? v : v === null ? '' : ':param']);
      }
      case 'route_param': return inside([`:${strings([lit(first, c)])[0] || 'id'}`]);
      case 'prefix': { const v = strings([lit(first, c)])[0]; if (v !== undefined) c.set.prefix = v; return; }
      case 'version': {
        const using = strings([lit(optionsOf(n, c).get('using'), c)])[0] || 'path';
        const vs = strings(plain(n).map(a => lit(a.e, c)));
        const v = using !== 'path' ? '' : vs.length > 1 ? ':version' : vs[0] || '';
        if (n.block) inside([], { version: v }); else c.set.version = v;
        return;
      }
      case 'before': case 'before_validation': case 'after_validation': if (n.block) app.filters.push({ ...filterOf(c, n, n.block, `${n.name} block`), seq: ++seq, scope: c.scope, ordered: true, rank: ['before', 'before_validation', 'after_validation'].indexOf(n.name) }); return;
      case 'http_basic': case 'http_digest': app.filters.push({ stops: true, ifs: [], unlesses: [], label: n.name, seq: ++seq, scope: c.scope, ordered: true, rank: -1 }); return;
      case 'auth': app.filters.push({ stops: true, ifs: /^http_/.test(strings([lit(first, c)])[0] || '') ? [] : [UNREAD], unlesses: [], label: 'auth', seq: ++seq, scope: c.scope, ordered: true, rank: -1 }); return;
      case 'use': return middleware(n, c);
      case 'helpers': return helpers(n, c);
      case 'include': for (const a of plain(n)) if (a.e.k === 'const') extension(a.e.v, c, grape, 'included'); return;
      case 'mount': {
        const list = [];
        for (const a of n.args) { if (a.keyE) list.push([a.keyE, lit(a.e, c)]); else if (a.key === undefined && a.e.k === 'arr') list.push(...a.e.items.map(e => [e, ''])); else if (a.key === undefined && a.e.k === 'hash') list.push(...a.e.items.filter(x => x.keyE).map(x => [x.keyE, lit(x.e, c)])); else if (a.key === undefined) list.push([a.e, '']); }
        for (const [e, at] of list) {
          const target = e.k === 'const' ? findApp(e.v, c.scopes, c.file) : null;
          if (target && target !== app) target.places.push({ in: app, base: '', mount: typeof at === 'string' ? at : '', space: c.base, set: { ...c.set }, seq: ++seq, scope: c.scope });
        }
        return;
      }
      default: {
        if (n.block && /^(?:with|scope|within)$/.test(n.name)) { grape(n.block.body, c); return; }
        const own = caller.classMethodOf(app.cls, n.name);
        if (!own || (c.deep || 0) > 4) return;
        const vars = new Map();
        own.params.forEach((p, i) => { const a = p.key ? n.args.find(x => x.key === p.name) : plain(n)[i]; if (a) vars.set(p.name, lit(a.e, c)); });
        grape(own.body, { ...c, file: own.cls?.file || c.file, scopes: own.cls?.scopes || c.scopes, vars, deep: (c.deep || 0) + 1 });
      }
    }
  };

  // ── Roda ──
  /** What a matcher adds to the path; several when it is one of a list */
  const matcher = (e, c) => {
    const v = lit(e, c);
    if (typeof v === 'string' && e.k === 'str') return [v];
    if (e.k === 'sym') return [`:${v}`];
    if (e.k === 'const') return typeof v === 'string' ? [v] : Array.isArray(v) ? strings(v) : [`:${under(e.v.split('::').pop())}`];
    if (e.k === 'arr') return e.items.flatMap(x => matcher(x, c));
    if (e.k === 'true' || e.k === 'hash') return [''];
    if (e.k === 're') return [`:param`];
    return typeof v === 'string' ? [v] : [':param'];
  };
  const roda = (body, c) => {
    const before = [...c.before];
    for (const n of body || []) {
      // if current_user; r.on 'admin' do ... end; else r.redirect '/login' end: a branch may hold routes, an answer, or both
      if (n.k === 'if' && (opens(n.then, c.r) || opens(n.other, c.r))) {
        const v = inProduction(n.cond);
        const elsewhere = [callNode('halt', [{ k: 'num', at: n.at, v: 404 }], null, n.at)];
        const only = (then, other) => (v === null ? [...before, { k: 'if', at: n.at, cond: n.cond, then, other }] : before);
        if (v !== false) roda(n.then, { ...c, before: only([], elsewhere) });
        if (v !== true) roda(n.other || [], { ...c, before: only(elsewhere, []) });
        const rest = (l) => (l || []).filter(x => !opens([x], c.r));
        before.push({ ...n, then: rest(n.then), other: rest(n.other) });
        continue;
      }
      const isR = n.k === 'call' && n.obj?.k === 'call' && !n.obj.obj && n.obj.name === c.r;
      if (isR && /^(?:hash_routes|hash_branches|multi_route|route)$/.test(n.name)) {
        const space = strings(plain(n).map(a => lit(a.e, c)))[0];
        if (n.name === 'hash_branches' || n.name === 'hash_routes') { for (const h of c.app.branches || []) if ((h.space || '') === (space ?? (c.branch || ''))) roda(h.block.body, { ...c, file: h.file, scopes: h.scopes, before: [...before, ...bindings(h.block, [])], base: joinUrl(c.base, h.name), branch: joinUrl(h.space || '', h.name), r: h.block.params?.[0]?.name || 'r' }); } else {
          for (const [name, h] of c.app.named || []) if (n.name === 'multi_route' || name === space) roda(h.block.body, { ...c, file: h.file, scopes: h.scopes, before: [...before, ...bindings(h.block, [])], base: n.name === 'multi_route' ? joinUrl(c.base, name) : c.base, r: h.block.params?.[0]?.name || 'r' });
        }
        continue;
      }
      if (isR && (n.name === 'run' || n.name === 'multi_run')) { const other = plain(n)[0]?.e.k === 'const' && findApp(plain(n)[0].e.v, c.scopes, c.file); if (other) other.places.push({ in: c.app, base: c.base, before: [...before], owner: ownerOf(c), seq: ++seq, scope: null, set: {} }); continue; }
      if (!isR || !n.block || !/^(?:on|is|root|get|post|put|patch|delete|head|options|is_exactly)$/.test(n.name)) { before.push(n); if (n.k === 'call' && isR && n.name === 'rodauth') continue; continue; }
      const parts = [];
      let methods = c.method;
      for (const a of n.args) {
        if (a.key === 'method') { const only = strings([lit(a.e, c)]).map(x => x.toUpperCase()); methods = methods ? methods.filter(m => only.includes(m)) : only; } else if (a.key === undefined && !a.splat) parts.push(matcher(a.e, c)); else if (a.key === 'param') parts.push([`:param`]);
      }
      if (methods && !methods.length) continue;
      const isVerb = VERB.test(n.name) || n.name === 'root';
      const verb = n.name === 'root' ? 'GET' : n.name.toUpperCase();
      if (isVerb && methods && !methods.includes(verb)) continue;
      const ways = parts.reduce((list, p) => list.flatMap(b => p.map(x => joinUrl(b, x))), [c.base]).slice(0, 40);
      for (const base of ways) {
        const inner = { ...c, base, before: [...before, ...bindings(n.block, [])], method: isVerb ? [verb] : methods, vars: new Map(c.vars) };
        const count = c.app.routes.length;
        roda(n.block.body, inner);
        // get, is or on with code of its own and no more matchers in it is a route
        if (c.app.routes.length === count && (isVerb || n.name === 'is' || n.name === 'on') && !opensMore(n.block.body, c.r)) for (const m of inner.method || ['ANY']) addRoute(c, n, m, base, null, { body: [...before, ...bindings(n.block, []), ...n.block.body], params: c.r });
      }
    }
  };
  const ROUTING = /^(?:on|is|root|get|post|put|patch|delete|head|options|is_exactly|run|multi_run|hash_routes|hash_branches|multi_route|route)$/;
  const opens = (body, r) => (body || []).some(n => (n.k === 'if' ? opens(n.then, r) || opens(n.other, r) : n.k === 'call' && n.obj?.k === 'call' && !n.obj.obj && n.obj.name === r && ROUTING.test(n.name)));
  const opensMore = (body, r) => (body || []).some(n => n.k === 'call' && n.obj?.k === 'call' && n.obj.name === r && /^(?:run|hash_routes|hash_branches|multi_route|route|public|assets)$/.test(n.name));
  const bindings = (block) => params(block);

  // ── Hanami ──
  const actionClass = (target, c) => {
    // 'home.show', 'users#create', Home::Show
    const path = target.replace(/::/g, '/').replace(/[.#]/g, '/').split('/').map(under).join('/');
    const tails = c.slice ? [`${c.slice}/actions/${path}`, `apps/${c.slice}/controllers/${path}`] : [`actions/${path}`, `controllers/${path}`, path];
    for (const t of tails) {
      const hit = ruby.files.filter(f => `/${relOf(f)}`.endsWith(`/${t}.rb`) && !(!c.slice && /(?:^|\/)slices\//.test(relOf(f)) && !relOf(c.file).startsWith(relOf(f).replace(/actions\/.*$/, ''))));
      const near = hit.sort((a, b) => shared(b, c.file) - shared(a, c.file))[0];
      if (!near) continue;
      const want = camel(t.split('/').pop());
      const cls = ruby.open(near).classes.find(x => x.kind === 'class' && x.name === want) || ruby.open(near).classes.find(x => x.kind === 'class');
      if (cls) return cls;
    }
    return null;
  };
  const shared = (a, b) => { const x = relOf(a).split('/'); const y = relOf(b).split('/'); let n = 0; while (n < x.length && x[n] === y[n]) n++; return n; };
  const hanami = (body, c) => { for (const n of body || []) hanamiStatement(n, c); };
  const hanamiAdd = (n, c, method, path, target) => {
    const cls = target && actionClass(target, c);
    c.app.routes.push({ file: c.file, line: lineAt(getCode(c.file), n.at), at: n.at, method, path, scope: c.scope, action: target || null, hanami: cls || null, missing: target && !cls ? target : null, body: n.block ? n.block.body : null, owner: c.app.cls });
  };
  const hanamiStatement = (n, c) => {
    if (n.k === 'sclass' || common(n, c, hanami) || n.obj) return;
    const o = optionsOf(n);
    const first = plain(n)[0]?.e;
    const name = strings([lit(first, c)])[0];
    const under_ = (more) => hanami(n.block?.body, inScope({ ...c, ...more, vars: new Map(c.vars) }, {}));
    if (VERB.test(n.name) || n.name === 'root') {
      const to = o.get('to');
      const target = to ? (to.k === 'const' ? to.v : strings([lit(to, c)])[0]) : null;
      const other = to?.k === 'const' && findApp(to.v, c.scopes, c.file);
      if (other) { other.places.push({ in: c.app, base: joinUrl(c.base, name || ''), set: {}, seq: ++seq, scope: c.scope }); return; }
      if (n.name === 'root') hanamiAdd(n, c, 'GET', joinUrl(c.base), target); else if (typeof name === 'string') hanamiAdd(n, c, n.name.toUpperCase(), joinUrl(c.base, name), target ?? (n.block ? null : name.replace(/^\//, '').replace(/\/:\w+/g, '').replace(/\//g, '.')));
      return;
    }
    switch (n.name) {
      case 'define': case 'routes': return under_({});
      case 'scope': case 'namespace': case 'prefix': return under_({ base: joinUrl(c.base, strings([lit(o.get('at'), c)])[0] ?? name ?? '') });
      case 'slice': return under_({ base: joinUrl(c.base, strings([lit(o.get('at'), c)])[0] ?? name ?? ''), slice: name });
      case 'resources': case 'resource': {
        if (!name) return;
        const single = n.name === 'resource';
        const only = o.has('only') ? strings([lit(o.get('only'), c)]) : null;
        const except = strings([lit(o.get('except'), c)]);
        const at = joinUrl(c.base, strings([lit(o.get('as'), c)])[0] || name);
        const group = (c.group ? `${c.group}.` : '') + name;
        for (const [a, [m, tail]] of Object.entries(HANAMI_ACTIONS)) if (!(single && a === 'index') && (!only || only.includes(a)) && !except.includes(a)) hanamiAdd(n, c, m, joinUrl(at, single ? tail.replace('/:id', '') : tail), strings([lit(o.get('to'), c)])[0] ? `${strings([lit(o.get('to'), c)])[0]}.${a}` : `${group}.${a}`);
        return under_({ base: single ? at : `${at}/:${singular(name)}_id`, group });
      }
      case 'mount': { const target = first?.k === 'const' ? findApp(first.v, c.scopes, c.file) : null; if (target) target.places.push({ in: c.app, base: joinUrl(c.base, strings([lit(o.get('at'), c)])[0] || ''), set: {}, seq: ++seq, scope: c.scope }); return; }
      case 'use': return middleware(n, c);
      default:
    }
  };

  // Hanami 1: apps/web/config/routes.rb is a list of routes, and config/environment.rb mounts the application
  if (gems.has('hanami') || all.some(f => /\bHanami\b/.test(readText(f)))) for (const f of all) {
    const m = /(?:^|\/)apps\/(\w+)\/config\/routes\.rb$/.exec(relOf(f));
    if (!m) continue;
    const app = nameless(`${camel(m[1])}::Routes`, 'Hanami', f);
    app.bodies.push({ file: f, body: ruby.open(f).body, scopes: [] });
    app.slice = m[1];
    for (const e of all) { const at = new RegExp(`\\bmount\\s*\\(?\\s*${camel(m[1])}::Application\\s*,\\s*at:\\s*['"]([^'"]*)`).exec(readText(e)); if (at) app.places.push({ in: null, base: joinUrl(at[1]), set: {} }); }
  }

  const WALK = { Sinatra: sinatra, Padrino: sinatra, Grape: grape, Hanami: hanami };
  const start = (app) => {
    if (app.run) return;
    app.run = true;
    if (app.parent) start(app.parent);
    const set = { ...(app.parent?.set || {}) };
    app.set = set;
    const c = { app, file: app.cls.file, scopes: app.cls.scopes, base: '', vars: new Map(), scope: null, set };
    if (!app.parent && /^(?:Sinatra|Padrino)$/.test(app.kind)) for (const [how, name, f] of everywhere) if (how === 'register') register(name, { ...c, file: f, scopes: [] }); else helpers(callNode('helpers', [{ k: 'const', at: 0, v: name }]), { ...c, file: f, scopes: [] });
    // All helpers first: a route may use one that is defined further down
    for (const b of app.bodies) {
      const at = { ...c, file: b.file, scopes: b.scopes, slice: app.slice };
      if (app.kind !== 'Roda') { WALK[app.kind](b.body, at); continue; }
      for (const n of flat(b.body)) {
        if (n.k !== 'call' || n.obj) continue;
        if (n.name === 'use') middleware(n, at);
        const names = strings(plain(n).map(a => lit(a.e, at)));
        if (n.name === 'hash_branch' && n.block) (app.branches ||= []).push({ space: names.length > 1 ? names[0] : '', name: names[names.length - 1] || '', block: n.block, file: b.file, scopes: b.scopes });
        if (n.name === 'route' && n.block && names.length) (app.named ||= new Map()).set(names[0], { block: n.block, file: b.file, scopes: b.scopes });
      }
    }
    if (app.kind === 'Roda') for (const b of app.bodies) for (const n of flat(b.body)) if (n.k === 'call' && !n.obj && n.name === 'route' && n.block && !plain(n).length) roda(n.block.body, { ...c, file: b.file, scopes: b.scopes, before: params(n.block, () => callNode('request')), r: n.block.params?.[0]?.name || 'r', method: null });
  };
  for (const app of [...apps.values()]) start(app);
  // Admin.controllers :users do ... end, App.register Auth: said about an application from outside of it
  for (const f of all) {
    if (f.ext !== '.rb' || !/^[ \t]*[A-Z][\w:]*\.(?:controllers?|register|use|helpers|before|namespace|get|post|put|patch|delete|mount)\b/m.test(readText(f))) continue;
    const outer = [[ruby.open(f).body, []], ...ruby.open(f).classes.filter(x => x.kind === 'module').map(x => [x.body, x.scopes])];
    for (const [body, scopes] of outer) for (const n of flat(body)) {
      if (n.k !== 'call' || n.obj?.k !== 'const' || !/^(?:controllers?|register|use|helpers|before|namespace|get|post|put|patch|delete|mount)$/.test(n.name)) continue;
      const app = findApp(n.obj.v, scopes, f);
      if (app && WALK[app.kind]) WALK[app.kind]([{ ...n, obj: null }], { app, file: f, scopes: scopes.length ? scopes : app.cls.scopes, base: '', vars: new Map(), scope: null, set: { ...app.set } });
    }
  }

  // ── Padrino.mount('admin').to('/admin') ──
  if ([...apps.values()].some(a => a.kind === 'Padrino')) for (const f of all) {
    if (!/\bPadrino\.mount\b/.test(readText(f))) continue;
    for (const n of flat(ruby.open(f).body)) {
      let at = '/';
      let e = n;
      while (e?.k === 'call' && e.obj && e.name !== 'mount') { if (e.name === 'to') at = strings([lit(plain(e)[0]?.e, { file: f, vars: new Map() })])[0] ?? at; e = e.obj; }
      if (e?.k !== 'call' || e.name !== 'mount' || !/^(?:::)?Padrino$/.test(e.obj?.v || '')) continue;
      const cls = strings([lit(optionsOf(e).get('app_class'), { file: f, vars: new Map() })])[0] || camel(strings([lit(plain(e)[0]?.e, { file: f, vars: new Map() })])[0] || '');
      const target = findApp(cls, [], f);
      if (target) target.places.push({ in: null, base: joinUrl(at), set: {}, seq: ++seq, scope: null });
    }
  }
  // ── config.ru ──
  for (const f of all.filter(x => x.ext === '.ru')) {
    const rack = { cls: { full: 'config.ru', name: 'config.ru', kind: 'class', file: f, at: 0, parent: null, scopes: [], methods: new Map(), own: new Map(), consts: new Map(), calls: [], body: [] }, kind: 'Rack', filters: [], routes: [], places: [{ in: null, base: '', set: {} }], conditions: new Map(), parent: null };
    const placed = (e, c) => {
      while (e?.k === 'call' && e.obj && /^(?:new|freeze|app|to_app|rack_app|instance)$/.test(e.name) && !/^Rack::(?:URLMap|Cascade|Builder)$/.test(e.obj.v || '')) e = e.obj;
      if (e?.k === 'const') { const target = findApp(e.v, [], f); if (target) target.places.push({ in: rack, base: c.base, set: {}, seq: ++seq, scope: c.scope }); return; }
      if (e?.k !== 'call') return;
      if (e.name === 'new' && e.obj?.v === 'Rack::URLMap') { for (const a of e.args) { const at = lit(a.keyE, c) ?? a.key; if (typeof at === 'string') placed(a.e, { ...c, base: joinUrl(c.base, at.replace(/^https?:\/\/[^/]+/, '')) }); } return; }
      if (e.name === 'new' && e.obj?.v === 'Rack::Cascade') { for (const x of plain(e)[0]?.e.items || []) placed(x, c); return; }
      if (e.block) ru(e.block.body, c);
    };
    const ru = (body, c) => {
      for (const n of body || []) {
        if (common(n, c, ru) || n.obj) continue;
        if (n.name === 'use') middleware(n, c);
        else if (n.name === 'map') { for (const p of strings([lit(plain(n)[0]?.e, c)])) ru(n.block?.body, inScope({ ...c, base: joinUrl(c.base, p.replace(/^https?:\/\/[^/]+/, '')) }, {})); } else if (n.name === 'run') { const v = plain(n)[0]?.e; const own = v?.k === 'call' && !v.obj && ruby.open(f).body.find(x => x.k === 'assign' && x.l.k === 'call' && x.l.name === v.name); placed(own ? own.r : v, c); }
      }
    };
    ru(ruby.open(f).body, { app: rack, file: f, scopes: [], base: '', vars: new Map(), scope: null, set: {} });
    for (const x of rack.within || []) x.app.places.push({ in: rack, base: x.base, set: {}, seq: x.seq, scope: x.scope });
  }
  // ── mount API::Base => '/api' in the routes of Rails ──
  for (const m of ctx.rackMounts || []) {
    const target = findApp(m.name, [], m.file);
    if (target) target.places.push({ in: null, base: m.base, set: {}, seq: ++seq, scope: null, guards: m.guards });
  }
  for (const app of apps.values()) for (const x of app.within || []) x.app.places.push({ in: app, base: x.base, set: {}, seq: x.seq, scope: x.scope, use: true });

  // ── add_api_endpoint 'API::Root' do mount Orders end: said to a helper of the project ──
  const lost = [...apps.values()].filter(a => a.kind === 'Grape' && !a.places.length && !a.children.length);
  if (lost.length) for (const f of ruby.files) {
    if (!/\bmount\b/.test(readText(f)) || !lost.some(a => readText(f).includes(a.cls.name))) continue;
    for (const cls of ruby.open(f).classes) for (const { e } of cls.calls) {
      if (!e.block || e.obj || !plain(e).length || apps.has(cls)) continue;
      const target = findApp(strings([lit(plain(e)[0].e, { file: f, scopes: cls.scopes, vars: new Map() })])[0] || (plain(e)[0].e.k === 'const' ? plain(e)[0].e.v : null), [], f);
      if (!target || target.kind !== 'Grape') continue;
      const inner = plain(e)[1]?.e;
      const at = inner ? target.spaces?.find(x => x.endsWith(`/:${inner.v}`)) || '/:param' : '';
      const from = seq;
      grape(e.block.body, { app: target, file: f, scopes: [], base: at, vars: new Map(), scope: null, set: { ...target.set } });
      if (at) for (const a of apps.values()) for (const p of a.places) if (p.in === target && p.seq > from) p.loose = 'the check of the namespace it is mounted in could not be followed';
    }
  }
  const mounts = [...apps.values()].some(a => a.kind === 'Grape' && a.places.length);

  // ── where an application is served, and what stands in front of it ──
  const encloses = (outer, scope) => { for (let s = scope; ; s = s.parent) { if (s === outer) return true; if (!s) return false; } };
  const lineOf = (app) => (app.parent ? [...lineOf(app.parent), app] : [app]);
  /** The filters of an application for something in it: { scope, seq } */
  const filtersFor = (app, x, path) => lineOf(app).flatMap(a => a.filters.flatMap(f => {
    if (a === app ? !encloses(f.scope, x.scope) : f.scope) return [];
    const maybe = () => [(f.maybe ||= { ...f, ifs: [...f.ifs, UNREAD] })];
    // Grape: a filter is for what comes after it. What an API that was mounted earlier gets of it is not certain
    if (f.ordered && a === app && f.seq > x.seq) return x.mounted ? maybe() : [];
    if (f.but) return f.but.some(p => covers(p, path) === true || (covers(p, path) === null)) ? (f.but.some(p => covers(p, path) === true) ? [] : maybe()) : [f];
    if (f.only) return f.only.some(p => covers(p, path) === true) ? [f] : f.only.some(p => covers(p, path) === null) ? maybe() : [];
    if (f.except && x.action !== undefined) return f.except.includes(x.action) ? [] : [f];
    if (!f.at) return [f];
    const on = f.at.map(p => (p.action !== undefined ? p.action === x.action : covers(p.path, path)));
    return on.includes(true) ? [f] : on.includes(null) ? maybe() : [];
  })).sort((a, b) => Number(Boolean(b.first)) - Number(Boolean(a.first)) || (a.rank ?? 0) - (b.rank ?? 0));
  /** Every way to an application: [{ base, set, before: [[filters, class]], guards }] */
  const waysTo = (app, trail = []) => {
    if (trail.includes(app) || trail.length > 8) return [];
    const list = app.places.length ? app.places : app.kind !== 'Hanami' && app.children.some(x => x.places.length) && !app.places.length ? [] : [{ in: null, base: '', set: {}, scope: null, loose: app.kind === 'Grape' && mounts ? 'nothing in this project mounts the API, so what is in front of it is not known' : null }];
    return list.slice(0, 20).flatMap(p => {
      if (!p.in) return [{ base: p.base, set: {}, before: [], guards: p.guards || [], loose: p.loose }];
      if (p.in.kind === 'Rack') return [{ base: p.base, set: {}, before: [[p.in, filtersFor(p.in, { scope: p.scope, seq: Infinity }, null).filter(f => !f.but && !f.only)]], late: [[p.in, p]], guards: [] }];
      return waysTo(p.in, [...trail, app]).map(w => ({ base: joinUrl(w.base, p.base), mount: joinUrl(w.mount || '', p.mount || ''), space: joinUrl(w.space || '', p.space || ''), set: { ...w.set, ...p.set }, loose: p.loose || w.loose, before: [...w.before, ...(p.use ? [] : [[p.in, null, { scope: p.scope, seq: p.seq, mounted: true }]]), ...(p.before ? [[p.in, [{ fn: { params: [], body: p.before }, env: { owner: p.owner, file: p.owner.file }, ifs: [], unlesses: [], label: 'the routing tree' }]]] : [])], guards: w.guards }));
    });
  };

  const judge = (app, r, way, path) => {
    const v = verdict(app, r, way, path);
    // Who mounts the API, or what else is in front of it, could not be read
    return way.loose && v.auth === 'unprotected' ? { auth: 'unknown', evidence: way.loose } : v;
  };
  const verdict = (app, r, way, path) => {
    const checked = way.guards.find(g => g.state === 'checked');
    if (checked) return { auth: 'protected', evidence: `${checked.label} in the routes` };
    const callbacks = way.before.flatMap(([a, fs, x]) => (fs || filtersFor(a, { ...x, action: undefined }, path)).map(f => within(f, a)));
    let cls = app.cls;
    let action;
    if (r.hanami) {
      cls = r.hanami;
      callbacks.push(...filtersFor(app, r, path), ...hanamiBefore(cls));
      const m = caller.methodOf(cls, 'handle') || caller.methodOf(cls, 'call');
      action = m ? { name: m.name, body: [...m.params.map((p, i) => (p.name ? setNode(p.name, callNode(m.name === 'call' ? 'params' : i ? 'response' : 'request')) : null)).filter(Boolean), ...m.body], cls: m.cls } : null;
    } else {
      callbacks.push(...filtersFor(app, r, r.path), ...(r.conds || []));
      action = r.body ? { name: 'route', body: r.body, cls: r.owner } : null;
    }
    const run = caller.request(cls, callbacks, action, { method: r.method, path, action: r.action || null, controller: null });
    const by = run.by?.label;
    if (r.missing && run.state !== 'stop') return { auth: 'unknown', evidence: r.missing === 'the route' ? 'the route is a block that is made somewhere else' : `the code of ${r.missing} is not in this project` };
    if (run.state === 'stop') return { auth: 'protected', evidence: by || (r.hanami ? 'auth check in the action' : 'auth check in the route') };
    if (run.state === 'late') return { auth: 'unknown', evidence: `${run.after ? 'the route goes on after it has refused the caller, and makes a change' : 'the check in the route comes after the change'} on line ${lineAt(getCode(run.file), run.at)}` };
    if (run.state === 'maybe') return { auth: 'unknown', evidence: `${by ? `${by}:` : run.why.startsWith('the action') ? '' : 'the route asks about the caller, but'} ${run.why.replace(/^the action/, 'the route')}`.trim() };
    return { auth: 'unprotected', evidence: 'no auth check found', harmless: Boolean(run.away) && r.method === 'GET' };
  };
  /** A filter of an application around this one uses the helpers of that application */
  const within = (f, a) => {
    if (!f.fn || !a.cls) return f;
    const known = (f.outer ||= new Map());
    if (!known.has(a)) known.set(a, { ...f, on: a.cls });
    return known.get(a);
  };
  const hanamiBefores = new Map();
  /** before :authenticate; before { |request, response| ... }, from the parents down */
  const hanamiBefore = (cls) => {
    if (!hanamiBefores.has(cls)) {
      const list = [];
      const pass = [callNode('request'), callNode('response')];
      const read = (owner, calls) => {
        for (const { e } of calls) {
          if (e.name === 'include' && !e.obj) { for (const a of e.args) { const mod = a.e.k === 'const' && ruby.classOf(a.e.v, owner.scopes, owner.file); if (mod) { read(mod, mod.calls.filter(x => x.e.name === 'before')); const hook = mod.own.get('included'); if (hook) read(mod, hook.body.flatMap(x => (x.k === 'call' && x.block && /^(?:class_eval|instance_eval|class_exec)$/.test(x.name) ? x.block.body : [x])).filter(x => x.k === 'call' && x.name === 'before').map(x => ({ e: { ...x, obj: null } }))); } } continue; }
          if (e.name !== 'before' && e.name !== 'plug') continue;
          const line = lineAt(getCode(owner.file), e.at);
          for (const a of plain(e)) if (a.e.v) { const m = caller.methodOf(cls, a.e.v); list.push({ fn: { params: [], body: [callNode(a.e.v, m ? pass.slice(0, m.params.length) : pass)] }, env: { owner, file: owner.file }, ifs: [], unlesses: [], label: `before :${a.e.v}`, line }); }
          if (e.block) list.push({ fn: { params: [], body: [...params(e.block, (i) => callNode(i ? 'response' : 'request')), ...e.block.body] }, env: { owner, file: owner.file }, ifs: [], unlesses: [], label: 'before with a block', line });
        }
      };
      for (const c of [...caller.ancestors(cls).list].reverse()) if (c.kind === 'class') read(c, c.calls);
      hanamiBefores.set(cls, list);
    }
    return hanamiBefores.get(cls);
  };

  for (const app of apps.values()) {
    if (!app.routes.length) continue;
    // The routes of a parent are served by the applications that inherit from it
    const ways = waysTo(app);
    const heirs = ways.length ? [] : app.children.flatMap(x => (x.places.length ? waysTo(x) : []));
    for (const way of ways.length ? ways : heirs) for (const r of app.routes) {
      // Grape: where it is mounted, then the prefix, the version, the namespaces
      const s = app.kind === 'Grape' ? { ...way.set, ...r.set } : null;
      const path = s ? joinUrl(way.base, way.mount, s.prefix, s.version, way.space, r.path) : joinUrl(way.base, r.path);
      if (r.method === 'HEAD') continue;
      const late = (way.late || []).flatMap(([a, p]) => filtersFor(a, { scope: p.scope, seq: Infinity }, path).filter(f => f.but || f.only));
      const v = judge(app, r, late.length ? { ...way, before: [...way.before, [way.late[0][0], late]] } : way, path);
      route({ file: r.file, line: r.line, framework: app.kind, method: r.method, path, auth: v.auth, evidence: v.evidence, fix: FIX[app.kind], harmless: v.harmless, limited: throttled || v.auth === 'protected' });
    }
  }
  return findings;
}
