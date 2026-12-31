import { getCode, isTestSource, lineAt } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';
import { createPhpCaller } from './phpCaller.js';
import { outsideGuard, worst } from './phpGuards.js';
import { classNameIn, phpProject } from './phpSource.js';
import { createPhpValues } from './phpValues.js';
import { createReporter, joinUrl } from './report.js';

/**
 * Slim 3 and 4. Each application is followed from where it is made, through the files it requires and the
 * functions it is handed to. Middleware added to an application covers all of its routes, wherever it is added.
 */
const FIX = 'Add middleware that refuses requests without a valid credential, e.g. $app->group(...)->add(AuthMiddleware::class), or check the caller in the handler.';
const VERBS = /^(?:get|post|put|patch|delete|options|any|map|redirect)$/i;
const MAKES = /\bAppFactory::create|\bBridge::create|\bnew\s+\\?(?:Slim\\)?(?:App|Slim)\s*\(/;
const ROUTES = /->\s*(?:get|post|put|patch|delete|any|map|group)\s*\(/;
const GAP = '{…}';

/** '/news[/{year:\d+}[/{month}]]' -> ['/news', '/news/{year}', '/news/{year}/{month}'] */
export function slimPaths(pattern) {
  const out = [''];
  const names = [];
  let text = '';
  // {name:regex}, whose regex may have braces of its own
  for (let i = 0; i < pattern.length; i++) {
    if (pattern[i] !== '{' || pattern.startsWith(GAP, i)) { text += pattern[i]; continue; }
    let depth = 0;
    let end = i;
    for (; end < pattern.length; end++) { if (pattern[end] === '{') depth++; else if (pattern[end] === '}' && --depth === 0) break; }
    names.push(`{${pattern.slice(i + 1, end).split(':')[0].trim() || '…'}}`);
    text += `\u0000${names.length - 1}\u0001`;
    i = end;
  }
  for (const [n, part] of text.replace(/\]+$/, '').split('[').entries()) { const all = out[out.length - 1] + part.replace(/\]/g, ''); if (n) out.push(all); else out[0] = all; }
  return [...new Set(out)].map(p => p.replace(/\u0000(\d+)\u0001/g, (m, n) => names[n]));
}

export function scanSlim(files, ctx) {
  const { route, findings } = createReporter(ctx);
  const isPhp = (f) => /\.php$/i.test(relOf(f)) && !isTestSource(relOf(f));
  if (!files.some(f => isPhp(f) && /\bSlim\\/.test(getCode(f) || '') && !/\bIlluminate\\/.test(getCode(f) || ''))) return findings;
  const php = phpProject(files);
  const values = createPhpValues(php);
  const { follow, text, list } = values;
  const caller = createPhpCaller(php, { extraAuth: ctx.project?.extraAuth || null, plain: true, lenient: true });

  const routes = [];
  const opened = new Set();
  const router = (group) => ({ e: { k: 'router', group }, scope: null });
  const root = (known) => ({ prefix: '', uses: [], up: null, known });

  const visitor = (app, depth) => {
    const visit = (e, scope) => {
      // $app->group(...)->add(...): the calls from left to right, and what they are made on
      const calls = [];
      let x = e;
      while (x.k === 'mcall') { calls.unshift(x); x = x.obj; }
      const on = x.k === 'var' || x.k === 'prop' ? target(x, scope) : null;
      if (on && calls.length) { chain(on, calls, scope); return true; }
      if (e.k === 'call' || e.k === 'scall' || e.k === 'mcall') handed(e, scope);
      return false;
    };
    /** The application or group a variable holds */
    const target = (x, scope) => {
      const { e } = follow(x, scope);
      if (e.k === 'router') return e;
      if (e.k === 'route') return e;
      if (makes(e, scope)) return { k: 'router', group: app };
      const name = x.name || '';
      return e === x && !(x.k === 'var' && scope.vars.has(name)) && /^(?:app|slim|slimApp)$/i.test(name) && (x.k === 'var' || x.obj.name === 'this') ? { k: 'router', group: app } : null;
    };
    const chain = (on, calls, scope) => {
      let at = on;
      for (const c of calls) {
        const name = c.name || '';
        if (/^(?:add|addMiddleware)$/.test(name)) { (at.k === 'route' ? at.uses : at.group.uses).push({ e: c.args[0]?.e, scope }); continue; }
        if (at.k !== 'router') continue;
        const arg = (n, ...names) => c.args.find(a => names.includes(a.name))?.e || (c.args[n] && !c.args[n].name ? c.args[n].e : null);
        if (/^setBasePath$/.test(name)) continue;
        if (name === 'group') {
          const inner = { prefix: joinUrl(at.group.prefix, text(arg(0, 'pattern'), scope) ?? GAP), uses: [], up: at.group, known: at.group.known };
          enter(arg(1, 'callable'), scope, inner);
          at = { k: 'router', group: inner };
        } else if (VERBS.test(name)) {
          const map = /^map$/i.test(name);
          const pattern = text(arg(map ? 1 : 0, 'pattern', 'from'), scope);
          if (pattern === null && !arg(map ? 2 : 1, 'callable')) return;
          const methods = map ? (list(arg(0, 'methods'), scope) || [{ e: null }]).map(i => (i.e && text(i.e, i.scope)) || 'ANY') : [/^any$/i.test(name) ? 'ANY' : /^redirect$/i.test(name) ? 'GET' : name.toUpperCase()];
          at = { k: 'route', uses: [], group: at.group, file: scope.file, at: c.on, methods, pattern: pattern ?? GAP, handler: arg(map ? 2 : 1, 'callable'), scope, away: /^redirect$/i.test(name) };
          routes.push(at);
        } else if (!/^(?:setName|setArguments?|addRoutingMiddleware|addErrorMiddleware|addBodyParsingMiddleware|getContainer|getRouteCollector|run|handle)$/.test(name)) return;
      }
    };
    /** The code of group(..., $callable): it is given the group, and is bound to it in Slim 3 */
    const enter = (e, scope, group) => {
      if (!e || depth > 12) return;
      const { e: x, scope: s } = follow(e, scope);
      const f = x.k === 'include' ? returned(x, s) : ofString(x, s) || values.callable(x, s);
      if (!f?.body) return;
      const vars = new Map(x.k === 'fn' ? s.vars : []);
      if (f.params[0]) vars.set(f.params[0].name, router(group)); else vars.set('this', router(group));
      if (f.params[0] && x.k === 'fn' && !/\bstatic\b/.test(getCode(f.file).slice(Math.max(0, x.at - 10), x.at + 8))) vars.set('this', s.vars.get('this') || router(group));
      values.walk(f.body, { file: f.file, cls: f.cls, vars }, visitor(app, depth + 1));
      ctx.routedFiles?.add(f.file);
    };
    /** return function (App $app) { ... }; */
    const returned = (x, scope) => {
      const file = values.fileOf(text(x.e, scope));
      const last = file && php.statements(file).find(s => s.s === 'return' && s.e?.k === 'fn');
      return last ? { file, cls: null, params: last.e.params, body: last.e.body } : null;
    };
    /** routes($app), $register($app), (new Routes())->load($app), (require 'routes.php')($app) */
    const handed = (e, scope) => {
      const n = e.args.findIndex(a => (a.e.k === 'var' || a.e.k === 'prop') && target(a.e, scope)?.k === 'router');
      if (n < 0 || depth > 12) return;
      let f = null;
      if (e.k === 'call') { const { e: x, scope: s } = follow(e.fn, scope); f = x.k === 'include' ? returned(x, s) : x.k === 'name' ? values.callable({ k: 'str', v: x.v, at: x.at }, s) : values.callable(x, s); } else {
        const o = e.k === 'scall' ? { e: e.cls, scope } : follow(e.obj, scope);
        const cls = o.e.k === 'new' && o.e.cls?.k === 'name' ? php.classOf(php.resolve(o.scope.file, o.e.cls.v), o.scope.file) : o.e.k === 'name' ? (/^(?:self|static)$/i.test(o.e.v) ? scope.cls : php.classOf(php.resolve(scope.file, o.e.v), scope.file)) : o.e.name === 'this' ? scope.cls : null;
        const found = cls && e.name ? php.methodOf(cls, e.name) : {};
        if (found.method) f = { file: found.cls.file, cls, params: found.method.params, body: php.bodyOf(found.cls.file, found.method) };
      }
      if (!f?.body || !f.params[n]) return;
      const vars = values.bind(f.params, e.args, scope, f.file);
      vars.set(f.params[n].name, { e: target(e.args[n].e, scope), scope: null });
      opened.add(f.file);
      values.walk(f.body, { file: f.file, cls: f.cls, vars }, visitor(app, depth + 1));
    };
    return visit;
  };
  /** 'HomeController:index' */
  const ofString = (x, scope) => {
    const m = x.k === 'str' && x.v ? /^\\?([\w\\]+):(\w+)$/.exec(x.v) : null;
    const cls = m && php.classOf(m[1], scope.file);
    const found = cls ? php.methodOf(cls, m[2]) : {};
    return found.method ? { file: found.cls.file, cls, params: found.method.params, body: php.bodyOf(found.cls.file, found.method), name: m[2] } : m ? { name: x.v } : null;
  };
  const makes = (e, scope) => (e.k === 'scall' && ((/(?:^|\\)(?:App|Slim\w*)Factory$/.test(e.cls.v || '') && /^create/.test(e.name)) || (/(?:^|\\)Bridge$/.test(e.cls.v || '') && e.name === 'create'))) || (e.k === 'new' && e.cls?.k === 'name' && /^Slim\\(?:App|Slim)$/.test(php.resolve(scope.file, e.cls.v)))
    || (e.k === 'mcall' && e.name === 'get' && /^(?:Slim\\)?App$/.test(classNameIn(php, scope.file, e.args[0]?.e) || ''));

  // ── applications, from the files that make them ──
  const usable = php.files.filter(f => isPhp(f));
  const includes = (app, seen) => {
    const inner = (file, depth) => {
      if (!file || seen.has(file) || depth > 12) return;
      seen.add(file);
      opened.add(file);
      const scope = { file, cls: null, vars: seen.vars };
      for (const s of flat(php.statements(file))) {
        const e = s.s === 'expr' ? (s.e?.k === 'assign' ? s.e.r : s.e) : null;
        if (e?.k === 'include' && s.e.k !== 'assign') inner(values.fileOf(text(e.e, scope)), depth + 1);
        else values.walk([s], scope, visitor(app, depth));
      }
    };
    return inner;
  };
  const flat = (all) => all.flatMap(s => (s.s === 'if' ? [...flat(s.then || []), ...flat(s.other || [])] : s.s === 'try' || s.s === 'block' ? flat(s.body) : [s]));
  let apps = 0;
  for (const file of usable) {
    if (!MAKES.test(getCode(file) || '')) continue;
    if (flat(php.statements(file)).some(s => s.s === 'expr' && s.e && has(s.e, (e) => makes(e, { file })))) {
      apps++;
      const seen = new Set();
      seen.vars = new Map();
      includes(root(true), seen)(file, 0);
      continue;
    }
    // an application made in a function or a method
    for (const f of [...php.functions.values()].flat().filter(f => f.file === file)) { const fn = php.functionOf(f.name, file); if (fn?.file === file) { apps++; values.walk(php.bodyOf(file, fn), { file, cls: null, vars: new Map() }, visitor(root(true), 0)); } }
    for (const c of [...php.classes.values()].flat().filter(c => c.file === file)) { const cls = php.classOf(c.full, file); for (const m of cls?.methods.values() || []) if (MAKES.test(getCode(file).slice(m.at, m.at + 4000))) { apps++; values.walk(php.bodyOf(file, m), { file, cls, vars: new Map() }, visitor(root(true), 0)); } }
  }
  // Files with routes that no application was seen to load
  for (const file of usable) {
    const code = getCode(file) || '';
    if (opened.has(file) || !ROUTES.test(code) || !/\bSlim\\|\$(?:app|group)\s*->/.test(code) || /\bIlluminate\\|\bLumen\\/.test(code)) continue;
    const app = root(!apps);
    const top = php.statements(file);
    const fn = top.find(s => s.s === 'return' && s.e?.k === 'fn')?.e;
    if (fn?.params[0]) values.walk(fn.body, { file, cls: null, vars: new Map([[fn.params[0].name, router(app)]]) }, visitor(app, 0));
    else values.walk(top, { file, cls: null, vars: new Map() }, visitor(app, 0));
    for (const c of [...php.classes.values()].flat().filter(c => c.file === file)) {
      const cls = php.classOf(c.full, file);
      for (const m of cls?.methods.values() || []) {
        const p = m.params.find(q => /(?:^|\\)(?:App|RouteCollectorProxy(?:Interface)?)$/.test(php.resolve(file, (q.type || 'x').replace(/^\?/, ''))));
        if (p) values.walk(php.bodyOf(file, m), { file, cls, vars: new Map([[p.name, router(app)]]) }, visitor(app, 0));
      }
    }
  }

  // ── what a route passes through ──
  const covers = (list, path) => list.some(p => { const front = p.replace(/\/$/, ''); return path === front || path.startsWith(`${front}/`) || front === ''; });
  const judge = (use, r) => {
    if (!use.e) return { state: 'open' };
    const { e, scope } = follow(use.e, use.scope);
    const label = nameOf(e, use);
    if (e.k === 'fn') return { label: 'closure', ...caller.middleware(scope.file, scope.cls, e.params, e.body, r) };
    const full = e.k === 'new' && e.cls?.k === 'name' ? php.resolve(scope.file, e.cls.v) : classNameIn(php, scope.file, e) || (e.k === 'str' && e.v?.includes('\\') ? e.v : null) || (e.k === 'mcall' && e.name === 'get' ? classNameIn(php, scope.file, e.args[0]?.e) : null);
    if (!full) {
      const said = e.k === 'str' ? e.v || '' : e.k === 'mcall' && e.args[0]?.e.v ? e.args[0].e.v : label;
      return { label: said, ...(outsideGuard(said).state === 'open' ? { state: 'open' } : { state: 'partly', why: 'which class this is could not be told' }) };
    }
    if (/^(?:Tuupola|Slim)\\Middleware\\(?:JwtAuthentication|HttpBasicAuthentication)$/.test(full)) {
      const options = list(e.args?.[0]?.e, scope);
      const say = (key) => { const o = options?.find(i => i.key === key); return !o ? null : (list(o.e, o.scope)?.map(i => text(i.e, i.scope) ?? GAP) || [text(o.e, o.scope) ?? GAP]); };
      if (!options || say('rules')) return { label, state: 'partly', why: 'which paths it covers could not be told' };
      const [paths, ignored] = [say('path'), say('ignore') || say('passthrough') || []];
      if ([...(paths || []), ...ignored].some(p => p.includes(GAP))) return { label, state: 'partly', why: 'which paths it covers could not be told' };
      return { label, state: (!paths || covers(paths, r.path)) && !(ignored.length && covers(ignored, r.path)) ? 'checked' : 'open' };
    }
    const cls = php.classOf(full.replace(/^\\/, ''), scope.file);
    if (!cls) return { label, ...outsideGuard(full) };
    const found = ['process', '__invoke'].map(n => php.methodOf(cls, n)).find(f => f.method);
    if (!found) return { label, ...outsideGuard(cls.parent || full) };
    return { label, ...caller.middleware(found.cls.file, cls, found.method.params, php.bodyOf(found.cls.file, found.method), r, [], values.made(cls, e.args || [], scope)) };
  };
  const nameOf = (e, use) => e.k === 'new' && e.cls?.v ? e.cls.v.split('\\').pop() : e.k === 'const' && e.cls?.v ? e.cls.v.split('\\').pop() : (getCode(use.scope.file) || '').slice(use.e.at, use.e.at + 40).split(/[\n(,;)]/)[0].trim() || 'middleware';
  const decide = (r) => {
    const uses = [...r.uses];
    for (let g = r.group; g; g = g.up) uses.push(...g.uses);
    let other = null;
    for (const use of uses.reverse()) {
      const v = judge(use, r);
      if (v.state === 'checked') return { auth: 'protected', evidence: `middleware ${v.label}` };
      if (v.state === 'partly') other = other || { auth: 'unknown', evidence: `middleware ${v.label}: ${v.why}` };
    }
    if (r.away) return { auth: 'unprotected', evidence: 'a redirect' };
    const { e, scope } = r.handler ? follow(r.handler, r.scope) : { e: null };
    const f = e && (ofString(e, scope) || values.callable(e, scope));
    if (!f?.body) return other || { auth: 'unknown', evidence: `its handler ${f?.name && f.name !== 'callback' ? `${f.name} ` : ''}was not found` };
    const v = caller.handler(f.file, f.cls, f.params, f.body, r);
    if (v.state === 'stop') return { auth: 'protected', evidence: 'auth check in the handler' };
    if (v.state === 'late') return { auth: 'unknown', evidence: `the check in the handler comes after the change on line ${v.line}` };
    if (v.state === 'maybe') return other || { auth: 'unknown', evidence: `the handler asks about the caller, but ${v.why}` };
    return other || (r.group.known ? { auth: 'unprotected', evidence: 'no auth check found' } : { auth: 'unknown', evidence: 'the application that loads this file, and the middleware it may add, were not found' });
  };

  const all = new Map();
  for (const r of routes) {
    const line = lineAt(getCode(r.file), r.at);
    for (const path of slimPaths(joinUrl(r.group.prefix, r.pattern))) for (const method of r.methods) {
      const key = `${relOf(r.file)}:${line}:${method}:${path}`;
      const one = { ...r, method, path: joinUrl(path) };
      const said = decide(one);
      const before = all.get(key);
      all.set(key, { file: r.file, line, method: method.toUpperCase(), path: joinUrl(path), away: r.away, ...(method === 'ANY' ? { mutates: one.writes || before?.mutates } : {}), said: before ? worst(before.said, said) : said });
    }
  }
  for (const { said, away, ...r } of all.values()) { ctx.routedFiles?.add(r.file); route({ ...r, framework: 'Slim', ...said, fix: FIX, harmless: Boolean(away) }); }
  return findings;
}

const has = (e, test, depth = 0) => Boolean(e) && typeof e === 'object' && depth < 8 && ((e.k && test(e)) || (e.k !== 'fn' && ['e', 'l', 'r', 'obj', 'a', 'b', 'c'].some(k => has(e[k], test, depth + 1))) || (e.args || []).some(a => has(a.e, test, depth + 1)));
