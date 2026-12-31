import { getCode, getSkeleton, isTestSource, lineAt, readText } from '../../utils/fileContext.js';
import { firstWrite } from '../helperAuth.js';
import { RATE_LIMIT_SIGNALS } from '../apiAuthScanner.js';
import { JS_EXTS, argsOf, classesOf, escapeRe, expressionEnd, functionAt, literalAt, literalsAt, methodAt, propertiesOf, relOf, skipSpace } from './jsSource.js';
import { createJsGuards } from './jsGuards.js';
import { createReporter, joinUrl } from './report.js';
import { stateOf } from './routerTree.js';

/**
 * Egg: app/router.js adds routes, app/controller and app/middleware are loaded by the names of their files:
 *
 *   const { router, controller, middleware } = app;
 *   router.post('/orders', middleware.userRequired(), controller.order.create);   app/middleware/user_required.js
 *   app.router.namespace('/admin').resources('posts', '/posts', controller.admin.post);
 *
 * config.middleware = ['auth'] in config/config.default.js runs for every route that its match / ignore leave in.
 */
const VERBS = new Map([['get', 'GET'], ['post', 'POST'], ['put', 'PUT'], ['patch', 'PATCH'], ['delete', 'DELETE'], ['del', 'DELETE'], ['head', 'HEAD'], ['options', 'OPTIONS'], ['all', 'ANY']]);
const ACTIONS = [['index', 'GET', ''], ['new', 'GET', '/new'], ['show', 'GET', '/:id'], ['edit', 'GET', '/:id/edit'], ['create', 'POST', ''], ['update', 'PUT', '/:id'], ['update', 'PATCH', '/:id'], ['destroy', 'DELETE', '/:id']];
const CALLERS = ['(?:this\\s*\\.\\s*)?ctx\\s*\\.\\s*(?:(?:session|state)\\s*\\??\\.\\s*)?(?:user|userId|admin|isAuthenticated\\s*\\(\\s*\\))(?![\\w$])'];
const FIX = 'Put a middleware that refuses visitors before the controller: router.post(path, middleware.userRequired(), controller.x.y).';
const camel = (s) => s.replace(/\.\w+$/, '').replace(/[_-]([a-z])/gi, (m, l) => l.toUpperCase()).replace(/(^|\/)([A-Z])/g, (m, a, l) => a + l.toLowerCase());

const packages = ({ spec }) => (/^egg(?:-|$)/.test(spec) ? 'open' : null);

export function scanEgg(files, ctx) {
  const sources = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative) && !/\.d\.ts$/.test(f.relative));
  const main = sources.filter(f => /(?:^|\/)app\/router\.[cm]?[jt]s$/.test(relOf(f)));
  if (!main.length) return [];
  const guards = createJsGuards(ctx.project || null, { packages });
  const { names } = guards;
  const { route, findings } = createReporter(ctx);

  for (const start of main) {
    const root = relOf(start).replace(/app\/router\.\w+$/, '');
    const manifest = files.find(f => relOf(f) === `${root}package.json`);
    const inApp = (dir) => sources.filter(f => relOf(f).startsWith(`${root}app/${dir}/`));
    if (!/"(?:egg|@eggjs\/[\w-]+|midway)"\s*:/.test(manifest ? readText(manifest) || '' : '') && !inApp('controller').length) continue;
    const byName = (dir) => new Map(inApp(dir).map(f => [camel(relOf(f).slice(`${root}app/${dir}/`.length)).replace(/\//g, '.'), f]));
    const controllers = byName('controller');
    const middlewares = byName('middleware');

    const judged = new Map();
    /** app/middleware/<name>.js: a function that makes the middleware */
    const middleware = (name) => {
      if (!judged.has(name)) {
        const file = middlewares.get(name);
        const made = file && names.declaration(file, null);
        judged.set(name, made ? { ...guards.argument(made.file, made.from, made.to, { more: CALLERS }), file: made.file, line: lineAt(getCode(made.file), made.from) } : { state: /^jwt$/i.test(name) ? 'checked' : 'other' });
      }
      return { ...judged.get(name), label: name };
    };

    // config.middleware = ['auth']; config.auth = { ignore: '/login' }
    const everywhere = [];
    for (const file of sources.filter(f => new RegExp(`^${escapeRe(root)}config/config\\.(?:default|prod)\\.\\w+$`).test(relOf(f)))) {
      const skel = getSkeleton(file);
      const code = getCode(file);
      const m = /(?:\b(?:config|exports)\s*\.\s*middleware\s*=|[{,]\s*middleware\s*:)\s*(?=\[)/.exec(skel);
      for (const name of m ? literalsAt(skel, code, m.index + m[0].length, expressionEnd(skel, m.index + m[0].length)) || [] : []) {
        const guard = middleware(name);
        if (/^(?:open|other)$/.test(guard.state)) continue;
        const own = new RegExp(`(?:\\b(?:config|exports)\\s*\\.\\s*${escapeRe(name)}\\s*=|[{,]\\s*${escapeRe(name)}\\s*:)\\s*(?=\\{)`).exec(skel);
        const options = own ? new Map(propertiesOf(skel, code, own.index + own[0].length).map(p => [p.key, p])) : new Map();
        if (options.has('enable') && /^false$/.test(skel.slice(options.get('enable').from, options.get('enable').to).trim())) continue;
        const list = (key) => { const p = options.get(key); return p ? literalsAt(skel, code, p.from, p.to) || [null] : null; };
        const [match, ignore] = [list('match'), list('ignore')];
        const hit = (all, path) => (all.includes(null) ? null : all.some(p => path === p || path.startsWith(p.endsWith('/') ? p : `${p}/`)));
        everywhere.push({ ...guard, covers: match || ignore ? (path) => { const x = hit(match || ignore, path); return x === null ? null : match ? x : !x; } : undefined });
      }
    }

    const methodIn = (file, name) => {
      const skel = getSkeleton(file);
      for (const cls of classesOf(skel)) {
        const m = cls.members.find(x => x.name === name);
        if (m) return { file, from: m.body[0], to: m.body[1] + 1 };
        const base = !m && cls.parent && names.valueOf(file, skel.slice(...cls.parent).trim().replace(/\W[\s\S]*$/, ''), cls.at);
        const up = base && base.file !== file ? methodIn(base.file, name) : null;
        if (up) return up;
      }
      const set = new RegExp(`\\bexports\\s*\\.\\s*${escapeRe(name)}\\s*=\\s*`).exec(skel);
      const all = set ? null : names.declaration(file, null);
      const open = all && skipSpace(getSkeleton(all.file), all.from);
      const p = all && getSkeleton(all.file)[open] === '{' ? propertiesOf(getSkeleton(all.file), getCode(all.file), open).find(x => x.key === name) : null;
      const at = set ? set.index + set[0].length : p?.from;
      const where = p ? all.file : file;
      const fn = at === undefined ? null : (p?.method ? methodAt : functionAt)(getSkeleton(where), at);
      return fn ? { file: where, from: fn.from, to: fn.to + 1 } : null;
    };

    // ── the router files: app/router.js and what it loads ──
    for (const file of [start, ...inApp('router')]) {
      const skel = getSkeleton(file) || '';
      const code = getCode(file);
      /** What a name of the file stands for, written out: user -> controller.user, auth -> middleware.auth() */
      const known = new Map([['app', 'app']]);
      const param = /(?:\bexports\s*=|\bexport\s+default)\s*(?:async\s*)?(?:function\s*[\w$]*\s*)?\(?\s*([\w$]+)/.exec(skel)?.[1];
      if (param) known.set(param, 'app');
      const full = (text) => {
        const said = text.replace(/\s+/g, '').replace(/\?\./g, '.');
        const head = /^[\w$]+/.exec(said)?.[0];
        return head && known.has(head) ? known.get(head) + said.slice(head.length) : said;
      };
      for (const m of skel.matchAll(/\b(?:const|let|var)\s+(?:([\w$]+)\s*(?::[^=;]+)?|\{([^}]*)\})\s*=(?!=)\s*/g)) {
        const from = m.index + m[0].length;
        const text = code.slice(from, expressionEnd(skel, from));
        if (m[1]) known.set(m[1], full(text));
        else for (const part of m[2].split(',')) { const [name, as] = part.trim().split(/\s*:\s*/); if (/^[\w$]+$/.test(name)) known.set((as || name).replace(/\s*=[\s\S]*$/, ''), `${full(text)}.${name}`); }
      }
      const prefixOf = (text) => {
        let said = full(text);
        const prefixes = [];
        for (;;) {
          const m = /^([\s\S]*)\.(?:namespace|prefix)\(\s*(['"`])([^'"`]*)\2[\s\S]*\)$/.exec(said);
          if (!m) break;
          prefixes.unshift(m[3]);
          said = full(m[1]);
        }
        return /^app(?:\.router)?$/.test(said) ? joinUrl(...prefixes) : null;
      };
      /** router.namespace('/admin', auth, admin): its middlewares */
      const behind = (text) => { const m = /\.namespace\(\s*(['"`])[^'"`]*\1\s*,([\s\S]*)\)$/.exec(full(text)); return m ? m[2].split(/,(?![^(]*\))/).map(x => byText(x, 0)) : []; };
      const byText = (text, at) => {
        const m = /^app\.middlewares?\.([\w$.]+)(?:\(|$)/.exec(full(text));
        if (m) return middleware(m[1]);
        const said = full(text);
        if (/^app\.jwt$/.test(said)) return { state: 'checked', label: 'app.jwt' };
        if (/^app\.passport\.authenticate\(/.test(said)) return { state: 'open', label: 'app.passport' }; // the way to sign in
        const bare = /^[\w$]+$/.test(text.trim()) && names.valueOf(file, text.trim(), at);
        return bare ? { ...guards.argument(bare.file, bare.from, bare.to, { more: CALLERS }), label: text.trim() } : { state: 'other', label: text.trim().slice(0, 40) };
      };
      const guardAt = ([a, b]) => {
        const line = lineAt(code, a);
        if (skel[a] === '[') return argsOf(skel, a).flatMap(guardAt);
        if (functionAt(skel, a)) return [{ ...guards.argument(file, a, b, { more: CALLERS }), label: 'a function of the route', line }];
        const g = byText(code.slice(a, b), a);
        return [g.line ? g : { ...g, line }];
      };
      const limited = RATE_LIMIT_SIGNALS.some(s => s.test(skel));
      for (const m of skel.matchAll(/(?<![\w$.)\]])([\w$]+(?:\s*\.\s*router)?)((?:\s*\.\s*(?:namespace|prefix)\s*\([^()]*\))*)\s*\.\s*(get|post|put|patch|delete|del|head|options|all|resources|redirect)\s*(?=\()/g)) {
        const receiver = code.slice(m.index, m.index + m[1].length + m[2].length);
        const prefix = prefixOf(receiver);
        if (prefix === null) continue;
        const args = argsOf(skel, m.index + m[0].length);
        const texts = args.slice(0, 2).map(([a, b]) => literalAt(skel, code, a, b) ?? names.textOf(file, a, b));
        // router.post('login', '/api/login', ...): a name comes first
        const named = args.length > 2 && texts[0] !== null && texts[1] !== null && /^\//.test(texts[1]);
        const path = named ? texts[1] : texts[0];
        if (path === null || path === undefined || args.length < (named ? 3 : 2)) continue;
        const rest = args.slice(named ? 2 : 1);
        const last = rest.at(-1);
        const before = [...everywhere, ...behind(receiver), ...(m[3] === 'redirect' ? [] : rest.slice(0, -1).flatMap(guardAt))];
        const line = lineAt(code, m.index);
        ctx.routedFiles?.add(file);
        const add = (method, tail, target) => {
          const url = joinUrl(prefix, path, tail);
          const verdict = target?.missing ? { checked: false, doubt: 'the controller was not found' } : target ? guards.body(target.file, target.from, target.to, { more: CALLERS }) : null;
          route({ file, line, framework: 'Egg', method, path: url, limited, ...stateOf(url, method === 'ANY' ? 'POST' : method, before, verdict, { file }), ...(method === 'ANY' ? { mutates: Boolean(target && !target.missing && firstWrite(getSkeleton(target.file).slice(target.from, target.to))) } : {}), fix: FIX });
        };
        if (m[3] === 'redirect') { add('ANY', '', null); continue; }
        const text = literalAt(skel, code, ...last) ?? code.slice(...last);
        const said = literalAt(skel, code, ...last) === null ? full(text).replace(/^app\.controller\./, '') : text;
        if (m[3] === 'resources') {
          const holder = controllers.get(said);
          const found = holder ? ACTIONS.map(([action, method, tail]) => [method, tail, methodIn(holder, action)]) : [];
          const own = found.filter(([, , t]) => t);
          if (own.length) for (const [method, tail, t] of own) add(method, tail, t);
          else for (const [, method, tail] of ACTIONS) add(method, tail, { missing: true });
          continue;
        }
        const method = VERBS.get(m[3]);
        const fn = functionAt(skel, last[0]);
        if (fn) { add(method, '', { file, from: fn.from, to: fn.to + 1 }); continue; }
        // router.post('/passport/local', localStrategy)
        if (/^app\.(?:passport|middleware)/.test(full(text))) { before.push(byText(text, last[0])); add(method, '', null); continue; }
        const dot = said.lastIndexOf('.');
        const holder = controllers.get(said.slice(0, dot));
        add(method, '', (holder && methodIn(holder, said.slice(dot + 1))) || { missing: true });
      }
    }
  }
  return findings;
}
