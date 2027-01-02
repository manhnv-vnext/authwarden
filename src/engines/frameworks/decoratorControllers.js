import { getCode, getSkeleton, isTestSource, lineAt, readText } from '../../utils/fileContext.js';
import { RATE_LIMIT_SIGNALS } from '../apiAuthScanner.js';
import { JS_EXTS, argsOf, classesOf, closeOf, escapeRe, functionAt, literalAt, literalsAt, propertiesOf, property, relOf, skipSpace } from './jsSource.js';
import { AUTH_WORD, HARMLESS_NAME, createJsGuards } from './jsGuards.js';
import { createReporter, joinUrl } from './report.js';
import { stateOf } from './routerTree.js';

/**
 * Controllers whose routes are decorators, outside of NestJS:
 *
 *   routing-controllers      @JsonController('/orders') @Authorized() @Post('/')  @UseBefore(requireUser)
 *   Ts.ED                    @Controller('/orders') @UseAuth(JwtMiddleware) @Post('/')
 *   LoopBack 4               @authenticate('jwt') @post('/orders')
 *   tsoa                     @Route('orders') @Security('jwt') @Post()
 *   inversify-express-utils  @controller('/orders', requireUser) @httpPost('/')
 */

const caps = ['Get', 'Post', 'Put', 'Patch', 'Delete', 'Head', 'Options'];
const verbs = (list, all = {}) => new Map([...list.map(v => [v, v.replace(/^http/, '').toUpperCase().replace(/^DEL$/, 'DELETE')]), ...Object.entries(all)]);
const FRAMEWORKS = [
  {
    name: 'routing-controllers', from: /^routing-controllers$/, methods: verbs(caps, { All: 'ANY' }), controller: /^(?:Json)?Controller$/,
    checked: /^Authorized$/, uses: /^UseBefore$/, user: /^CurrentUser$/, fix: 'Add @Authorized() to the method or its class.'
  },
  {
    name: 'Ts.ED', from: /^@tsed\//, methods: verbs(caps, { All: 'ANY' }), controller: /^(?:Rest)?Controller$/,
    checked: /^(?:Authenticate|Authorize)$/, uses: /^(?:Use|UseAuth|UseBefore|UseBeforeEach)$/, fix: 'Add @Authenticate() or @UseAuth(YourMiddleware) to the method or its class.'
  },
  {
    name: 'LoopBack', from: /^@loopback\//, methods: verbs(['get', 'post', 'put', 'patch', 'del', 'head']), controller: null, operation: 'operation',
    checked: /^(?:authenticate|authorize)$/, skips: /^(?:authenticate|authorize)\.skip$/, fix: "Add @authenticate('jwt') to the method or its class."
  },
  {
    name: 'tsoa', from: /^(?:tsoa|@tsoa\/runtime)$/, methods: verbs(caps), controller: /^Route$/,
    checked: /^Security$/, skips: /^NoSecurity$/, uses: /^Middlewares$/, fix: "Add @Security('jwt') to the method or its class."
  },
  {
    name: 'Inversify', from: /^inversify-express-utils$/, methods: verbs(['httpGet', 'httpPost', 'httpPut', 'httpPatch', 'httpDelete', 'httpHead', 'httpOptions'], { all: 'ANY' }), controller: /^controller$/,
    inline: true, fix: 'Pass your authentication middleware to @controller() or to the decorator of the method.'
  }
];
const CALLERS = ['(?:this\\s*\\.\\s*)?(?:currentUser|currentUserProfile)', '(?:this\\s*\\.\\s*httpContext\\s*\\.\\s*|(?:req|request|ctx)\\s*\\??\\.\\s*)user'];

export function scanDecoratorControllers(files, ctx) {
  const sources = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative) && !/\.(?:test|spec)\.\w+$/.test(f.relative));
  const uses = (f) => FRAMEWORKS.find(fw => [...(getCode(f) || '').matchAll(/\bfrom\s*['"]([^'"]+)['"]/g)].some(m => fw.from.test(m[1])));
  const own = sources.filter(f => /@[A-Za-z]/.test(getSkeleton(f) || '') && uses(f));
  if (!own.length) return [];
  const guards = createJsGuards(ctx.project || null, { packages: ({ spec }) => FRAMEWORKS.some(fw => fw.from.test(spec)) ? 'open' : null });
  const { names } = guards;
  const { route, findings } = createReporter(ctx);
  const classMemo = new Map();
  const classes = (file) => {
    if (!classMemo.has(file)) classMemo.set(file, classesOf(getSkeleton(file) || ''));
    return classMemo.get(file);
  };
  /** The framework that a decorator of a file comes from, and its own name there. */
  const origin = (file, d) => {
    const p = names.packagesOf(file).get(d.name.split('.')[0]);
    const fw = p && FRAMEWORKS.find(x => x.from.test(p.spec));
    return fw ? { fw, name: [p.name && p.name !== '*' ? p.name : null, ...d.name.split('.').slice(1)].filter(Boolean).join('.') || d.name } : null;
  };
  const place = (file, at, label) => ({ label, line: lineAt(getCode(file), at), file });

  /** A middleware: a function, or a class with use(). */
  const middleware = (file, from, to, depth = 0) => {
    const skel = getSkeleton(file);
    const text = skel.slice(from, to).trim();
    if (text[0] === '[') return argsOf(skel, skipSpace(skel, from)).flatMap(([a, b]) => middleware(file, a, b, depth + 1));
    const name = text.match(/^[A-Za-z_$][\w$]*(?:\.[\w$]+)*$/)?.[0];
    const value = name && names.valueOf(file, name, from);
    const cls = value && classes(value.file).find(c => c.at === value.from || (c.name === value.name && value.from <= c.at && c.at - value.from < 400));
    if (cls) {
      const run = cls.members.find(m => m.name === 'use' || m.name === 'handler' || m.name === 'intercept');
      if (!run) return [{ state: HARMLESS_NAME.test(cls.name) || !AUTH_WORD.test(cls.name) ? 'open' : 'other', ...place(file, from, cls.name) }];
      const [a, b] = run.body;
      const took = guards.body(value.file, a, b + 1, { middleware: true, more: CALLERS });
      const state = took.checked ? guards.asMiddleware(value.file, { from: a, to: b, params: run.params }, { more: CALLERS }) : took.doubt ? { state: 'partly', why: took.doubt } : null;
      return [{ ...(state || guards.asMiddleware(value.file, { from: a, to: b, params: run.params }, { more: CALLERS })), ...place(value.file, cls.at, cls.name) }];
    }
    return [guards.argument(file, from, to)];
  };

  /** Guards that decorators bring: { guards, off }. A decorator of the project counts for those it is made of. */
  const read = (file, decorators, depth = 0) => {
    const out = { guards: [], off: false };
    const skel = getSkeleton(file);
    for (const d of decorators) {
      const known = origin(file, d);
      const args = d.open > 0 ? argsOf(skel, d.open) : [];
      if (known) {
        const { fw, name } = known;
        if (fw.skips?.test(name)) out.off = true;
        else if (name === 'authorize' && fw.name === 'LoopBack' && /\$(?:everyone|unauthenticated)/i.test(getCode(file).slice(d.open, d.close))) out.off = true;
        else if (fw.checked && fw.checked.test(name)) out.guards.push({ state: 'checked', ...place(file, d.at, `@${name}`) });
        else if (fw.uses?.test(name)) {
          for (const [a, b] of fw.name === 'Ts.ED' && name === 'UseAuth' ? args.slice(0, 1) : args) out.guards.push(...middleware(file, a, b));
        } else if (fw.inline && (fw.controller.test(name) || fw.methods.has(name))) for (const [a, b] of args.slice(1)) out.guards.push(...middleware(file, a, b));
        continue;
      }
      const value = depth < 4 ? names.valueOf(file, d.name, d.at) : null;
      const fn = value && functionAt(getSkeleton(value.file), value.from);
      if (!fn) {
        if (guards.extraAuth?.test(d.name)) out.guards.push({ state: 'checked', ...place(file, d.at, `@${d.name}`) });
        else if (guards.isAuthName(d.name)) out.guards.push({ state: 'other', ...place(file, d.at, `@${d.name}`) });
        continue;
      }
      // export const Private = () => useDecorators(UseAuth(JwtMiddleware), Returns(401)), applyDecorators(...)
      const there = getSkeleton(value.file);
      const inner = [...there.slice(fn.from, fn.to + 1).matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?=\()/g)].map(m => {
        const open = there.indexOf('(', fn.from + m.index + m[0].length - 1);
        return { name: m[1], at: fn.from + m.index, open, close: closeOf(there, open) };
      }).filter(x => origin(value.file, x) || names.bindingsOf(value.file).has(x.name));
      const found = read(value.file, inner, depth + 1);
      if (found.guards.length) out.guards.push(...found.guards.map(g => ({ ...g, label: `@${d.name}` })));
      else if (guards.isAuthName(d.name)) out.guards.push({ state: 'other', ...place(value.file, value.from, `@${d.name}`) });
    }
    return out;
  };

  /* Prefixes that are said once for all controllers */
  const prefixes = new Map(); // framework -> [{ dir, prefix, names }]
  const global = new Map(); // framework -> guards that run for every route
  const put = (map, key, value) => map.set(key, [...(map.get(key) || []), value]);
  for (const file of sources.filter(uses)) {
    const skel = getSkeleton(file);
    const code = getCode(file);
    for (const m of skel.matchAll(/(?<![\w$.])(?:createExpressServer|createKoaServer|useExpressServer|useKoaServer)\s*\(/g)) {
      const options = argsOf(skel, m.index + m[0].length - 1).pop();
      if (!options || skel[options[0]] !== '{') continue;
      const prefix = property(skel, code, options[0], 'routePrefix');
      if (prefix) put(prefixes, 'routing-controllers', { prefix: names.textOf(file, prefix.from, prefix.to) ?? '' });
    }
    for (const cls of classes(file)) for (const d of cls.decorators) {
      const known = origin(file, d);
      if (!known || d.open < 0) continue;
      const [first] = argsOf(skel, d.open);
      // @Middleware({ type: 'before' }) class AuthMiddleware implements ExpressMiddlewareInterface
      if (known.name === 'Middleware' && known.fw.name === 'routing-controllers' && first && /\bbefore\b/.test(code.slice(...first))) put(global, 'routing-controllers', ...middlewareClass(file, cls));
      if (known.name !== 'Configuration' || !first || skel[first[0]] !== '{') continue;
      const mount = property(skel, code, first[0], 'mount');
      if (!mount || skel[mount.from] !== '{') continue;
      for (const p of propertiesOf(skel, code, mount.from)) if (p.key !== '...') put(prefixes, 'Ts.ED', { prefix: p.key, text: code.slice(p.from, p.to) });
    }
  }
  for (const f of files) {
    if (!/(?:^|\/)tsoa\.json$/.test(relOf(f))) continue;
    try { put(prefixes, 'tsoa', { prefix: JSON.parse(readText(f)).routes?.basePath || '' }); } catch { /* not JSON */ }
  }
  function middlewareClass(file, cls) {
    const run = cls.members.find(m => m.name === 'use');
    return run ? [{ ...guards.asMiddleware(file, { from: run.body[0], to: run.body[1], params: run.params }, { more: CALLERS }), ...place(file, cls.at, cls.name) }] : [];
  }
  const mounted = (fw, cls, file) => {
    const list = prefixes.get(fw.name) || [];
    if (!list.length) return [''];
    if (fw.name !== 'Ts.ED') return [list[0].prefix];
    if (list.length === 1) return [list[0].prefix];
    // mount: { '/rest': [OrdersController], '/admin': [`${rootDir}/controllers/admin/**/*.ts`] }
    const hits = list.filter(p => new RegExp(`(?<![\\w$])${escapeRe(cls.name)}(?![\\w$])`).test(p.text) || [...p.text.matchAll(/\/([\w/-]+?)\/\*/g)].some(m => relOf(file).includes(`${m[1].replace(/^.*?controllers/, 'controllers')}/`)));
    return hits.length ? hits.map(h => h.prefix) : [list[0].prefix];
  };

  /** Ts.ED: @Controller({ path: '/orders', children: [ItemsController] }) */
  const parents = new Map(); // name of a child -> { file, cls, path }
  const pathOf = (file, d) => {
    const skel = getSkeleton(file);
    const [first] = d.open > 0 ? argsOf(skel, d.open) : [];
    if (!first) return '';
    if (skel[first[0]] === '{') {
      const p = property(skel, getCode(file), first[0], 'path');
      return p ? names.textOf(file, p.from, p.to) ?? '' : '';
    }
    return names.textOf(file, ...first) ?? '';
  };
  const controllers = [];
  for (const file of own) for (const cls of classes(file)) {
    let fw = null;
    let path = '';
    for (const d of cls.decorators) {
      const known = origin(file, d);
      if (!known?.fw.controller?.test(known.name)) continue;
      fw = known.fw;
      path = pathOf(file, d);
      const [first] = d.open > 0 ? argsOf(getSkeleton(file), d.open) : [];
      const children = first && getSkeleton(file)[first[0]] === '{' ? property(getSkeleton(file), getCode(file), first[0], 'children') : null;
      if (children) for (const c of getSkeleton(file).slice(children.from, children.to).matchAll(/[A-Za-z_$][\w$]*/g)) parents.set(c[0], { file, cls, path });
    }
    if (!fw && cls.members.some(m => m.decorators.some(d => { const k = origin(file, d); return k && !k.fw.controller && (k.fw.methods.has(k.name) || k.name === k.fw.operation); }))) fw = FRAMEWORKS.find(x => x.name === 'LoopBack');
    if (fw) controllers.push({ file, cls, fw, path });
  }

  const slash = (path) => path.replace(/^(?!\/|$)/, '/');
  for (const { file, cls, fw, path } of controllers) {
    const skel = getSkeleton(file);
    const code = getCode(file);
    let base = slash(path);
    const above = [];
    for (let up = parents.get(cls.name), n = 0; up && n < 5; up = parents.get(up.cls.name), n++) { base = joinUrl(slash(up.path), base); above.push(...read(up.file, up.cls.decorators).guards); }
    const onClass = read(file, cls.decorators);
    const limited = RATE_LIMIT_SIGNALS.some(s => s.test(skel));
    for (const m of cls.members) {
      const listed = m.decorators.flatMap(d => {
        const known = origin(file, d);
        if (!known || known.fw !== fw) return [];
        const args = d.open > 0 ? argsOf(skel, d.open) : [];
        if (fw.operation === known.name) {
          const [verb, url] = [args[0] && literalAt(skel, code, ...args[0]), args[1] && names.textOf(file, ...args[1])];
          return verb && url ? [{ d, method: verb.toUpperCase().replace(/^DEL$/, 'DELETE'), paths: [url] }] : [];
        }
        const method = fw.methods.get(known.name);
        if (!method) return [];
        const paths = args[0] ? literalsAt(skel, code, ...args[0]) || [names.textOf(file, ...args[0])] : [''];
        return paths.some(p => p === null) ? [{ d, method, paths: [`/{${skel.slice(...args[0]).trim().slice(0, 30)}}`] }] : [{ d, method, paths }];
      });
      if (!listed.length) continue;
      ctx.routedFiles?.add(file);
      const onMethod = read(file, m.decorators);
      // tsoa: @Security() of a method takes the place of that of its class
      let list = [...(global.get(fw.name) || []), ...above, ...(onMethod.off ? [] : onClass.off && !onMethod.guards.length ? [] : onClass.guards), ...onMethod.guards];
      if (onMethod.off) list = list.filter(g => !/^@(?:authenticate|authorize|Security)$/.test(g.label || ''));
      // save(@CurrentUser({ required: true }) user: User)
      const params = skel.slice(m.params[0], m.params[1]);
      if (fw.user && /@CurrentUser\s*\(\s*\{[^}]*\brequired\s*:\s*true/.test(params)) list.push({ state: 'checked', label: '@CurrentUser({ required: true })' });
      const callers = [...params.matchAll(/@(?:CurrentUser|Req|inject)\s*\([^()]*\)\s*(?:(?:private|public|readonly)\s+)*([A-Za-z_$][\w$]*)/g)].map(x => x[1]).filter(n => /user|profile|account|member/i.test(n));
      const verdict = guards.body(file, m.body[0], m.body[1] + 1, { more: [...CALLERS, ...callers] });
      for (const { d, method, paths } of listed) for (const p of paths) for (const prefix of mounted(fw, cls, file)) {
        const full = joinUrl(joinUrl(slash(prefix), base), slash(p)).replace(/\{([\w$-]+)\}/g, ':$1') || '/';
        route({ file, line: lineAt(code, d.at), framework: fw.name, method, path: full, ...stateOf(full, method === 'ANY' ? 'POST' : method, list, verdict, { file }), limited, fix: fw.fix });
      }
    }
  }
  return findings;
}
