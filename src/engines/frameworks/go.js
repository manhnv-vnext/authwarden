import { getCode, getSkeleton, lineAt, readText } from '../../utils/fileContext.js';
import { CONTEXT_TYPE, HANDLER_TYPE, createCaller } from './goCaller.js';
import { assignment, chainOf, createGo, fieldsIn, literalAt, split, statements, textOf, trim } from './goSource.js';
import { createReporter, joinUrl } from './report.js';

/**
 * Gin, Echo, Fiber, chi, gorilla/mux and net/http.
 *
 * The functions that set up routes are followed statement by statement, so that a group keeps its prefix and
 * middleware when it is handed to another function. Which routes a middleware covers differs:
 *   gin, chi   those added to the group after Use(); a sub-group takes over what its parent has at that moment
 *   echo       Use() on the instance covers everything, on a group what is added to it later
 *   fiber      everything registered later under the same path, also through another group
 *   gorilla    every route of the router and its subrouters
 */

const FIX = 'Put the route in a group with your auth middleware, or give the middleware to the route itself.';
const BEEGO = /(?:beego|astaxie)\/beego(?:\/v\d+)?(?:\/server\/web)?$/;
const KINDS = {
  gin: { label: 'Gin', make: /^gin\.(?:New|Default)$/, path: /gin-gonic\/gin$/, type: /\bgin\.(?:Engine|RouterGroup|IRouter|IRoutes)\b/ },
  echo: { label: 'Echo', make: /^echo\.New(?:WithConfig)?$/, path: /labstack\/echo$/, type: /\becho\.(?:Echo|Group)\b/ },
  fiber: { label: 'Fiber', make: /^fiber\.New$/, path: /gofiber\/fiber$/, type: /\bfiber\.(?:App|Router|Group)\b/ },
  chi: { label: 'chi', make: /^chi\.New(?:Router|Mux)$/, path: /go-chi\/chi$/, type: /\bchi\.(?:Router|Mux)\b/ },
  gorilla: { label: 'gorilla/mux', make: /^mux\.NewRouter$/, path: /\/mux$/, type: /\bmux\.Router\b/ },
  http: { label: 'net/http', make: /^http\.NewServeMux$/, path: /^net\/http$/, type: /\bhttp\.ServeMux\b/ },
  httprouter: { label: 'httprouter', make: /^httprouter\.New$/, path: /julienschmidt\/httprouter$/, type: /\bhttprouter\.Router\b/ },
  hertz: { label: 'Hertz', make: /^server\.(?:New|Default)$/, path: /cloudwego\/hertz\/pkg\/app\/server$/, type: /\bserver\.Hertz\b|\broute\.(?:RouterGroup|IRouter|IRoutes|Engine)\b/ },
  iris: { label: 'Iris', make: /^iris\.(?:New|Default)$/, path: /kataras\/iris$/, type: /\biris\.(?:Application|Party)\b/ },
  gf: { label: 'GoFrame', make: /^g\.Server$/, path: /gogf\/gf(?:\/v\d+)?\/frame\/g$/, type: /\bghttp\.(?:Server|RouterGroup)\b/ },
  huma: { label: 'Huma', make: /^huma\.NewAPI$/, path: /danielgtaylor\/huma$/, type: /\bhuma\.API\b/ },
  gozero: { label: 'go-zero', make: /^rest\.(?:MustNewServer|NewServer)$/, path: /(?:zeromicro|tal-tech)\/go-zero\/rest$/, type: /\brest\.Server\b/ },
  beego: { label: 'Beego', make: /^web\.NewHttpSever$/, path: BEEGO, type: /\bweb\.HttpServer\b/ }
};
const IMPORTS = /"(?:github\.com\/(?:gin-gonic\/gin|labstack\/echo|gofiber\/fiber|go-chi\/chi|[\w.-]+\/mux|julienschmidt\/httprouter|kataras\/iris|danielgtaylor\/huma)(?:\/v\d+)?|github\.com\/(?:cloudwego\/hertz|gogf\/gf|zeromicro\/go-zero|tal-tech\/go-zero|beego\/beego|astaxie\/beego)\/[^"]+|net\/http)"/;
const ROUTING = /\.(?:GET|POST|PUT|PATCH|DELETE|Any|Get|Post|Put|Patch|Delete|All|Handle|HandleFunc|Group|Route|Mount|Subrouter|Use|PathPrefix|MethodFunc|SubGroup|Party|PartyFunc|BindHandler|Bind|Middleware|ALL|Handler|HandlerFunc|NewRoute|HandleMany|AddRoutes?|Router|NewNamespace|InsertFilter)\s*\(|\bhuma\.Register\s*\(/;
const NATIVE = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Any|All|Get|Post|Put|Patch|Delete|Head|Options|Handle|HandleFunc|Handler|HandlerFunc|Group|Route|SubGroup|Mount|Use|Pre|With|PathPrefix|Path|Subrouter|Methods|Method|MethodFunc|Add|Match|Combo|NewRoute|Party|PartyFunc|UseGlobal|UseRouter|HandleMany|ALL|BindHandler|Bind|BindMiddleware|BindMiddlewareDefault|Middleware|UseMiddleware|AddRoutes?)$/;
const HELD = /\b\w+\.\w+\.(?:GET|POST|PUT|PATCH|DELETE|Any|Get|Post|Put|Patch|Delete|All|Handle|HandleFunc|Group|Route|Mount|PathPrefix)\(/; // server.router.HandleFunc(
const ACCESS = /access|perm|scope|polic|role|auth|guard|security/i;
const GIVES = /^\*?(?:http\.Handler|gin\.(?:Engine|RouterGroup|IRouter)|echo\.(?:Echo|Group)|fiber\.(?:App|Router)|chi\.(?:Router|Mux)|mux\.Router|http\.ServeMux|httprouter\.Router|iris\.(?:Application|Party)|ghttp\.(?:Server|RouterGroup))$/; // the result of a function that builds a router
const VERBS = { GET: 1, POST: 1, PUT: 1, PATCH: 1, DELETE: 1, HEAD: 1, OPTIONS: 1 };

/** Middleware of well-known packages. */
const CHECKED = [
  [/go-zero\/rest$/, /^rest\.WithJwt$/],
  [/gin-gonic\/gin$/, /^gin\.BasicAuth(?:ForRealm)?$/], [/appleboy\/gin-jwt/, /MiddlewareFunc$/],
  [/labstack\/echo.*\/middleware$/, /\.(?:JWT|KeyAuth|BasicAuth)(?:WithConfig)?$/], [/echo-jwt/, /\.(?:JWT|WithConfig)$/],
  [/gofiber\/(?:contrib\/.*jwt|jwt)/, /\.New$/], [/gofiber\/fiber.*\/middleware\/(?:keyauth|basicauth)$/, /\.New$/],
  [/go-chi\/chi.*\/middleware$/, /\.BasicAuth$/], [/go-chi\/jwtauth/, /\.Authenticator$/], [/go-chi\/oauth/, /\.Authorize$/],
  [/auth0\/go-jwt-middleware/, /CheckJWT$/], [/clerk/, /\.RequireHeaderAuthorization$/], [/casbin|authz/, /\.NewAuthorizer$/]
];
const OPEN = [[/go-chi\/jwtauth/, /\.Verif(?:ier|y)$/], [/clerk/, /\.WithHeaderAuthorization$/], [/sessions?$/, /./]];
export function knownGo(path, dotted, text) {
  if (!path) return null;
  if (CHECKED.some(([p, n]) => p.test(path) && n.test(dotted))) return /\b(?:Skipper|Next|Filter|CredentialsOptional|ContinueOnIgnoredError)\s*:/.test(text) ? { state: 'other', why: 'it leaves some requests out' } : { state: 'checked' };
  return OPEN.some(([p, n]) => p.test(path) && n.test(dotted)) ? { state: 'open' } : null;
}

export function scanGo(files, ctx) {
  const sources = files.filter(f => f.ext === '.go');
  if (!sources.some(f => IMPORTS.test(readText(f) || ''))) return [];
  const go = createGo(files.filter(f => f.ext === '.go' || f.name === 'go.mod'));
  const caller = createCaller(go, { extraAuth: ctx.project?.extraAuth || null, known: knownGo });
  const { route, findings } = createReporter(ctx);

  const shared = {}; // the default mux of net/http
  const fields = new Map(); // folder:field -> router
  const visited = new Map(); // function, and what it was called with -> the router it returns
  const routes = []; // { router, method, path, file, line, extra: [guard], handler, conds, order }
  let order = 0;
  let steps = 0;

  const newRouter = (kind, more = {}) => ({ router: true, kind, prefix: '', parent: null, taken: 0, uses: [], mounts: [], conds: [], known: true, order: order++, ...more });
  /** Whether `r` hangs below `top` already; mounting `top` there would go round in circles. */
  const isBelow = (r, top, depth = 0) => Boolean(r) && depth < 20 && (r === top || isBelow(r.parent, top, depth + 1) || r.mounts.some(m => isBelow(m.parent, top, depth + 1)));
  const childOf = (r, prefix, conds, extra = []) => {
    const child = newRouter(r.kind, { parent: r, prefix, taken: r.uses.length, conds, known: r.known, access: r.access });
    for (const u of extra) child.uses.push(u);
    return child;
  };
  // import g "github.com/gin-gonic/gin": g.Engine is gin.Engine
  const aliases = new Map(); // other name -> name of the package
  for (const f of go.files) if (IMPORTS.test(readText(f) || '')) for (const [name, { path }] of go.importsOf(f)) {
    const kind = Object.keys(KINDS).find(k => KINDS[k].path.test(path.replace(/\/v\d+$/, '')));
    const real = kind && KINDS[kind].make.source.slice(1).split('\\.')[0];
    if (kind && name !== real) aliases.set(name, real);
  }
  const typeKinds = new Map();
  const kindOf = (type) => {
    if (!typeKinds.has(type)) {
      const plain = (text) => Object.keys(KINDS).find(k => KINDS[k].type.test(text));
      typeKinds.set(type, plain(type) || (aliases.size ? plain(type.replace(/\b(\w+)\./g, (all, p) => (aliases.has(p) ? `${aliases.get(p)}.` : all))) : null) || null);
    }
    return typeKinds.get(type);
  };

  const typed = new Map(); // folder:type of a struct around a router -> the router it was made with; null: more than one
  const holderMemo = new Map();
  /** type V2 struct { fiber.Router }: folder:V2 for *svr.V2; null for other types */
  const holderOf = (type, file) => {
    const m = /^\*?(?:(\w+)\.)?(\w+)$/.exec(type || '');
    if (!m || (m[1] && !go.importsOf(file).get(m[1])?.dir && go.importsOf(file).get(m[1])?.dir !== '')) return null;
    const dir = m[1] ? go.importsOf(file).get(m[1]).dir : go.dirOf(file);
    const key = `${dir}:${m[2]}`;
    if (!holderMemo.has(key)) holderMemo.set(key, (go.structFields(dir, m[2]) || []).map(f => new RegExp(`\\.${f.name}$`).test(f.type) && kindOf(f.type)).find(Boolean) || null);
    return holderMemo.get(key) ? key : null;
  };
  const kindIn = (type, file) => holderMemo.get(holderOf(type, file));

  /** A piece of code together with the names it can see. */
  const piece = (scope, [from, to]) => ({ scope, from, to });

  /** server.Router: the field belongs to the package that declares the type of `server` */
  const fieldKey = (scope, name) => { const at = name.lastIndexOf('.'); return `${go.typeFolder(scope, name.slice(0, at)) ?? go.dirOf(scope.file)}:${name.slice(at + 1)}`; };
  /** var router = gin.Default() of a package */
  const packageRouter = (dir, name) => {
    const key = `${dir}:${name}`;
    if (fields.has(key)) return fields.get(key);
    const at = go.variable(dir, name);
    if (!at || !making.some(re => re.test(getSkeleton(at.file).slice(at.from, at.to)))) return null;
    fields.set(key, null);
    const value = valueOf({ file: at.file, fn: null, names: new Map(), conds: [], depth: 0, out: [] }, at.from, at.to);
    fields.set(key, value.router ? value : null);
    return fields.get(key);
  };
  const routerAt = (scope, name) => {
    const own = scope.names.get(name);
    if (own) return own.router ? own : null;
    if (!name.includes('.')) return packageRouter(go.dirOf(scope.file), name);
    const [pkg, member, ...deeper] = name.split('.');
    const there = !deeper.length && !scope.names.has(pkg) ? go.importsOf(scope.file).get(pkg)?.dir : null;
    if (there !== null && there !== undefined) { const known = packageRouter(there, member); if (known) return known; }
    // Options{}: made here, and the field left out
    const holder = scope.names.get(name.split('.')[0]);
    if (holder?.scope && /^&?[\w.]+\{/.test(getSkeleton(holder.scope.file).slice(holder.from, holder.to))) return null;
    const key = fieldKey(scope, name);
    const found = fields.get(key) || fields.get(`${go.dirOf(scope.file)}:${name.split('.').pop()}`);
    if (found) return found;
    // c.Echo, where Echo is a field of a struct that the type of c embeds
    const [holds, field] = [key.slice(0, key.lastIndexOf(':')), name.split('.').pop()];
    if (!go.fieldType(holds, field)) for (const dir of go.embeds(holds)) {
      const type = kindOf(go.fieldType(dir, field) || '');
      if (!type) continue;
      if (!fields.has(`${dir}:${field}`)) fields.set(`${dir}:${field}`, newRouter(type, { known: false }));
      return fields.get(`${dir}:${field}`);
    }
    // A field that holds a router, which nobody was seen to fill in
    if (go.importsOf(scope.file).has(name.split('.')[0]) && !scope.names.has(name.split('.')[0])) return null; // a function of a package
    const kind = kindOf(go.fieldType(key.slice(0, key.lastIndexOf(':')), name.split('.').pop()) || '');
    if (kind) fields.set(key, newRouter(kind, { known: false }));
    return fields.get(key) || null;
  };

  /** Runs a function with its parameters bound; gives back what it returns when that is a router. */
  const call = (fn, args, scope, self = null) => {
    if (!fn?.body || scope.depth > 14) return null;
    const names = new Map();
    let bound = false;
    if (self && fn.self) { names.set(fn.self, self); bound = true; }
    fn.params.forEach((p, i) => {
      const arg = args[i];
      if (arg?.router) { names.set(p.name, arg); bound = true; } else if (kindOf(p.type)) names.set(p.name, newRouter(kindOf(p.type), { known: false }));
      else if (holderOf(p.type, fn.file)) names.set(p.name, typed.get(holderOf(p.type, fn.file)) || newRouter(kindIn(p.type, fn.file), { known: false }));
      else if (arg) names.set(p.name, arg);
    });
    const id = `${fn.file.relative}:${fn.at}:${[...names.values()].map(v => v.router ? v.order : `${v.scope?.file.relative}@${v.from}`).join()}`;
    if (visited.has(id) && !bound) return visited.get(id);
    visited.set(id, null);
    visited.set(`${fn.file.relative}:${fn.at}`, null);
    const inner = { file: fn.file, fn, names, conds: scope.conds, depth: scope.depth + 1, out: [] };
    const before = routes.length;
    const used = steps;
    walk(inner, ...fn.body);
    const made = inner.out.find(Boolean) || null;
    // web.NewRouter() gives another router each time; Routes() is one set of routes, wherever it is mounted
    if (made && routes.length === before && steps - used < 40) visited.delete(id); else visited.set(id, made);
    return made;
  };

  /** The router, or the piece of code, an expression stands for. */
  const valueOf = (scope, from, to) => {
    const skel = getSkeleton(scope.file);
    [from, to] = trim(skel, from, to);
    if (literalAt(skel, from, to)) return piece(scope, [from, to]);
    const chain = chainOf(skel, from, to);
    if (!chain) return piece(scope, [from, to]);
    return follow(scope, chain, from, to) || piece(scope, [from, to]);
  };

  /** func(w, r) { if !allowed(r) {...; return}; admin.ServeHTTP(w, r) }: the router it hands over to */
  const handedTo = (scope, [from, to]) => {
    const skel = getSkeleton(scope.file);
    const lit = literalAt(skel, from, to);
    if (!lit) return null;
    const found = [...skel.slice(...lit.body).matchAll(/(?<![\w.])([\w.]+)\.ServeHTTP\s*\(/g)].map(m => routerAt(scope, m[1])).filter(Boolean);
    return found.length === 1 ? found[0] : null;
  };
  const guards = (scope, ranges) => ranges.map(r => ({ ...piece(scope, r), conds: scope.conds, order: order++ }));

  const add = (scope, router, method, path, args, at, extra = [], given = null) => {
    if (path === null && given) path = partOf(scope, ...given);
    if (path === null || !args.length) return null;
    const line = lineAt(getCode(scope.file), at);
    if (router.kind === 'http' || router.kind === 'chi') path = path.replace(/\{\$\}$/, ''); // net/http: only this path
    const pieces = args.map(r => itemOf(scope, r) || piece(scope, r));
    const entry = { router, method, path, file: scope.file, line, pieces, extra, conds: scope.conds, order: order++, taken: router.uses.length };
    routes.push(entry);
    return entry;
  };

  /** rt.handler, where rt goes through a list that is written out */
  const itemOf = (scope, [from, to]) => {
    const text = getSkeleton(scope.file).slice(from, to).trim();
    const given = scope.items && /^\w+(?:\.\w+)?$/.test(text) ? scope.names.get(text) : null;
    return given?.item ? given : null;
  };
  /**
   * for _, rt := range []route{{"GET", "/orders", list}} {...}: what the names of the loop stand for each time,
   * [Map(name -> piece)], or null when the list is not written out.
   */
  const itemsOf = (scope, [from, to]) => {
    const skel = getSkeleton(scope.file);
    const m = /^(\w+)(?:\s*,\s*(\w+))?\s*:=\s*range\s+/.exec(skel.slice(from, to));
    if (!m) return null;
    let at = piece(scope, trim(skel, from + m[0].length, to));
    const named = /^(?:\w+\.)?\w+$/.exec(skel.slice(at.from, at.to));
    if (named) {
      const [pkg, name] = named[0].includes('.') ? named[0].split('.') : [null, named[0]];
      const own = !pkg && scope.names.get(name);
      const dir = pkg ? go.importsOf(scope.file).get(pkg)?.dir : go.dirOf(scope.file);
      const kept = own || dir === null || dir === undefined ? null : go.variable(dir, name);
      // var registrars []func(*gin.RouterGroup), which init() of each file adds to
      const added = own || dir === null || dir === undefined ? [] : go.appended(dir, name);
      if (added.length && m[2]) return added.map(x => new Map([[m[2], { ...piece({ file: x.file, fn: null, names: new Map(), conds: [], depth: 0, out: [] }, [x.from, x.to]), item: true }]]));
      at = own && !own.router && own.scope && !own.before ? own : kept ? { scope: { file: kept.file, fn: null, names: new Map(), conds: [], depth: 0, out: [] }, from: kept.from, to: kept.to } : null;
      if (!at) return null;
    }
    // range routesOf(api): the list that a function gives back
    const made = /^([\w.]+)\(/.exec(skel.slice(at.from, at.to));
    if (made) {
      const [fn, more] = go.lookup(scope, made[1]);
      const ends = fn?.body && !more ? statements(getSkeleton(fn.file), ...fn.body).filter(x => x.type === 'return') : [];
      if (ends.length !== 1) return null;
      at = { scope: { file: fn.file, fn, names: new Map(), conds: [], depth: 0, out: [] }, from: ends[0].value[0], to: ends[0].value[1] };
    }
    const there = getSkeleton(at.scope.file);
    const alias = /^(?:(\w+)\.)?(\w+)\s*\{/.exec(there.slice(at.from, at.to));
    const listed = alias && go.itemType(alias[1] ? go.importsOf(at.scope.file).get(alias[1])?.dir : go.dirOf(at.scope.file), alias[2]);
    const type = listed ? [alias[0].slice(0, -1).trimEnd()] : /^(?:\[(?:\d+|\.\.\.)?\]\s*|map\[[\w.]+\]\s*)\*?/.exec(there.slice(at.from, at.to));
    if (!type) return null;
    const isMap = !listed && type[0].startsWith('map');
    let open = at.from + type[0].length;
    let order = null;
    if (/^struct\s*\{/.test(there.slice(open, open + 40))) {
      const inside = there.indexOf('{', open);
      const close = trimmedEnd(there, inside);
      order = fieldsIn(there, inside, close);
      open = close + 1;
    } else {
      const name = /^(?:(\w+)\.)?(\w+)/.exec(listed || there.slice(open, at.to));
      const dir = name && (name[1] ? go.importsOf(at.scope.file).get(name[1])?.dir : go.dirOf(at.scope.file));
      if (name && dir !== null && dir !== undefined) order = go.structFields(dir, name[2]);
      open = there.indexOf('{', open);
    }
    if (open === -1 || open >= at.to || there[open] !== '{') return null;
    const all = split(there, open + 1, trimmedEnd(there, open), ',');
    if (!all.length || all.length > 300) return null;
    const known = (a, b) => ({ ...piece(at.scope, trim(there, a, b)), item: true });
    return all.map(([a, b]) => {
      const names = new Map();
      let from = a;
      if (isMap) {
        const [key] = split(there, a, b, ':');
        if (m[1] !== '_') names.set(m[1], known(...key));
        from = there.indexOf(':', key[1]) + 1;
      }
      if (!m[2] || m[2] === '_') return names;
      const literalOpen = /^\s*(?:&?[\w.]+)?\s*\{/.exec(there.slice(from, b));
      if (!literalOpen) { names.set(m[2], known(from, b)); return names; }
      const brace = from + literalOpen[0].length - 1;
      split(there, brace + 1, trimmedEnd(there, brace), ',').forEach(([x, y], n) => {
        const key = /^(\w+)\s*:\s*/.exec(there.slice(x, y));
        const field = key ? key[1] : order?.[n]?.name;
        if (field) names.set(`${m[2]}.${field}`, known(key ? x + key[0].length : x, y));
      });
      return names;
    });
  };

  /** A part of a path that is only known when the program runs: cfg.MetricsPath -> {MetricsPath} */
  const partOf = (scope, from, to) => {
    const text = getSkeleton(scope.file).slice(from, to).trim();
    const name = /(\w+)\s*(?:\(.*\))?$/s.exec(text.replace(/^([\w.]+)\(.*$/s, '$1'));
    if (!name || scope.fn?.params.some(p => p.name === text) || !/^[A-Za-z_]/.test(text)) return null;
    return `{${name[1]}}`;
  };

  /** cfg.BaseUri("/orders") with func BaseUri(p string) string { ...; return base + p }: what it gives back, or null. */
  const resultText = (scope, from, to, depth) => {
    const skel = getSkeleton(scope.file);
    const chain = /^[\w.]+\(/.test(skel.slice(from, from + 120)) ? chainOf(skel, from, to) : null;
    const seg = chain?.segs[chain.segs.length - 1];
    if (seg?.kind !== 'call' || chain.segs.filter(x => x.kind !== 'field').length !== 1) return null;
    const [fn, more] = go.lookup(scope, [chain.base, ...chain.segs.filter(x => x.kind === 'field').map(x => x.name)].join('.'));
    if (!fn?.body || more || !/^string$/.test(fn.result)) return null;
    const names = new Map(fn.params.flatMap((p, i) => (seg.args[i] ? [[p.name, piece(scope, seg.args[i])]] : [])));
    const texts = [];
    const read = (list) => {
      for (const s of list) {
        if (s.type === 'return' && s.value[1] > s.value[0]) texts.push(pathOf({ file: fn.file, fn: null, names, conds: [], depth: 0, out: [] }, ...s.value, depth + 1));
        else if (s.type === 'if') { read(statements(getSkeleton(fn.file), ...s.then)); if (s.other) read([s.other]); } else if (s.type === 'block') read(statements(getSkeleton(fn.file), ...s.body));
      }
    };
    read(statements(getSkeleton(fn.file), ...fn.body));
    const known = texts.filter(Boolean);
    return known.length ? known.sort((a, b) => a.length - b.length)[0] : null;
  };

  /** The text of a path, also when it is built from parameters of the function that sets up the routes. */
  const pathOf = (scope, from, to, depth = 0) => {
    const skel = getSkeleton(scope.file);
    const parts = split(skel, from, to, '+');
    if (parts.length > 1) {
      // cfg.Base + "/orders" is most often "/orders"; "/import/" + m.Name() has a part in it that is not known
      const texts = parts.map(r => pathOf(scope, ...r, depth + 1));
      return texts.map((t, n) => t ?? (n ? partOf(scope, ...parts[n]) ?? '' : '')).join('');
    }
    // fmt.Sprintf("/%s/orders", name), path.Join(base, "/orders")
    const made = /^(fmt\.Sprintf|\w+\.Join)\s*\(/.exec(skel.slice(...parts[0] || [from, to]));
    if (made && made[1] !== 'fmt.Sprintf' && go.importsOf(scope.file).get(made[1].split('.')[0])?.path !== 'path') return null;
    if (made && depth < 8) {
      const open = parts[0][0] + made[0].length - 1;
      const [first, ...rest] = split(skel, open + 1, trimmedEnd(skel, open), ',').map(r => ({ r, text: pathOf(scope, ...r, depth + 1) }));
      if (!first) return null;
      if (made[1] !== 'fmt.Sprintf') return joinUrl(...[first, ...rest].map((x, n) => x.text ?? (n ? partOf(scope, ...x.r) ?? '' : '')));
      let n = 0;
      return first.text === null ? null : first.text.replace(/%[-+#0-9.]*[a-zA-Z]/g, () => { const x = rest[n++]; const number = x && /^\d+$/.test(skel.slice(...x.r)) ? skel.slice(...x.r) : null; return x ? x.text ?? number ?? partOf(scope, ...x.r) ?? '' : ''; });
    }
    const evaluated = depth < 6 ? resultText(scope, from, to, depth) : null;
    if (evaluated !== null) return evaluated;
    const given = scope.names.get(skel.slice(from, to).trim());
    if (given && !given.router && given.scope && depth < 8) {
      const names = given.scope === scope && new Map(scope.names); // path := path + "/x" is about another path
      if (names) names.delete(skel.slice(from, to).trim());
      return pathOf(names ? { ...scope, names } : given.scope, given.from, given.to, depth + 1);
    }
    return textOf(go, scope.file, from, to);
  };
  const constantOf = (scope, [from, to], depth = 0) => {
    const text = getSkeleton(scope.file).slice(from, to).trim();
    if (text === 'true' || text === 'false') return depth ? text === 'true' : null;
    const given = /^!?\w+$/.test(text) ? scope.fn?.params.some(p => p.name === text.replace('!', '')) && scope.names.get(text.replace('!', '')) : null;
    if (!given || given.router || !given.scope || depth > 5) return null;
    const value = constantOf(given.scope, [given.from, given.to], depth + 1);
    return value === null ? null : text[0] === '!' ? !value : value;
  };

  /** Follows router.Group("/x").Use(mw).GET("/y", h); null when the expression has nothing to do with a router. */
  const follow = (scope, chain, from, to) => {
    const skel = getSkeleton(scope.file);
    const { base, segs } = chain;
    let i = 0;
    let name = base;
    let r = routerAt(scope, name);
    // options.BaseRouter
    // api.registerChatRoutes(r, auth): a method of whatever holds the router
    if (r && segs[0]?.kind === 'field' && segs[1]?.kind === 'call' && !NATIVE.test(segs[0].name) && go.functions.has(segs[0].name) && go.lookup(scope, `${base}.${segs[0].name}`).length) {
      const made = called(scope, `${base}.${segs[0].name}`, segs[1], from, r);
      if (!made || segs.length === 2) return made;
      r = made;
      i = 2;
    } else if (r && segs[0]?.kind === 'field' && !segs[1]) return /router|mux|echo|engine|app|group/i.test(segs[0].name) ? r : null;
    while (!r && segs[i]?.kind === 'field') { name += '.' + segs[i].name; i++; r = routerAt(scope, name); }
    // todos.Resource{}.Routes(): a method of a value made on the spot
    if (!r && segs[i]?.kind === 'literal' && segs[i + 1]?.kind === 'field' && segs[i + 2]?.kind === 'call') {
      const home = name.includes('.') ? go.importsOf(scope.file).get(base)?.dir : go.dirOf(scope.file);
      const fn = (go.functions.get(segs[i + 1].name) || []).find(f => f.type === name.split('.').pop() && f.dir === home);
      const args = segs[i + 2].args.map(a => valueOf(scope, ...a));
      if (!fn || !go.opened(fn).body || !(args.some(a => a.router) || GIVES.test(fn.result))) return null;
      r = call(fn, args, scope);
      i += 3;
      if (!r) return null;
    }
    if (!r && segs[i]?.kind === 'literal') return literal(scope, segs[i].open, (name.includes('.') ? go.importsOf(scope.file).get(base)?.dir : null) ?? go.dirOf(scope.file), name.split('.').pop());
    if (!r) {
      if (segs[i]?.kind !== 'call') return null;
      r = called(scope, name, segs[i], from);
      // handlers.New(h).Handler(): a method that builds the router
      const [builds] = !r && segs[i + 1]?.kind === 'field' && segs[i + 2]?.kind === 'call' ? go.methodOfResult(scope, name, segs[i + 1].name) : [];
      if (builds) { r = call(builds, segs[i + 2].args.map(a => valueOf(scope, ...a)), scope); i += 2; }
      i++;
      if (!r) return null;
    }
    let extra = []; // With(...)
    let pending = null; // gorilla: PathPrefix("/x").Handler(h).Methods("GET")
    for (; i < segs.length; i++) {
      const s = segs[i];
      if (s.kind !== 'field' || segs[i + 1]?.kind !== 'call') { if (s.kind === 'call' || s.kind === 'field') continue; return r; }
      const { args } = segs[++i];
      const verb = s.name;
      const at = args[0] ? args[0][0] : from;
      const path = args.length ? pathOf(scope, ...args[0]) : null;
      const rest = args.slice(1);
      if (/^(?:Group|Route|SubGroup|Party|PartyFunc)$/.test(verb)) {
        // a function that is given the group, not one that wraps a handler: e.Group("", auth, func(next echo.HandlerFunc) ...)
        const lit = args.map(a => literalAt(skel, ...a)).findIndex(l => l && !l.params.some(p => CONTEXT_TYPE.test(p.type) || HANDLER_TYPE.test(p.type)));
        const last = args[args.length - 1];
        const child = childOf(r, path || '', scope.conds, extra);
        // chi: r.Route("/x", func(r chi.Router) {...}), also with a function by name
        const byName = lit === -1 && last && r.kind === 'chi' ? go.lookup(scope, skel.slice(...last).trim())[0] : null;
        if (lit !== -1 || byName) {
          const fn = byName || literalAt(skel, ...args[lit]);
          for (const u of guards(scope, [...args.slice(1, byName ? -1 : lit), ...(byName ? [] : args.slice(lit + 1))])) child.uses.push(u);
          const own = new Map(byName ? [] : scope.names);
          // m.Group("/x", func() { m.Get(...) }, auth): a router of the project's own, whose group holds while the function runs
          own.set(fn.params[0]?.name || (byName || !scope.names.has(base) || i !== 1 ? '_' : base), child);
          if (byName) visited.set(`${byName.file.relative}:${byName.at}`, null);
          walk({ ...scope, file: byName ? byName.file : scope.file, fn: byName || scope.fn, names: own, depth: scope.depth + 1, out: [] }, ...fn.body);
        } else use(child, '', guards(scope, rest));
        r = child;
        extra = [];
      } else if (verb === 'Use' && r.kind === 'fiber' && args.length && mountsApp(scope, r, args)) continue;
      else if (/^(?:Use|Pre|UseGlobal|UseRouter|Middleware|UseMiddleware)$/.test(verb)) {
        const under = r.kind === 'fiber' && path !== null ? path : '';
        const list = under || (r.kind === 'fiber' && path !== null) ? rest : args;
        use(r, under, guards(scope, list));
      } else if (verb === 'BindHandler' && path !== null && rest.length) {
        const m = /^([A-Za-z]+):(.*)$/.exec(path); // "POST:/orders"
        add(scope, r, m ? m[1].toUpperCase() : 'ANY', (m ? m[2] : path).replace(/@.*$/, ''), rest, at, extra);
      } else if (r.kind === 'gozero' && /^AddRoutes?$/.test(verb) && args.length) addRoutes(scope, r, args);
      else if (r.kind === 'gf' && (verb === 'BindMiddlewareDefault' || verb === 'BindMiddleware')) {
        // By path, whatever the order: s.BindMiddleware("/api/*", auth)
        const under = verb === 'BindMiddleware' ? path || '' : '';
        if (verb === 'BindMiddlewareDefault' || path !== null) for (const g of guards(scope, verb === 'BindMiddleware' ? rest : args)) r.uses.push({ ...g, live: true, onlyFor: under.replace(/^[A-Z]+:|\/?\*.*$/g, '') });
      } else if (verb === 'Bind' && r.kind === 'gf') {
        for (const a of args) bindObject(scope, r, a, extra);
      } else if (verb === 'HandleMany' && args.length > 2) {
        for (const m of (path || '').split(/[\s,]+/)) if (VERBS[m]) add(scope, r, m, pathOf(scope, ...args[1]), args.slice(2), at, extra);
      } else if (verb === 'With') extra = [...extra, ...guards(scope, args)];
      else if (verb === 'NewRoute') pending = null;
      else if (verb === 'PathPrefix' || verb === 'Path') pending = { path: pending && !pending.routes ? joinUrl(pending.path, path || '') : path || '', methods: pending && !pending.routes ? pending.methods : [] };
      else if (verb === 'Subrouter') { r = childOf(r, pending?.path || '', scope.conds); pending = null; }
      else if (verb === 'Methods') {
        // m.Methods("GET, HEAD", "/robots.txt", robots)
        if (!pending && args.length > 2 && /^[A-Z]+(?:\s*,\s*[A-Z]+)*$/.test(path || '')) {
          for (const m of path.split(',')) add(scope, r, m.trim(), pathOf(scope, ...args[1]), args.slice(2), at, extra);
          continue;
        }
        const methods = args.map(a => methodOf(scope, a)).filter(Boolean);
        if (pending) pending.methods = methods;
        else if (r.kind === 'gorilla') pending = { path: '', methods };
        if (pending?.routes?.length) {
          const [first] = pending.routes;
          first.method = methods[0] || first.method;
          for (const m of methods.slice(1)) routes.push({ ...first, method: m });
        }
      } else if (/^(?:Handler|HandlerFunc|Handle)$/.test(verb) && args.length > 2 && methodOf(scope, args[0])) {
        // httprouter: r.HandlerFunc(http.MethodGet, "/x", h)
        add(scope, r, methodOf(scope, args[0]), pathOf(scope, ...args[1]), args.slice(2), at, extra, args[1]);
      } else if (/^(?:Handler|HandlerFunc)$/.test(verb) && pending) {
        const e = add(scope, r, pending.methods[0] || 'ANY', pending.path, args, at, extra);
        for (const m of pending.methods.slice(1)) if (e) routes.push({ ...e, method: m });
        pending.routes = e ? [e] : [];
      } else if (verb === 'Mount' && path !== null && rest.length) {
        const child = valueOf(scope, ...rest[0]);
        if (child.router && !isBelow(r, child)) child.mounts.push({ parent: r, prefix: path, taken: r.uses.length, conds: scope.conds, extra, order: order++ });
        else add(scope, r, 'ANY', path.replace(/\/?$/, '/*'), rest, at, extra);
      } else if (/^(?:Handle|HandleFunc)$/.test(verb) && args.length >= 2) {
        const lone = /^[A-Z]+$/.test(path || '') || (r.kind === 'gin' && methodOf(scope, args[0]));
        if (lone && args.length > 2) add(scope, r, methodOf(scope, args[0]) || path, pathOf(scope, ...args[1]), args.slice(2), at, extra);
        else if (path !== null) {
          const m = /^([A-Z]+)\s+(\S+)$/.exec(path);
          const inside = handedTo(scope, rest[0]);
          const child = inside || valueOf(scope, ...rest[0]);
          if (child.router && !isBelow(r, child)) { child.mounts.push({ parent: r, prefix: (m ? m[2] : path).replace(/\/$/, ''), taken: r.uses.length, conds: scope.conds, extra: inside ? [...extra, ...guards(scope, [rest[0]])] : extra, order: order++, strips: true }); continue; }
          const e = add(scope, r, m ? m[1] : 'ANY', m ? m[2] : path, rest, at, extra);
          pending = { path, methods: [], routes: e ? [e] : [] };
        }
      } else if (verb === 'Combo' && path !== null && args.length) {
        // m.Combo("/token", auth).Get(show).Delete(remove)
        for (let n = i + 1; segs[n]?.kind === 'field' && segs[n + 1]?.kind === 'call' && VERBS[segs[n].name.toUpperCase()]; n += 2) {
          if (segs[n + 1].args.length) add(scope, r, segs[n].name.toUpperCase(), path, [...rest, ...segs[n + 1].args], segs[n + 1].open, extra);
          i = n + 1;
        }
      } else if (/^(?:Method|MethodFunc|Add)$/.test(verb) && args.length > 2) {
        const p = pathOf(scope, ...args[1]);
        for (const m of methodsOf(scope, args[0])) add(scope, r, m, p, args.slice(2), at, extra);
      } else if (verb === 'Match' && args.length > 2) for (const m of methodsOf(scope, args[0])) add(scope, r, m, pathOf(scope, ...args[1]), args.slice(2), at, extra);
      else if (r.access?.has(verb) && args.length > r.access.get(verb) + 1 && VERBS[verb.toUpperCase()]) {
        const told = r.access.get(verb);
        const e = add(scope, r, verb.toUpperCase(), path, [args[told + 1]], at, extra);
        if (e) e.told = getCode(scope.file).slice(...args[told]).trim();
      } else if (VERBS[verb.toUpperCase()] && rest.length) add(scope, r, verb.toUpperCase(), path, rest, at, extra, args[0]);
      else if (/^(?:Any|All|ALL)$/.test(verb) && rest.length) add(scope, r, 'ANY', path, rest, at, extra, args[0]);
      else if (r.kind === 'echo' || r.kind === 'gin' || r.kind === 'chi' || r.kind === 'fiber' || r.kind === 'gorilla' || r.kind === 'http') continue;
    }
    return r;
  };
  /** app.Use("/shop", shop), where shop is an application of its own */
  const mountsApp = (scope, r, args) => {
    const last = valueOf(scope, ...args[args.length - 1]);
    if (!last.router || last === r || isBelow(r, last)) return false;
    const skel = getSkeleton(scope.file);
    const list = /^\[\]string\s*\{/.exec(skel.slice(...args[0]));
    const paths = args.length < 2 ? [''] : list ? split(skel, args[0][0] + list[0].length, args[0][1] - 1, ',').map(x => pathOf(scope, ...x)) : [pathOf(scope, ...args[0])];
    const between = guards(scope, args.slice(1, -1));
    for (const p of paths) last.mounts.push({ parent: r, prefix: p || '', taken: r.uses.length, conds: scope.conds, extra: between, order: order++ });
    return true;
  };
  /** go-zero: server.AddRoutes(rest.WithMiddlewares(mws, routes...), rest.WithJwt(secret), rest.WithPrefix("/v1")) */
  const addRoutes = (scope, r, args) => {
    const skel = getSkeleton(scope.file);
    const callOf = (range) => { const c = chainOf(skel, ...range); return c?.segs.length === 2 && c.segs[1].kind === 'call' ? { name: c.segs[0].name, args: c.segs[1].args } : null; };
    let prefix = '';
    const child = childOf(r, '', scope.conds);
    for (const a of args.slice(1)) {
      const option = callOf(a);
      if (option?.name === 'WithPrefix') prefix = pathOf(scope, ...option.args[0]) || '';
      else if (option && /^With(?:Jwt|Signature)/.test(option.name)) use(child, '', guards(scope, [a]));
    }
    child.prefix = prefix;
    const read = (at) => {
      const text = skel.slice(...at).trim().replace(/\.\.\.$/, '');
      const wrapped = callOf([at[0], at[0] + text.length]);
      if (wrapped && /^WithMiddlewares?$/.test(wrapped.name)) {
        use(child, '', guards(scope, [wrapped.args[0]]));
        wrapped.args.slice(1).forEach(read);
        return;
      }
      const list = /^\[\](?:rest\.)?Route\s*\{/.exec(text);
      const given = !list && /^\w+$/.test(text) ? scope.names.get(text) : null;
      if (given && !given.router && given.scope === scope) return read([given.from, given.to]);
      const items = list ? split(skel, at[0] + list[0].length, at[0] + text.length - 1, ',') : [at];
      for (const [a, b] of items) {
        const open = skel.indexOf('{', a);
        if (open === -1 || open >= b) continue;
        const field = (name) => split(skel, open + 1, trimmedEnd(skel, open), ',').map(([x, y]) => { const m = new RegExp(`^${name}\\s*:\\s*`).exec(skel.slice(x, y)); return m && [x + m[0].length, y]; }).find(Boolean);
        const [method, path, h] = [field('Method'), field('Path'), field('Handler')];
        if (path && h) add(scope, child, (method && methodOf(scope, method)) || 'ANY', pathOf(scope, ...path), [h], path[0], [], path);
      }
    };
    read(args[0]);
  };

  const ACTIONS = ['Get', 'Post', 'Put', 'Patch', 'Delete', 'Head', 'Options'];
  /** Beego: the type behind &controllers.UserController{} */
  const controllerOf = (scope, range) => {
    const m = /^&?(?:(\w+)\.)?(\w+)\s*\{/.exec(getSkeleton(scope.file).slice(...range)) || /^new\((?:(\w+)\.)?(\w+)\)/.exec(getSkeleton(scope.file).slice(...range));
    if (m) return { name: m[2], dir: m[1] ? go.importsOf(scope.file).get(m[1])?.dir : go.dirOf(scope.file) };
    const given = scope.names.get(getSkeleton(scope.file).slice(...range).trim());
    return given?.scope && !given.router ? controllerOf({ ...given.scope, names: new Map() }, [given.from, given.to]) : null;
  };
  const action = (scope, r, type, name, method, path, at, noted = false) => {
    const fn = type && type.dir !== null && type.dir !== undefined ? go.methodIn(type.dir, type.name, name) : null;
    if (path === null || (type?.dir !== null && type?.dir !== undefined && !fn?.body)) return;
    routes.push({ router: r, method, path, file: scope.file, line: lineAt(getCode(scope.file), at), pieces: [], handlerFn: fn, noted, prepare: fn && go.methodIn(type.dir, type.name, 'Prepare'), scope, extra: [], conds: scope.conds, order: order++, taken: r.uses.length });
  };
  /** web.Router("/orders", &OrderController{}, "get:List;post:Create"), web.NSRouter, web.Include, web.InsertFilter, namespaces */
  const beegoCall = (scope, verb, args, r = (shared.beego = shared.beego || newRouter('beego'))) => {
    const skel = getSkeleton(scope.file);
    const inside = verb.replace(/^NS/, '');
    const path = args.length ? pathOf(scope, ...args[0]) : null;
    const at = args.length ? args[0][0] : 0;
    if ((inside === 'Router' || inside === 'CtrlRouter') && args.length > 1) {
      const type = controllerOf(scope, args[1]);
      const maps = args.slice(2).map(a => pathOf(scope, ...a)).filter(Boolean);
      if (!maps.length) { for (const a of ACTIONS) if (type?.dir !== null && type?.dir !== undefined && go.methodIn(type.dir, type.name, a)) action(scope, r, type, a, a.toUpperCase(), path, at); }
      for (const part of maps.join(';').split(';')) {
        const [verbs, name] = part.split(':');
        if (name) for (const v of verbs.split(',')) action(scope, r, type, name.trim(), v.trim() === '*' ? 'ANY' : v.trim().toUpperCase(), path, at);
      }
    } else if ((VERBS[inside.toUpperCase()] || /^(?:Any|Handler)$/.test(inside)) && args.length > 1) add(scope, r, /^(?:Any|Handler)$/.test(inside) ? 'ANY' : inside.toUpperCase(), path, args.slice(-1), at);
    else if (inside === 'Include' || inside === 'AutoRouter') for (const a of inside === 'Include' ? args : []) {
      const type = controllerOf(scope, a);
      for (const fn of type ? go.all().filter(f => f.type === type.name && f.dir === type.dir) : []) for (const line of go.commentsOf(fn)) {
        const m = /@router\s+(\S+)(?:\s+\[([\w,*\s]+)\])?/i.exec(line);
        if (m) for (const v of (m[2] || 'get').split(',')) action({ ...scope, file: fn.file }, r, type, fn.name, v.trim() === '*' ? 'ANY' : v.trim().toUpperCase(), m[1], fn.at, true);
      }
    } else if (inside === 'InsertFilter' && args.length > 2) {
      if (!/After|Finish/.test(skel.slice(...args[1]))) filter(scope, r, path, args[2]);
    } else if (inside === 'Before') for (const a of args) filter(scope, r, '*', a);
    else if (inside === 'NewNamespace' || inside === 'Namespace') {
      const child = childOf(r, path || '', scope.conds);
      for (const a of args.slice(1)) {
        const c = chainOf(skel, ...a);
        const call = c?.segs[c.segs.length - 1];
        if (call?.kind === 'call' && c.segs.length <= 2) beegoCall(scope, c.segs.length === 2 ? c.segs[0].name : c.base, call.args, child);
      }
      return child;
    }
    else if (inside === 'AddNamespace') for (const a of args) valueOf(scope, ...a);
    return null;
  };
  /** "/api/*", whatever the order the filter and the routes are written in */
  const filter = (scope, r, pattern, range) => {
    for (const g of guards(scope, [range])) r.uses.push({ ...g, live: true, ...(pattern === '*' || pattern === '/*' ? {} : { onlyFor: (pattern || '\0').replace(/\/?\*.*$/, '') || '/', whole: !/\*/.test(pattern || '') }) });
  };

  /** group.Bind(user.New()): each method takes a request type whose g.Meta tag holds path and method */
  const bindObject = (scope, r, range, extra) => {
    const skel = getSkeleton(scope.file);
    const chain = chainOf(skel, ...range);
    if (!chain) return;
    const name = [chain.base, ...chain.segs.filter(x => x.kind === 'field').map(x => x.name)].join('.');
    const last = chain.segs[chain.segs.length - 1];
    let type = null;
    if (last?.kind === 'literal') { const [pkg, own] = name.includes('.') ? name.split('.') : [null, name]; type = { name: own, dir: pkg ? go.importsOf(scope.file).get(pkg)?.dir : go.dirOf(scope.file) }; } else if (last?.kind === 'call') type = go.resultType(scope, name);
    else type = go.typeOf(scope, name);
    const single = !type && go.lookup(scope, name).length === 1 ? go.lookup(scope, name) : null;
    const methods = single || (type ? go.all().filter(f => f.type === type.name && f.dir === type.dir && /^[A-Z]/.test(f.name)).map(go.opened) : []);
    for (const fn of methods) {
      const asks = /^\*(?:(\w+)\.)?(\w+)$/.exec(fn.params[1]?.type || '');
      if (!fn.body || !asks) continue;
      const dir = asks[1] ? go.importsOf(fn.file).get(asks[1])?.dir : fn.dir;
      const tag = go.metaTag(dir, asks[2]);
      const path = tag && (/\bpath:"([^"]*)"/.exec(tag) || [])[1];
      if (!path) continue;
      const verbs = (/\bmethod:"([^"]*)"/.exec(tag) || [])[1] || 'ANY';
      const line = lineAt(getCode(fn.file), fn.at);
      for (const m of verbs.split(',')) routes.push({ router: r, method: /^all$/i.test(m) ? 'ANY' : m.trim().toUpperCase(), path, file: fn.file, line, pieces: [], handlerFn: fn, scope, extra, conds: scope.conds, order: order++, taken: r.uses.length });
    }
  };
  const methodOf = (scope, range) => {
    const item = itemOf(scope, range);
    if (item) return methodOf(item.scope, [item.from, item.to]);
    const text = getCode(scope.file).slice(...range);
    if (/^\w+$|^\w+\.\w+$|^strings\./.test(text)) {
      const word = pathOf(scope, ...range);
      if (word && /^[A-Za-z]+$/.test(word)) return word.toUpperCase();
    }
    return (/^http\.Method(\w+)$/.exec(text)?.[1] || /^(?:echo|fiber)\.(?:Method)?([A-Z]\w+)$/.exec(text)?.[1] || /^"([A-Z]+)"$/.exec(text)?.[1])?.toUpperCase() || null;
  };
  const methodsOf = (scope, range) => {
    const item = itemOf(scope, range);
    if (item) return methodsOf(item.scope, [item.from, item.to]);
    const skel = getSkeleton(scope.file);
    const open = skel.slice(...range).indexOf('{');
    if (open === -1) {
      // methods := []string{...}, or a list of a package
      const text = skel.slice(...range).trim();
      const own = /^\w+$/.test(text) ? scope.names.get(text) : null;
      const [pkg, name] = text.includes('.') ? text.split('.') : [null, text];
      const dir = pkg ? go.importsOf(scope.file).get(pkg)?.dir : go.dirOf(scope.file);
      const kept = !own && /^(?:\w+\.)?\w+$/.test(text) && dir !== null && dir !== undefined ? go.variable(dir, name) : null;
      const at = own && !own.router && own.scope && !own.before ? own : kept ? { scope: { file: kept.file, fn: null, names: new Map(), conds: [], depth: 0, out: [] }, from: kept.from, to: kept.to } : null;
      if (at && /^\[\]string\s*\{/.test(getSkeleton(at.scope.file).slice(at.from, at.to))) return methodsOf(at.scope, [at.from, at.to]);
      return [methodOf(scope, range) || 'ANY'];
    }
    return split(skel, range[0] + open + 1, range[1] - 1, ',').map(r => methodOf(scope, r)).filter(Boolean);
  };
  const use = (r, under, list) => { for (const g of list) r.uses.push({ ...g, under }); };

  /**
   * func (r *Router) GET(path string, access Access, h Handler): a router of the project's own that is told who
   * may call the route: { verb: place of that argument }. What it does with it is behind more code than is read here.
   */
  const accessMemo = new Map();
  const accessOf = (dir, type) => {
    const key = `${dir}:${type}`;
    if (!accessMemo.has(key)) {
      const verbs = new Map();
      for (const verb of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'Get', 'Post', 'Put', 'Patch', 'Delete', 'Handle', 'HandleFunc']) {
        const fn = (go.functions.get(verb) || []).find(f => f.type === type && f.dir === dir);
        const at = fn ? go.opened(fn).params.findIndex((p, i) => i > 0 && ACCESS.test(p.type) && !HANDLER_TYPE.test(p.type)) : -1;
        if (at > 0) verbs.set(verb, at);
      }
      accessMemo.set(key, verbs.size ? verbs : null);
    }
    return accessMemo.get(key);
  };
  /** api.Router{Echo: e}, &Server{router: r}: stands for the router in it, and remembers the field */
  const literal = (scope, open, dir, type) => {
    const skel = getSkeleton(scope.file);
    let found = null;
    for (const [a, b] of split(skel, open + 1, trimmedEnd(skel, open), ',')) {
      const m = /^(\w+)\s*:\s*/.exec(skel.slice(a, b));
      const value = valueOf(scope, a + (m ? m[0].length : 0), b);
      if (!value.router) continue;
      if (m) fields.set(`${dir}:${m[1]}`, value);
      found = value;
    }
    if (found && (go.structFields(dir, type) || []).some(f => new RegExp(`\\.${f.name}$`).test(f.type) && kindOf(f.type))) typed.set(`${dir}:${type}`, typed.has(`${dir}:${type}`) && typed.get(`${dir}:${type}`) !== found ? null : found);
    const access = found && accessOf(dir, type);
    return access ? { ...childOf(found, '', scope.conds), access } : found;
  };
  const trimmedEnd = (skel, open) => { let depth = 0; for (let i = open; i < skel.length; i++) { if ('([{'.includes(skel[i])) depth++; else if (')]}'.includes(skel[i]) && --depth === 0) return i; } return skel.length; };

  /** huma.Register(api, huma.Operation{...}, h), huma.Get(api, "/x", h), huma.NewGroup(api, "/x") */
  const humaCall = (scope, verb, seg) => {
    const api = seg.args.length ? valueOf(scope, ...seg.args[0]) : null;
    if (!api?.router) return null;
    if (verb === 'NewGroup') return childOf(api, seg.args[1] ? pathOf(scope, ...seg.args[1]) || '' : '', scope.conds);
    if (VERBS[verb.toUpperCase()] && seg.args.length > 2) add(scope, api, verb.toUpperCase(), pathOf(scope, ...seg.args[1]), [seg.args[2]], seg.args[1][0]);
    if (verb !== 'Register' || seg.args.length < 3) return null;
    const op = valueOf(scope, ...seg.args[1]);
    const h = valueOf(scope, ...seg.args[2]);
    const skel = op.scope && getSkeleton(op.scope.file);
    const open = skel ? skel.slice(op.from, op.to).search(/\{/) : -1;
    if (open === -1 || !/^&?huma\.Operation\s*\{/.test(skel.slice(op.from, op.to))) return null;
    const field = (name) => split(skel, op.from + open + 1, op.to - 1, ',').map(([a, b]) => { const m = new RegExp(`^${name}\\s*:\\s*`).exec(skel.slice(a, b)); return m && [a + m[0].length, b]; }).find(Boolean);
    const [at, method, security] = [field('Path'), field('Method'), field('Security')];
    if (!at) return null;
    const entry = add(op.scope, api, (method && methodOf(op.scope, method)) || 'GET', pathOf(op.scope, ...at), [seg.args[2]], at[0]);
    if (entry) {
      entry.pieces = h.router ? [] : [h];
      entry.conds = scope.conds;
      if (security && !/^\[\]map\[string\]\[\]string\s*\{\s*\}$/.test(skel.slice(...security))) entry.told = getCode(op.scope.file).slice(...security).replace(/\s+/g, ' ');
    }
    return null;
  };

  /** A call that is not a method of a known router: a constructor, or a function that is given or returns one. */
  const called = (scope, dotted, seg, from, self = null) => {
    const skel = getSkeleton(scope.file);
    const [first] = dotted.split('.');
    const path = go.importsOf(scope.file).get(first)?.path?.replace(/\/v\d+$/, '') || '';
    const kind = Object.keys(KINDS).find(k => KINDS[k].path.test(path) && KINDS[k].make.test(dotted.replace(first, KINDS[k].make.source.slice(1).split('\\.')[0])));
    if (kind) return newRouter(kind, { conds: scope.conds });
    // http.HandleFunc("/x", h): the default mux
    if (path === 'net/http' && /\.(?:Handle|HandleFunc)$/.test(dotted) && seg.args.length === 2) {
      const text = pathOf(scope, ...seg.args[0]);
      const m = /^([A-Z]+)\s+(\S+)$/.exec(text || '');
      const mux = (shared.mux = shared.mux || newRouter('http'));
      const child = valueOf(scope, ...seg.args[1]);
      if (child.router && !isBelow(mux, child)) child.mounts.push({ parent: mux, prefix: (text || '').replace(/\/$/, ''), taken: 0, conds: scope.conds, extra: [], order: order++, strips: true });
      else add(scope, mux, m ? m[1] : 'ANY', m ? m[2] : text, [seg.args[1]], seg.args[0][0]);
      return null;
    }
    if (BEEGO.test(path) && dotted.split('.').length === 2) return beegoCall(scope, dotted.split('.')[1], seg.args);
    if (/danielgtaylor\/huma$/.test(path)) return humaCall(scope, dotted.split('.').pop(), seg);
    const args = seg.args.map(r => valueOf(scope, ...r));
    const router = /danielgtaylor\/huma/.test(path) ? args.filter(a => a.router).pop() : args.find(a => a.router);
    if (router && /danielgtaylor\/huma/.test(path)) return childOf(router, '', scope.conds); // humachi.New(r, config)
    const item = scope.items && scope.names.get(dotted)?.item ? scope.names.get(dotted) : null;
    const list = item ? go.lookup(item.scope, getSkeleton(item.scope.file).slice(item.from, item.to).trim()) : go.lookup(scope, dotted);
    if (!list.length) {
      if (!router) return null;
      // http.StripPrefix("/api", mux), cors.Handler(mux): still the same routes
      return router;
    }
    const fn = list[0];
    if (!fn.body) return router || null;
    const index = args.indexOf(router);
    if (router && fn.params[index] && !kindOf(fn.params[index].type) && HANDLER_TYPE.test(fn.params[index].type)) {
      // auth(mux): a middleware around everything
      router.uses.push({ scope, from, to: seg.open, conds: scope.conds, order: -1, under: '', live: true, call: seg });
      return router;
    }
    const text = getSkeleton(fn.file).slice(...fn.body);
    // func Handler(s Server) http.Handler { return HandlerWithOptions(s, Options{}) }
    const passesOn = GIVES.test(fn.result) || /\bHandler\b/.test(fn.result) && /^\{?\s*return\s+[\w.]+\([^\n]*\)\s*\}?\s*$/.test(text);
    // register(), which works on var V1 *gin.RouterGroup of its package
    const home = `${go.dirOf(fn.file)}:`;
    const usesKept = Boolean(self) || !router && [...text.matchAll(/(?<![\w.])[A-Za-z_]\w*/g)].some(([word]) => fields.has(home + word));
    if (!router && !usesKept && !passesOn && !ROUTING.test(text) && !Object.values(KINDS).some(k => new RegExp(k.make.source.slice(1, -1)).test(text))) return null;
    if (list.length > 1 && !router) return null;
    if (!router && /^(?:New|new)?\w*(?:Client|Store|DB|Config)$/.test(fn.name)) return null;
    return call(fn, args, scope, self);
  };

  const tuples = new Map(); // function -> what it returns, when that is more than one value
  let conditions = 0;
  const walk = (scope, from, to) => {
    if (++steps > 60000) return;
    const skel = getSkeleton(scope.file);
    for (const s of statements(skel, from, to)) if (s.type !== 'later') step(scope, s);
  };
  const branch = (scope, id) => ({ ...scope, conds: [...scope.conds, id] });
  const step = (scope, s) => {
    const skel = getSkeleton(scope.file);
    if (s.type === 'block') return walk(scope, ...s.body);
    if (s.type === 'if') {
      if (s.init) step(scope, { type: 'simple', at: s.init });
      const id = ++conditions;
      // if r == nil { r = chi.NewRouter() }: only for callers that leave it out
      const missing = /^(\w+(?:\.\w+)?)\s*==\s*nil$/.exec(skel.slice(...s.cond));
      if (missing && scope.names.get(missing[1])?.item) return;
      const given = missing && scope.names.get(missing[1]);
      if (given) {
        if (given.router) return;
        walk(scope, ...s.then);
        if (!scope.names.get(missing[1]).router) scope.names.set(missing[1], given);
        return;
      }
      // if persistable {...}, called with true or false
      const fixed = constantOf(scope, s.cond);
      if (fixed !== null) { if (fixed) walk(scope, ...s.then); else if (s.other) step(scope, s.other); return; }
      walk(branch(scope, `${id}+`), ...s.then);
      if (s.other) step(branch(scope, `${id}-`), s.other);
      return;
    }
    if (s.type === 'for') {
      const items = scope.depth < 12 ? itemsOf(scope, s.head) : null;
      if (items) { for (const names of items) walk({ ...scope, items: true, names: new Map([...scope.names, ...names]), depth: scope.depth + 1 }, ...s.body); return; }
    }
    if (s.type === 'for') return walk(branch(scope, `${++conditions}+`), ...s.body);
    // switch route.Method { case http.MethodGet: r.GET(...) }, for a route out of a list
    if (s.type === 'switch' && s.tag && itemOf(scope, s.tag)) {
      const word = methodOf(scope, s.tag);
      const taken = word && (s.cases.find(c => c.exprs?.some(x => methodOf(scope, x) === word)) || s.cases.find(c => !c.exprs));
      if (taken) return walk(scope, ...taken.body);
    }
    if (s.type === 'switch') { const id = ++conditions; s.cases.forEach((c, n) => walk(branch(scope, `${id}.${n}`), ...c.body)); return; }
    if (s.type === 'return') {
      const values = (s.value[1] > s.value[0] ? split(skel, ...s.value, ',') : []).map(r => valueOf(scope, ...r));
      for (const v of values) if (v.router) scope.out.push(v);
      if (values.length > 1 && scope.fn) tuples.set(scope.fn, values);
      return;
    }
    const [from, to] = s.at;
    const start = /^var\s/.test(skel.slice(from, to)) ? from + 4 : from;
    const set = assignment(skel, start, to);
    if (!set) { valueOf(scope, from, to); return; }
    const parts = split(skel, ...set.value, ',');
    set.names.forEach(([a, b], n) => {
      const name = skel.slice(a, b).replace(/\s.*$/s, '');
      if (name === '_') return;
      if (n > 0 && parts.length === 1) {
        // v2, admin := groups(app)
        const made = tuples.get(go.lookup(scope, (/^[\w.]+(?=\()/.exec(skel.slice(...set.value)) || [''])[0])[0])?.[n];
        if (made?.router) scope.names.set(name, made);
        return;
      }
      const range = parts.length === set.names.length ? parts[n] : set.value;
      const value = valueOf(scope, ...range);
      if (value.router && name.includes('.')) fields.set(fieldKey(scope, name), value);
      else if (value.router && !set.declares && !scope.names.has(name) && (go.variable(go.dirOf(scope.file), name) || kindOf(go.declaredType(go.dirOf(scope.file), name) || ''))) fields.set(`${go.dirOf(scope.file)}:${name}`, value);
      // mws = append(mws, auth): what it was, and one more
      const known = scope.names.get(name);
      const more = !value.router && /^append\s*\(/.test(skel.slice(...range));
      if (known?.router && !value.router && !set.declares) return; // if maintenance { handler = ... }
      scope.names.set(name, more ? { ...value, before: known || null } : value);
      if (/^&?[\w.]+\{/.test(skel.slice(...range))) valueOf(scope, ...range);
    });
  };

  const root = (fn) => {
    if (visited.has(`${fn.file.relative}:${fn.at}`)) return;
    call(fn, [], { file: fn.file, names: new Map(), conds: [], depth: 0, out: [] });
  };
  const ofRoutes = new Set(go.files.filter(f => { const text = readText(f) || ''; return IMPORTS.test(text) || ROUTING.test(text); }));
  const everything = go.all().filter(fn => ofRoutes.has(fn.file));
  const bodyText = (fn) => { go.opened(fn); return fn.body ? getSkeleton(fn.file).slice(...fn.body) : ''; };
  const making = Object.values(KINDS).flatMap(k => { const [real, rest] = [k.make.source.slice(1).split('\\.')[0], k.make.source.slice(1, -1).split('\\.').slice(1).join('\\.')]; return [real, ...[...aliases].filter(([, r]) => r === real).map(([a]) => a)].map(p => new RegExp(`(?<![\\w.])${p}\\.${rest}\\s*\\(`)); });
  const makes = (text) => making.some(re => re.test(text));
  const direct = (fn, text) => makes(text) || /(?<![\w.])http\.Handle(?:Func)?\s*\(/.test(text);
  const setsUp = /(?:Server|New|Default|HandleFunc|Handle|NewRouter|NewMux|NewServeMux)\s*\(/;
  // init() { beego.Router("/orders", &OrderController{}) }: the application is a package
  const beegoFiles = new Map(go.files.filter(f => /\/beego/.test(readText(f) || '')).map(f => [f, [...go.importsOf(f)].filter(([, x]) => BEEGO.test(x.path.replace(/\/v\d+$/, ''))).map(([name]) => name)]).filter(([, names]) => names.length));
  const viaBeego = everything.filter(fn => beegoFiles.has(fn.file) && new RegExp(`(?<![\\w.])(?:${beegoFiles.get(fn.file).join('|')})\\.(?:Router|CtrlRouter|Include|NewNamespace|InsertFilter|Handler|Any|Get|Post|Put|Patch|Delete|Head|Options)\\(`).test(bodyText(fn)));
  const starts = everything.filter(fn => { const text = bodyText(fn); return setsUp.test(text) && direct(fn, text); });
  // r := router.New(): the file that puts it all together need not import the framework
  const accessors = everything.filter(fn => bodyText(fn) && !starts.includes(fn) && kindOf(fn.result) && !fn.params.some(p => kindOf(p.type))); // func V1() *gin.RouterGroup { return v1 }
  let makers = [...starts.filter(fn => fn.result && makes(bodyText(fn))), ...accessors];
  const users = new Set();
  for (let round = 0; round < 3 && makers.length; round++) {
    const wanted = new Set(makers);
    const named = new RegExp(`(?<![\\w])((?:\\w+\\.)*(?:${[...new Set(makers.map(fn => fn.name))].join('|')}))\\s*\\(`, 'g');
    makers = [];
    for (const fn of go.all()) {
      if (users.has(fn) || wanted.has(fn)) continue;
      const calls = new Set([...bodyText(fn).matchAll(named)].map(m => m[1]));
      if (![...calls].some(name => go.lookup({ file: fn.file, fn }, name).some(f => wanted.has(f)))) continue;
      users.add(fn);
      if (fn.result) makers.push(fn);
    }
  }
  // Those that others call with their routers come through the callers
  const first = [...users, ...accessors, ...starts].filter(fn => fn.name === 'main');
  for (const fn of [...first, ...starts, ...viaBeego, ...accessors, ...users]) root(fn);
  // func setup() { v1 := router.Group("/v1") }, with var router = gin.Default() of the package
  const REGISTERS = /(?<![\w.])(\w+)\.(?:GET|POST|PUT|PATCH|DELETE|Any|Get|Post|Put|Patch|Delete|All|Handle|HandleFunc|Group|Route|Mount|PathPrefix|Party)\(/g;
  for (const fn of everything) if (fn.body && !fn.params.some(p => kindOf(p.type)) && [...bodyText(fn).matchAll(REGISTERS)].some(([, name]) => !fn.params.some(p => p.name === name) && packageRouter(fn.dir, name))) root(fn);
  for (const fn of everything) if (fn.body && fn.params.some(p => p.type.includes('.') && kindOf(p.type)) && ROUTING.test(bodyText(fn))) root(fn);
  for (const fn of everything) if (fn.body && fn.params.some(p => holderOf(p.type, fn.file)) && ROUTING.test(bodyText(fn))) root(fn);
  for (const fn of everything) if (fn.body && fn.type && HELD.test(bodyText(fn))) root(fn);

  // ── what covers a route ──
  const holdsFor = (g, conds) => {
    const missing = (g.conds || []).filter(c => !conds.includes(c));
    if (!missing.length) return 'yes';
    return missing.some(c => conds.some(d => d !== c && d.replace(/[+\-.].*$/, '') === c.replace(/[+\-.].*$/, ''))) ? 'no' : 'maybe';
  };
  /** Every place a route is reachable at: [{ prefix, guards: [{ guard, when }] }] */
  const placesOf = (entry) => {
    const out = [];
    const up = (r, taken, prefix, list, conds, known, depth, tops = [], before = entry.order) => {
      const full = joinUrl(r.prefix, prefix);
      const own = r.uses.filter((u, n) => u.live || r.kind === 'gorilla' || (r.kind === 'echo' && !r.parent) || (r.kind === 'gf' && !r.parent) || (r.kind === 'fiber' ? u.order < before : n < taken));
      const next = [...list, ...own.map(u => ({ ...u, base: r.kind === 'fiber' ? r : null, on: full }))];
      if (depth > 12) return;
      if (r.parent) return up(r.parent, r.taken, full, next, conds, known && r.known, depth + 1, tops, before);
      tops = [...tops, { top: r, before, path: full }]; // fiber: an application, and what has been said there so far
      if (r.mounts.length) for (const m of r.mounts) up(m.parent, m.taken, joinUrl(m.prefix, m.strips && full.startsWith(m.prefix) ? full.slice(m.prefix.length) : full), [...next, ...m.extra], [...conds, ...m.conds], true, depth + 1, tops, m.order ?? before);
      else out.push({ path: full, guards: next, conds, known: known && r.known, tops });
    };
    up(entry.router, entry.taken, entry.path, [...entry.extra], entry.conds, true, 0);
    return out;
  };
  const rootOf = (r) => { while (r.parent) r = r.parent; return r; };
  const prefixOf = (r) => { let p = r.prefix; while (r.parent) { r = r.parent; p = joinUrl(r.prefix, p); } return joinUrl(p); };
  // fiber: a group's middleware works by path, so it covers what other groups register there later
  const byPath = new Map();
  const collect = (r) => { if (r.kind === 'fiber') { const top = rootOf(r); if (!byPath.has(top)) byPath.set(top, new Set()); byPath.get(top).add(r); } };
  for (const e of routes) for (let r = e.router; r; r = r.parent) {
    collect(r);
    for (const m of r.mounts) for (let p = m.parent; p; p = p.parent) collect(p);
  }

  const scopeOf = (g, path, method, kind) => ({ file: g.scope.file, fn: g.scope.fn || null, env: envOf(g.scope, path, method, kind), path, method, kind, depth: 0 });
  const envOf = (scope, path, method, kind, depth = 0) => {
    const env = new Map();
    for (const p of scope.fn?.params || []) if (CONTEXT_TYPE.test(p.type)) env.set(p.name, { k: 'context' });
    for (const [name, v] of scope.names) if (v.router) env.set(name, { k: 'next' });
    if (depth < 6) for (const [name, v] of scope.names) if (!v.router && v.scope && !(v.scope === scope && depth > 3)) {
      const at = v;
      env.set(name, { k: 'other', get code() { const own = scopeOf({ scope: at.scope }, path, method, kind); if (at.scope === scope) own.env.delete(name); return { scope: own, at: [at.from, at.to] }; } });
    }
    return env;
  };
  /** auth, or a list of middleware: mws..., append(mws, auth)... */
  const listed = (g) => {
    const skel = getSkeleton(g.scope.file);
    const text = skel.slice(g.from, g.to).trim().replace(/\.\.\.$/, '');
    const name = /^\w+$/.test(text) ? g.scope.names.get(text) : null;
    if (name && !name.router && name.scope) {
      const value = getSkeleton(name.scope.file).slice(name.from, name.to);
      if (/^append\s*\(/.test(value) || /^\[\]/.test(value) || /^\w+$/.test(value.trim())) {
        const inside = /^append\s*\(/.test(value) ? split(getSkeleton(name.scope.file), name.from + value.indexOf('(') + 1, name.to - 1, ',').slice(1) : /^\[\]/.test(value) ? split(getSkeleton(name.scope.file), name.from + value.indexOf('{') + 1, name.to - 1, ',') : [[name.from, name.to]];
        const before = name.before && !name.before.router ? listedValue(name.before, g) : [];
        return [...before, ...inside.flatMap(([from, to]) => listed({ ...g, scope: name.scope, from, to }))];
      }
    }
    const open = /^\[\][\w.]+\{/.exec(text);
    if (open) return split(skel, g.from + open[0].length, g.to - 1, ',').flatMap(([from, to]) => listed({ ...g, from, to }));
    return [g];
  };
  const listedValue = (value, g) => {
    const text = getSkeleton(value.scope.file).slice(value.from, value.to);
    if (/^\[\]/.test(text)) return split(getSkeleton(value.scope.file), value.from + text.indexOf('{') + 1, value.to - 1, ',').flatMap(([from, to]) => listed({ ...g, scope: value.scope, from, to }));
    if (/^append\s*\(/.test(text)) return [...(value.before && !value.before.router ? listedValue(value.before, g) : []), ...split(getSkeleton(value.scope.file), value.from + text.indexOf('(') + 1, value.to - 1, ',').slice(1).flatMap(([from, to]) => listed({ ...g, scope: value.scope, from, to }))];
    return [];
  };

  const places = new WeakMap(); // the same line of code sees other things each time its function is called
  let calls = 0;
  const placeOf = (names) => { if (!places.has(names)) places.set(names, ++calls); return places.get(names); };
  const judged = (g, path, method, kind, keys) => caller.guard(`${placeOf(g.scope.names)}:${g.scope.file.relative}:${g.from}:${g.to}`, scopeOf(g, path, method, kind), g.from, g.to, keys);
  const label = (g) => getCode(g.scope.file).slice(g.from, g.to).replace(/\s+/g, ' ').slice(0, 60);

  // Beego: a method that web.Router() names has its @router comment for the documentation only
  const named = new Set(routes.filter(e => e.handlerFn && !e.noted).map(e => e.handlerFn));
  const reached = routes.filter(e => !e.noted || !named.has(e.handlerFn)).map(e => ({ e, places: placesOf(e) }));
  const lineOf = (e) => `${e.file.relative}:${e.line}`;
  // The same line, also run with a router whose set-up was seen: that one tells
  const seen = new Set(reached.filter(x => x.places.some(p => p.known)).map(x => lineOf(x.e)));
  for (const { e, places: all } of reached) {
    const kind = e.router.kind;
    // Which of the arguments is the handler: the last one with gin, the first with echo; fiber runs them all in order
    const at = kind === 'echo' ? 0 : e.pieces.length - 1;
    const handlerPiece = e.pieces[at];
    const between = e.pieces.filter((_, n) => n !== at).map(p => ({ ...p, conds: e.conds }));
    for (const place of all.filter(p => p.known || !seen.has(lineOf(e)))) {
      let list = [...place.guards.filter(u => !u.onlyFor || (u.whole ? place.path === u.onlyFor : `${place.path}/`.startsWith(`${u.onlyFor}/`))), ...between];
      if (kind === 'fiber') {
        const above = [...place.tops].reverse().flatMap(({ top, before, path }) => [...(byPath.get(top) || [])].flatMap(r => r.uses.filter(u => u.order < before).map(u => ({ ...u, on: joinUrl(prefixOf(r), u.under) })))
          .filter(u => u.on === '/' || (path + '/').startsWith(u.on.replace(/\/?$/, '/'))));
        list = [...above, ...between];
      }
      const method = e.method;
      let state = null;
      let other = null;
      let keys = new Set(); // what the middleware so far has left in the context for those who are not signed in
      for (const g of list.flatMap(listed)) {
        const when = holdsFor(g, place.conds);
        if (when === 'no') continue;
        const v = judged(g, place.path, method, kind, keys);
        if (v.leaves && when === 'yes') keys = new Set([...keys, ...v.leaves]);
        if (v.state === 'checked' && when === 'yes') { state = { auth: 'protected', evidence: `auth middleware ${label(g)}` }; break; }
        if (v.state !== 'open') other = other || { auth: 'unknown', evidence: `middleware ${label(g)}: ${v.state === 'checked' ? 'it is only added under some settings' : v.why || 'could not be shown to turn callers away'}` };
      }
      const inner = { path: place.path, method, kind, depth: 0 };
      if (!state && e.prepare) {
        const v = caller.prepare(e.prepare, inner, keys);
        if (v.state === 'checked') state = { auth: 'protected', evidence: `auth check in ${e.prepare.type}.Prepare()` };
        else if (v.state === 'other') other = other || { auth: 'unknown', evidence: `${e.prepare.type}.Prepare(): ${v.why}` };
      }
      if (!state) {
        const v = kind === 'beego' && !e.handlerFn && !handlerPiece ? { state: 'unread' } : e.handlerFn ? caller.method(e.handlerFn, inner, keys, kind === 'beego') : caller.handler(scopeOf(handlerPiece, place.path, method, kind), handlerPiece.from, handlerPiece.to, keys);
        if (v.state === 'stop') state = { auth: 'protected', evidence: v.wrapper ? `auth middleware ${v.wrapper}` : 'auth check in handler' };
        // g.ServeHTTP, of a router of the project's own
        else if (v.state === 'unread' || v.state === 'pass' && !e.handlerFn && handlerPiece && /^\w+\.ServeHTTP$/.test(getSkeleton(handlerPiece.scope.file).slice(handlerPiece.from, handlerPiece.to).trim())) other = other || { auth: 'unknown', evidence: 'the handler is given by code that could not be read' };
        else if (v.state === 'late') state = { auth: 'unknown', evidence: 'the check in the handler comes after something was changed' };
        else if (v.state === 'maybe' || v.state === 'asked') other = other || { auth: 'unknown', evidence: v.wrapper ? `${v.wrapper} could not be shown to turn callers away` : 'the handler refuses some callers, but not under every condition' };
      }
      if (e.told && !/public|anonymous|\bnone\b|\bnil\b|^""$/i.test(e.told)) other = other || { auth: 'unknown', evidence: `the project's own router is told ${e.told.slice(0, 40)}; what it does with that could not be read` };
      state = state || other || (place.known ? { auth: 'unprotected', evidence: 'no auth check found' } : { auth: 'unknown', evidence: 'the router comes from code that could not be read, and may bring its middleware along' });
      route({ file: e.file, line: e.line, framework: KINDS[kind].label, method, path: place.path, ...state, fix: FIX });
    }
  }
  return findings;
}
