import path from 'path';
import { getCode, getSkeleton, maskSource, balancedRange } from '../utils/fileContext.js';

/**
 * Project-wide authentication context.
 *
 * Route handlers are often protected one level up (a Next.js middleware, an
 * ASP.NET fallback policy, a Spring SecurityFilterChain, an Express mount, a
 * FastAPI include_router) rather than in the handler itself. This pass finds
 * those upstream guards once per scan so the per-file route checks do not
 * report protected routes.
 *
 * Safety rules:
 *  - a guard is only recognised from identifiers in real code: decisions run on
 *    the "skeleton" view (comments and literal contents removed), so a word in
 *    a string or a comment can never make a route look protected;
 *  - a guard must be shown to *apply* to the route (matcher, prefix, module,
 *    security matcher). When that cannot be decided, the route is "unknown",
 *    never "protected".
 */

/**
 * Identifier that names an authentication / authorisation guard.
 * Deliberately excludes generic words such as "session", "token", "csrf" or
 * "protection" on their own: express-session, csrfProtection and a variable
 * called `author` are not authentication.
 */
export const AUTH_IDENT = new RegExp([
  '\\b(?:require|ensure|verify|check|validate|is|has|must|needs?|with|only)_?(?:auth\\w*|login|logged\\w*|user|admin\\w*|token|jwt|session|role\\w*|signed\\w*|perm\\w*|scope\\w*|access\\w*|api_?key|member\\w*|owner\\w*|org\\w*|platform\\w*)\\b',
  '\\bauthenticat\\w*',
  '\\bauthoriz\\w*',
  '\\bauth(?:n|z)?(?:Middleware|Guard|Required|Check|Handler|Filter)?\\b',
  '\\b(?:jwt|token|bearer|basic|api_?key|admin|role|permission|access)_?(?:auth\\w*|guard|check|required|only|middleware)\\b',
  // express-session's `sessionMiddleware` only loads a session; it rejects nobody
  '\\bsession_?(?:auth\\w*|guard|check|required|only)\\b',
  '\\bprotect(?:ed|Route)?\\b',
  '\\bguard\\b',
  '\\b\\w*AuthGuard\\b',
  '\\badminOnly\\b',
  '\\blogin_?required\\b',
  '\\bdeny(?:All|Access)\\b',
  '\\bexpressjwt\\b',
  '\\bclerkMiddleware\\b',
  '\\brequiresAuth\\b',
  '\\bcurrent_?user\\b',
  '\\bget_current\\w*',
  '\\bpassport\\.authenticate\\b'
].join('|'), 'i');

// Kept under its old name for callers written against earlier versions
export const UPSTREAM_AUTH_MIDDLEWARE = AUTH_IDENT;

/**
 * Things that look like auth but explicitly do not reject anyone. Tested on
 * the code view because some of them are only distinguishable by a string.
 *   auth.optional, optionalAuth, { config: { auth: false } }, body('x').isJWT(),
 *   passport.authenticate('session') (restores a session, never rejects)
 */
export const NON_ENFORCING = /\.optional\b|\boptional_?auth\w*|\bauth\w*_?optional\b|\bauth\s*:\s*false\b|\.isJWT\s*\(|\bpassport\.authenticate\s*\(\s*['"]session['"]\s*\)|\bpassport\.session\s*\(/i;

const JS_EXTS = new Set(['.js', '.ts', '.mjs', '.cjs']);
const rel = (file) => file.relative.replace(/\\/g, '/');

/** Directory of the nearest project root above a file ('' when there is none). */
function projectDirOf(relPath, projectDirs) {
  let best = '';
  for (const dir of projectDirs) {
    if (dir === '' || relPath.startsWith(dir + '/')) {
      if (dir.length >= best.length) best = dir;
    }
  }
  return best;
}

const dirOf = (relPath) => {
  const d = path.posix.dirname(relPath);
  return d === '.' ? '' : d;
};

/** True when a prefix (Express style, with optional trailing * wildcard) covers a path. */
export function prefixCovers(prefix, routePath) {
  const p = String(prefix).replace(/\/?\*+$/, '').replace(/\/$/, '');
  if (p === '') return true;
  return routePath === p || routePath.startsWith(p + '/');
}

/* ───────────────────────────── Express ───────────────────────────── */

/**
 * Router modules mounted behind auth in another file:
 *   app.use(requireAuth); app.use(adminRouter);
 *   app.use('/admin', requireAuth, adminRouter);
 * A module counts as guarded only when *every* mount of it is guarded.
 * Also records which imported names are router modules (so `app.use(auth)`
 * where `auth` is the login router is not mistaken for a guard) and the mount
 * prefix when every mount uses the same literal one.
 */
function collectExpressMounts(files, isAuthName) {
  const mounts = new Map(); // target -> [{ guarded, evidence, prefix }]
  const routerVars = new Map(); // file -> Set(local names bound to router modules)
  const byRel = new Map(files.map(f => [rel(f), f]));
  const resolve = (fromRel, spec) => {
    const base = path.posix.normalize(path.posix.join(path.posix.dirname(fromRel), spec));
    return [base, base + '.js', base + '.ts', base + '.mjs', base + '.cjs', base + '/index.js', base + '/index.ts'].find(c => byRel.has(c)) || null;
  };
  const isRouterModule = (target, spec) => {
    if (!target) return /route|router|controller|(?:^|\/)api(?:\/|$)/i.test(spec);
    const code = getCode(byRel.get(target)) || '';
    return /\bRouter\s*\(|\b(?:router|app|routes)\.(?:get|post|put|delete|patch|route|use)\s*\(/.test(code);
  };

  for (const file of files) {
    if (!JS_EXTS.has(file.ext)) continue;
    const code = getCode(file);
    if (!code || !code.includes('.use(')) continue;
    const skeleton = getSkeleton(file);
    const fromRel = rel(file);

    const imports = new Map(); // var -> { spec, target, router }
    const addImport = (v, spec) => {
      const target = resolve(fromRel, spec);
      imports.set(v, { spec, target, router: isRouterModule(target, spec) });
    };
    for (const m of code.matchAll(/\b(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['"](\.[^'"]+)['"]\s*\)/g)) addImport(m[1], m[2]);
    for (const m of code.matchAll(/\bimport\s+(\w+)\s+from\s+['"](\.[^'"]+)['"]/g)) addImport(m[1], m[2]);
    const routers = new Set([...imports].filter(([, i]) => i.router).map(([v]) => v));
    routerVars.set(fromRel, routers);
    if (routers.size === 0) continue;

    let globalGuard = false;
    const prefixGuards = [];
    for (const m of skeleton.matchAll(/\b(?:app|router|server)\.use\s*\(/g)) {
      const [open, close] = balancedRange(skeleton, m.index + m[0].length - 1);
      const args = skeleton.slice(open + 1, close);
      const argsCode = code.slice(open + 1, close);
      const prefix = (argsCode.match(/^\s*(['"`])([^'"`]*)\1\s*,/) || [])[2] ?? null;
      const mounted = [...routers].filter(v => new RegExp('(?:^|[^\\w$.])' + v + '(?![\\w$])').test(args));
      let rest = args;
      mounted.forEach(v => { rest = rest.replace(new RegExp('(?:^|(?<=[^\\w$.]))' + v + '(?![\\w$])', 'g'), ''); });
      const inline = isAuthName(rest) && !NON_ENFORCING.test(argsCode);
      if (mounted.length === 0) {
        if (!inline) continue;
        if (prefix === null && !/^\s*[[/]/.test(args)) globalGuard = true;
        else if (prefix !== null) prefixGuards.push(prefix);
        continue;
      }
      for (const v of mounted) {
        const target = imports.get(v).target;
        if (!target) continue;
        const byPrefix = prefix !== null && prefixGuards.some(p => prefixCovers(p, prefix));
        if (!mounts.has(target)) mounts.set(target, []);
        mounts.get(target).push({
          guarded: inline || globalGuard || byPrefix,
          prefix,
          evidence: inline ? `auth middleware where the router is mounted (${fromRel})`
            : byPrefix ? `app.use('${prefix}', auth) before the router is mounted (${fromRel})`
            : `app.use(auth) before the router is mounted (${fromRel})`
        });
      }
    }
  }

  const guards = new Map();
  const prefixes = new Map();
  for (const [target, list] of mounts) {
    if (list.length > 0 && list.every(x => x.guarded)) guards.set(target, list[0].evidence);
    const p = list[0].prefix;
    if (p && p !== '/' && list.every(x => x.prefix === p)) prefixes.set(target, p.replace(/\/$/, ''));
  }
  return { guards, prefixes, routerVars };
}

/* ───────────────────────────── Next.js ───────────────────────────── */

const NEXT_MIDDLEWARE_FILE = /(?:^|\/)(?:src\/)?(?:middleware|proxy)\.(?:ts|js|mjs)$/;
const NEXT_IDENTITY = /\bgetToken\b|\bgetServerSession\b|\bupdateSession\b|\bgetSession\b|\bgetUser\b|\bjwtVerify\b|\bjwt\.verify\b|\.cookies\.get\s*\(|\.headers\.get\s*\(/;
// Something in the middleware actually turns a request away
const NEXT_ENFORCE = /\bredirect\w*\s*\(|\brewrite\s*\(|\b40[13]\b|\.protect\s*\(|\bredirectToSignIn\b|\bunauthorized\s*\(|\bforbidden\s*\(/;

/** null when the file is not an auth middleware, otherwise { gates } (path conditions inside it). */
function analyseNextMiddleware(code, skeleton, extraAuth) {
  // next-auth v4: export { default } from 'next-auth/middleware' — the library enforces
  const reexport = /export\s*\{\s*default\b[^}]*\}\s*from\s*['"]next-auth\/middleware['"]/.test(code);
  const withAuth = /\bwithAuth\s*\(/.test(skeleton);
  if (!reexport && !withAuth) {
    const identity = AUTH_IDENT.test(skeleton) || NEXT_IDENTITY.test(skeleton) || Boolean(extraAuth && extraAuth.test(skeleton));
    if (!identity || !NEXT_ENFORCE.test(skeleton)) return null;
  }
  const gates = [];
  for (const m of code.matchAll(/pathname\s*\.\s*startsWith\s*\(\s*['"`]([^'"`]+)['"`]/g)) gates.push({ kind: 'prefix', value: m[1] });
  for (const m of code.matchAll(/pathname\s*===?\s*['"`]([^'"`]+)['"`]/g)) gates.push({ kind: 'exact', value: m[1] });
  for (const m of code.matchAll(/createRouteMatcher\s*\(\s*\[([^\]]*)\]/g)) {
    for (const s of m[1].matchAll(/['"`]([^'"`]+)['"`]/g)) gates.push({ kind: 'matcher', value: s[1] });
  }
  return { gates };
}

/**
 * Extracts the path patterns of `export const config = { matcher: ... }`.
 * Returns null when there is no matcher (middleware runs on every route) and
 * an empty array when a matcher exists but could not be read.
 */
export function parseNextMatchers(content, skeleton) {
  const skel = skeleton ?? maskSource(content, '.ts').skeleton;
  const key = /\bmatcher\s*:\s*/g.exec(skel);
  if (!key) return null;
  const at = key.index + key[0].length;
  let slice;
  if (skel[at] === '[') {
    const [o, c] = balancedRange(skel, at);
    slice = content.slice(o, c + 1);
  } else if (/['"`]/.test(skel[at])) {
    const end = skel.indexOf(skel[at], at + 1);
    slice = '[' + content.slice(at, end + 1) + ']';
  } else {
    return []; // a variable or expression
  }
  const out = [];
  for (const m of slice.matchAll(/(?:[[,]\s*|\bsource\s*:\s*)(['"`])((?:\\.|(?!\1)[^\\])*)\1/g)) {
    out.push(m[2].replace(/\\\\/g, '\\'));
  }
  return out;
}

/** Converts a Next.js (path-to-regexp) matcher into a RegExp, or null when it cannot. */
export function nextMatcherRegex(matcher) {
  let out = '';
  let i = 0;
  const m = String(matcher);
  while (i < m.length) {
    const ch = m[i];
    if (ch === '(') {
      let depth = 0;
      let j = i;
      for (; j < m.length; j++) {
        if (m[j] === '\\') { j++; continue; }
        if (m[j] === '[') { while (j < m.length && m[j] !== ']') { if (m[j] === '\\') j++; j++; } continue; }
        if (m[j] === '(') depth++;
        else if (m[j] === ')' && --depth === 0) break;
      }
      out += m.slice(i, j + 1);
      i = j + 1;
      if ('*+?'.includes(m[i] || '#')) out += m[i++];
      continue;
    }
    if (ch === ':') {
      const name = (m.slice(i + 1).match(/^\w+/) || [''])[0];
      i += 1 + name.length;
      if (m[i] === '(') continue; // custom regex for the parameter follows
      const mod = '*+?'.includes(m[i] || '#') ? m[i++] : '';
      const slash = out.endsWith('\\/');
      if (slash) out = out.slice(0, -2);
      const seg = '[^/]+';
      if (mod === '*') out += `(?:\\/${seg})*`;
      else if (mod === '+') out += `(?:\\/${seg})+`;
      else if (mod === '?') out += `(?:\\/${seg})?`;
      else out += `\\/${seg}`;
      continue;
    }
    if (ch === '*') { out += '.*'; i++; continue; }
    out += ch.replace(/[.+?^${}|[\]\\/]/g, '\\$&');
    i++;
  }
  try {
    return new RegExp('^' + out + '\\/?$');
  } catch {
    return null;
  }
}

/** true / false when a matcher pattern does / does not apply to a URL path, null when unknown. */
export function nextMatcherCovers(matcher, routeUrl) {
  const rx = nextMatcherRegex(matcher);
  if (!rx) return null;
  return rx.test(routeUrl);
}

/* ───────────────────────────── ASP.NET ───────────────────────────── */

const EMPTY_ASPNET = Object.freeze({ fallback: null, controllers: null, authorizedExtensions: new Set() });

/* ───────────────────────────── Spring ───────────────────────────── */

/** Converts a Spring Ant / MVC path pattern into a RegExp. */
export function antPatternRegex(pattern) {
  let out = '';
  const p = String(pattern);
  for (let i = 0; i < p.length; i++) {
    const ch = p[i];
    if (ch === '/' && p.slice(i, i + 3) === '/**' && (i + 3 === p.length || p[i + 3] === '/')) { out += '(?:\\/.*)?'; i += 2; continue; }
    if (ch === '*' && p[i + 1] === '*') { out += '.*'; i++; continue; }
    if (ch === '*') { out += '[^/]*'; continue; }
    if (ch === '?') { out += '[^/]'; continue; }
    if (ch === '{') { const close = p.indexOf('}', i); if (close !== -1) { out += '[^/]+'; i = close; continue; } }
    out += ch.replace(/[.+^${}()|[\]\\/]/g, '\\$&');
  }
  return new RegExp('^' + out + '\\/?$');
}

const antMatches = (pattern, route) => {
  try { return antPatternRegex(pattern).test(route); } catch { return false; }
};

/** String array constants declared in a Java / Kotlin file: NAME -> [values]. */
function stringConstants(code) {
  const consts = new Map();
  const re = /\b(\w+)\s*=\s*(?:new\s+String\s*\[\s*\]\s*)?(?:\{|(?:List|Set)\.of\s*\(|Arrays\.asList\s*\(|arrayOf\s*\(|listOf\s*\()([^;}]*)/g;
  for (const m of code.matchAll(re)) {
    const values = [...m[2].matchAll(/"([^"]*)"/g)].map(x => x[1]);
    if (values.length) consts.set(m[1], values);
  }
  for (const m of code.matchAll(/\b(\w+)\s*=\s*"([^"]*)"\s*;/g)) consts.set(m[1], [m[2]]);
  return consts;
}

/** Patterns named by matcher call arguments: string literals and resolvable constants. */
function matcherArgs(argsCode, consts) {
  const patterns = [];
  let unresolved = false;
  for (const s of argsCode.matchAll(/"([^"]*)"/g)) patterns.push(s[1]);
  const bare = argsCode.replace(/"[^"]*"/g, ' ');
  for (const id of bare.matchAll(/(?<![\w.])([A-Za-z_]\w*)(?![\w(.])/g)) {
    const name = id[1];
    if (/^(?:HttpMethod|GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD|new|String)$/.test(name)) continue;
    if (consts.has(name)) patterns.push(...consts.get(name));
    else unresolved = true;
  }
  if (/\.\w+\s*\(/.test(bare.replace(/HttpMethod\.\w+/g, ''))) unresolved = true; // PathRequest.toStaticResources()...
  return { patterns, unresolved };
}

/** Reads one SecurityFilterChain body. */
function parseSpringChain(code, skeleton, consts) {
  const requiresAuth = /anyRequest\s*\(\s*\)\s*\.\s*(?:authenticated|fullyAuthenticated|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority)\s*\(/.test(skeleton) ||
    /authorize\s*\(\s*anyRequest\s*,\s*(?:authenticated|hasRole|hasAuthority|hasAnyRole|hasAnyAuthority)/.test(skeleton);
  if (!requiresAuth) return null;

  const chain = { scope: null, scopeUnknown: false, permitAll: [], permitUnknown: false };
  for (const m of skeleton.matchAll(/\b(?:securityMatcher|antMatcher|regexMatcher)\s*\(/g)) {
    const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
    const { patterns, unresolved } = matcherArgs(code.slice(o + 1, c), consts);
    chain.scope = (chain.scope || []).concat(patterns);
    if (unresolved || patterns.length === 0) chain.scopeUnknown = true;
  }
  for (const m of skeleton.matchAll(/\b(?:requestMatchers|antMatchers|mvcMatchers|regexMatchers)\s*\(/g)) {
    const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
    if (!/^\s*\.\s*permitAll\s*\(/.test(skeleton.slice(c + 1, c + 40))) continue;
    const { patterns, unresolved } = matcherArgs(code.slice(o + 1, c), consts);
    chain.permitAll.push(...patterns);
    if (unresolved || patterns.length === 0) chain.permitUnknown = true;
  }
  for (const m of code.matchAll(/authorize\s*\(\s*"([^"]+)"\s*,\s*permitAll\b/g)) chain.permitAll.push(m[1]);
  return chain;
}

/* ───────────────────────────── FastAPI ───────────────────────────── */

const PY_AUTH_TOKENS = new Set(['auth', 'authn', 'authz', 'authenticated', 'authenticate', 'authorize', 'authorized', 'authorization',
  'jwt', 'oauth2', 'oauth', 'bearer', 'login', 'apikey', 'superuser', 'permission', 'permissions']);
const PY_VERBS = new Set(['require', 'requires', 'verify', 'check', 'ensure', 'validate', 'must', 'authenticate', 'authorize']);
const PY_SUBJECTS = new Set(['user', 'admin', 'token', 'role', 'roles', 'scope', 'scopes', 'key', 'session', 'staff', 'member',
  'owner', 'access', 'superuser', 'permission', 'permissions', 'login', 'auth', 'api']);

/** True when a FastAPI dependency name reads as an authentication dependency. */
export function pyDependencyIsAuth(name) {
  const last = String(name || '').split('.').pop();
  const tokens = last.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/_+/).filter(Boolean);
  if (tokens.length === 0) return false;
  if (tokens.includes('optional') || tokens.includes('maybe')) return false;
  const joined = tokens.join('_');
  if (joined === 'security') return true; // security = HTTPBearer()
  if (/^get_current_/.test(joined) || /(?:^|_)current_(?:active_)?(?:user|superuser|admin)/.test(joined)) return true;
  if (tokens.some(t => PY_AUTH_TOKENS.has(t)) || joined.includes('api_key')) return true;
  if (PY_VERBS.has(tokens[0]) && tokens.slice(1).some(t => PY_SUBJECTS.has(t))) return true;
  if (tokens.includes('token') && tokens.some(t => ['header', 'verify', 'check', 'validate', 'required'].includes(t))) return true;
  return false;
}

/** True when a decorator / signature / dependencies list declares an auth dependency. */
export function pyHasAuth(text) {
  for (const m of text.matchAll(/\b(Depends|Security)\(\s*([\w.]*)/g)) {
    if (m[1] === 'Security' && !/optional/i.test(m[2])) return true;
    if (pyDependencyIsAuth(m[2])) return true;
  }
  const typed = text.match(/:\s*(?:Annotated\[[^\]]*)?(CurrentUser\w*|\w*(?:Auth|Token|Principal|SuperUser|AdminUser)\w*Dep\w*)\b/);
  if (typed && !/optional/i.test(typed[1])) return true;
  return /\bHTTPBearer\b|\bOAuth2PasswordBearer\b|\bHTTPBasic\b|\bAPIKeyHeader\b/.test(text);
}

/** include_router(module.router, prefix=..., dependencies=[...]) across the project. */
function collectPyIncludes(files, extraAuth) {
  const pyFiles = files.filter(f => f.ext === '.py');
  const findModule = (dotted) => {
    const p = dotted.replace(/^\.+/, '').replace(/\./g, '/');
    if (!p) return null;
    const hit = pyFiles.find(f => { const r = rel(f); return r === p + '.py' || r.endsWith('/' + p + '.py') || r === p + '/__init__.py' || r.endsWith('/' + p + '/__init__.py'); });
    return hit ? rel(hit) : null;
  };
  const sites = new Map(); // target -> [{ guarded, prefix, evidence }]
  for (const file of pyFiles) {
    const code = getCode(file);
    if (!code || !code.includes('include_router')) continue;
    const skeleton = getSkeleton(file);
    const modules = new Map(); // local name -> module path (dotted)
    for (const m of code.matchAll(/^\s*from\s+([\w.]+)\s+import\s+\(?([^)\n]+)\)?/gm)) {
      for (const part of m[2].split(',')) {
        const [orig, alias] = part.trim().split(/\s+as\s+/);
        if (!orig) continue;
        // from x.admin import router as admin_router -> the module is x.admin
        modules.set((alias || orig).trim(), orig.trim() === 'router' ? m[1] : `${m[1]}.${orig.trim()}`);
      }
    }
    for (const m of code.matchAll(/^\s*import\s+([\w.]+)(?:\s+as\s+(\w+))?/gm)) modules.set(m[2] || m[1], m[1]);

    for (const m of skeleton.matchAll(/\.include_router\s*\(/g)) {
      const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
      const argsSkel = skeleton.slice(o + 1, c);
      const argsCode = code.slice(o + 1, c);
      const first = (argsSkel.match(/^\s*([\w.]+)/) || [])[1];
      if (!first) continue;
      const local = first.endsWith('.router') ? first.slice(0, -'.router'.length) : first;
      const dotted = modules.get(local);
      const target = dotted ? findModule(dotted) : null;
      if (!target) continue;
      const deps = (() => {
        const d = /\bdependencies\s*=\s*\[/.exec(argsSkel);
        if (!d) return '';
        const [dO, dC] = balancedRange(argsSkel, d.index + d[0].length - 1);
        return argsSkel.slice(dO, dC + 1);
      })();
      const prefix = (argsCode.match(/\bprefix\s*=\s*['"]([^'"]*)['"]/) || [])[1] ?? null;
      if (!sites.has(target)) sites.set(target, []);
      sites.get(target).push({
        guarded: pyHasAuth(deps) || Boolean(extraAuth && extraAuth.test(deps)),
        prefix,
        evidence: `include_router dependencies (${rel(file)})`
      });
    }
  }
  const out = new Map();
  for (const [target, list] of sites) {
    const prefix = list.every(x => x.prefix !== null && x.prefix === list[0].prefix) ? list[0].prefix : null;
    out.set(target, { guarded: list.every(x => x.guarded), prefix, evidence: list[0].evidence });
  }
  return out;
}

/* ───────────────────────────── build ───────────────────────────── */

function compileExtraAuth(names) {
  const clean = (Array.isArray(names) ? names : []).filter(n => typeof n === 'string' && /^[\w$.]+$/.test(n));
  if (clean.length === 0) return null;
  return new RegExp('(?:^|[^\\w$])(?:' + clean.map(n => n.replace(/[.$]/g, '\\$&')).join('|') + ')(?![\\w$])');
}

/**
 * @param options.authIdentifiers  extra middleware / dependency names the project uses for auth
 */
export function buildProjectAuthContext(files = [], options = {}) {
  const extraAuth = compileExtraAuth(options.authIdentifiers);
  const isAuthName = (text) => AUTH_IDENT.test(text) || Boolean(extraAuth && extraAuth.test(text));
  const express = collectExpressMounts(files, isAuthName);
  const ctx = {
    extraAuth,
    nextMiddlewares: [],
    aspnet: new Map(), // project dir -> { fallback, controllers, authorizedExtensions:Set }
    aspnetProjectDirs: [],
    csClasses: new Map(), // class name -> { base, authorize, allowAnonymous, file }
    springModuleDirs: [],
    springChains: new Map(), // module dir -> [{ file, scope, scopeUnknown, permitAll, permitUnknown }]
    springIgnoring: new Map(), // module dir -> { patterns, unknown }
    spring: null, // first chain found, kept for callers written against earlier versions
    expressMountGuards: express.guards,
    expressMountPrefixes: express.prefixes,
    expressRouterVars: express.routerVars,
    pyIncludes: collectPyIncludes(files, extraAuth)
  };

  ctx.aspnetProjectDirs = [...new Set(files.filter(f => f.ext === '.csproj').map(f => dirOf(rel(f))))];
  const aspnetFor = (relPath) => {
    const dir = projectDirOf(relPath, ctx.aspnetProjectDirs);
    if (!ctx.aspnet.has(dir)) ctx.aspnet.set(dir, { fallback: null, controllers: null, authorizedExtensions: new Set() });
    return ctx.aspnet.get(dir);
  };

  ctx.springModuleDirs = [...new Set(files.filter(f => /(?:^|\/)(?:pom\.xml|build\.gradle(?:\.kts)?)$/.test(rel(f))).map(f => dirOf(rel(f))))];

  for (const file of files) {
    const relPath = rel(file);

    if (NEXT_MIDDLEWARE_FILE.test(relPath) && JS_EXTS.has(file.ext)) {
      const skeleton = getSkeleton(file);
      const code = getCode(file);
      const info = skeleton ? analyseNextMiddleware(code, skeleton, extraAuth) : null;
      if (info) {
        const dir = dirOf(relPath).replace(/(?:^|\/)src$/, '');
        ctx.nextMiddlewares.push({ file: relPath, baseDir: dir, matchers: parseNextMatchers(code, skeleton), gates: info.gates });
      }
    }

    if (file.ext === '.cs') {
      const skeleton = getSkeleton(file);
      if (!skeleton) continue;
      const info = aspnetFor(relPath);
      if (/\bFallbackPolicy\s*=[^;]*?RequireAuthenticatedUser|\bSetFallbackPolicy\s*\([^;]*?RequireAuthenticatedUser/.test(skeleton)) info.fallback = relPath;
      if (/MapControllers\s*\(\s*\)\s*\.RequireAuthorization\s*\(|new\s+AuthorizeFilter\s*\(/.test(skeleton)) info.controllers = relPath;
      // orders.MapOrdersApiV1().RequireAuthorization(): every endpoint that method maps is protected
      for (const m of skeleton.matchAll(/\.(Map\w+)\s*\(\s*\)\s*(?:\.\w+\s*\([^()]*\)\s*)*\.RequireAuthorization\s*\(/g)) {
        info.authorizedExtensions.add(m[1]);
      }
      for (const m of skeleton.matchAll(/\bclass\s+(\w+)(?:\s*<[^>{]*>)?(?:\s*:\s*([\w.]+))?/g)) {
        const boundary = Math.max(skeleton.lastIndexOf('}', m.index), skeleton.lastIndexOf(';', m.index), skeleton.lastIndexOf('{', m.index));
        const header = skeleton.slice(boundary + 1, m.index);
        ctx.csClasses.set(m[1], {
          base: m[2] ? m[2].split('.').pop() : null,
          authorize: /\[\s*Authorize\b/.test(header),
          allowAnonymous: /\[\s*AllowAnonymous\b/.test(header),
          file: relPath
        });
      }
    }

    if (file.ext === '.java' || file.ext === '.kt') {
      const skeleton = getSkeleton(file);
      if (!skeleton || !/SecurityFilterChain|anyRequest|WebSecurityCustomizer|ignoring\s*\(/.test(skeleton)) continue;
      const code = getCode(file);
      const consts = stringConstants(code);
      const module = projectDirOf(relPath, ctx.springModuleDirs.length ? ctx.springModuleDirs : [relPath.includes('/src/') ? relPath.slice(0, relPath.indexOf('/src/')) : '']);
      const chains = [];
      const bodies = [];
      for (const m of skeleton.matchAll(/\bSecurityFilterChain\s+\w+\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+)?\{|\bfun\s+\w+\s*\([^)]*\)\s*:\s*SecurityFilterChain\s*\{/g)) {
        const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
        bodies.push([o, c + 1]);
      }
      if (bodies.length === 0) bodies.push([0, skeleton.length]);
      for (const [s, e] of bodies) {
        const chain = parseSpringChain(code.slice(s, e), skeleton.slice(s, e), consts);
        if (chain) chains.push({ file: relPath, ...chain });
      }
      if (chains.length) {
        if (!ctx.springChains.has(module)) ctx.springChains.set(module, []);
        ctx.springChains.get(module).push(...chains);
        if (!ctx.spring) ctx.spring = { file: relPath, permitAll: chains[0].permitAll };
      }
      for (const m of skeleton.matchAll(/\bignoring\s*\(\s*\)\s*\.\s*(?:requestMatchers|antMatchers|mvcMatchers)\s*\(/g)) {
        const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
        const { patterns, unresolved } = matcherArgs(code.slice(o + 1, c), consts);
        if (!ctx.springIgnoring.has(module)) ctx.springIgnoring.set(module, { patterns: [], unknown: false });
        const ig = ctx.springIgnoring.get(module);
        ig.patterns.push(...patterns);
        if (unresolved) ig.unknown = true;
      }
    }
  }

  // Wildcard-scoped chains first: Spring applies the first chain whose matcher fits
  for (const list of ctx.springChains.values()) list.sort((a, b) => (a.scope ? 0 : 1) - (b.scope ? 0 : 1));
  return ctx;
}

/** Global ASP.NET Core authorization that applies to a file's project, if any. */
export function aspnetGuardsFor(project, relPath) {
  if (!project?.aspnet) return EMPTY_ASPNET;
  const dir = projectDirOf(relPath, project.aspnetProjectDirs || []);
  return project.aspnet.get(dir) || EMPTY_ASPNET;
}

/**
 * Attributes a controller inherits from its base classes (declared anywhere in
 * the project): { authorize, allowAnonymous, from } or null.
 */
export function csInheritedAuth(project, baseName) {
  const classes = project?.csClasses;
  if (!classes || !baseName) return null;
  let name = baseName;
  for (let depth = 0; depth < 8 && name; depth++) {
    const c = classes.get(name);
    if (!c) return null;
    if (c.allowAnonymous) return { authorize: false, allowAnonymous: true, from: name };
    if (c.authorize) return { authorize: true, allowAnonymous: false, from: name };
    name = c.base;
  }
  return null;
}

/**
 * How Spring's SecurityFilterChain treats a route:
 *   { state: 'protected' | 'unknown', evidence } or null when no chain covers it.
 * Accepts (project, route) for callers written against earlier versions.
 */
export function springGuardFor(project, route, relPath = '') {
  if (!project) return null;
  const modules = project.springModuleDirs?.length ? project.springModuleDirs : null;
  const module = modules ? projectDirOf(relPath, modules) : (relPath.includes('/src/') ? relPath.slice(0, relPath.indexOf('/src/')) : '');
  let chains = project.springChains?.get(module);
  if (!chains && !relPath && project.spring) chains = [{ file: project.spring.file, scope: null, permitAll: project.spring.permitAll }];
  if (!chains || chains.length === 0) return null;

  const ignoring = project.springIgnoring?.get(module);
  if (ignoring?.patterns.some(p => antMatches(p, route))) return null;
  for (const chain of chains) {
    if (chain.scope && !chain.scope.some(p => antMatches(p, route))) {
      if (chain.scopeUnknown) return { state: 'unknown', evidence: `SecurityFilterChain with a security matcher that could not be read (${chain.file})` };
      continue;
    }
    if (chain.permitAll.some(p => antMatches(p, route))) return null;
    if (chain.permitUnknown || ignoring?.unknown) {
      return { state: 'unknown', evidence: `SecurityFilterChain permitAll()/ignoring() uses values that could not be resolved (${chain.file})` };
    }
    return { state: 'protected', evidence: `SecurityFilterChain anyRequest().authenticated() (${chain.file})` };
  }
  return null;
}

/** URL a Next.js route answers on: route groups such as (shop) are not part of it. */
const nextUrl = (routeUrl) => routeUrl.replace(/\/\([^/]*\)(?=\/|$)/g, '') || '/';

/**
 * Next.js middleware that applies to a route:
 *   { file, state: 'protected' | 'unknown', reason } or null.
 */
export function findNextMiddlewareGuard(project, relPath, routeUrl) {
  const url = nextUrl(routeUrl);
  let unknown = null;
  for (const mw of project?.nextMiddlewares || []) {
    const inside = mw.baseDir ? (relPath.startsWith(mw.baseDir + '/') ? relPath.slice(mw.baseDir.length + 1) : null) : relPath;
    // Next only runs middleware that sits at the project root (or src/), next to app/ and pages/
    if (inside === null || !/^(?:src\/)?(?:app|pages)\//.test(inside)) continue;

    let covered = true;
    if (mw.matchers) {
      const results = mw.matchers.map(m => nextMatcherCovers(m, url));
      covered = results.some(r => r === true) ? true : results.some(r => r === null) || mw.matchers.length === 0 ? null : false;
    }
    if (covered === false) continue;
    if (covered === null) { unknown = unknown || { file: mw.file, state: 'unknown', reason: 'matcher could not be evaluated' }; continue; }

    if (mw.gates.length > 0) {
      const gated = mw.gates.some(g => g.kind === 'prefix' ? prefixCovers(g.value, url)
        : g.kind === 'exact' ? url === g.value
        : nextMatcherCovers(g.value, url) === true);
      if (!gated) { unknown = unknown || { file: mw.file, state: 'unknown', reason: 'middleware checks auth only for some paths' }; continue; }
    }
    return { file: mw.file, state: 'protected' };
  }
  return unknown;
}
