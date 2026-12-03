import path from 'path';
import { getCode, getSkeleton, maskSource, balancedRange, isTestPath } from '../utils/fileContext.js';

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
  '\\b(?:require|ensure|verify|check|is|has|must|needs?|with|only)_?(?:auth\\w*|login|logged\\w*|user|admin\\w*|token|jwt|session|role\\w*|signed\\w*|perm\\w*|scope\\w*|access\\w*|api_?key|member\\w*|owner\\w*|org\\w*|platform\\w*)\\b',
  // validateUser is usually an input validator; validateToken / validateSession are auth
  '\\bvalidate_?(?:auth\\w*|token|jwt|session|api_?key|access_?token|id_?token)\\b',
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
  // restrictTo('admin') / andRestrictToSelf (Express tutorial idiom)
  '\\b(?:and)?restrict_?to\\w*',
  '\\blogin_?required\\b',
  '\\bdeny(?:All|Access)\\b',
  '\\bexpressjwt\\b',
  '\\bclerkMiddleware\\b',
  // withAuth(handler), withApiAuthRequired(handler), withPageAuthRequired(...)
  '\\bwith\\w*Auth(?!or)\\w*\\b',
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
export const NON_ENFORCING = /\.optional\b|\boptional_?auth\w*|\bauth\w*_?optional\b|\bauth\s*:\s*false\b|\bauthRequired\s*:\s*false\b|\bcredentialsRequired\s*:\s*false\b|\.isJWT\s*\(|\bpassport\.authenticate\s*\(\s*['"]session['"]\s*\)|\bpassport\.session\s*\(/i;

/* ─────────────────────── does a function body enforce auth? ─────────────────────── */

// A call that rejects the request by itself: requireUser(), verifyToken(req), auth.protect(), jwt.verify(...)
// Deliberately narrow: validateUserInput(), authorizePayment() and checkUserExists() are not auth.
const ENFORCING_CALL = new RegExp([
  '\\b(?:require|ensure|verify|check|assert|must|protect|deny)_?(?:auth\\w*|login|logged_?in|user|users|admin|admins|token|jwt|session|roles?|signed_?in|perms?|permissions?|scopes?|access|api_?key|member(?:ship)?|owner(?:ship)?|caller|identity|id_?token)\\s*\\(',
  '\\bvalidate_?(?:auth\\w*|token|jwt|session|api_?key|access_?token|id_?token)\\s*\\(',
  '\\b(?:authenticate|authorize)(?:_?(?:request|user|caller|token|jwt|admin|roles?|access))?\\s*\\(',
  '\\.protect\\s*\\(', '\\bjwt\\.verify\\s*\\(', '\\bjwtVerify\\s*\\(', '\\bverifyIdToken\\s*\\(', '\\bredirectToSignIn\\s*\\('
].join('|'), 'i');

// Reads who the caller is
const AUTH_CALL = new RegExp('(?:' + AUTH_IDENT.source + ')[\\w.]*\\s*\\(', 'i');
const IDENTITY_CALL = /\b(?:getServerSession|getToken|getSession|currentUser|getUser|getCurrentUser|getAuth|getClaims|getUserFromToken|getLoginSession)\s*\(|\bsupabase\.auth\.get(?:User|Session|Claims)\s*\(/;
const IDENTITY_REF = /\b(?:req|request|ctx|context)\.(?:user|auth|isAuthenticated|oidc|session\??\.(?:user\w*|uid|passport))\b|\bctx\.state\.user\b|\breq\.isAuthenticated\s*\(|\bsession\??\.user\b|\bUser\.Identity\b|\bClaimsPrincipal\b|\bHttpContext\.User\b|\b(?:req|request)\.headers\.authorization\b/;
// Reading a credential header by name (code view: the name is a string)
const HEADER_CREDENTIAL = /headers(?:\(\))?\.get\(\s*['"](?:authorization|x-api-key)['"]|headers\[\s*['"](?:authorization|x-api-key)['"]\s*\]|cookies\.get\(\s*['"][^'"]*(?:session|token|auth|jwt|sid)[^'"]*['"]/i;
// What a branch does when it turns the request away
const REJECTION = /\breturn\b|\bthrow\b|\bredirect\w*\s*\(|\b40[13]\b|\bnext\s*\(\s*\w|\b(?:unauthorized|forbidden|notFound)\s*\(/;
// A lookup of some *other* record by id is not the caller: getUser(params.id)
const LOOKUP_ARGS = /\b(?:params|query|body|searchParams|args|input|data)\b|\bid\b|Id\b/;

/** Identifiers that hold the caller's identity: const session = await auth(); const { userId } = auth(); */
function identityVariables(skel) {
  const vars = new Set();
  // const user: User | null = await getUser(token) — a TypeScript annotation may sit between name and =
  const re = /\b(?:const|let|var)\s+(\{[^=;]*\}|[A-Za-z_$][\w$]*)(?:\s*:\s*[^=;\n]+?)?\s*=(?![=>])\s*(?:await\s+)?([^;\n]*)/g;
  for (const m of skel.matchAll(re)) {
    const rhs = m[2];
    const call = rhs.match(/^[\w$.]*\s*\(([^)]*)\)?/);
    const isIdentity = (IDENTITY_CALL.test(rhs) || AUTH_CALL.test(rhs) || IDENTITY_REF.test(rhs)) && !(call && LOOKUP_ARGS.test(call[1] || ''));
    if (!isIdentity) continue;
    for (const id of m[1].matchAll(/[A-Za-z_$][\w$]*/g)) vars.add(id[0]);
  }
  return vars;
}

/**
 * True when a function body enforces auth: it calls something that rejects on
 * its own, or an `if` whose condition tests the caller's identity turns the
 * request away. Reading the caller somewhere and rejecting for an unrelated
 * reason elsewhere does not count.
 *   skel: skeleton slice of the body; codeText: the same slice of the code view
 */
export function bodyEnforces(skel, codeText = skel, extraAuth = null) {
  if (ENFORCING_CALL.test(skel) || Boolean(extraAuth && extraAuth.test(skel))) return true;
  const vars = identityVariables(skel);
  const varRe = vars.size ? new RegExp('(?<![\\w$.])(?:' + [...vars].map(v => v.replace(/\$/g, '\\$')).join('|') + ')(?![\\w$])') : null;
  const refersToCaller = (condSkel, condCode) =>
    Boolean(varRe && varRe.test(condSkel)) || IDENTITY_REF.test(condSkel) || HEADER_CREDENTIAL.test(condCode) ||
    (IDENTITY_CALL.test(condSkel) && !LOOKUP_ARGS.test(condSkel)) || /\bauth\s*\(\s*\)/.test(condSkel);

  for (const m of skel.matchAll(/\bif\s*\(/g)) {
    const [o, c] = balancedRange(skel, m.index + m[0].length - 1);
    if (!refersToCaller(skel.slice(o, c + 1), codeText.slice(o, c + 1))) continue;
    let k = c + 1;
    while (/\s/.test(skel[k] || '')) k++;
    const consequent = skel[k] === '{' ? skel.slice(k, balancedRange(skel, k)[1] + 1) : skel.slice(k, k + 300).split(/;|\n/)[0];
    if (REJECTION.test(consequent)) return true;
  }
  // assert(session) / invariant(user, ...)
  for (const m of skel.matchAll(/\b(?:assert|invariant)\s*\(/g)) {
    const [o, c] = balancedRange(skel, m.index + m[0].length - 1);
    if (refersToCaller(skel.slice(o, c + 1), codeText.slice(o, c + 1))) return true;
  }
  return false;
}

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

/** True when a prefix (Express style, with optional trailing * wildcard) covers a path. Express paths are case-insensitive. */
export function prefixCovers(prefix, routePath, { caseInsensitive = false } = {}) {
  let p = String(prefix).replace(/\/?\*+$/, '').replace(/\/$/, '');
  let r = String(routePath);
  if (caseInsensitive) { p = p.toLowerCase(); r = r.toLowerCase(); }
  if (p === '') return true;
  return r === p || r.startsWith(p + '/');
}

/**
 * True when one middleware argument (skeleton text + code text) rejects unauthenticated requests.
 *  - inline functions are judged by what they do, not by the words they contain
 *  - Fastify route options count only through their hook keys (onRequest, preHandler, ...)
 *  - optional / disabled forms (NON_ENFORCING) never count
 */
export function guardArgEnforces(skel, codeText, isAuthName, extraAuth = null) {
  const t = skel.trim();
  if (!t || NON_ENFORCING.test(codeText)) return false;
  if (/^(?:async\s*)?(?:function\b|\([^()]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)/.test(t)) {
    return bodyEnforces(skel, codeText, extraAuth);
  }
  if (t.startsWith('{')) {
    const hooks = [...t.matchAll(/\b(?:onRequest|preHandler|preValidation|preParsing|beforeHandler)\s*:\s*(\[[^\]]*\]|[\w$.]+(?:\s*\([^()]*\))?)/g)].map(m => m[1]);
    return hooks.some(h => isAuthName(h));
  }
  return isAuthName(skel);
}

/** Paths exempted by express-unless: expressjwt(...).unless({ path: ['/login'] }). null when there is no .unless. */
export function unlessPaths(codeText) {
  const at = codeText.search(/\.unless\s*\(/);
  if (at === -1) return null;
  const rest = codeText.slice(at);
  const paths = [...rest.matchAll(/(?:url\s*:\s*)?['"`](\/[^'"`]*)['"`]/g)].map(m => m[1]);
  // A regex or computed path cannot be evaluated: treat every route as possibly exempt
  const unresolved = /\/[^/\s'"`][^/\n]*\/[gimsuy]*\s*[,\]]|path\s*:\s*[A-Za-z_$]/.test(rest);
  return { paths, unresolved };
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

    const guardedReceivers = new Set(); // receiver.use(auth) guards later mounts on that receiver only
    const prefixGuards = [];
    for (const m of skeleton.matchAll(/\b([A-Za-z_$][\w$]*)\.use\s*\(/g)) {
      const receiver = m[1];
      const globalGuard = guardedReceivers.has(receiver);
      const [open, close] = balancedRange(skeleton, m.index + m[0].length - 1);
      const args = skeleton.slice(open + 1, close);
      const argsCode = code.slice(open + 1, close);
      const prefix = (argsCode.match(/^\s*(['"`])([^'"`]*)\1\s*,/) || [])[2] ?? null;
      const mounted = [...routers].filter(v => new RegExp('(?:^|[^\\w$.])' + v + '(?![\\w$])').test(args));
      let rest = args;
      mounted.forEach(v => { rest = rest.replace(new RegExp('(?:^|(?<=[^\\w$.]))' + v + '(?![\\w$])', 'g'), ''); });
      const inline = isAuthName(rest) && !NON_ENFORCING.test(argsCode) && unlessPaths(argsCode) === null &&
        !/^\s*(?:async\s*)?(?:function\b|\([^()]*\)\s*=>)/.test(rest);
      if (mounted.length === 0) {
        const enforces = guardArgEnforces(args, argsCode, isAuthName) && unlessPaths(argsCode) === null;
        if (!enforces) continue;
        if (prefix === null && !/^\s*[[/]/.test(args)) guardedReceivers.add(receiver);
        else if (prefix !== null) prefixGuards.push(prefix);
        continue;
      }
      for (const v of mounted) {
        const target = imports.get(v).target;
        if (!target) continue;
        const byPrefix = prefix !== null && prefixGuards.some(p => prefixCovers(p, prefix, { caseInsensitive: true }));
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
const NEXT_IDENTITY = /\bgetToken\b|\bgetServerSession\b|\bupdateSession\b|\bgetSession\b|\bgetUser\b|\bjwtVerify\b|\bjwt\.verify\b/;
// Something in the middleware actually turns a request away (a rewrite alone is routing, not auth)
const NEXT_ENFORCE = /\bredirect\w*\s*\(|\b40[13]\b|\.protect\s*\(|\bredirectToSignIn\b|\bunauthorized\s*\(|\bforbidden\s*\(/;
const NEXT_EXEMPT_BRANCH = /^\s*\{?\s*return\s*(?:NextResponse\.next\s*\(\s*\)|undefined|null)?\s*;?\s*\}?\s*$/;

/**
 * null when the file is not an auth middleware, otherwise
 *   { gates, exempts, unclassified }
 * gates   - paths the middleware enforces auth on (if (isProtected(req)) auth.protect())
 * exempts - paths it lets through untouched (if (pathname.startsWith('/api/public')) return NextResponse.next())
 * unclassified - path conditions whose effect could not be read
 */
function analyseNextMiddleware(code, skeleton, extraAuth) {
  // next-auth v4: export { default } from 'next-auth/middleware' — the library enforces
  const reexport = /export\s*\{\s*default\b[^}]*\}\s*from\s*['"]next-auth\/middleware['"]/.test(code);
  const withAuth = /\bwithAuth\s*\(/.test(skeleton);
  if (!reexport && !withAuth) {
    const identity = AUTH_IDENT.test(skeleton) || NEXT_IDENTITY.test(skeleton) || HEADER_CREDENTIAL.test(code) ||
      Boolean(extraAuth && extraAuth.test(skeleton));
    if (!identity || !NEXT_ENFORCE.test(skeleton)) return null;
  }

  // createRouteMatcher([...]) assigned to a name: name -> patterns
  const routeMatchers = new Map();
  for (const m of skeleton.matchAll(/\b(?:const|let|var)\s+(\w+)\s*=\s*createRouteMatcher\s*\(/g)) {
    const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
    routeMatchers.set(m[1], [...code.slice(o, c).matchAll(/['"`]([^'"`]+)['"`]/g)].map(x => x[1]));
  }

  const gates = [];
  const exempts = [];
  let unclassified = false;
  for (const m of skeleton.matchAll(/\bif\s*\(/g)) {
    const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
    const condCode = code.slice(o + 1, c);
    const condSkel = skeleton.slice(o + 1, c);
    const tests = [];
    for (const t of condCode.matchAll(/(!\s*)?[\w$.?]*pathname\s*\.\s*startsWith\s*\(\s*['"`]([^'"`]+)['"`]/g)) tests.push({ negated: Boolean(t[1]), kind: 'prefix', value: t[2] });
    for (const t of condCode.matchAll(/[\w$.?]*pathname\s*(===?|!==?)\s*['"`]([^'"`]+)['"`]/g)) tests.push({ negated: t[1].startsWith('!'), kind: 'exact', value: t[2] });
    for (const [name, patterns] of routeMatchers) {
      const call = condSkel.match(new RegExp(`(!\\s*)?\\b${name}\\s*\\(`));
      if (call) for (const v of patterns) tests.push({ negated: Boolean(call[1]), kind: 'matcher', value: v });
    }
    if (tests.length === 0) continue;
    let k = c + 1;
    while (/\s/.test(skeleton[k] || '')) k++;
    const consequent = skeleton[k] === '{' ? skeleton.slice(k, balancedRange(skeleton, k)[1] + 1) : skeleton.slice(k, k + 300).split(/;|\n/)[0];
    const enforces = NEXT_ENFORCE.test(consequent) || NEXT_IDENTITY.test(consequent) || AUTH_CALL.test(consequent);
    const exempt = NEXT_EXEMPT_BRANCH.test(consequent);
    for (const t of tests) {
      // if (X) enforce  -> X is gated;   if (!X) enforce -> X is exempt;   if (X) return next() -> X is exempt
      if (enforces) (t.negated ? exempts : gates).push(t);
      else if (exempt) (t.negated ? gates : exempts).push(t);
      else unclassified = true;
    }
  }
  return { gates, exempts, unclassified };
}

/**
 * Entries of `export const config = { matcher: ... }`: [{ source, conditional }].
 * conditional: the entry has `has` / `missing` conditions, so whether the
 * middleware runs depends on the request (a client can opt out by sending a header).
 * Returns null when there is no matcher (middleware runs on every route) and
 * an empty array when a matcher exists but could not be read.
 */
function parseNextMatcherEntries(content, skel) {
  const key = /\bmatcher\s*:\s*/g.exec(skel);
  if (!key) return null;
  const at = key.index + key[0].length;
  const unescape = (v) => v.replace(/\\\\/g, '\\');
  if (/['"`]/.test(skel[at])) {
    const end = skel.indexOf(skel[at], at + 1);
    return [{ source: unescape(content.slice(at + 1, end)), conditional: false }];
  }
  if (skel[at] !== '[') return []; // a variable or expression
  const [o, c] = balancedRange(skel, at);
  const out = [];
  let depth = 0;
  let start = o + 1;
  const take = (s, e) => {
    const elSkel = skel.slice(s, e).trim();
    const elCode = content.slice(s, e).trim();
    if (!elSkel) return;
    if (/^['"`]/.test(elSkel)) out.push({ source: unescape(elCode.slice(1, -1)), conditional: false });
    else if (elSkel.startsWith('{')) {
      const src = elCode.match(/\bsource\s*:\s*(['"`])((?:\\.|(?!\1)[^\\])*)\1/);
      if (src) out.push({ source: unescape(src[2]), conditional: /\b(?:has|missing)\s*:/.test(elSkel) });
      else out.push({ source: null, conditional: true });
    } else out.push({ source: null, conditional: true });
  };
  for (let i = o + 1; i < c; i++) {
    const ch = skel[i];
    if (ch === '[' || ch === '{' || ch === '(') depth++;
    else if (ch === ']' || ch === '}' || ch === ')') depth--;
    else if (ch === ',' && depth === 0) { take(start, i); start = i + 1; }
  }
  take(start, c);
  return out;
}

/** Path patterns of the middleware matcher (null: no matcher, []: unreadable). */
export function parseNextMatchers(content, skeleton) {
  const entries = parseNextMatcherEntries(content, skeleton ?? maskSource(content, '.ts').skeleton);
  return entries === null ? null : entries.filter(e => e.source !== null).map(e => e.source);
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
      // The group is regex text from the repository: refuse forms that can backtrack catastrophically
      for (; j < m.length; j++) {
        if (m[j] === '\\') { j++; continue; }
        if (m[j] === '[') { while (j < m.length && m[j] !== ']') { if (m[j] === '\\') j++; j++; } continue; }
        if (m[j] === '(') depth++;
        else if (m[j] === ')' && --depth === 0) break;
      }
      const group = m.slice(i, j + 1);
      const quantified = /^[*+{]/.test(m[j + 1] || '');
      if (quantified && /[*+{]|\|/.test(group.slice(1, -1))) return null; // (a+)+ , (a|ab)*
      if (/\\\d|\([^()]*[*+][^()]*\)[*+{]/.test(group)) return null; // back-references, nested quantified groups
      out += group;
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

const EMPTY_ASPNET = Object.freeze({ fallback: null, controllers: null, authorizedExtensions: new Set(), extensionSites: new Map() });

/* ───────────────────────────── Spring ───────────────────────────── */

/** Glob match of one path segment: * and {var} match any run of characters, ? one. Linear-ish, no regex. */
function segmentMatches(pattern, segment) {
  const p = pattern.replace(/\{[^}]*\}/g, '*');
  let i = 0;
  let j = 0;
  let star = -1;
  let mark = 0;
  while (j < segment.length) {
    if (i < p.length && (p[i] === '?' || p[i] === segment[j])) { i++; j++; }
    else if (i < p.length && p[i] === '*') { star = i++; mark = j; }
    else if (star !== -1) { i = star + 1; j = ++mark; }
    else return false;
  }
  while (p[i] === '*') i++;
  return i === p.length;
}

/**
 * True when a Spring Ant / PathPattern (/**, *, ?, {var}, {*rest}) matches a route path.
 * Segment-based with memoisation, so a pattern full of /** cannot blow up.
 */
export function antMatches(pattern, route) {
  const ps = String(pattern).replace(/\{\*[^}]*\}/g, '**').split('/').filter(Boolean);
  const ss = String(route).split('/').filter(Boolean);
  const memo = new Map();
  const go = (i, j) => {
    const key = i * (ss.length + 1) + j;
    if (memo.has(key)) return memo.get(key);
    let r;
    if (i === ps.length) r = j === ss.length;
    else if (ps[i] === '**') r = go(i + 1, j) || (j < ss.length && go(i, j + 1));
    else r = j < ss.length && segmentMatches(ps[i], ss[j]) && go(i + 1, j + 1);
    memo.set(key, r);
    return r;
  };
  return go(0, 0);
}

/** Kept for callers written against earlier versions: a RegExp equivalent of antMatches for simple patterns. */
export function antPatternRegex(pattern) {
  return { test: (route) => antMatches(pattern, route) };
}

/** String constants declared in a Java / Kotlin file: NAME -> [values]. */
function stringConstants(code, globalConstants) {
  const consts = new Map();
  const re = /\b(\w+)\s*=\s*(?:new\s+String\s*\[\s*\]\s*)?(?:\{|(?:List|Set)\.of\s*\(|Arrays\.asList\s*\(|arrayOf\s*\(|listOf\s*\()([^;}]*)/g;
  for (const m of code.matchAll(re)) {
    const values = [...m[2].matchAll(/"([^"]*)"/g)].map(x => x[1]);
    if (values.length) consts.set(m[1], values);
  }
  for (const m of code.matchAll(/\b(\w+)\s*=\s*"([^"]*)"\s*;/g)) consts.set(m[1], [m[2]]);
  if (globalConstants) {
    for (const [k, v] of globalConstants) if (!consts.has(k)) consts.set(k, [v]);
  }
  return consts;
}

/** Patterns named by matcher call arguments: string literals and resolvable constants. */
function matcherArgs(argsCode, consts) {
  const patterns = [];
  let unresolved = false;
  for (const s of argsCode.matchAll(/"([^"]*)"/g)) patterns.push(s[1]);
  const bare = argsCode.replace(/"[^"]*"/g, ' ');
  for (const id of bare.matchAll(/(?<![\w])([A-Za-z_][\w.]*)(?![\w(])/g)) {
    const name = id[1];
    if (/^(?:HttpMethod\.\w+|GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD|new|String)$/.test(name)) continue;
    const short = name.split('.').pop();
    if (consts.has(name)) patterns.push(...consts.get(name));
    else if (consts.has(short)) patterns.push(...consts.get(short));
    else unresolved = true;
  }
  if (/\.\w+\s*\(/.test(bare.replace(/HttpMethod\.\w+/g, ''))) unresolved = true; // PathRequest.toStaticResources()...
  return { patterns, unresolved };
}

const SPRING_AUTH_ACTION = /^(?:authenticated|fullyAuthenticated|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|access|denyAll|rememberMe)$/;
const SPRING_PERMIT_ACTION = /^(?:permitAll|anonymous)$/;

/**
 * Reads one SecurityFilterChain body into ordered rules, as Spring evaluates them:
 *   { scope, scopeUnknown, rules: [{ patterns, unresolved, action }], anyAction }
 * action / anyAction: 'auth' | 'permit' | null (anyAction null: no anyRequest() rule)
 */
function parseSpringChain(code, skeleton, consts) {
  const chain = { scope: null, scopeUnknown: false, rules: [], anyAction: null, hasRules: false };
  for (const m of skeleton.matchAll(/\b(?:securityMatcher|antMatcher|regexMatcher)\s*\(/g)) {
    const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
    const { patterns, unresolved } = matcherArgs(code.slice(o + 1, c), consts);
    chain.scope = (chain.scope || []).concat(patterns);
    if (unresolved || patterns.length === 0 || /regexMatcher/.test(m[0])) chain.scopeUnknown = true;
  }
  const events = [];
  for (const m of skeleton.matchAll(/\b(requestMatchers|antMatchers|mvcMatchers|regexMatchers|anyRequest)\s*\(/g)) {
    const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
    const next = skeleton.slice(c + 1, c + 60).match(/^\s*\.\s*(\w+)\s*\(/);
    if (!next) continue;
    const action = SPRING_AUTH_ACTION.test(next[1]) ? 'auth' : SPRING_PERMIT_ACTION.test(next[1]) ? 'permit' : null;
    if (!action) continue;
    if (m[1] === 'anyRequest') { events.push({ at: m.index, any: true, action }); continue; }
    const { patterns, unresolved } = matcherArgs(code.slice(o + 1, c), consts);
    events.push({ at: m.index, patterns, unresolved: unresolved || m[1] === 'regexMatchers' || patterns.length === 0, action });
  }
  // Kotlin DSL: authorize("/public/**", permitAll) / authorize(anyRequest, authenticated)
  for (const m of code.matchAll(/\bauthorize\s*\(\s*(?:"([^"]+)"|(anyRequest))\s*,\s*(\w+)/g)) {
    const action = SPRING_AUTH_ACTION.test(m[3]) ? 'auth' : SPRING_PERMIT_ACTION.test(m[3]) ? 'permit' : null;
    if (!action) continue;
    events.push(m[2] ? { at: m.index, any: true, action } : { at: m.index, patterns: [m[1]], unresolved: false, action });
  }
  events.sort((x, y) => x.at - y.at);
  for (const ev of events) {
    chain.hasRules = true;
    if (ev.any) { if (chain.anyAction === null) chain.anyAction = ev.action; continue; }
    if (chain.anyAction === null) chain.rules.push({ patterns: ev.patterns, unresolved: ev.unresolved, action: ev.action });
  }
  return chain;
}

/* ───────────────────────────── FastAPI ───────────────────────────── */

const PY_AUTH_TOKENS = new Set(['auth', 'authn', 'authz', 'authenticated', 'authenticate', 'authorize', 'authorized', 'authorization',
  'jwt', 'oauth2', 'oauth', 'bearer', 'login', 'apikey', 'superuser', 'permission', 'permissions']);
const PY_VERBS = new Set(['require', 'requires', 'verify', 'check', 'ensure', 'validate', 'must', 'authenticate', 'authorize']);
const PY_SUBJECTS = new Set(['user', 'admin', 'token', 'role', 'roles', 'scope', 'scopes', 'key', 'session', 'staff', 'member',
  'owner', 'access', 'superuser', 'permission', 'permissions', 'login', 'auth', 'api']);

const PY_OPTIONAL_TOKENS = new Set(['optional', 'maybe', 'none', 'anonymous', 'anon', 'public', 'opt', 'nullable', 'soft']);
const PY_IDENTITY_SUBJECTS = new Set(['user', 'superuser', 'admin', 'account', 'principal', 'identity', 'member', 'staff', 'token', 'session', 'caller', 'claims']);

/** True when a FastAPI dependency name reads as an authentication dependency. */
export function pyDependencyIsAuth(name) {
  const last = String(name || '').split('.').pop();
  const tokens = last.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/_+/).filter(Boolean);
  if (tokens.length === 0) return false;
  if (tokens.some(t => PY_OPTIONAL_TOKENS.has(t))) return false;
  const joined = tokens.join('_');
  if (joined === 'security') return true; // security = HTTPBearer()
  // get_current_user / get_current_active_superuser — but not get_current_settings
  if (/^get_current_/.test(joined)) return tokens.slice(2).some(t => PY_IDENTITY_SUBJECTS.has(t)) && !['settings', 'config', 'tenant', 'locale', 'time', 'request'].includes(tokens[tokens.length - 1]);
  if (/(?:^|_)current_(?:active_)?(?:user|superuser|admin)$/.test(joined)) return true;
  if (tokens.some(t => PY_AUTH_TOKENS.has(t)) || joined.includes('api_key')) return true;
  // require_admin, verify_api_key, check_user_permissions — the name must end in what is checked
  if (PY_VERBS.has(tokens[0]) && PY_SUBJECTS.has(tokens[tokens.length - 1])) return true;
  if (tokens.includes('token') && tokens.some(t => ['header', 'verify', 'check', 'validate', 'required'].includes(t))) return true;
  return false;
}

/**
 * True when a decorator / signature / dependencies list declares an auth dependency.
 * optionalSchemes: names bound to HTTPBearer(auto_error=False) and similar, which let anonymous callers through.
 */
export function pyHasAuth(text, optionalSchemes = null) {
  for (const m of text.matchAll(/\b(Depends|Security)\(\s*([\w.]*)/g)) {
    if (optionalSchemes && optionalSchemes.has(m[2])) continue;
    if (m[1] === 'Security' && !/optional|or_none|anonymous/i.test(m[2])) return true;
    if (pyDependencyIsAuth(m[2])) return true;
  }
  const typed = text.match(/:\s*(?:Annotated\[[^\]]*)?(CurrentUser\w*|\w*(?:Auth|Token|Principal|SuperUser|AdminUser)\w*Dep\w*)\b/);
  if (typed && !/optional|OrNone|Anonymous/i.test(typed[1])) return true;
  return /\b(?:HTTPBearer|OAuth2PasswordBearer|HTTPBasic|APIKeyHeader)\s*\((?![^)]*auto_error\s*=\s*False)/.test(text);
}

/** Names bound to a security scheme created with auto_error=False in a Python file. */
export function pyOptionalSchemes(code) {
  const names = new Set();
  for (const m of code.matchAll(/^\s*(\w+)\s*=\s*(?:HTTPBearer|OAuth2PasswordBearer|OAuth2AuthorizationCodeBearer|HTTPBasic|HTTPDigest|APIKey(?:Header|Cookie|Query))\s*\([^)]*\bauto_error\s*=\s*False/gm)) names.add(m[1]);
  return names;
}

/** Relative path of the project file a dotted Python module name refers to, or null. */
function findPyModule(pyRels, dotted) {
  const p = String(dotted || '').replace(/^\.+/, '').replace(/\./g, '/');
  if (!p) return null;
  return pyRels.find(r => r === p + '.py' || r.endsWith('/' + p + '.py') || r === p + '/__init__.py' || r.endsWith('/' + p + '/__init__.py')) || null;
}

/** Routers / blueprints declared per Python file: rel -> Map(name -> { prefix, flask }). */
function collectPyRouterDecls(files) {
  const decls = new Map();
  for (const file of files) {
    if (file.ext !== '.py') continue;
    const skeleton = getSkeleton(file);
    if (!skeleton || !/\b(?:APIRouter|Blueprint)\s*\(/.test(skeleton)) continue;
    const code = getCode(file);
    const map = new Map();
    for (const m of skeleton.matchAll(/\b(\w+)\s*=\s*(APIRouter|Blueprint)\s*\(/g)) {
      const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
      const prefix = (code.slice(o, c).match(/\b(?:url_)?prefix\s*=\s*['"]([^'"]*)['"]/) || [])[1] || '';
      map.set(m[1], { prefix: prefix.replace(/\/$/, ''), flask: m[2] === 'Blueprint' });
    }
    if (map.size) decls.set(rel(file), map);
  }
  return decls;
}

/**
 * A router / blueprint that a Python file imports by name (`from app.main import bp`):
 * { prefix, flask, module } or null.
 */
export function importedPyRouter(project, code, name) {
  if (!project?.pyRouterDecls?.size) return null;
  const esc = name.replace(/[^\w]/g, '');
  for (const m of code.matchAll(/^\s*from\s+([\w.]+)\s+import\s+\(?([^)\n]+)\)?/gm)) {
    const names = m[2].split(',').map(x => x.trim().split(/\s+as\s+/));
    const hit = names.find(([orig, alias]) => (alias || orig) === esc);
    if (!hit) continue;
    const module = findPyModule(project.pyRels, m[1]);
    const decl = module ? project.pyRouterDecls.get(module)?.get(hit[0]) : null;
    if (decl) return { ...decl, module };
  }
  return null;
}

/** include_router(module.router, prefix=..., dependencies=[...]) across the project. */
function collectPyIncludes(files, extraAuth) {
  const pyFiles = files.filter(f => f.ext === '.py');
  const pyRels = pyFiles.map(rel);
  const findModule = (dotted) => findPyModule(pyRels, dotted);
  const sites = new Map(); // target -> [{ guarded, prefix, evidence }]
  for (const file of pyFiles) {
    const code = getCode(file);
    if (!code || !code.includes('include_router')) continue;
    const skeleton = getSkeleton(file);
    const modules = new Map(); // local name -> module path (dotted)
    const importedNames = new Map(); // local alias -> router variable name in its module
    for (const m of code.matchAll(/^\s*from\s+([\w.]+)\s+import\s+\(?([^)\n]+)\)?/gm)) {
      for (const part of m[2].split(',')) {
        const [orig, alias] = part.trim().split(/\s+as\s+/);
        if (!orig) continue;
        // from x.admin import router as admin_router -> the module is x.admin, the variable is router
        const isVar = /router$/i.test(orig.trim());
        modules.set((alias || orig).trim(), isVar ? m[1] : `${m[1]}.${orig.trim()}`);
        if (isVar) importedNames.set((alias || orig).trim(), orig.trim());
      }
    }
    for (const m of code.matchAll(/^\s*import\s+([\w.]+)(?:\s+as\s+(\w+))?/gm)) modules.set(m[2] || m[1], m[1]);

    for (const m of skeleton.matchAll(/\.include_router\s*\(/g)) {
      const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
      const argsSkel = skeleton.slice(o + 1, c);
      const argsCode = code.slice(o + 1, c);
      const first = (argsSkel.match(/^\s*([\w.]+)/) || [])[1];
      if (!first) continue;
      // admin.router -> module admin, variable router; admin_router (from x.admin import router as admin_router) -> variable router
      let local = first;
      let routerVar = 'router';
      const dot = first.lastIndexOf('.');
      if (dot !== -1 && modules.has(first.slice(0, dot))) { local = first.slice(0, dot); routerVar = first.slice(dot + 1); }
      else if (importedNames.has(first)) routerVar = importedNames.get(first);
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
      const key = `${target}#${routerVar}`;
      if (!sites.has(key)) sites.set(key, []);
      sites.get(key).push({
        guarded: pyHasAuth(deps, pyOptionalSchemes(code)) || Boolean(extraAuth && extraAuth.test(deps)),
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

/** `static final String NAME = "..."` across Java / Kotlin files: NAME and Class.NAME -> value. */
function collectJavaConstants(files) {
  const out = new Map();
  for (const file of files) {
    if (file.ext !== '.java' && file.ext !== '.kt') continue;
    const code = getCode(file);
    if (!code || !/\bfinal\b|\bconst\s+val\b/.test(code)) continue;
    const cls = (code.match(/\b(?:class|interface|object)\s+(\w+)/) || [])[1];
    for (const m of code.matchAll(/\b(?:static\s+final\s+String|final\s+static\s+String|const\s+val)\s+(\w+)\s*(?::\s*String\s*)?=\s*"([^"]*)"/g)) {
      out.set(m[1], m[2]);
      if (cls) out.set(`${cls}.${m[1]}`, m[2]);
    }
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
    javaConstants: collectJavaConstants(files), // NAME and Class.NAME -> string value
    spring: null, // first chain found, kept for callers written against earlier versions
    expressMountGuards: express.guards,
    expressMountPrefixes: express.prefixes,
    expressRouterVars: express.routerVars,
    filesByRel: new Map(files.map(f => [rel(f), f])),
    pyIncludes: collectPyIncludes(files, extraAuth),
    pyRels: files.filter(f => f.ext === '.py').map(rel),
    pyRouterDecls: collectPyRouterDecls(files)
  };

  ctx.aspnetProjectDirs = [...new Set(files.filter(f => f.ext === '.csproj').map(f => dirOf(rel(f))))];
  const aspnetFor = (relPath) => {
    const dir = projectDirOf(relPath, ctx.aspnetProjectDirs);
    if (!ctx.aspnet.has(dir)) ctx.aspnet.set(dir, { fallback: null, controllers: null, authorizedExtensions: new Set(), extensionSites: new Map() });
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
        ctx.nextMiddlewares.push({
          file: relPath, baseDir: dir, inSrc: /(?:^|\/)src\/[^/]+$/.test(relPath),
          entries: parseNextMatcherEntries(code, skeleton), ...info
        });
      }
    }

    if (file.ext === '.cs' && !isTestPath(relPath)) {
      const skeleton = getSkeleton(file);
      if (!skeleton) continue;
      const info = aspnetFor(relPath);
      if (/\bFallbackPolicy\s*=[^;]*?RequireAuthenticatedUser|\bSetFallbackPolicy\s*\([^;]*?RequireAuthenticatedUser/.test(skeleton)) info.fallback = relPath;
      if (/MapControllers\s*\(\s*\)\s*\.RequireAuthorization\s*\(|new\s+AuthorizeFilter\s*\(/.test(skeleton)) info.controllers = relPath;
      // orders.MapOrdersApiV1().RequireAuthorization(): every endpoint that method maps is protected,
      // but only when *every* call site is chained that way
      for (const m of skeleton.matchAll(/\.(Map\w+)\s*\(\s*\)/g)) {
        const rest = skeleton.slice(m.index + m[0].length, m.index + m[0].length + 400);
        const chain = rest.match(/^(?:\s*\.\s*\w+\s*\([^()]*\))*/)[0];
        if (!info.extensionSites.has(m[1])) info.extensionSites.set(m[1], []);
        info.extensionSites.get(m[1]).push(/\.\s*RequireAuthorization\s*\(/.test(chain));
      }
      const dir = projectDirOf(relPath, ctx.aspnetProjectDirs);
      for (const m of skeleton.matchAll(/\bclass\s+(\w+)(?:\s*<[^>{]*>)?(?:\s*:\s*([\w.]+))?/g)) {
        const boundary = Math.max(skeleton.lastIndexOf('}', m.index), skeleton.lastIndexOf(';', m.index), skeleton.lastIndexOf('{', m.index));
        const header = skeleton.slice(boundary + 1, m.index);
        if (!ctx.csClasses.has(m[1])) ctx.csClasses.set(m[1], []);
        ctx.csClasses.get(m[1]).push({
          base: m[2] ? m[2].split('.').pop() : null,
          authorize: /[[,]\s*Authorize\b/.test(header),
          allowAnonymous: /[[,]\s*AllowAnonymous\b/.test(header),
          file: relPath,
          dir
        });
      }
    }

    if ((file.ext === '.java' || file.ext === '.kt') && !isTestPath(relPath)) {
      const skeleton = getSkeleton(file);
      if (!skeleton || !/SecurityFilterChain|anyRequest|WebSecurityCustomizer|ignoring\s*\(/.test(skeleton)) continue;
      const code = getCode(file);
      const consts = stringConstants(code, ctx.javaConstants);
      const module = projectDirOf(relPath, ctx.springModuleDirs.length ? ctx.springModuleDirs : [relPath.includes('/src/') ? relPath.slice(0, relPath.indexOf('/src/')) : '']);
      const chains = [];
      const bodies = [];
      for (const m of skeleton.matchAll(/\bSecurityFilterChain\s+\w+\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+)?\{|\bfun\s+\w+\s*\([^)]*\)\s*:\s*SecurityFilterChain\s*\{/g)) {
        const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
        // @Order(1) on the @Bean method; beans without it come last (Ordered.LOWEST_PRECEDENCE)
        const header = code.slice(Math.max(0, m.index - 300), m.index);
        const ord = header.match(/@Order\s*\(\s*(-?\d+|Ordered\.HIGHEST_PRECEDENCE|Ordered\.LOWEST_PRECEDENCE)[^)]*\)\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:public\s+|protected\s+|private\s+)?$/);
        const order = !ord ? Number.MAX_SAFE_INTEGER : /HIGHEST/.test(ord[1]) ? Number.MIN_SAFE_INTEGER : /LOWEST/.test(ord[1]) ? Number.MAX_SAFE_INTEGER : Number(ord[1]);
        bodies.push([o, c + 1, order]);
      }
      if (bodies.length === 0 && /anyRequest\s*\(/.test(skeleton)) bodies.push([0, skeleton.length, Number.MAX_SAFE_INTEGER]);
      bodies.forEach(([s0, e0, order], idx) => {
        const chain = parseSpringChain(code.slice(s0, e0), skeleton.slice(s0, e0), consts);
        chains.push({ file: relPath, order, seq: idx, ...chain });
      });
      if (chains.length) {
        if (!ctx.springChains.has(module)) ctx.springChains.set(module, []);
        ctx.springChains.get(module).push(...chains);
        if (!ctx.spring) ctx.spring = { file: relPath, permitAll: chains[0].rules.filter(r => r.action === 'permit').flatMap(r => r.patterns) };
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

  for (const info of ctx.aspnet.values()) {
    for (const [name, sites] of info.extensionSites) if (sites.length && sites.every(Boolean)) info.authorizedExtensions.add(name);
  }

  // Spring applies the first chain (by @Order) whose security matcher fits; a catch-all chain goes last among equals
  for (const list of ctx.springChains.values()) list.sort((a, b) => (a.order - b.order) || ((a.scope ? 0 : 1) - (b.scope ? 0 : 1)) || (a.seq - b.seq));
  return ctx;
}

/** Global ASP.NET Core authorization that applies to a file's project, if any. */
export function aspnetGuardsFor(project, relPath) {
  if (!project?.aspnet) return EMPTY_ASPNET;
  const dir = projectDirOf(relPath, project.aspnetProjectDirs || []);
  return project.aspnet.get(dir) || EMPTY_ASPNET;
}

/**
 * Attributes a controller inherits from its base classes:
 * { authorize, allowAnonymous, from } or null. The whole chain is walked, so an
 * [AllowAnonymous] further up still wins. A base class is looked up in the same
 * .csproj first; one declared elsewhere is used only when its name is unique.
 */
export function csInheritedAuth(project, baseName, relPath = '') {
  const classes = project?.csClasses;
  if (!classes || !baseName) return null;
  const dir = projectDirOf(relPath, project.aspnetProjectDirs || []);
  const lookup = (name) => {
    const list = classes.get(name);
    if (!list || list.length === 0) return null;
    return list.find(c => c.dir === dir) || (list.length === 1 ? list[0] : null);
  };
  const out = { authorize: false, allowAnonymous: false, from: null };
  let name = baseName;
  const seen = new Set();
  for (let depth = 0; depth < 8 && name && !seen.has(name); depth++) {
    seen.add(name);
    const c = lookup(name);
    if (!c) break;
    if (c.allowAnonymous) { out.allowAnonymous = true; out.from = out.from || name; }
    if (c.authorize && !out.authorize) { out.authorize = true; out.from = name; }
    name = c.base;
  }
  return out.authorize || out.allowAnonymous ? out : null;
}

/**
 * How Spring's SecurityFilterChain treats a route:
 *   { state: 'protected' | 'unknown', evidence } or null when no chain requires auth for it.
 * Chains are tried in @Order; the first whose security matcher fits decides, and
 * inside it the first matching rule (requestMatchers ... / anyRequest()) wins.
 * Accepts (project, route) for callers written against earlier versions.
 */
export function springGuardFor(project, route, relPath = '') {
  if (!project) return null;
  const modules = project.springModuleDirs?.length ? project.springModuleDirs : null;
  const module = modules ? projectDirOf(relPath, modules) : (relPath.includes('/src/') ? relPath.slice(0, relPath.indexOf('/src/')) : '');
  let chains = project.springChains?.get(module);
  if (!chains && !relPath && project.springChains?.size) chains = [...project.springChains.values()][0];
  if (!chains || chains.length === 0) return null;

  const ignoring = project.springIgnoring?.get(module);
  if (ignoring?.patterns.some(p => antMatches(p, route))) return null;
  const unknown = (chain, why) => ({ state: 'unknown', evidence: `SecurityFilterChain ${why} (${chain.file})` });
  for (const chain of chains) {
    if (chain.scope && !chain.scope.some(p => antMatches(p, route))) {
      if (chain.scopeUnknown) return unknown(chain, 'with a security matcher that could not be read');
      continue;
    }
    if (ignoring?.unknown) return unknown(chain, 'ignoring() uses values that could not be resolved');
    for (const rule of chain.rules) {
      if (rule.patterns.some(p => antMatches(p, route))) {
        return rule.action === 'auth' ? { state: 'protected', evidence: `SecurityFilterChain requires auth for this path (${chain.file})` } : null;
      }
      if (rule.unresolved) return unknown(chain, 'rule uses values that could not be resolved');
    }
    if (chain.anyAction === 'auth') return { state: 'protected', evidence: `SecurityFilterChain anyRequest().authenticated() (${chain.file})` };
    if (chain.anyAction === 'permit' || !chain.hasRules) return null;
    return unknown(chain, 'has no rule for this path');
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
  const coversTest = (t) => t.kind === 'prefix' ? prefixCovers(t.value, url)
    : t.kind === 'exact' ? url === t.value
    : nextMatcherCovers(t.value, url) === true;
  for (const mw of project?.nextMiddlewares || []) {
    const inside = mw.baseDir ? (relPath.startsWith(mw.baseDir + '/') ? relPath.slice(mw.baseDir.length + 1) : null) : relPath;
    // Next loads middleware.ts from the project root, or from src/ when the app lives in src/
    if (inside === null || !(mw.inSrc ? /^src\/(?:app|pages)\// : /^(?:app|pages)\//).test(inside)) continue;

    let covered = true;
    let conditional = false;
    if (mw.entries) {
      const hits = mw.entries.map(e => ({ e, r: e.source === null ? null : nextMatcherCovers(e.source, url) }));
      const yes = hits.filter(h => h.r === true);
      covered = yes.length ? true : (hits.some(h => h.r === null) || mw.entries.length === 0) ? null : false;
      conditional = yes.length > 0 && yes.every(h => h.e.conditional);
    }
    if (covered === false) continue;
    if (covered === null) { unknown = unknown || { file: mw.file, state: 'unknown', reason: 'matcher could not be evaluated' }; continue; }
    if (conditional) { unknown = unknown || { file: mw.file, state: 'unknown', reason: 'matcher has has/missing conditions, so a request can skip the middleware' }; continue; }

    if ((mw.exempts || []).some(coversTest)) continue; // explicitly let through
    if ((mw.gates || []).length > 0 && !mw.gates.some(coversTest)) {
      unknown = unknown || { file: mw.file, state: 'unknown', reason: 'middleware checks auth only for some paths' };
      continue;
    }
    if (mw.unclassified && !(mw.gates || []).some(coversTest)) {
      unknown = unknown || { file: mw.file, state: 'unknown', reason: 'middleware has path conditions that could not be read' };
      continue;
    }
    return { file: mw.file, state: 'protected' };
  }
  return unknown;
}
