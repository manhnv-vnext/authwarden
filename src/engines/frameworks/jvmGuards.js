import { balancedRange, getCode, getSkeleton } from '../../utils/fileContext.js';
import { isKotlin, splitArgs, typesOf } from './jvmSource.js';
import { pathIs } from './pySteps.js';

/**
 * What a piece of Java or Kotlin that runs in front of a handler does with a caller who is not signed in:
 * request filters, interceptors, before handlers, and the handlers themselves.
 *
 *   const guards = createJvmGuards(names)
 *   guards.judge(file, [from, to], { path, method, passes, handler, carried, type }) -> { checked, doubt, idle }
 *
 *     path     the path of the route, or null; conditions on it are decided before the rest is read
 *     passes   what hands the request on: /\bchain\.doFilter\b/; null when coming to the end does
 *     handler  true for the code of a route itself, where writing 401 and returning is a refusal
 *     answers  true for a method whose answer lets the caller in: return true, return user != null
 *     marks    (on, name) -> whether the 'method' or 'class' of the route carries an annotation
 *
 * Statements are read in order. `cred` holds what the request brings (a header, a cookie), `id` what was found for
 * it (a user, claims). That a header is there proves nothing: a refusal counts when it follows a lookup, a
 * verification or a comparison.
 */

const words = (name) => name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
const setOf = (text) => new Set(text.split(' '));
const VERIFY = setOf('verify verified check valid validate validated authenticate authenticated authorize authorized authorised match matches allowed permitted permission permissions');
const IDENTITY = setOf('user users username principal account member admin claims subject caller identity login logged session operator customer');
const SIGN_IN = setOf('login authenticate authenticated signin');
const REQUEST = /^\s*(?:this\s*\.\s*)?(?:request|req|ctx|context|requestContext|exchange|routingContext|httpRequest|servletRequest|rc)\s*$/;
const LOOKUP = setOf('get find fetch load lookup resolve parse decode read extract validate verify authenticate current from by of');
const UNRELATED = setOf('csrf xsrf captcha origin host ip rate limit locale version content length type size feature maintenance tenant throttle blank empty null');
const CREDENTIAL = /authori[sz]ation|token|api[-_]?key|cookie|session|secret|bearer|signature|jwt|credential/i;
const UNRELATED_WORD = /[\w-]*(?:csrf|xsrf|captcha|bucket|idempot)[\w-]*/gi;
const ABOUT = /auth|login|sign|token|user|account|member|admin|claims|session|jwt|principal|permission|role|credential|api_?key/i;
// So is a token that a form is sent with only once, or the answer to a picture
const CSRF = /csrf|xsrf|captcha|submit|repeat|idempot/i;
const REFUSES = /\b40[13]\b|\bUNAUTHORI[SZ]ED\b|\bFORBIDDEN\b|\bSC_(?:UNAUTHORIZED|FORBIDDEN)\b|\b(?:unauthori[sz]ed|forbidden)\s*\(|\w*(?:NotAuthori[sz]ed|Unauthori[sz]ed|Forbidden|NotAuthenticated|Unauthenticated|AccessDenied|AuthenticationException|AuthenticationFailed|AuthorizationException|NotLogin|AuthException|PermissionDenied|SecurityException)\w*/;
const REDIRECT = /\b(?:sendRedirect|redirect|seeOther|temporaryRedirect|sendRedirectResponse)\s*\(/;
// return "redirect:/login", return "login": the name of a view
const TO_LOGIN = /"redirect:|^\s*return\s+"[\w/.-]*(?:log|sign)-?_?in[\w/.-]*"/i;
const RAISING = /\b(?:parseClaimsJws|parseSignedClaims|parseSignedContent|verifyIdToken|parseClaimsJwt|checkLogin|checkRole|checkPermission)\s*\(|\b\w*(?:[vV]erifier|JWT)\w*(?:\([^()]*\))?(?:\s*\.\s*\w+\((?:[^()]|\([^()]*\))*\))*\s*\.\s*verify\s*\(/;
const PRINCIPAL = /\bget(?:User)?Principal\s*\(\s*\)|\b(?:get)?(?:[cC]urrent|[lL]ogin|[lL]ogged(?:In)?|[aA]uthenticated)(?:User|Account|Member|Admin|Principal)\w*(?:\s*\(\s*\))?|\buserPrincipal\b|\bgetRemoteUser\s*\(|\bremoteUser\b|\bauthentication\b(?!\s*\()|\bgetAuthentication\s*\(\s*\)|\b(?:User|Login|Auth|Account|Member|Session|Base)\w*(?:Holder|Context|ThreadLocal)\s*\.\s*get\w*\s*\(\s*\)/;
// redisTemplate.opsForHash().entries("login:" + token), sessionStore.get(token)
const STORE = /\b\w*(?:[rR]edis|[cC]ache|[sS]ession)\w*\s*\.[\s\S]*$/;
const FROM_STORE = /^(?:get|entries|multiGet|hget|hgetAll|hGet|hGetAll|hasKey|exists|getIfPresent)$/;
const ROLE = /\b(?:isUserInRole|hasRole|hasAnyRole|hasPermission|isCallerInRole|hasAuthority)\s*\(/;
const PATH = /\b(?:getUriInfo\s*\(\s*\)|uriInfo)\s*\.\s*(?:getPath\s*\(\s*(?:true|false)?\s*\)|path\b)|\b\w+\s*\.\s*getUri\s*\(\s*\)\s*\.\s*get(?:Raw)?Path\s*\(\s*\)|\bgetRequestURI\s*\(\s*\)|\brequestURI\b|\bgetServletPath\s*\(\s*\)|\bservletPath\b|\b(?:request|req|ctx|context|exchange)\s*\.\s*(?:getPath\s*\(\s*\)|path\s*\(\s*\)|path\b|matchedPath\s*\(\s*\))/;
const METHOD = /\b(?:getMethod(?:Name)?\s*\(\s*\)|(?:request|req|ctx|context|requestContext)\s*\.\s*method\b(?:\s*\(\s*\))?)/;

/** The statements of [from, to): { kw, at, end, cond, then, other, body, catches, last } with ranges into the file. */
export function jvmStatements(skel, from, to, kotlin) {
  const out = [];
  const space = (i) => { while (i < to && /[\s;]/.test(skel[i])) i++; return i; };
  const one = (i) => {
    if (skel[i] === '{') { const close = Math.min(balancedRange(skel, i, to)[1], to); return { end: close + 1, body: [i + 1, close] }; }
    const s = statement(i);
    return { end: s.end, body: [i, s.end] };
  };
  const statement = (i) => {
    const kw = /^(if|else|try|return|throw|for|while|switch|when|do|synchronized)\b/.exec(skel.slice(i, i + 14))?.[1];
    if (kw === 'if') {
      const [o, c] = balancedRange(skel, skel.indexOf('(', i), to);
      const then = one(space(c + 1));
      const next = space(then.end);
      if (/^else\b/.test(skel.slice(next, next + 5))) { const other = one(space(next + 4)); return { kw, at: i, end: other.end, cond: [o + 1, c], then: then.body, other: other.body }; }
      return { kw, at: i, end: then.end, cond: [o + 1, c], then: then.body, other: null };
    }
    if (kw === 'try') {
      let open = i + 3;
      while (open < to && skel[open] !== '{') open = skel[open] === '(' ? balancedRange(skel, open, to)[1] + 1 : open + 1;
      const body = one(open);
      const s = { kw, at: i, end: body.end, body: body.body, catches: [], last: null };
      for (;;) {
        const next = space(s.end);
        const m = /^(catch|finally)\b/.exec(skel.slice(next, next + 8));
        if (!m) return s;
        const block = one(skel.indexOf('{', next));
        if (m[1] === 'catch') s.catches.push(block.body); else s.last = block.body;
        s.end = block.end;
      }
    }
    if (kw && /^(?:for|while|switch|when|synchronized|do)$/.test(kw)) {
      let open = i;
      while (open < to && skel[open] !== '{' && skel[open] !== ';') open = skel[open] === '(' ? balancedRange(skel, open, to)[1] + 1 : open + 1;
      const block = skel[open] === '{' ? one(open) : { end: open + 1, body: [open, open] };
      return { kw, at: i, end: block.end, body: block.body };
    }
    let j = i;
    for (; j < to; j++) {
      if ('([{'.includes(skel[j])) { j = balancedRange(skel, j, to)[1]; continue; }
      if (skel[j] === ';' || skel[j] === '}') break;
      if (kotlin && skel[j] === '\n' && !/^\s*(?:\?:|\?\.|\.|&&|\|\||[+\-*/]\s|=)/.test(skel.slice(j, j + 200)) && !/(?:[=+(,.]|\?:|&&|\|\||\breturn)\s*$/.test(skel.slice(Math.max(i, j - 20), j))) break;
    }
    return { kw: kw || '', at: i, end: Math.max(j, i + 1) };
  };
  for (let i = space(from); i < to; i = space(i)) { const s = statement(i); out.push(s); i = s.end; if (out.length > 400) break; }
  return out;
}

/** The parts of a range around `||` or `&&` that stand outside of brackets. */
function parts(skel, from, to, op) {
  const out = [];
  let start = from;
  for (let i = from; i < to; i++) {
    if ('([{'.includes(skel[i])) { i = balancedRange(skel, i, to)[1]; continue; }
    if (skel.startsWith(op, i)) { out.push([start, i]); start = i + 2; i++; }
  }
  out.push([start, to]);
  return out.map(([a, b]) => trimmed(skel, a, b));
}
function trimmed(skel, a, b) {
  while (a < b && /\s/.test(skel[a])) a++;
  while (b > a && /\s/.test(skel[b - 1])) b--;
  return [a, b];
}
function unwrapped(skel, [a, b]) {
  [a, b] = trimmed(skel, a, b);
  while (skel[a] === '(' && balancedRange(skel, a, b)[1] === b - 1) [a, b] = trimmed(skel, a + 1, b - 1);
  return [a, b];
}

/** What stands in front of a call that is part of a chain: "" when nothing does, "Cls." for new Cls(...). or Cls.get()., else "?." */
export function chainOf(skel, at) {
  let i = at - 1;
  while (i >= 0 && /\s/.test(skel[i])) i--;
  if (skel[i] !== '.') return '';
  i--;
  if (skel[i] === '?' || skel[i] === '!') i--;
  while (i >= 0 && /\s/.test(skel[i])) i--;
  if (skel[i] !== ')') return '?.';
  let depth = 0;
  for (; i >= 0; i--) { if (skel[i] === ')') depth++; else if (skel[i] === '(' && --depth === 0) break; }
  const m = /(?:\bnew\s+|(?<![\w.]))([A-Z]\w*)(?:<[^<>]*>)?(?:\s*\.\s*(?:getInstance|get|instance|create|of))?\s*$/.exec(skel.slice(Math.max(0, i - 120), i));
  return m ? `${m[1]}.` : '?.';
}

export function createJvmGuards(names) {
  const memo = new Map();
  const methodsNamed = new Map();
  const declared = new Map();
  for (const f of names.files) for (const t of typesOf(f)) for (const m of t.methods) if (m.body) methodsNamed.set(m.name, [...(methodsNamed.get(m.name) || []), { m, t, file: f }]);

  /** The type a receiver has in a file: a class by its name, else what the variable or field is declared as. */
  const typeOfName = (name, file) => {
    if (/^[A-Z]/.test(name)) return names.typeNamed(name, file);
    const key = `${file.relative}:${name}`;
    if (!declared.has(key)) {
      const skel = getSkeleton(file);
      const m = (isKotlin(file) ? new RegExp(`\\b${name}\\s*(?::\\s*|=\\s*)([A-Z]\\w*)`) : new RegExp(`\\b([A-Z]\\w*)(?:\\s*<[^;=(){}]*>)?\\s+${name}\\s*[;=,)]`)).exec(skel) || new RegExp(`\\b${name}\\s*=\\s*new\\s+([A-Z]\\w*)`).exec(skel);
      declared.set(key, m ? names.typeNamed(m[1], file) : null);
    }
    return declared.get(key);
  };
  const above = (type, seen = new Set()) => {
    if (!type || seen.has(type) || seen.size > 20) return [];
    seen.add(type);
    return [type, ...type.supers.flatMap(s => above(names.typeNamed(s.name, type.file), seen))];
  };
  /** The methods of the project that a call stands for: `whole` is the text in front of its bracket. */
  const callees = (whole, type, file) => {
    const parts = whole.replace(/\s+/g, '').split('.');
    const name = parts.pop();
    const all = methodsNamed.get(name);
    if (!all) return [];
    const on = parts.filter(p => p !== 'this' && p !== 'super' && p !== 'Companion');
    if (on.length > 1 || on[0] === '?') return [];
    const holder = on.length ? typeOfName(on[0], file) : type;
    if (!holder) return [];
    const line = above(holder);
    const own = all.filter(x => line.includes(x.t));
    if (own.length) return own.filter(x => x.t === own[0].t);
    const below = all.filter(x => above(x.t).includes(holder)); // the implementations of an interface
    return below.length <= 4 ? below : [];
  };
  /** A method that says yes to everybody: it does not end in any other way than `return true`, or gives nothing back. */
  const hollow = (x) => {
    const body = getSkeleton(x.file).slice(...bodyRange(x));
    if (/\bthrow\b/.test(body)) return false;
    // return token.length() > 10: how it looks, and nothing that it is compared with
    const rest = body.replace(/\.\s*(?:length|size|isEmpty|isBlank|trim)\s*\(\s*\)|\.\s*(?:startsWith|endsWith|matches|contains|equals)\s*\(\s*"[^"]*"\s*\)|\b(?:StringUtils\s*\.\s*)?(?:hasText|hasLength|isEmpty|isBlank|isNotEmpty|isNotBlank)\s*\(\s*\w+\s*\)|\blog\w*\s*\.\s*\w+\s*\([^;]*\)\s*;|\b(?:if|return)\b\s*\(?/gi, ' ');
    if (/\breturn\b/.test(body) && !/\w\s*\(|[=!]=\s*(?!\s|null\b|\d|"|true\b|false\b)|(?<!\b(?:null|true|false)\s*)[=!]=\s*null\s*[\w.]/.test(rest) && /\btrue\b|[<>]|[=!]=|\)/.test(rest)) return true;
    const ways = [...body.matchAll(/\breturn\b\s*([^;}\n]*)/g)].map(m => m[1].trim());
    if (ways.length) return ways.every(w => w === 'true');
    return !/\S/.test(body) || (/^\s*true\s*$/.test(body) && isKotlin(x.file));
  };
  const bodyRange = (x) => { const skel = getSkeleton(x.file); const [a, b] = x.m.body; return skel[a] === '{' ? [a + 1, b] : [a, b]; };

  const judge = (file, range, options = {}, depth = 0) => {
    const { path = null, relative = path, method = null, passes = null, handler = false, carried = null, found = null, type = null, marks = null, requests = null, fact = null } = options;
    const key = `${file.relative}:${range[0]}:${path}:${method}:${handler}:${options.key || ''}:${options.answers || ''}:${found ? 1 : ''}:${carried ? [...carried].join() : ''}`;
    if (memo.has(key)) return memo.get(key);
    memo.set(key, { checked: false, doubt: false, idle: false });
    const skel = getSkeleton(file);
    const code = getCode(file);
    const kotlin = isKotlin(file);
    const st = { cred: new Set(carried || []), id: new Set(found || []), paths: new Map(), verbs: new Set(), open: false, refused: false, doubt: false, presence: false, touched: false, undecided: false, held: false, asked: false, nil: new Set(), marks: new Map(), bools: new Map(), answers: new Set() };
    const text = (r) => skel.slice(...r);
    const has = (t, set) => set.size > 0 && [...t.matchAll(/(?<![\w.])[A-Za-z_]\w*/g)].some(m => set.has(m[0]));
    // A header against forged requests is not about who is calling
    const readsCredential = (r) => !/^\s*\w*\s*$/.test(text(r)) && /\b(?:getHeader\w*|headers?|getHeaders|getCookies?|cookies?|getFirst|getAuthorization|bearerAuth|basicAuthCredentials|cookieMap)\b/.test(text(r)) && (CSRF.test(code.slice(...r)) ? /authori[sz]ation/i : CREDENTIAL).test(code.slice(...r)) || /\bgetAuthorization\s*\(\s*\)/.test(text(r));
    const calls = (r) => [...text(r).matchAll(/([A-Za-z_][\w.]*)\s*\(/g)].map(m => { const open = r[0] + m.index + m[0].length - 1; const [o, c] = balancedRange(skel, open, r[1]); return { name: m[1].split('.').pop(), whole: chainOf(skel, r[0] + m.index) + m[1], args: [o + 1, c], at: r[0] + m.index }; });
    // In a handler `loginUser` may be the one who is just signing in: there a name counts when it is a parameter that Spring fills
    const isPrincipal = (t) => { const m = PRINCIPAL.exec(t); return Boolean(m) && (!found || /\(\s*\)?$/.test(m[0])); };
    const isIdentity = (r) => {
      const t = text(r).trim();
      if (/\bgetAttribute\s*\(/.test(t) && !/[=<>]/.test(t) && /auth/i.test(code.slice(...r).replace(/^[\s\S]*?getAttribute/, ''))) return true;
      if (/^[A-Za-z_]\w*(?:\s*\??\.\s*(?:get|orElse)\s*\(\s*(?:null)?\s*\))?$/.test(t) && st.id.has(t.match(/^\w+/)[0])) return true;
      if (isPrincipal(t) && !/[=<>]/.test(t)) return true;
      return /\bgetAttribute\s*\(|\bsession\s*\.\s*get\s*\(|\bsessionAttribute\s*\(|\battribute\s*\(/.test(t) && /"[^"]*(?:user|account|member|admin|principal|login|uid)[^"]*"/i.test(code.slice(...r));
    };
    /** isValid(token), find(token): 'verify', 'lookup' or null */
    const asks = (r) => {
      for (const c of calls(r)) {
        const w = words(c.name);
        if (w.some(x => UNRELATED.has(x)) && !w.some(x => IDENTITY.has(x) || x === 'token')) continue;
        const args = text(c.args);
        const whole = splitArgs(skel, ...c.args).some(x => (!found && REQUEST.test(text(x))) || requests?.includes(text(x).trim()));
        const given = whole || has(args, st.cred) || readsCredential(c.args) || (has(args, st.id) && !/^\s*$/.test(args));
        // token.equals(config.apiKey())
        if (/^(?:equals|equalsIgnoreCase|contentEquals)$/.test(c.name) && st.cred.has(c.whole.split('.')[0]) && /\w/.test(args) && !/^\s*"[^"]*"\s*$/.test(args) && !CSRF.test(code.slice(...c.args))) return 'verify';
        const on = st.id.has(c.whole.split('.')[0]) && c.whole.includes('.');
        const own = callees(c.whole, type, file);
        if (own.length && own.every(hollow)) continue;
        if (ROLE.test(`${c.name}(`)) return 'verify';
        if (on && /^(?:is|has|can)[A-Z]/.test(c.name) && !/^is(?:Empty|Present|Blank|Null)$/.test(c.name)) return 'verify';
        // apiKeyAuthService.authenticate(), when it was made with the request
        if (!given && !(/^\s*$/.test(args) && w[0] === 'authenticate')) continue;
        if (FROM_STORE.test(c.name) && !CSRF.test(code.slice(...c.args)) && STORE.test(skel.slice(Math.max(r[0], c.at - 200), c.at))) return /^(?:hasKey|exists)$/.test(c.name) ? 'verify' : 'lookup';
        if (w.some(x => SIGN_IN.has(x)) && !/^(?:is|has)[A-Z]/.test(c.name)) return 'lookup';
        if (/^(?:equals|isEqual|contentEquals|equalsIgnoreCase|matches|contains|containsKey)$/.test(c.name) || w.some(x => VERIFY.has(x) && (x[0] !== 'm' || has(args, st.cred)))) return 'verify';
        if (w.some(x => LOOKUP.has(x) || IDENTITY.has(x)) && w.some(x => IDENTITY.has(x) || x === 'token' || x === 'key')) return 'lookup';
      }
      return null;
    };
    /** token.length() != 32, parts.length != 2, a comparison with a fixed text: how it looks, not whose it is. */
    const looks = (t) => /\.\s*(?:length|size|count\w*)\b(?:\s*\(\s*\))?\s*$|^\s*(?:-?\d+|"[^"]*")\s*$/.test(t);
    const NOTHING = /^([\s\S]+?)\s*(?:===?\s*null)$|^null\s*===?\s*([\s\S]+)$|^(?:\w+\s*\.\s*)?(?:isNull|isEmpty|isBlank|isNullOrEmpty|hasNoText|isNullOrBlank)\s*\(([\s\S]+)\)$|^([\s\S]+?)\s*\??\.\s*(?:isEmpty|isBlank|isNullOrEmpty|isNullOrBlank)\s*\(\s*\)$/;
    /** Why a condition holds for everybody who is not signed in: 'proof', 'presence', or null. */
    const missing = (range) => {
      let found = null;
      for (const alt of parts(skel, ...unwrapped(skel, range), '||')) {
        if (decide(alt) === false) continue;
        const [a, b] = unwrapped(skel, alt);
        const ands = parts(skel, a, b, '&&');
        if (ands.length > 1) {
          // token != null && !isValid(token) leaves those without a token to somebody else
          if (ands.some(x => missing(x))) st.doubt = true;
          continue;
        }
        const t = text([a, b]);
        if (parts(skel, a, b, '||').length > 1) { const inner = missing([a, b]); if (inner === 'proof') return inner; found ||= inner; continue; }
        const none = NOTHING.exec(t);
        if (none) {
          const inner = none.slice(1).find(x => x !== undefined);
          const at = a + t.indexOf(inner);
          const r = [at, at + inner.length];
          if (isIdentity(r) || asks(r)) return 'proof';
          if (has(inner, st.cred) || readsCredential(r)) found = 'presence';
          continue;
        }
        const negated = /^!\s*(?!=)/.exec(t) || (/(?:==\s*false|!=\s*true|Boolean\.FALSE)\s*$/.test(t) ? [''] : null);
        if (negated) {
          const r = unwrapped(skel, [a + negated[0].length, b]);
          const it = text(r);
          const typed = /^([\s\S]+?)\s+(?:instanceof|is)\s/.exec(it);
          if (typed) { if (isIdentity([r[0], r[0] + typed[1].length])) return 'proof'; continue; }
          if (/\.\s*isPresent\s*\(\s*\)$/.test(it)) { const o = [r[0], r[0] + it.replace(/\s*\.\s*isPresent\s*\(\s*\)$/, '').length]; if (isIdentity(o) || asks(o)) return 'proof'; if (has(text(o), st.cred)) found = 'presence'; continue; }
          if (/^[\w.]+$/.test(it) && (st.id.has(it) || /(?:^|\.)is(?:Authenticated|LoggedIn|Admin|Valid)$|(?:^|\.)(?:authenticated|loggedIn)$/.test(it))) return 'proof';
          // !"Bearer".equals(scheme), !token.matches("[a-z]+")
          if (/^"[^"]*"\s*\.\s*(?:equals|equalsIgnoreCase|contentEquals)\s*\(|\.\s*(?:equals|equalsIgnoreCase|contentEquals|matches)\s*\(\s*"[^"]*"\s*(?:,\s*[\w.]+\s*(?:=\s*true\s*)?)?\)$|^Pattern\s*\.\s*matches\s*\(/.test(it) && (has(it, st.cred) || readsCredential(r))) { found = 'presence'; continue; }
          if (/\bstartsWith\s*\(|\bcontains\s*\(\s*"\s*"/.test(it) && has(it, st.cred) && !/equals/.test(it)) { found = 'presence'; continue; }
          if (/\bis(?:Authenticated|LoggedIn|Login)\s*\(/.test(it)) return 'proof';
          if (asks(r)) return 'proof';
          if (parts(skel, ...r, '&&').length > 1) { if (parts(skel, ...r, '&&').some(x => known(x))) return 'proof'; }
          continue;
        }
        const differs = /^([\s\S]+?)\s*!==?\s*([\s\S]+)$/.exec(t);
        if (differs && !/^null$/.test(differs[2].trim()) && (has(differs[1], st.cred) || has(differs[2], st.cred))) { if (!looks(differs[1]) && !looks(differs[2])) return 'proof'; found = 'presence'; }
      }
      return found;
    };
    /** True when a condition only holds for a caller who was found. */
    const known = (range) => parts(skel, ...unwrapped(skel, range), '||').every(alt => decide(alt) === false || parts(skel, ...unwrapped(skel, alt), '&&').some(p => {
      const [a, b] = unwrapped(skel, p);
      const t = text([a, b]);
      if (/^!/.test(t)) return false;
      const there = /^([\s\S]+?)\s*(?:!==?\s*null|\.\s*isPresent\s*\(\s*\)|\.\s*isNot(?:Empty|Blank)\s*\(\s*\))$/.exec(t);
      if (there) return isIdentity([a, a + there[1].length]) || Boolean(asks([a, a + there[1].length]));
      if (/[=<>]/.test(t.replace(/->|=>/g, ''))) return false;
      return isIdentity([a, b]) || (/^[\w.]+$/.test(t) && st.id.has(t)) || Boolean(asks([a, b])) || /\bis(?:Authenticated|LoggedIn)\s*\(/.test(t);
    }));

    /* paths */
    const listOf = (r) => {
      const t = text(r).trim();
      if (/^"/.test(t)) return [names.textOf(file, ...r)];
      const verb = /(?:^|\.)(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)(?:\s*\.\s*name\s*\(\s*\)|\.toString\s*\(\s*\))?$/.exec(t);
      if (verb) return [verb[1]];
      if (/^[A-Za-z_][\w.]*$/.test(t)) {
        const single = names.textOf(file, ...r);
        if (single !== null) return [single];
        const name = t.split('.').pop();
        for (const f of [file, ...names.files]) {
          const m = new RegExp(`\\b${name}\\b\\s*(?::[^=\\n]+)?=\\s*(?:new\\s+\\w+(?:<[^>]*>)?\\s*\\(\\s*)?(?:(?:java\\.util\\.)?(?:List|Set|Arrays)\\s*\\.\\s*(?:of|asList|copyOf)\\s*\\(|(?:listOf|setOf|arrayOf|mutableListOf|hashSetOf)\\s*\\(|(?:new\\s+String\\s*\\[\\s*\\]\\s*)?\\{)`).exec(getSkeleton(f));
          if (!m) { if (f === file && new RegExp(`\\b${name}\\b\\s*[;,)=]`).test(getSkeleton(f))) return null; continue; }
          const open = m.index + m[0].length - 1;
          return splitArgs(getSkeleton(f), open + 1, balancedRange(getSkeleton(f), open)[1]).map(x => names.textOf(f, ...x));
        }
        return null;
      }
      const made = /^(?:List|Set|Arrays)\s*\.\s*(?:of|asList)\s*\(|^(?:listOf|setOf)\s*\(/.exec(t);
      return made ? splitArgs(skel, r[0] + made[0].length, balancedRange(skel, r[0] + made[0].length - 1, r[1])[1]).map(x => names.textOf(file, ...x)) : null;
    };
    const subject = (r) => {
      const t = text(r).trim().replace(/\s*\.\s*(?:toLowerCase|trim|toString)\s*\(\s*\)$/, '');
      if (st.paths.has(t)) return st.paths.get(t);
      if (st.verbs.has(t)) return 'method';
      // stripContextPath(contextPath, request.getPath())
      const shaped = /^[\w.]*(?:strip|normali[sz]e|clean|trim|decode)\w*\s*\(/.exec(t);
      if (shaped) { const o = r[0] + text(r).indexOf('(', text(r).search(/\S/)); const found = splitArgs(skel, o + 1, balancedRange(skel, o, r[1])[1]).map(subject).filter(Boolean); if (found.length) return found[0]; }
      const p = PATH.exec(t);
      if (p && p.index + p[0].length === t.length && /^[\w.()\s]*$/.test(t)) return /uriInfo/i.test(t) ? 'relative' : 'path';
      const m = METHOD.exec(t);
      return m && m.index + m[0].length === t.length ? 'method' : null;
    };
    const slash = (t) => (t.startsWith('/') ? t : `/${t}`);
    const compare = (what, how, values) => {
      if (!values?.length || values.includes(null)) return null;
      if (what === 'method') return method === null || method === 'ANY' ? null : how === 'is' ? values.some(v => v.toUpperCase() === method) : null;
      const at = what === 'relative' ? relative : path;
      if (at === null) return null;
      const all = values.map(v => (how === 'has' ? (at.includes(v) ? true : /\{/.test(at) ? null : false) : pathIs(at, how, how === 'ends' ? v : slash(v))));
      return all.includes(true) ? true : all.includes(null) ? null : false;
    };
    const HOW = { equals: 'is', equalsIgnoreCase: 'is', startsWith: 'starts', endsWith: 'ends', contains: 'has', matches: null };
    const decide = (range) => {
      const [a, b] = unwrapped(skel, range);
      if (a >= b) return null;
      const ors = parts(skel, a, b, '||');
      if (ors.length > 1) { const all = ors.map(decide); return all.includes(true) ? true : all.includes(null) ? null : false; }
      const ands = parts(skel, a, b, '&&');
      if (ands.length > 1) { const all = ands.map(decide); return all.includes(false) ? false : all.includes(null) ? null : true; }
      const t = text([a, b]);
      if (/^!(?!=)/.test(t)) { const v = decide([a + 1, b]); return v === null ? null : !v; }
      const marked = marks && /^([\s\S]+?)\s*\.\s*(isAnnotationPresent|getAnnotation)\s*\(\s*(\w+)\s*(?:\.\s*class|::\s*class(?:\.java)?)\s*\)\s*(==\s*null|!=\s*null)?$/.exec(t);
      if (marked && (marked[2] === 'isAnnotationPresent') === !marked[4]) {
        const on = st.marks.get(marked[1].trim()) || /resource(Method|Class)\b/i.exec(marked[1])?.[1].toLowerCase();
        if (on) return marks(on, marked[3]) !== /^==/.test(marked[4] || '');
        if (!marks('method', marked[3]) && !marks('class', marked[3])) return /^==/.test(marked[4] || '');
      }
      if (st.bools.has(t)) return st.bools.get(t);
      const told = fact?.(file, [a, b]);
      if (told === true || told === false) return told;
      if (/^\w*(?:request|context|response|res|req|r)\w*\s+instanceof\s+(?:final\s+)?\w*(?:Request|Response)\w*(?:\s+\w+)?$/i.test(t)) return true;
      // isAnonymousRoute(match), a method of the project that looks for an annotation of the route
      const helper = marks && /^(?:this\s*\.\s*)?(\w+)\s*\([^()]*\)$/.exec(t);
      if (helper) {
        const own = callees(helper[1], type, file);
        const asked = own.length === 1 ? [...getSkeleton(own[0].file).slice(...own[0].m.body).matchAll(/\.\s*(?:getAnnotation|isAnnotationPresent|hasAnnotation)\s*\(\s*(\w+)\s*(?:\.|::)\s*class/g)].map(m => m[1]) : [];
        if (asked.length === 1 && !/\breturn\s+true\b/.test(getSkeleton(own[0].file).slice(...own[0].m.body)) && !marks('method', asked[0]) && !marks('class', asked[0])) return false;
      }
      const eq = /^([^=!<>]+?)\s*(==|!=)\s*([^=!<>]+)$/.exec(t);
      if (eq) {
        const left = subject([a, a + eq[1].length]);
        const v = left ? compare(left, 'is', listOf([b - eq[3].length, b])) : null;
        return v === null ? null : eq[2] === '==' ? v : !v;
      }
      const call = /^([\s\S]+?)\s*\.\s*(equals|equalsIgnoreCase|startsWith|endsWith|contains)\s*\(/.exec(t);
      if (!call) return null;
      const open = a + call[0].length - 1;
      if (balancedRange(skel, open, b)[1] !== b - 1) return null;
      const left = [a, a + call[1].length];
      const arg = [open + 1, b - 1];
      if (subject(left)) return compare(subject(left), HOW[call[2]], listOf(arg));
      if (subject(arg) && /^(?:equals|equalsIgnoreCase|contains)$/.test(call[2])) return compare(subject(arg), 'is', listOf(left)); // OPEN.contains(path)
      return null;
    };

    /* running */
    const statementsOf = (r) => jvmStatements(skel, ...r, kotlin);
    let turned = 0; // inside of a branch only for those who are not signed in: a redirect sends them away
    const refusesText = (r) => (turned > 0 && (REDIRECT.test(text(r)) || (handler && TO_LOGIN.test(code.slice(...r))))) || has(text(r), st.answers) || REFUSES.test(text(r)) || /\b40[13]\b/.test(code.slice(...r));
    const bind = (s) => {
      const m = /^(?:final\s+)?(?:(?:val|var)\s+(\w+)\s*(?::[^=]+)?|(?:[\w.]+(?:<[^=;]*>)?(?:\[\])?\s+)?(\w+))\s*=(?!=)\s*/.exec(text([s.at, s.end]));
      if (!m) return;
      const name = m[1] || m[2];
      const r = [s.at + m[0].length, s.end];
      const what = subject(r);
      st.answers.delete(name); st.bools.delete(name);
      if (/\bboolean\b|\bBoolean\b|\bval\b/.test(m[0])) { const v = decide(r); if (v !== null) { st.bools.set(name, v); return; } }
      if (refusesText(r) && !/[{]|\?:|\borElseThrow\b/.test(text(r))) { st.answers.add(name); return; }
      if (/^null\s*$/.test(text(r))) { st.nil.add(name); st.id.delete(name); return; }
      const mark = /\bgetResource(Method|Class)\s*\(\s*\)|\bresource(Method|Class)\b/.exec(text(r));
      if (mark) { st.marks.set(name, (mark[1] || mark[2]).toLowerCase()); return; }
      st.cred.delete(name); st.id.delete(name); st.paths.delete(name); st.verbs.delete(name);
      if (what === 'method') st.verbs.add(name);
      else if (what) st.paths.set(name, what);
      else if (isIdentity(r) || isPrincipal(text(r))) st.id.add(name);
      else if (RAISING.test(text(r)) && has(text(r), st.cred)) st.id.add(name);
      else if (asks(r) || (/^new\s/.test(text(r)) && has(text(r), st.id)) || (/^(\w+)\s*\??\.\s*get/.test(text(r)) && st.id.has(text(r).match(/^\w+/)[0]))) st.id.add(name);
      else if (st.nil.has(name)) { st.nil.delete(name); if (readsCredential(r) || has(text(r), st.cred)) st.cred.add(name); }
      else if (readsCredential(r) || has(text(r), st.cred)) st.cred.add(name);
    };
    /** A statement that throws for a wrong credential. */
    const raises = (r) => {
      const t = text(r);
      if (RAISING.test(t) && (has(t, st.cred) || readsCredential(r) || /\bcheck(?:Login|Role|Permission)\s*\(/.test(t))) return true;
      // find(token).orElseThrow(() -> new NotAuthorizedException()), find(token) ?: throw Unauthorized()
      const other = /\.\s*orElseThrow\s*\(|\?:\s*(?:throw|return)\b/.exec(t);
      if (other && refusesText([r[0] + other.index, r[1]])) {
        const left = [r[0] + (/^(?:(?:val|var)\s+\w+[^=]*=|(?:[\w.<>]+\s+)?\w+\s*=)\s*/.exec(t)?.[0].length || 0), r[0] + other.index];
        if (isIdentity(left) || asks(left)) return true;
        if (readsCredential(left) || has(text(left), st.cred)) st.presence = true;
        return false;
      }
      for (const c of calls(r)) {
        const own = callees(c.whole, type, file);
        const args = splitArgs(skel, ...c.args);
        if (!own.length) {
          // jwt.parse(token) of a library: a token that is not genuine makes it throw
          if (/(?:^|\.)\w*[jJ]wt\w*\.\s*parse\w*$/.test(c.whole) && has(text(c.args), st.cred)) return true;
          // tokens.validate(token) inside of a try whose catch refuses
          if (guarded && words(c.name).some(x => VERIFY.has(x)) && has(text(c.args), st.cred) && /^(?:await\s+)?[\w.]+\s*\([^;]*\)\s*$/.test(t.trim())) return true;
          continue;
        }
        if (depth > 3) continue;
        const verdicts = own.map(x => {
          const params = splitArgs(getSkeleton(x.file), ...x.m.params).map(p => { const s = getSkeleton(x.file).slice(...p); return isKotlin(x.file) ? /^(?:@\w+\s+)*(\w+)\s*:/.exec(s)?.[1] : /(\w+)\s*$/.exec(s)?.[1]; });
          const creds = new Set(params.filter((p, n) => p && args[n] && (has(text(args[n]), st.cred) || readsCredential(args[n]))));
          return judge(x.file, bodyRange(x), { path, relative, method, marks, carried: creds, type: x.t, guarded: guarded > 0 }, depth + 1);
        });
        if (verdicts.every(v => v.checked)) return true;
        if (verdicts.some(v => v.checked || v.doubt)) st.doubt = true;
      }
      return false;
    };
    let guarded = options.guarded ? 1 : 0; // inside of a try whose catch refuses
    let said = false; // a refusing answer has been written, though nothing has ended yet
    const closed = (asked = true) => { st.refused = true; st.asked ||= asked; return true; };
    /** proceed(request, response, chain), a method of the project that hands the request on: 'closed', 'open', or null for anything else */
    const handsOver = (r) => {
      if (!passes || depth > 3) return null;
      let found = null;
      for (const c of calls(r)) {
        const own = callees(c.whole, type, file).filter(x => passes.test(getSkeleton(x.file).slice(...bodyRange(x))));
        if (own.length) { found = found !== 'open' && own.every(x => judge(x.file, bodyRange(x), { ...options, carried: null, type: x.t }, depth + 1).checked) ? 'closed' : 'open'; continue; }
        if (/doFilter/.test(passes.source) && splitArgs(skel, ...c.args).some(a => /^\w*[cC]hain$/.test(text(a)))) found = 'open';
      }
      return found;
    };
    /** abortWithUnauthorized(ctx): a method of the project that does nothing but refuse */
    const aborts = (c, on) => {
      const own = callees(c.whole, on, file);
      return own.length > 0 && own.every(x => { const body = getSkeleton(x.file).slice(...bodyRange(x)); return /\babortWith\s*\(/.test(body) && REFUSES.test(body) && !/\b(?:if|switch|when|try|return)\b/.test(body); });
    };
    /** repo.purge(id): a call whose answer nobody wants is there for what it does; save() and delete() are, in any case. */
    const works = (r) => {
      const t = text(r).trim();
      if (/\b\w*(?:[rR]epo(?:sitory)?|[dD]ao|[sS]ervice|[mM]apper|[sS]tore|[mM]anager|[cC]lient|[dD]b|DB)\w*\s*\.\s*(?:save|insert|update|delete|remove|create|persist|execute(?:Update)?|publish|send|charge|cancel|wipe|purge)\w*\s*\(/.test(t)) return true;
      const bare = /^(?:this\s*\.\s*)?(?:([A-Za-z_]\w*)\s*\.\s*)?([a-z]\w*)\s*\(/.exec(t);
      if (!bare || balancedRange(t, bare[0].length - 1, t.length)[1] < t.length - 1 || /\(\s*(?:resp|response|res)\s*\)$/.test(t)) return false;
      if (/^(?:super|log|check|valid|verify|auth|require|assert|ensure|set|init|load|print|trace|debug|info|warn|before|start|stop|notNull|not[A-Z])/.test(bare[2])) return false;
      return !bare[1] || (!/^(?:log\w*|LOG\w*|MDC|System|Objects|super|response|resp|res|request|req|ctx|context|rc|exchange|routingContext|call|out|writer|session|\w*(?:Metric|Counter|Timer|Meter|Stat)s?)$/i.test(bare[1]) && !new RegExp(`\\b${bare[1]}\\s*(?::[^=;\\n]+)?=(?!=)`).test(skel.slice(range[0], r[0])));
    };
    /** True when nobody who is not signed in gets past these statements. */
    const run = (list) => {
      for (const s of list) {
        const r = [s.at, s.end];
        const t = text(r);
        if (s.kw === 'throw') { if (refusesText(r) || guarded || options.answers) st.refused = true; return true; }
        if (s.kw === 'return' && options.answers) {
          const given = [r[0] + /^return\b\s*/.exec(t)[0].length, r[1]];
          if (/^false\b\s*$/.test(text(given))) return closed(false);
          if (raises(given)) return closed();
          if (text(given).trim() !== 'true') { if (known(given) && ABOUT.test(code.slice(...given))) return closed(); if (known(given) || asks(given) || CREDENTIAL.test(code.slice(...given))) st.doubt = true; }
          st.open = true;
          return false;
        }
        if (s.kw === 'return') {
          const over = handsOver(r);
          if (over === 'closed') return closed();
          const hands = over === 'open' || passes?.test(t);
          const lambda = hands && /->\s*\{/.exec(t);
          if (lambda) { const o = r[0] + lambda.index + lambda[0].length - 1; return run(statementsOf([o + 1, balancedRange(skel, o, r[1])[1]])); }
          if (!hands && ((said && (handler || passes)) || (refusesText(r) && !/^return\s+(?:switch|when|if)\b/.test(t)))) return closed(false);
          if (raises(r)) return closed();
          if (hands || !passes) { st.open = true; return false; }
          return true;
        }
        if (s.kw === 'if') {
          const v = decide(s.cond);
          if (v !== null) {
            const block = v ? s.then : s.other;
            if (!block) continue;
            const inner = statementsOf(block);
            if (run(inner)) return true;
            if (inner.some(x => x.kw === 'return')) return false;
            continue;
          }
          // if (skipped(request, response, chain)) return;
          if (handsOver(s.cond) === 'open') st.open = true;
          if (PATH.test(text(s.cond)) || [...st.paths.keys()].some(p => new RegExp(`\\b${p}\\b`).test(text(s.cond)))) st.undecided = true;
          const why = missing(s.cond);
          const sure = known(s.cond);
          if (why || sure) st.asked = true;
          if (why === 'proof') turned++;
          const inner = sub(s.then);
          if (why === 'proof') turned--;
          if (sure) turned++;
          const other = s.other ? sub(s.other) : null;
          if (sure) turned--;
          if (inner.refused || other?.refused) st.touched = true;
          if (why === 'proof' || sure) {
            // The other branch is only for callers who were found
            const theirs = sure ? other : inner;
            if (theirs?.stops || (handler && theirs?.open)) { if (theirs.refused) st.refused = true; else if (handler) st.doubt = true; if (theirs.stops) return !theirs.open; }
            if (theirs?.open) st.open = true;
            if (theirs?.refused) st.refused = true;
            if (sure && (inner.stops || (handler && inner.open))) turned++; // what follows is for the others
            continue;
          }
          if (why === 'presence' && inner.refused && !inner.open) st.presence = true;
          if (inner.open || other?.open) st.open = true;
          if (why !== 'presence' && (inner.refused || inner.doubt || other?.refused || other?.doubt)) st.doubt ||= Boolean(why) || CREDENTIAL.test(code.slice(...s.cond).replace(UNRELATED_WORD, ''));
          if (inner.stops && other?.stops) { if (inner.refused && other.refused) st.refused = true; return true; }
          continue;
        }
        if (s.kw === 'try') {
          const caught = s.catches.map(c => sub(c));
          const refusing = caught.length > 0 && caught.every(c => c.refused && !c.open && (c.stops || passes));
          if (refusing) guarded++;
          const body = sub(s.body, true);
          if (refusing) guarded--;
          // finally { chain.doFilter(...) } runs whatever has happened before
          if (s.last && sub(s.last, true).open) { st.open = true; return false; }
          const handled = caught.every(c => (c.stops || passes) && !c.open);
          if (caught.some(c => c.refused)) st.touched = true;
          // catch (JwtException e) { log.warn("bad token"); }: what stands after the try runs for a wrong token too
          const goesOn = caught.some(c => !c.stops && !c.open);
          if (body.stops && body.refused && !body.open) { if (handled && !goesOn) return closed(false); if (handled) st.held = true; else st.doubt = true; }
          else if (body.refused) st.touched = true;
          if (body.open || caught.some(c => c.open)) st.open = true;
          if (body.stops && handled && !goesOn) return true;
          continue;
        }
        if (s.body) { const inner = sub(s.body); if (inner.refused || inner.doubt) st.doubt = true; if (inner.open) st.open = true; continue; }
        // find(token)?.let { next(it) } ?: Response(UNAUTHORIZED)
        const either = passes?.test(t) && /^([\s\S]+?)\s*\?\.\s*let\s*\{[\s\S]*\}\s*\?:/.exec(t);
        if (either && refusesText([r[0] + either[0].length, r[1]])) { const left = [r[0], r[0] + either[1].length]; if (isIdentity(left) || asks(left)) return closed(); }
        const over = handsOver(r);
        if (over === 'closed') return closed();
        if (over || passes?.test(t)) { st.open = true; return false; }
        if (kotlin && passes && /^Response\s*\(/.test(t) && refusesText(r)) { st.refused = true; continue; }
        if (/\b(?:abortWith|skipRemainingHandlers|halt)\s*\(/.test(t) && (said || refusesText(r))) return closed(false);
        if (calls(r).some(c => aborts(c, type))) return closed(false);
        if (/\b(?:sendError|setStatus|setStatusCode|status|fail|setRawStatus|sendRedirect|redirect)\s*\(|\bstatus\s*=|\bsend\w*\s*\(/.test(t) && refusesText(r) && !passes?.test(t)) { said = true; if (passes) st.refused = true; continue; }
        if (raises(r)) { bind(s); return closed(); }
        if (handler && works(r)) st.worked = true;
        bind(s);
      }
      return false;
    };
    const sub = (r, share = false) => {
      const saved = { open: st.open, refused: st.refused, doubt: st.doubt };
      const ids = share ? null : new Set(st.id);
      const before = said;
      const away = turned;
      Object.assign(st, { open: false, refused: false, doubt: false });
      const stops = run(statementsOf(r));
      const out = { stops, open: st.open, refused: st.refused, doubt: st.doubt };
      Object.assign(st, saved);
      said = before;
      turned = away;
      if (ids) { for (const n of st.id) if (st.nil.has(n)) ids.add(n); st.id = ids; }
      return out;
    };
    const stops = run(statementsOf(range));
    const checked = (stops || (passes && !st.open)) && (st.refused || st.held) && st.asked && !st.open && !st.worked;
    const result = { checked, doubt: !checked && (st.doubt || st.presence || ((st.refused || st.touched) && (st.asked || st.cred.size > 0 || st.id.size > 0))), idle: !checked && !st.refused && !st.touched && !st.doubt && !st.presence && !st.undecided };
    memo.set(key, result);
    return result;
  };

  /** The classes a DynamicFeature registers for a route: { classes, doubted }. */
  const registered = (file, range, marks) => {
    const skel = getSkeleton(file);
    const classes = [];
    const doubted = [];
    const named = (r) => [...skel.slice(...r).matchAll(/\bregister\s*\(\s*(?:new\s+)?(\w+)/g)].map(m => (/^[A-Z]/.test(m[1]) ? m[1] : skel.match(new RegExp(`\\b([A-Z]\\w*)\\s+${m[1]}\\b`))?.[1])).filter(Boolean);
    const walk = (r, sure) => {
      for (const s of jvmStatements(skel, ...r, isKotlin(file))) {
        if (s.kw === 'return') return !sure;
        if (s.kw === 'if') {
          const v = decideMark(file, s.cond, marks);
          if (v !== false && !walk(s.then, sure && v === true) && v === true) return false;
          if (v !== true && s.other && !walk(s.other, sure && v === false) && v === false) return false;
          continue;
        }
        if (s.body) { walk(s.body, sure); continue; }
        (sure ? classes : doubted).push(...named([s.at, s.end]));
      }
      return true;
    };
    walk(range, true);
    return { classes, doubted };
  };
  const decideMark = (file, range, marks) => {
    const skel = getSkeleton(file);
    const [a, b] = unwrapped(skel, range);
    const ors = parts(skel, a, b, '||');
    if (ors.length > 1) { const all = ors.map(r => decideMark(file, r, marks)); return all.includes(true) ? true : all.includes(null) ? null : false; }
    const ands = parts(skel, a, b, '&&');
    if (ands.length > 1) { const all = ands.map(r => decideMark(file, r, marks)); return all.includes(false) ? false : all.includes(null) ? null : true; }
    const t = skel.slice(a, b);
    if (/^!(?!=)/.test(t)) { const v = decideMark(file, [a + 1, b], marks); return v === null ? null : !v; }
    const m = /^([\s\S]*?)\s*\??\.\s*(?:isAnnotationPresent|getAnnotation|getDeclaredAnnotation)\s*\(\s*(\w+)\s*(?:\.|::)\s*class(?:\.java)?\s*\)\s*(==\s*null|!=\s*null)?$/.exec(t);
    const variable = !m && /^(\w+)\s*(==|!=)\s*null$/.exec(t);
    const from = variable && new RegExp(`\\b${variable[1]}\\s*=\\s*([^;]*?)\\.\\s*(?:getAnnotation|getDeclaredAnnotation)\\s*\\(\\s*(\\w+)`).exec(skel);
    const [holder, name, no] = m ? [m[1], m[2], /^==/.test(m[3] || '')] : from ? [from[1], from[2], variable[2] === '=='] : [];
    if (!name) return null;
    const local = /^\w+$/.test(holder) ? new RegExp(`\\b${holder}\\s*=\\s*[^;]*getResource(Method|Class)`).exec(skel)?.[1] : null;
    const on = /resource(Method|Class)\b/i.exec(holder)?.[1] || local || (/class/i.test(holder) ? 'class' : /method/i.test(holder) ? 'method' : null);
    return on ? marks(on.toLowerCase(), name) !== no : null;
  };

  return { judge, callees, bodyRange, registered, typeOfName, above };
}
