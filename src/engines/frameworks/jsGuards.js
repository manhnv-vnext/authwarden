import { getCode, getSkeleton, isTestSource, lineAt, withText } from '../../utils/fileContext.js';
import { AUTH_IDENT, askingNames, withoutSignedIn, NON_ENFORCING, unlessPaths, patternBindings, credentialRecords } from '../authContext.js';
import { NOT_AUTH_MIDDLEWARE } from '../apiAuthScanner.js';
import { createBodyJudge, trustedName } from '../bodyJudge.js';
import { helperAuth, firstWrite } from '../helperAuth.js';
import { JS_EXTS, argsOf, chainFrom, closeOf, escapeRe, expressionEnd, functionAt, methodAt, jsNames, paramsOf, propertiesOf, relOf, skipSpace } from './jsSource.js';
import { splitTop, ternary, wayAround } from '../jsFlow.js';
import { pathScope } from './pathScope.js';

/**
 * Judges JavaScript / TypeScript middleware by what it does.
 *
 *   'checked'  every caller it cannot identify is turned away
 *   'partly'   it looks at the caller and refuses some requests, but not provably those
 *   'other'    it could not be read and its name says nothing: may be auth
 *   'open'     it is not a check
 */

const REFUSES = /\b40[13]\b|\bthrow\b|\bredirect\w*\s*\(|\bunauthori[sz]ed\b|\bforbidden\b/i;
const CALLER = /jwt|token|session|\buser\b|\brole|\bauth|bearer|api[-_]?key|cookie|principal|claims/i;
// const user = await findByToken(token): in a middleware, a record looked up by a credential is the caller
const CALLER_NAME = /^(?:(?:current|auth|jwt|logged_?in|session|token|verified|decoded)_?)?(?:user|session|account|payload|claims|decoded|member|principal|viewer|identity|auth|token(?:data|payload)?|api_?key(?:data|record)?|result|valid|ok)$/i;
/** !req.user, !req.loggedIn, !req.isAuthenticated() and nothing else */
const SIGNED_IN = /^\s*!\s*(?:req|request)\s*\??\.\s*(?:(?:session\s*\??\.\s*)?(?:user|userId|currentUser|account|loggedIn|isLoggedIn|signedIn|authenticated|isAuthenticated(?:\s*\(\s*\))?)|auth)\s*$/;
/** An async hook of Fastify that answers nothing itself: it sets headers and cookies, or hands the request to another server. */
function leavesReplyAlone(skel, reply) {
  if (!/^[\w$]+$/.test(reply || '')) return false;
  const body = skel.slice(skel.indexOf('{') + 1);
  return [...body.matchAll(new RegExp(`(?<![\\w$.])${escapeRe(reply)}(?![\\w$])(\\s*\\.\\s*(?:clearCookie|setCookie|cookie|headers?|removeHeader|from)\\s*\\()?`, 'g'))].every(m => m[1]);
}
/** The `if`s at the top of a function body: [{ index, test, branch }]. */
function guestBranches(skel) {
  const out = [];
  let depth = 0;
  const base = /^\s*\{/.test(skel) ? 1 : 0;
  for (let i = 0; i < skel.length; i++) {
    if (skel[i] === '{') depth++;
    else if (skel[i] === '}') depth--;
    else if (depth === base && base && skel.startsWith('if', i) && /[\s;{}]/.test(skel[i - 1]) && /^if\s*\(/.test(skel.slice(i, i + 8))) {
      const open = skel.indexOf('(', i);
      const close = closeOf(skel, open);
      const at = skipSpace(skel, close + 1);
      const end = skel[at] === '{' ? closeOf(skel, at) + 1 : skel.indexOf(';', at) + 1 || skel.length;
      out.push({ index: i, length: end - i, test: skel.slice(open + 1, close), branch: skel.slice(at, end) });
      i = close;
    }
  }
  return out;
}
/** req.user, req.session.userId, req.isAuthenticated: what an earlier check has left behind */
const CALLER_WORD = /^(?:session\.(?:user|userId|account|uid)|user|userId|auth|account|isAuthenticated)(?:\.\w+)?$/;
const CREDENTIAL = /token|session|cookie|header|jwt|bearer|api_?key|credential|\bauth/i;
// A package whose name says nothing of the kind is not taken for a check
export const AUTH_WORD = /auth|jwt|jwk|passport|session|token|permission|role|guard|acl|clerk|kinde|supabase|firebase|protect|verify|identity|oidc|saml|keycloak|lucia|access|secur|csrf_?token/i;
export const HARMLESS_NAME = /^[\w$.]*(?:\w*rate_?limit|\w*limiter|\w*throttl|\w*captcha|cors|log(?:ger|ging)|trac(?:er|ing)|metric|cache|compress|timeout|concurren|\w*csrf|\w*xsrf|csp|helmet|useragent|transaction|valid(?!ate\w*?(?:token|session|user|auth))|parse|telemetry|sentry|locale|i18n|request_?id|pretty)/i;
// { passthrough: true }: the middleware goes on without a caller
// return env.CHAT.fetch(request), return proxyRequest(event, target)
const FORWARDS = /(?:\breturn\s+|^\s*)(?:await\s+)?(?:[\w$.[\]]+\.fetch\s*\(\s*(?:request|req|c\.req\.raw)\s*\)|(?:proxy|sendProxy|proxyRequest|forwardRequest)\s*\(\s*(?:event|request|req|c)\b)/;
const LETS_ON = /\bverify\w*\s*:\s*(?:async\s*)?\([^()]*\)\s*=>\s*(?:true\b|\{\s*return\s+true\b)|\b(?:passthrough|optional|allow_?anonymous|allow_?guests?)\s*:\s*true\b|\brequired\s*:\s*false\b/i;
// Reads of the caller that a framework puts on its context
const CONTEXT_CALLER = /\b(?:c|ctx|context|event)\s*\.\s*(?:get\s*\(\s*['"`](?:user|session|auth|jwtPayload|account|currentUser|userId|member|viewer)['"`]\s*\)|(?:(?:var|state|locals|context)\s*\??\.\s*)?(?:user|session|auth|jwtPayload|account|currentUser|userId|member|viewer)\b)/;

// console.warn('UNAUTHORIZED') turns nobody away
const LOGGED = /(?<![\w$])(?:console|log(?:ger)?|this\s*\.\s*log(?:ger)?)\s*(?:\.\s*\w+\s*)?\([^()\n]*(?:\([^()\n]*\)[^()\n]*)*\)/g;
const blanked = (x) => x.replace(/[^\n]/g, ' ');
// These make an answer, and do nothing when it is neither returned nor thrown
const ANSWERS_ONLY = /['"](?:react-router(?:-dom)?|@remix-run\/[\w-]+|@tanstack\/[\w-]+)['"]/;
const UNUSED = /(?<=[;{})]\s*(?:await\s+)?)(redirect(?:Document)?|sendRedirect|replace)(?=\s*\()/g;
// Of nuxt-auth-utils: throws in a promise that nobody waits for
const NOT_AWAITED = /(?<=[;{})]\s*)requireUserSession(?=\s*\()/g;

// Reads a JWT without looking at its signature: { package: exported name }
const DECODES = new Map([['hono/jwt', /^decode$/], ['jsonwebtoken', /^decode$/], ['jose', /^decodeJwt$/], ['jwt-decode', /./]]);
// What a function says that turns somebody away
const TURNS_AWAY = /\bthrow\b|redirect|\berror\s*\(|\babort|\breject|notFound|\bResponse\b|\bjson\s*\(|\bstatus\b|sendError|\b40[13]\b|unauthori[sz]|unauthenticated|forbidden/i;
const DEMANDS = /^(?:\w+\s*\.\s*)?(?:require|ensure|assert|must|verify|check|authenticate|authorize|protect)[A-Z]?\w*$/;
const LOOKS_UP = /^(?:if|for|while|switch|return|catch|function|async|await|has|set|next|String|Boolean|Number|parse|split|trim|log|info|warn|debug|(?:get|find|read|load|fetch)\w*)$/;

const OPTS_NEXT = /(?<![\w$.])(?:opts|options|args|params|input|p|o)\s*\.\s*(?=next\s*\()/g;

// protect({ publicPaths: ['/login', '/qr/:id', '/feed/*path'] }): the paths a call leaves out
const LEAVES_OUT = /^(?:(?:public|open|exclude|excluded|ignore|ignored|exempt|skip|allow|allowed|unprotected|anonymous|white_?list(?:ed)?|allow_?list(?:ed)?)_?(?:paths?|routes?|urls?|endpoints?|patterns?|pages?)|exclude|except|white_?list|allow_?list)$/i;
const asPattern = (text) => new RegExp(`^${text.replace(/[.+?^${}|[\]\\]/g, '\\$&').replace(/\(\.\*\)|\/?\*{1,2}[\w$]*$|\(\\\.\*\)/g, '(?:/.*)?').replace(/\*[\w$]*/g, '.*').replace(/:[\w$]+/g, '[^/]+')}/?$`, 'i');

const optsOut = (own) => {
  // publicPaths: ['/qr/not-logged-in']: a path is no option
  const text = own.replace(/(['"`])\/[^'"`\n]*\1/g, "''");
  return NON_ENFORCING.test(text) || LETS_ON.test(text);
};

/** Names in a body that stand for the caller, for bodyEnforces(). */
export function callerNames(skel, code, { middleware = false } = {}) {
  const names = new Set();
  for (const m of code.matchAll(/\b(?:const|let|var)\s+(\{[^=;]*\}|[A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=(?![=>])\s*([^;\n]*(?:\n\s*[.?|&(][^;\n]*)*)/g)) {
    if (!/\w/.test(skel[m.index] || '')) continue;
    const bound = patternBindings(skel.slice(m.index + m[0].indexOf(m[1]), m.index + m[0].indexOf(m[1]) + m[1].length));
    if (CONTEXT_CALLER.test(m[2]) || /\b(?:locals|event\s*\.\s*context|ctx\s*\.\s*state|c\s*\.\s*var|ctx|context)\s*(?:;|$)/.test(m[2].trim())) {
      for (const id of bound) if (CONTEXT_CALLER.test(m[2]) || CALLER_NAME.test(id)) names.add(id);
    } else if (/\bverify\w*\s*\(/i.test(m[2]) && !/verif(?:y|ication)_?(?:code|email|otp|captcha|turnstile|recaptcha|signature)/i.test(m[2])) bound.forEach(id => names.add(id));
    else if (middleware && /\(/.test(m[2]) && CREDENTIAL.test(m[2]) && !/^\s*(?:c|ctx|req|request|event)\b[\w$.\s]*(?:header|cookie|get|headers)\w*\s*[.([]/.test(m[2])) {
      for (const id of bound) if (CALLER_NAME.test(id)) names.add(id);
    }
  }
  for (const m of skel.matchAll(/(?<![\w$.])(?:c|ctx|context|event|locals)\s*\.\s*(?:(?:var|state|locals|context)\s*\??\.\s*)?(?:user|session|auth|jwtPayload|account|currentUser|userId|member|viewer)(?![\w$(])/g)) {
    names.add(m[0].replace(/\s+/g, ''));
  }
  return [...names].map(n => n.replace(/\./g, '\\??\\.'));
}

/** Offset after the `{` of a try block at i whose catch ends the function, or -1: its statements count as those of the body. */
function intoTry(skel, i) {
  const head = /[\w$.]/.test(skel[i - 1] || '') ? null : skel.slice(i, i + 40).match(/^try\s*\{/);
  if (!head) return -1;
  const close = closeOf(skel, i + head[0].length - 1);
  const rescue = skel.slice(close + 1).match(/^\s*catch\s*(?:\([^)]*\)\s*)?(?=\{)/);
  if (!rescue) return /^\s*finally\b/.test(skel.slice(close + 1)) ? i + head[0].length : -1;
  const open = close + 1 + rescue[0].length;
  const text = skel.slice(open, closeOf(skel, open) + 1);
  return /\b(?:return|throw)\b/.test(text) && !/(?<![\w$.])(?:next|resolve)\s*\(/.test(text) ? i + head[0].length : -1;
}

/** Top-level `if`s of a body: [{ at, cond: [from, to], branch: [from, to] }]; stops at the first `next()` that runs in any case. */
export function topLevelIfs(skel) {
  const out = [];
  const start = skipSpace(skel, 0);
  let i = skel[start] === '{' ? start + 1 : start;
  let end = skel.length;
  // return withContext(async () => { ... }): the statements are in the callback
  const wrapped = skel.slice(i).match(/^(?:\s*(?:const|let)\s[^;{}()]*(?:\([^(){}]*\))?\s*;)*\s*return\s+(?:await\s+)?[\w$.]+\s*\(\s*(?:[\w$.]+\s*,\s*)*(?:async\s*)?\(\s*\)\s*=>\s*\{/);
  if (wrapped) { i += wrapped[0].length; end = closeOf(skel, i - 1); }
  while (i < end) {
    const ch = skel[i];
    if (ch === 'i' && /^if\s*\(/.test(skel.slice(i, i + 20)) && !/[\w$.]/.test(skel[i - 1] || '')) {
      const open = skel.indexOf('(', i);
      const close = closeOf(skel, open);
      const k = skipSpace(skel, close + 1);
      const until = skel[k] === '{' ? closeOf(skel, k) + 1 : expressionEnd(skel, k) + 1;
      out.push({ at: i, cond: [open + 1, close], branch: [k, until] });
      i = until;
    } else if (ch === 't' && intoTry(skel, i) !== -1) i = intoTry(skel, i);
    else if ('{(['.includes(ch)) i = closeOf(skel, i) + 1;
    else i++;
  }
  return out;
}

/** Ranges of the bodies of functions with a name that are declared inside a function. */
function innerFunctions(skel, fn) {
  const out = [];
  for (const m of skel.slice(fn.from, fn.to).matchAll(/(?<![\w$.])(?:function\s+[\w$]+\s*(?:<[^()]*>\s*)?(?=\()|(?:const|let)\s+[\w$]+\s*=\s*(?=(?:async\s*)?(?:function\b|\([^()]*\)\s*(?::[^=;]+)?=>|[\w$]+\s*=>)))/g)) {
    const at = fn.from + m.index + (m[0].startsWith('function') ? 0 : m[0].length);
    const made = functionAt(skel, at);
    if (made && made.to <= fn.to) out.push([made.from, made.to]);
  }
  return out;
}

/** Offset of the first next() that a middleware reaches in any case, or -1: what comes after it is too late to refuse anybody. */
function goesOnAt(skel) {
  const branches = topLevelIfs(skel).map(i => i.branch);
  for (const m of skel.matchAll(/(?<![\w$.])(?:next(?:\s*\.\s*handle)?|resolve)\s*\(/g)) {
    if (branches.some(([a, b]) => a <= m.index && m.index < b) || /=>\s*(?:await\s+)?$/.test(skel.slice(0, m.index))) continue;
    return m.index;
  }
  return -1;
}

/**
 * Whom a middleware lets on before its check:
 *   'all'   if (!ctx.user) return next();        nobody has to say who they are
 *   'some'  if (kind !== 'write') return next();  only some requests are checked
 *   null    if (await isValid(token)) return next(); and conditions on the path, which pathScope() reads
 */
export function letsPast(skel, goesOn = GOES_ON) {
  let result = null;
  for (const { cond, branch } of topLevelIfs(skel)) {
    const text = skel.slice(...cond);
    if (!goesOn.test(skel.slice(...branch))) {
      // if (!user) throw ...: whoever is let on after this has been identified
      const named = /\b(?:throw|return)\b/.test(skel.slice(...branch)) && text.split('||').map(part => part.match(/^[\s(]*!(?![=!])\s*(?:[\w$]+\s*\??\.\s*)*((?:current_?)?(?:user|session|account|member|viewer)(?:Id)?)(?:\s*\??\.\s*(?:id|user\w*))?[\s)]*$/i)).find(Boolean);
      if (named && !RAW_CREDENTIAL.test(boundTo(skel, named[1]))) return result;
      continue;
    }
    if (/\b(?:path\w*|url|method|startsWith|match\w*|includes|route\w*|public\w*|is_?public\w*|exempt\w*|skip\w*|dev\w*|NODE_ENV)\b/i.test(text)) continue;
    const missing = text.split('||').some(part => !/&&/.test(part) && /^[\s(]*!(?![=!])\s*[\w$.?]*(?:user|session|token|auth\w*|account|caller|cookie|key)(?:\s*\??\.\s*(?:id|user\w*))?[\s)]*$/i.test(part));
    if (missing) return 'all';
    if (!/user|session|token|auth|valid|verif|secret|key|cookie/i.test(text) || /!==?|(?:^|[(&|\s])!(?!=)/.test(text)) result = 'some';
  }
  return result;
}

/**
 * if (req.headers.authorization) { req.user = await verify(...); } next();   only who sends a credential is looked at.
 * True when nothing outside such a condition can refuse anybody.
 */
export function looksIfGiven(skel) {
  const ifs = topLevelIfs(skel);
  const GIVEN = /^\s*(?:!!\s*)?(?:req|request|ctx|c)?[\w$.?\s[\]]*(?:authorization|auth_?header|token|cookies?|bearer|api_?key|jwt|credentials?|headers?)\b[\w$.?\s[\]'"-]*(?:&&[^|]*)?$/i;
  const optional = ifs.filter(({ cond, branch }) => GIVEN.test(skel.slice(...cond)) && !/^\s*else\b/.test(skel.slice(branch[1])));
  if (!optional.length || optional.length !== ifs.length) return false;
  let rest = skel;
  for (const { at, branch } of optional) rest = rest.slice(0, at) + ' '.repeat(branch[1] - at) + rest.slice(branch[1]);
  if (!/(?<![\w$.])next\s*\(\s*\)/.test(rest) || /\bthrow\b|\bres\b|\belse\b|\bcatch\b|=>/.test(rest)) return false;
  // The rest only takes the credential out of the request
  return [...rest.matchAll(/([\w$]+)\s*\(/g)].every(m => /^(?:next|get|header|split|replace|slice|trim|startsWith|substring|pop|toString|String)$/.test(m[1]));
}

/** True when a middleware cannot turn anybody away: it always reaches next(), and hands the request to nobody who could answer instead. */
export function turnsNobodyAway(skel) {
  if (!/(?<![\w$.])next\s*\(\s*\)/.test(skel) || /\bthrow\b|\bawait\b|(?<![\w$.])next\s*\(\s*[^)\s]/.test(skel)) return false;
  if (/\breturn\b(?!\s*(?:next\s*\(\s*\)|;|\}))/.test(skel) || (/\breturn\s*(?:;|\})/.test(skel))) return false;
  if (/[(,]\s*(?:req|request|res|response|next)\s*(?=[,)])/.test(skel)) return false;
  if (/\b(?:res|response)\s*\.\s*(?!locals\b|set(?:Header)?\b|header\b|on\b|once\b|vary\b|append\b)/.test(skel)) return false;
  // next() stands in no condition
  return !topLevelIfs(skel).some(({ branch }) => /(?<![\w$.])next\s*\(/.test(skel.slice(...branch))) || /(?<![\w$.])next\s*\(\s*\)\s*;?\s*\}?\s*$/.test(skel);
}

/** Methods that a middleware lets on unchecked: (method) => true | false | null (cannot be told); null when it does not ask for the method. */
export function methodsLeftOut(skel, code, goesOn) {
  const tests = [];
  for (const { cond, branch } of topLevelIfs(skel)) {
    if (!goesOn.test(skel.slice(...branch)) || !/\bmethod\b/i.test(skel.slice(...cond))) continue;
    for (const part of code.slice(...cond).split('||')) {
      if (!/\bmethod\b/i.test(part)) continue;
      const named = [...part.matchAll(/['"`]([A-Za-z]+)['"`]/g)].map(m => m[1].toUpperCase());
      tests.push(!named.length || /&&/.test(part) ? () => null : /!==?|!\s*[[\w(]/.test(part) ? (m) => m === 'ANY' || !named.includes(m) : (m) => m === 'ANY' ? null : named.includes(m));
    }
  }
  return tests.length ? (method) => { const seen = tests.map(t => t(method)); return seen.includes(true) ? true : seen.includes(null) ? null : false; } : null;
}

/** if (c.req.path === '/health') return next(); */
const NEXT_FOR_SOME = /\bif\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*return\s+(?:await\s+)?next\s*\(\s*\)/g;
// Packages whose function makes a middleware that turns strangers away
const GUARD_PACKAGES = /^(?:express-jwt|koa-jwt|express-oauth2-jwt-bearer|express-basic-auth|koa-basic-auth)$/;
// next(new Error('no')), next(err), next(createError(401)): the error handler answers
const GOES_ON = /(?<![\w$.])(?:next\s*(?:\.\s*handle\s*)?\((?!\s*(?:new\s|\w*err(?:or)?\s*[),]|[\w$.]*(?:error|unauthori[sz]ed|forbidden)\w*\s*\())|resolve\s*\()/i;
const LEAVES = /^\s*\{?\s*return\s*;?\s*\}?\s*$/;

/** The expression a body binds a name to, or ''. */
function boundTo(skel, name) {
  const word = name.replace(/\$/g, '\\$');
  return (skel.match(new RegExp(`\\b(?:const|let|var)\\s+(?:${word}|\\{[^{}]*(?<![\\w$])${word}(?![\\w$])[^{}]*\\})\\s*(?::[^=;\\n]+)?=(?![=>])\\s*([^;\\n]*)`)) || [])[1] || '';
}

const RAW_CREDENTIAL = /^\s*(?:await\s+)?[\w$.]*\b(?:headers?|cookies?|getHeader|getCookie|getRequestHeader|get|query|param|split|replace|slice|trim|substring)\b[^;]*$/i;
// What a function is about that gets the whole request and whose "no" is answered with a 401 or 403
const ASKS_ACCESS = /acl|auth|access|permi|allow|session|user|role|\bcan[A-Z]|\.\s*can$|member|owner|admin|viewer|identity|account|principal/i;
const ASKS_ELSE = /captcha|csrf|xsrf|origin|rate|limit|user_?agent|allow(?:ed)?(?:Method|Origin|Host|Ip)|optional|maybe|\bget(?:Header|Query|Cookie|Router|Request)|^\s*read|parse|header|cookie|bearer|extract/i;
const NEGATIVE = /^\s*!(?!=)|(?:&&|\|\|)\s*!(?!=)|!==?|===?\s*(?:null|undefined|false|0)\b/;

/**
 * The body turns somebody away with a 401 for a reason that it worked out itself:
 *   const valid = await verifySignature(c.req.raw); if (!valid) return c.json({}, 401);
 *   if (c.req.header('authorization') !== `Bearer ${secret}`) return c.text('Unauthorized', 401);
 * Not when it only looks whether a header is there. In a handler (not a middleware), the reason has to be
 * the result of a verification.
 */
function refusesUnverified(skel, code, middleware) {
  for (const { cond, branch } of topLevelIfs(skel)) {
    const text = skel.slice(...cond);
    if (middleware && /(?<![\w$.])next\s*\(/.test(skel.slice(0, cond[0]).replace(/\{[^{}]*\}/g, '').replace(NEXT_FOR_SOME, ''))) return false;
    const answer = code.slice(...branch);
    // const auth = await authenticateKey(request); if (auth.response) return auth.response
    const answered = text.match(/^\s*([A-Za-z_$][\w$]*)\s*(?:\.\s*(?:response|error|errorResponse)|\s+instanceof\s+(?:Response|NextResponse))\s*$/);
    if (answered && new RegExp(`^\\s*\\{?\\s*(?:return|throw)\\s+${answered[1].replace(/\$/g, '\\$')}\\b`).test(skel.slice(...branch))) {
      const at = skel.search(new RegExp(`\\b(?:const|let)\\s+${answered[1].replace(/\$/g, '\\$')}\\s*=`));
      const value = at === -1 || at > cond[0] ? '' : skel.slice(at, cond[0]);
      if (/^[^;]*?\b(?:authenticat|authori[sz]|require|verify)\w*\s*\(\s*(?:event|h3|req|request|c|ctx|context)\s*[,.)]/i.test(value) && !/optional|maybe|captcha/i.test(value.split(';')[0])) return true;
    }
    if (!NEGATIVE.test(text) || /&&(?![^&|]*!)/.test(text)) continue;
    // if (given.length !== expected.length || !timingSafeEqual(given, expected)) return unauthorized()
    if (/(?:^|\|\|)[\s(]*!\s*(?:crypto\s*\.\s*)?timingSafeEqual\s*\(/.test(text) && /\b40[13]\b|unauthori[sz]ed|forbidden/i.test(answer) && /\breturn\b|\bthrow\b/.test(skel.slice(...branch))) return true;
    // const auth = await authenticate(request, params); if (!auth.ok) throw auth.response
    const asks = text.match(/^\s*!\s*([A-Za-z_$][\w$]*)\s*(?:\??\.\s*(?:ok|success|valid|authenticated|isAuthenticated|authorized|isAuthorized|user|userId|session)\s*)?$/);
    if (asks && /\breturn\b|\bthrow\b/.test(skel.slice(...branch))) {
      const value = boundTo(skel, asks[1]);
      if (/^\s*(?:await\s+)?(?:[\w$]+\s*\.\s*)*\w*(?:authenticat|authori[sz])\w*\s*\(\s*(?:event|h3|req|request|c|ctx|context)\s*[,.)]/i.test(value) && !/optional|maybe/i.test(value)) return true;
      // const result = await validateAuth(authHeader); if (!result.success) return error(result.status)
      if (/\.\s*(?:ok|success|valid)\s*$/.test(text) && /^\s*await\s+(?:[\w$]+\s*\.\s*)*(?:verify|validate|check)\w*(?:Auth|Token|Session|ApiKey|Jwt|Credentials?|Bearer)\w*\s*\([^)]*(?:auth|token|header|key|credential|cookie)/i.test(value) && !/captcha|csrf|turnstile|input|schema/i.test(value)) return true;
      // const isAuthorized = request.headers.get('Authorization') === `Bearer ${token}`
      const at = skel.indexOf(value);
      if (/===/.test(value) && /header/i.test(value) && /authorization|token|secret|signature|api-?key/i.test(code.slice(at, at + value.length)) && !/===\s*(?:null|undefined|(['"])\s*\1)/.test(value)) return true;
    }
    // const allowed = await acl.allows(event, ['orders:write']); if (!allowed) throw createError({ statusCode: 403 })
    if (/\b40[13]\b|unauthori[sz]ed|unauthenticated|forbidden/i.test(answer) && /\breturn\b|\bthrow\b/.test(skel.slice(...branch)) && !/&&/.test(text)) {
      const asked = [...text.matchAll(/!\s*\(?\s*(?:await\s+)?([A-Za-z_$][\w$]*(?:\s*\??\.\s*[\w$]+)*\s*\([^;]*|[A-Za-z_$][\w$]*)/g)].map(m => /\(/.test(m[1]) ? m[1] : boundTo(skel, m[1]));
      const every = text.split('||').length === asked.length;
      const call = every && asked.map(v => v.match(/^\s*(?:await\s+)?([\w$.\s]+?)\s*\(\s*(?:event|h3|req|request|c|ctx|context)\s*[,)]/));
      if (call && call.some(m => m && ASKS_ACCESS.test(m[1]) && !ASKS_ELSE.test(m[1]))) return true;
    }
    // const valid = await validateSession(token); if (!valid) return redirectToLogin(c)
    if (middleware && /\bredirect\w*\s*\(/i.test(answer) && /log_?-?in|sign_?-?in/i.test(answer) && /\breturn\b|\bthrow\b/.test(skel.slice(...branch))) {
      const asked = text.match(/^\s*!\s*([A-Za-z_$][\w$]*)\s*$/);
      const value = asked ? boundTo(skel, asked[1]) : '';
      if (/^\s*(?:await\s+)?[\w$.]*(?:verif|valid|authenticat|get)\w*(?:session|user|token|auth|jwt|account)\w*\s*\(/i.test(value) && !RAW_CREDENTIAL.test(value)) return true;
    }
    // if (!isValidApiKey(c.req.header('x-api-key'))) return c.json({ message: 'Invalid API key' }, 403)
    if (/\b403\b|forbidden/i.test(answer) && /\breturn\b|\bthrow\b/.test(skel.slice(...branch)) && !/&&/.test(text) && /^\s*!\s*\(?\s*(?:await\s+)?[\w$.]*(?:verif|valid|check)\w*(?:key|token|session|auth|secret|credential|signature)\w*\s*\(/i.test(text) && !/captcha|csrf|xsrf|origin/i.test(text)) return true;
    if (!/\b401\b|unauthori[sz]ed|unauthenticated/i.test(answer) || !/\breturn\b|\bthrow\b/.test(skel.slice(...branch))) continue;
    if (/!==?/.test(text)) {
      const sides = text.split(/!==?/);
      if (sides.some(x => /^\s*(?:null|undefined|true|false|\d+|(['"`])\s*\1)\s*$/.test(x))) continue;
      if (/header|cookie|token|\bauth|secret|key|signature|bearer/i.test(code.slice(...cond))) return true;
      continue;
    }
    if (/\(/.test(text) && /!\s*\(?\s*(?:await\s+)?[\w$.]*(?:verif|valid|authenticat|timingSafe|compare|equals?|some|includes)\w*\s*\(/i.test(text) && !/schema|input|captcha/i.test(text)) return true;
    // if (!(await auth.api.getSession({ headers: req.headers }))) return res.status(401).end()
    if (/^\s*!\s*\(?\s*await\s+(?:[\w$]+\s*\??\.\s*)*(?:(?:get|find|load|fetch|resolve)\w*(?:session|user|account|identity|principal)\w*|lookup)\s*\([^()]*(?:header|cookie|token|session|auth|request|req\b|key)/i.test(text) && !/&&|\|\|/.test(text)) return true;
    const names = [...text.matchAll(/!\s*([A-Za-z_$][\w$]*)/g)].map(m => m[1]);
    const from = names.map(n => boundTo(skel, n)).filter(v => /\(/.test(v) && !RAW_CREDENTIAL.test(v));
    if (from.length && (middleware || from.some(v => /^\s*(?:await\s+)?[\w$.]*(?:verif|validat|authenticat|timingSafe)\w*\s*\(/i.test(v) && !/password|schema|input|captcha|otp|code/i.test(v)))) return true;
  }
  return false;
}

/** How many brackets are open at `to`, counted from `from`. */
function depthAt(skel, from, to) {
  let depth = 0;
  for (let i = from; i < to; i++) if ('([{'.includes(skel[i])) depth++; else if (')]}'.includes(skel[i])) depth--;
  return depth;
}

/**
 * createJsGuards(project, { packages, prepare }) -> { argument, body, functionBody, names }
 *   prepare(file, skel) -> skel of the same length, for calls that mean something else in this framework
 *   packages({ spec, name }, member) -> 'checked' | 'open' | null: what is known about an imported middleware
 */
export function createJsGuards(project, { packages = () => null, identities = callerNames, prepare = null } = {}) {
  const extraAuth = project?.extraAuth || null;
  const names = jsNames(project);
  const isAuthName = (text) => AUTH_IDENT.test(askingNames(text)) || Boolean(extraAuth && extraAuth.test(text));
  const judges = new Map();
  const memo = new Map();

  /** requireUser() of the project that was read and turns nobody away: it hands back null, or just calls the next function. */
  const idleMemo = new Map();
  const isIdle = (file, name, at) => {
    const value = names.valueOf(file, name, at);
    if (!value) return false;
    const key = `${relOf(value.file)}:${value.from}`;
    if (!idleMemo.has(key)) {
      const skel = getSkeleton(value.file);
      const fn = (value.method ? methodAt : functionAt)(skel, value.from);
      const own = fn ? skel.slice(fn.from, fn.to + 1) : '';
      const params = fn ? paramsOf(skel, fn).join(' ') : '';
      const calls = [...own.matchAll(/([A-Za-z_$][\w$]*)\s*\(/g)].map(m => m[1]);
      idleMemo.set(key, Boolean(fn) && !TURNS_AWAY.test(getCode(value.file).slice(fn.from, fn.to + 1)) && calls.every(c => LOOKS_UP.test(c) || new RegExp(`\\b${escapeRe(c)}\\b`).test(params)));
    }
    return idleMemo.get(key);
  };

  /** The body without checks that have no effect: caught where they are called, thrown inside a try that goes on, made of an unverified token. */
  const withoutIdle = (file, from, skel, text) => {
    const wipe = (a, b, by = blanked) => { [skel, text] = [skel, text].map(t => t.slice(0, a) + by(t.slice(a, b)) + t.slice(b)); };
    const tested = (at) => {
      const bound = skel.slice(0, at).match(/\b(?:const|let|var)\s+(\{[^=;]*\}|[A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=\s*(?:await\s+)?$/);
      return bound ? patternBindings(bound[1]).some(id => new RegExp(`(?:\\bif\\s*\\([^{;]*|!\\s*|\\?\\s*)(?<![\\w$.])${escapeRe(id)}(?![\\w$])`).test(skel.slice(at))) : !/(?:^|[;{})\n]|\bawait)\s*$/.test(skel.slice(0, at));
    };
    for (const m of [...skel.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*(?=\()/g)]) {
      if (!isAuthName(m[1]) && !DEMANDS.test(m[1])) continue;
      const end = closeOf(skel, m.index + m[0].length) + 1;
      const caught = skel.slice(end).match(/^\s*\.\s*catch\s*(?=\()/);
      const lost = caught && !TURNS_AWAY.test(text.slice(end + caught[0].length, closeOf(skel, end + caught[0].length) + 1));
      const start = m.index - (skel.slice(0, m.index).match(/\bawait\s*$/)?.[0].length || 0);
      if ((lost || isIdle(file, m[1].replace(/\s+/g, ''), from + m.index)) && !tested(start)) wipe(m.index, end);
    }
    // try { if (!user) throw error(401) } catch (e) { log(e) } return resolve(event)
    for (const m of [...skel.matchAll(/(?<![\w$.])try\s*(?=\{)/g)]) {
      const close = closeOf(skel, m.index + m[0].length);
      const rescue = skel.slice(close + 1).match(/^\s*catch\s*(?:\([^)]*\)\s*)?(?=\{)/);
      if (!rescue) continue;
      const open = close + 1 + rescue[0].length;
      const end = closeOf(skel, open);
      if (/\b(?:return|throw)\b/.test(skel.slice(open, end)) || TURNS_AWAY.test(text.slice(open, end).replace(LOGGED, blanked))) continue;
      const after = skel.slice(end + 1);
      if (!/(?<![\w$.])(?:next|resolve)\s*\(/.test(after) && !firstWrite(after)) continue;
      for (const t of [...skel.slice(m.index, close).matchAll(/\bthrow\b/g)]) wipe(m.index + t.index, m.index + t.index + 5, x => 'x'.repeat(x.length));
    }
    // const { payload } = decode(token): whoever writes the token chooses what it says
    if (!/verif/i.test(skel)) for (const m of [...skel.matchAll(/\b(?:const|let|var)\s+(\{[^=;]*\}|[A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=\s*([A-Za-z_$][\w$]*)(?:\s*\.\s*([\w$]+))?\s*(?:<[^()]*>\s*)?\(/g)]) {
      const packaged = names.packagesOf(file).get(m[2]);
      if (!packaged || !DECODES.get(packaged.spec)?.test(m[3] || packaged.name || m[2])) continue;
      for (const id of patternBindings(m[1])) for (const use of [...skel.matchAll(new RegExp(`(?<![\\w$.])${escapeRe(id)}(?![\\w$])`, 'g'))]) wipe(use.index, use.index + id.length, x => (use.index < m.index + m[0].length ? '_' : 'x').repeat(x.length));
    }
    return [skel, text];
  };

  /** The verdict of createBodyJudge() on [from, to) of a file. */
  const body = (file, from, to, { middleware = false, more = [], flow = middleware ? false : undefined } = {}) => {
    if (!judges.has(file)) judges.set(file, createBodyJudge(file, getCode(file), project, extraAuth));
    // SvelteKit and h3 helpers that throw by themselves: error(401) reads as throw(401), same length
    let skel = getSkeleton(file).slice(from, to).replace(/(?<![\w$.])error(?=\s*\(\s*40[13]\b)/g, 'throw')
      // Errors.unauthorized('...'); as a statement of its own: it throws, or it would do nothing
      .replace(/(?<=[;{})]\s*)[A-Za-z_$][\w$]*\.(?=(?:unauthorized|unauthenticated|forbidden)\s*\()/gi, x => x.length < 6 ? x : 'throw '.padEnd(x.length))
      .replace(NOT_AWAITED, x => 'x'.repeat(x.length));
    let text = getCode(file).slice(from, to);
    for (const m of [...skel.matchAll(UNUSED)]) {
      if (m[1] !== 'sendRedirect' && !ANSWERS_ONLY.test(getCode(file).match(new RegExp(`import\\s*\\{[^}]*\\b${m[1]}\\b[^}]*\\}\\s*from\\s*(['"][^'"]+['"])`))?.[1] || '')) continue;
      const end = closeOf(skel, skel.indexOf('(', m.index)) + 1;
      if (/^\s*;?\s*(?:return|throw)\b/.test(skel.slice(end))) continue;
      [skel, text] = [skel, text].map(t => t.slice(0, m.index) + blanked(t.slice(m.index, end)) + t.slice(end));
    }
    if (prepare) {
      const other = prepare(file, skel);
      text = text.split('').map((c, i) => other[i] === skel[i] ? c : other[i]).join('');
      skel = other;
    }
    [skel, text] = withoutIdle(file, from, skel, text);
    // tRPC: return opts.next()
    if (middleware) [skel, text] = [skel, text].map(t => t.replace(OPTS_NEXT, x => ' '.repeat(x.length)));
    const goesOn = middleware ? goesOnAt(skel) : -1;
    if (goesOn !== -1) [skel, text] = [skel, text].map(t => t.slice(0, goesOn) + t.slice(goesOn).replace(/[^\n}]/g, ' '));
    const known = [...identities(skel, text, { middleware }, file, from), ...more];
    const verdict = judges.get(file)(skel, text, from, { identities: [...known, ...credentialRecords(skel, text)], flow });
    if (!verdict.checked && !verdict.late) {
      const asked = asserts(file, skel, from, known);
      if (asked) return { ...verdict, checked: true, helper: asked };
    }
    if (!verdict.checked && !verdict.doubt && !verdict.late && refusesUnverified(skel, text, middleware)) {
      // const session = await getUserSession(event); if (!session): there is always one
      const around = flow === false ? null : wayAround({ file, skel, code: text, base: from, goal: flow || 'work', project, callers: known });
      return around?.why ? { ...verdict, doubt: `line ${lineAt(getCode(file), around.at)} ${around.why} without a caller being known` } : { ...verdict, checked: true };
    }
    return verdict;
  };

  /**
   * mustBeSignedIn(req.user, 'edit this'): the caller is handed to a function that turns nobody away
   * but a missing one, or the request to one that checks it. Only as a statement that runs in any case.
   */
  const asserting = new Set();
  const CALLER_VALUE = /^(?:[A-Za-z_$][\w$]*\s*\??\.\s*)+(?:user|session|viewer|remoteUser|currentUser|account|userId|auth)$/;
  const asserts = (file, skel, from, known) => {
    const top = skel.split('');
    const start = skipSpace(skel, 0);
    if (skel[start] !== '{') return null;
    for (let i = start + 1; i < skel.length - 1; i++) {
      const inside = skel[i] === 't' ? intoTry(skel, i) : -1;
      if (inside !== -1) { i = inside - 1; continue; }
      if (skel[i] !== '{') continue;
      const close = closeOf(skel, i);
      for (let k = i + 1; k < close; k++) if (top[k] !== '\n') top[k] = ' ';
      i = close;
    }
    const text = top.join('');
    // await authenticate.admin(request): Shopify's library throws a redirect or a 401 for anybody else
    for (const m of text.matchAll(/(?<=[;{}\n]\s*)(?:return\s+|(?:const|let)\s+(?:\{[^{}]*\}|[\w$]+)\s*=\s*)?await\s+((?:[\w$]+\s*\.\s*)?authenticate)\s*\.\s*(?:admin|webhook|flow|pos|fulfillmentService|public\s*\.\s*\w+)\s*\(\s*[\w$.]+\s*\)/g)) {
      if (/^\s*\.\s*catch\b/.test(skel.slice(m.index + m[0].length))) continue;
      const made = names.valueOf(file, m[1].replace(/\s+/g, ''), from) || names.valueOf(file, m[1].split('.')[0].trim(), from);
      if (made && /['"]@shopify\/shopify-app-[\w-]+(?:\/[\w-]+)*['"]/.test(getCode(made.file))) return `${m[1].replace(/\s+/g, '')}()`;
    }
    for (const m of text.matchAll(/(?<=[;{}\n]\s*)(?:return\s+)?(?:await\s+)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*(?=\()/g)) {
      if (/^(?:if|for|while|switch|return|catch|super|console\.\w+)$/.test(m[1])) continue;
      const args = argsOf(skel, m.index + m[0].length);
      // return editOrder(id, req): the check is in there
      if (/^return\b/.test(m[0]) && args.some(([a, b]) => /^(?:c|ctx|context|contextValue|req|request|event)$/.test(skel.slice(a, b)))) {
        const inner = names.valueOf(file, m[1], from);
        const made = inner && (inner.method ? methodAt : functionAt)(getSkeleton(inner.file), inner.from);
        const id = inner && `${relOf(inner.file)}:${inner.from}`;
        if (!made || asserting.has(id)) continue;
        asserting.add(id);
        const verdict = body(inner.file, made.from, made.to + 1);
        asserting.delete(id);
        if (verdict.checked) return `${m[1]}()`;
        continue;
      }
      const nth = args.findIndex(([a, b]) => { const arg = skel.slice(a, b); return CALLER_VALUE.test(arg) || known.some(k => new RegExp(`^(?:${k})$`).test(arg)); });
      if (nth === -1) continue;
      const value = names.valueOf(file, m[1], from);
      const fn = value && (value.method ? methodAt : functionAt)(getSkeleton(value.file), value.from);
      const param = fn && paramsOf(getSkeleton(value.file), fn)[nth];
      const key = value && `${relOf(value.file)}:${value.from}`;
      if (!param || !/^[\w$]+$/.test(param) || asserting.has(key) || (fn.async && !/^await\b/.test(m[0]))) continue;
      asserting.add(key);
      const verdict = body(value.file, fn.from, fn.to + 1, { more: [param.replace(/\$/g, '\\$')] });
      asserting.delete(key);
      if (verdict.checked) return `${m[1]}()`;
    }
    return null;
  };

  let nested = 0; // definitions being read, one inside the other
  let switchedOff = []; // the parameters of a function that makes a middleware which are false in this call
  let inHook = false; // judging a hook of Fastify
  /** An async hook goes on when it returns: its `return;` is what next() is elsewhere, unless it has answered just before. */
  const asHook = (file, fn) => {
    const skel = getSkeleton(file);
    const text = skel.slice(fn.from, fn.to);
    if (!/(?<![\w$.])return\s*;/.test(text) || /\b(?:next|done)\b/.test(skel.slice(...fn.params))) return [file, fn];
    const own = innerFunctions(skel, fn);
    const places = [...text.matchAll(/(?<![\w$.])return;/g)].map(m => fn.from + m.index)
      .filter(at => !own.some(([a, b]) => a < at && at < b) && !/\b(?:reply|res|response)\b[^;{}]*;\s*$/.test(skel.slice(Math.max(fn.from, at - 300), at)));
    if (!places.length) return [file, fn];
    const made = withText(file, (t) => places.reduce((x, at) => x.slice(0, at) + 'next();' + x.slice(at + 7), t));
    asHook.done.add(made);
    return [made, fn];
  };
  asHook.done = new WeakSet();

  /** A function that is a middleware, or that makes one: () => async (c, next) => { ... }. */
  const middlewareFunction = (file, fn, depth, more, made = []) => {
    // (err, req, res, next) => ...: it runs when something has gone wrong before, and never else
    if (paramsOf(getSkeleton(file), fn).length === 4 && /^_?e(?:rr(?:or)?|x|xception)?$/i.test(paramsOf(getSkeleton(file), fn)[0])) return { state: 'open' };
    const { own, helper, orOpen, ...verdict } = readMiddleware(file, fn, depth, more, made);
    if (!own) return verdict;
    const skel = getSkeleton(file);
    const params = paramsOf(skel, fn);
    const last = params.at(-1) || '';
    const next = last[0] === '{' ? (/\b(?:next|resolve)\b/.test(last) ? ['next', 'resolve'] : []) : params.length > 1 && /^[\w$]+$/.test(last) && !(inHook && params.length < 3) ? [last] : [];
    if (!next.length && !inHook && !/(?<![\w$])next\s*\(/.test(skel.slice(fn.from, fn.to))) return verdict;
    const around = wayAround({
      file, skel: skel.slice(fn.from, fn.to + 1), code: getCode(file).slice(fn.from, fn.to + 1), base: fn.from, project,
      goal: inHook && !next.length ? 'end' : 'next', next: next.length ? next : ['next'], given: made, empty: switchedOff, callers: more, trusted: trustedName(helper), everyPath: !verdict.covers, prove: true
    });
    if (around?.why && orOpen) return { state: 'open' };
    // a Fastify hook that refuses for something else, if (!req.headers['accept-language']): its name says nothing more
    const refuses = inHook && !next.length && verdict.state === 'other' && /\.\s*(?:code|status)\s*\(\s*[45]\d\d\b|\bthrow\b/.test(skel.slice(fn.from, fn.to));
    if (around?.why) return !refuses && (verdict.why || /^(?:other|open)$/.test(verdict.state)) ? verdict : { ...verdict, state: 'partly', doubted: true, why: `${relOf(file)}:${lineAt(getCode(file), around.at)} lets a request go on without a caller being known` };
    // if (req.cookies.nonce !== req.headers['x-nonce']) refuse: it is decided, but not by who is calling
    if (verdict.state === 'checked' && around?.unproven !== undefined) return { ...verdict, state: 'partly', doubted: true, why: `${relOf(file)}:${lineAt(getCode(file), around.unproven)} can be reached without a check that says who is calling` };
    return verdict.state !== 'checked' && around?.proven && !/while the secret is not set/.test(verdict.why || '') ? { state: 'checked', covers: verdict.covers } : verdict;
  };
  /** The parameters of a function that makes a middleware, and what it works out from them. */
  const madeFrom = (skel, fn, at) => {
    const out = paramsOf(skel, fn).flatMap(p => p[0] === '{' ? patternBindings(p) : [p.replace(/^\.\.\./, '')]);
    for (const m of skel.slice(fn.from, at).matchAll(/\b(?:const|let|var)\s+(\{[^=;]*\}|[A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=(?![=>])\s*([^;\n]*)/g)) {
      if (out.some(n => new RegExp(`(?<![\\w$.])${escapeRe(n)}(?![\\w$])`).test(m[2]))) out.push(...patternBindings(m[1]));
    }
    return out.filter(n => /^[\w$]+$/.test(n));
  };
  const readMiddleware = (file0, fn0, depth, more, before) => {
    const [file, fn] = inHook && !asHook.done.has(file0) ? asHook(file0, fn0) : [file0, fn0];
    const moduleList = (name) => {
      const value = names.valueOf(file, name, fn.from);
      return value ? names.textsOf(value.file, value.from, value.to) : null;
    };
    const skel = getSkeleton(file);
    const code = getCode(file);
    const own = innerFunctions(skel, fn);
    const inner = [...skel.slice(fn.from, fn.to).matchAll(/(?:\breturn\s+|^\s*)(?=(?:async\b|function\b|[(<]|[A-Za-z_$][\w$.]*\s*(?:<[^()]*>\s*)?\())/g)]
      .map(m => fn.from + m.index + m[0].length)
      // Only what the function itself returns, not a function inside it
      .filter(at => !own.some(([a, b]) => a < at && at < b));
    for (const at of inner) {
      const made = functionAt(skel, at);
      if (made && paramsOf(skel, made).length >= 1 && made.to <= fn.to + 1 && (paramsOf(skel, made).length >= 2 || !paramsOf(skel, fn).some(p => /^(?:c|ctx|context|req|request|event|opts|\{[\s\S]*\bnext\b[\s\S]*\})$/.test(p)))) return middlewareFunction(file, made, depth, more, [...before, ...madeFrom(skel, fn, at)]);
      // return createMiddleware(async (c, next) => ...), return jwt({ secret })
      const call = !made && skel.slice(at).match(/^[A-Za-z_$][\w$.]*\s*(?:<[^()]*>\s*)?\(/);
      if (call && !/^(?:await|resolve)\b|(?:^|\.\s*)next\b/.test(call[0]) && paramsOf(skel, fn).length < 2 && !paramsOf(skel, fn).some(p => /^(?:c|ctx|context|event|opts|input|\{[\s\S]*\bresolve\b[\s\S]*\})$/.test(p))) {
        const end = at + call[0].length;
        const verdict = expression(file, at, argsEnd(skel, end - 1), depth + 1, more);
        if (verdict.state !== 'other') return verdict;
      }
    }
    const from = fn.from;
    const to = fn.to + 1;
    // (req, res, next) => req.user ? next() : res.sendStatus(401)
    const choice = skel.slice(from, to).match(/^\s*(?:\{\s*return\s+)?\(?(!\s*)?\(?\s*(?:req|request|ctx|c)\s*\??\.\s*([\w$.?\s]+?)\s*(?:\(\s*\)\s*)?\)?\s*\?(?![.?])\s*([^?:]*?)\s*:\s*([^?:]*?)\s*;?\s*\}?\s*$/);
    if (choice && CALLER_WORD.test(choice[2].replace(/[\s?]/g, ''))) {
      const [passes, refuses] = choice[1] ? [choice[4], choice[3]] : [choice[3], choice[4]];
      if (/^(?:next\s*\(\s*\)|[\w$]+\s*\(\s*req\s*,\s*res\s*(?:,\s*next\s*)?\))$/.test(passes) && /\b40[13]\b|\bredirect\s*\(/.test(refuses)) return { state: 'checked', own: true };
    }
    // if (req.user && (await allowed(req.user))) return next(); return res.status(403).end();
    const steps = paramsOf(skel, fn).length === 3 ? guestBranches(skel.slice(from, to)) : [];
    const onward1 = steps.filter(s => /(?<![\w$.])next\s*\(/.test(s.branch));
    if (onward1.length && [...skel.slice(from, to).matchAll(/(?<![\w$.])next\s*\(/g)].every(m => onward1.some(s => s.index < m.index && m.index < s.index + s.length))) {
      const signedIn = (s) => /^\s*(?:!!\s*)?(?:req|request)\s*\??\.\s*(?:session\s*\??\.\s*)?(?:user|userId|currentUser|account|loggedIn|isLoggedIn|isAuthenticated\s*\(\s*\))\s*(?:&&(?![\s\S]*\|\|)[\s\S]*)?$/.test(s.test);
      // if (!permissions.length) return next(): up to what the call gives, see passesWith()
      const byCall = (s) => /^\s*!\s*[\w$]+(?:\s*\??\.\s*length)?\s*$/.test(s.test);
      const rest = skel.slice(from, to).slice(Math.max(...steps.map(s => s.index + s.length)));
      const refusal = code.slice(to - rest.length, to);
      if (onward1.every(s => signedIn(s) || byCall(s)) && onward1.some(signedIn) && /\b40[13]\b|\bredirect\s*\(|\bthrow\b/.test(refusal)) return { state: 'checked', own: true, byCall: onward1.some(byCall) };
    }
    // if (!req.loggedIn) { return notAllowed(req, res); } next();  who has no user never gets to next()
    for (const { index, test, branch } of steps) {
      if (!SIGNED_IN.test(test) || /(?<![\w$.])next\b/.test(skel.slice(from, from + index))) continue;
      if (/(?<![\w$.])next\b/.test(branch)) continue;
      if (/\breturn\b[^;{}]*;?\s*\}?\s*$/.test(branch) && /(?<![\w$.])res\b/.test(branch)) return { state: 'checked', own: true };
    }
    // handle = (input) => handleRequest(input): the hook is that function
    const given = paramsOf(skel, fn)[0];
    const onward = given && depth < 4 && skel.slice(from, to).match(new RegExp(`(?:\\breturn\\s+|^\\s*)(?:await\\s+)?([A-Za-z_$][\\w$]*)\\s*\\(\\s*(?:${/^\w+$/.test(given) ? given : '(?!)'}|\\{\\s*event\\s*,\\s*resolve\\s*\\})\\s*\\)\\s*;?\\s*\\}?\\s*$`));
    if (onward && !/^(?:next|resolve)$/.test(onward[1])) {
      const value = names.valueOf(file, onward[1], from);
      const made = value && functionAt(getSkeleton(value.file), value.from);
      if (made) return middlewareFunction(value.file, made, depth + 1, more);
    }
    if (paramsOf(skel, fn).length === 3 && looksIfGiven(skel.slice(from, to))) return { state: 'open' };
    const verdict = body(file, from, to, { middleware: true, more });
    const text = code.slice(from, to);
    const covers = pathScope(skel.slice(from, to), text, moduleList);
    if (verdict.checked) {
      const lets = letsPast(skel.slice(from, to).replace(OPTS_NEXT, x => ' '.repeat(x.length)));
      return lets === 'all' ? { state: 'open' } : lets === 'some' ? { state: 'partly', covers, doubted: true, own: true } : { state: 'checked', covers, leaves: methodsLeftOut(skel.slice(from, to), text, GOES_ON), own: true, helper: verdict.helper };
    }
    // if (!req.auth) return next(); before the doubtful check: nobody has to sign in for it
    if (verdict.doubt && letsPast(skel.slice(from, to).replace(OPTS_NEXT, x => ' '.repeat(x.length))) === 'all') return { state: 'open' };
    // Path conditions make a check conditional, which `covers` already describes
    if (verdict.doubt && covers) return { state: 'checked', covers };
    if (verdict.doubt) return { state: 'partly', why: verdict.doubt, doubted: true, own: true };
    // What runs after next() is about the answer, not about the caller
    const last = Math.max(...[...skel.slice(from, to).replace(OPTS_NEXT, x => ' '.repeat(x.length)).matchAll(/(?<![\w$.])(?:next|resolve)(?![\w$:])/g)].map(m => m.index), -1);
    // return requireUser()(c, next)
    const passed = text.match(/\breturn\s+(?:await\s+)?(?=([A-Za-z_$][\w$.]*)\s*(\([^()]*\))?\s*\(\s*[\w$]+\s*,\s*next\s*\)\s*;?\s*\}?\s*$)/);
    if (passed) {
      const at = from + passed.index + passed[0].length;
      const inner = expression(file, at, at + passed[1].length + (passed[2] || '').length, depth + 1, more);
      const early = /(?<![\w$.])next\s*\(/.test(skel.slice(from, at));
      if (inner.state === 'checked' && early) return { state: /verif|valid|authenticat/i.test(skel.slice(from, at)) ? 'checked' : 'partly', covers };
      if (inner.state !== 'open') return inner;
    }
    const upTo = last === -1 ? to - from : last;
    let said = text;
    for (const m of skel.slice(from, to).matchAll(LOGGED)) said = said.slice(0, m.index) + blanked(m[0]) + said.slice(m.index + m[0].length);
    // It hands the request to something else, or answers it
    if (last === -1 && paramsOf(skel, fn).length > 1 && !(inHook && fn.async && leavesReplyAlone(skel.slice(from, to), paramsOf(skel, fn)[1]))) {
      // (req, reply, done) => { ...; done(); }
      return { state: 'other', own: inHook || new RegExp(`(?<![\\w$.])${escapeRe(paramsOf(skel, fn)[2] || 'next')}\\s*\\(`).test(skel.slice(from, to)) };
    }
    // if (ctx.user && ctx.user.blocked) { ctx.status = 403; return; }: a guest never gets in there
    const guest = withoutSignedIn(skel.slice(from, to));
    if (guest !== skel.slice(from, to)) said = said.split('').map((c, i) => (guest[i] === skel[from + i] ? c : guest[i])).join('');
    if (REFUSES.test(said.slice(0, upTo)) && CALLER.test(skel.slice(from, from + upTo))) return { state: 'partly', covers, own: true };
    if (REFUSES.test(said.slice(0, upTo)) && CONTEXT_CALLER.test(said.slice(0, upTo))) return { state: 'partly', covers, own: true, orOpen: true };
    // It answers "not signed in" to somebody, on grounds that could not be read
    if (/\bUNAUTHORIZED\b|\bUnauthorized\w*\s*\(|\bstatus\w*\s*[(:=]\s*401\b/.test(said.slice(0, upTo))) return { state: 'partly', covers, own: true };
    // Nothing here looks like a check, but it may turn somebody away in a form not known here
    return paramsOf(skel, fn).length === 3 && !turnsNobodyAway(skel.slice(from, to)) ? { state: 'open', unsure: true, own: /\b40[13]\b|\bunauthori[sz]ed\b|\breject\s*\(|\bredirect\s*\(|\bnew\s+[\w$.]*Error\s*\(/i.test(said) && /\b(?:headers?|cookies|authorization|sessions?)\b|jwt|token|\breq(?:uest)?\s*\.\s*(?:user|member|account|api_?key|header|get)\b/i.test(skel.slice(from, to)) } : { state: 'open' };
  };
  const argsEnd = (skel, open) => { const args = argsOf(skel, open); return (args.length ? args[args.length - 1][1] : open + 1) + 1; };

  /** The verdict on protect({ publicPaths: [...] }), for the paths named in that call. */
  const leavingOut = (file, open, verdict) => {
    const skel = getSkeleton(file);
    if (open === -1 || !/^(?:checked|partly)$/.test(verdict.state)) return verdict;
    const args = argsOf(skel, open);
    const options = args.filter(([a]) => skel[a] === '{').flatMap(([a]) => propertiesOf(skel, getCode(file), a)).filter(o => LEAVES_OUT.test(o.key));
    if (!options.length) return verdict;
    let complete = true;
    const patterns = [];
    for (const o of options) {
      const value = skel[o.from] === '[' ? { file, from: o.from } : names.valueOf(file, skel.slice(o.from, o.to), o.from);
      const list = value && getSkeleton(value.file)[value.from] === '[' ? argsOf(getSkeleton(value.file), value.from).map(([a, b]) => names.textOf(value.file, a, b)) : [null];
      if (list.includes(null)) complete = false;
      patterns.push(...list.filter(Boolean).map(asPattern));
    }
    const inner = verdict.covers;
    return { ...verdict, covers: (path, below) => {
      if (patterns.some(p => p.test(path))) return false;
      if (!complete) return null;
      return inner ? inner(path, below) ?? (inner.byList ? true : null) : true;
    } };
  };

  /**
   * Whether a middleware made by this call lets everybody pass because of what it is given:
   *   checkPermission(NONE), requireRole([]), guard({ ... }) with `if (!permissions.length) return next();` inside.
   * 'open', 'maybe' when that cannot be told, or null when nothing of the kind is there.
   */
  const passesWith = (file, callee, at, args) => {
    const value = names.valueOf(file, callee, at);
    const skel = value ? getSkeleton(value.file) : '';
    const fn = value && (value.method ? methodAt : functionAt)(skel, value.from);
    if (!fn) return null;
    const params = argsOf(skel, fn.params[0]).map(([a, b]) => ({ name: (skel.slice(a, b).match(/^[A-Za-z_$][\w$]*/) || [''])[0], rest: skel.startsWith('...', a) ? skel.slice(a + 3, b).match(/^[\w$]+/)?.[0] : null, preset: skel.slice(a, b).match(/^[^={]*=(?![=>])\s*/)?.[0].length, from: a, to: b }));
    const text = skel.slice(fn.from, fn.to + 1);
    /** The texts a name of the function stands for: a list, null when unknown, undefined when it has nothing to do with the parameters. */
    const known = (name, depth = 0) => {
      const i = params.findIndex(p => p.name === name || p.rest === name);
      if (i !== -1) {
        const p = params[i];
        if (p.rest) { const all = args.slice(i).map(r => textsGiven(file, r)); return all.includes(null) ? null : all.flat(); }
        if (args[i]) return textsGiven(file, args[i]);
        return p.preset ? textsGiven(value.file, [p.from + p.preset, p.to]) : [];
      }
      const set = depth < 3 && new RegExp(`\\b(?:const|let|var)\\s+${escapeRe(name)}\\s*(?::[^=;]*)?=\\s*`).exec(text);
      if (!set) return undefined;
      const from = fn.from + set.index + set[0].length;
      const to = expressionEnd(skel, from);
      const source = [...skel.slice(from, to).matchAll(/(?<![\w$.])[A-Za-z_$][\w$]*/g)].map(m => known(m[0], depth + 1)).find(x => x !== undefined);
      if (!source) return source;
      const without = [...skel.slice(from, to).matchAll(/!==?\s*([A-Za-z_$][\w$.]*|(['"])\s*\2)/g)].map(m => names.textOf(value.file, from + m.index + m[0].length - m[1].length, from + m.index + m[0].length));
      if (/\.\s*filter\s*\(/.test(skel.slice(from, to)) && (without.length !== 1 || without[0] === null)) return null;
      return source.filter(x => !without.includes(x));
    };
    let out = null;
    for (const m of text.matchAll(/\bif\s*\(((?:[^()]|\([^()]*\))*)\)\s*\{?\s*(?:return\s+)?next\s*\(\s*\)/g)) {
      const test = m[1].trim();
      const start = fn.from + m.index + m[0].indexOf(m[1]) + (m[1].length - m[1].trimStart().length);
      const empty = test.match(/^!\s*([\w$]+)(?:\s*\??\.\s*length)?$/) || test.match(/^([\w$]+)\s*\.\s*length\s*={2,3}\s*0$/);
      const same = test.match(/^([\w$]+)\s*={2,3}\s*([\s\S]+)$/);
      const name = (empty || same)?.[1];
      const texts = name ? known(name) : undefined;
      if (texts === undefined) {
        if (name && !/^(?:req|request|ctx|res)$/.test(name)) out = 'maybe';
        // `if (options.optional) return next()`: about the parameters, in a form not known here
        const words = [...test.matchAll(/(?<![\w$.])[A-Za-z_$][\w$]*/g)].map(x => x[0]);
        if (words.length && words.every(w => params.some(p => p.name === w || p.rest === w))) out = 'maybe';
        continue;
      }
      if (texts === null) { out = 'maybe'; continue; }
      const other = same ? names.textOf(value.file, start + test.length - same[2].length, start + test.length) : null;
      if (same && other === null) out = 'maybe';
      else if (empty ? !texts.length : texts.length === 1 && texts[0] === other) return 'open';
    }
    return out;
  };
  let given = null; // what the arguments of the judged call stand for, when it is written in a function of the project
  const textsGiven = (file, [from, to]) => {
    const own = given?.(file, from, to);
    if (own !== undefined) return own;
    if (/^\[\s*\]$/.test(getSkeleton(file).slice(from, to))) return [];
    return names.textsOf(file, from, to);
  };

  /** The parameters of a function that have nothing in them in this call: left out, [], false, or { required = false } = {}. */
  const emptyIn = (home, fn, file, args) => {
    const [there, here] = [getSkeleton(home), getSkeleton(file)];
    const isEmpty = (text) => /^(?:false|null|undefined|0|\[\s*\])$/.test(text.trim());
    return argsOf(there, fn.params[0]).flatMap(([a, b], i) => {
      const text = there.slice(a, b);
      const arg = args[i] && here.slice(...args[i]).trim();
      if (text.startsWith('...')) return arg === undefined ? [text.slice(3).match(/^[\w$]*/)[0]] : [];
      if (text[0] !== '{') return isEmpty(arg ?? (/=(?![=>])([\s\S]*)$/.exec(text)?.[1] || 'undefined')) ? [text.match(/^[\w$]*/)[0]] : [];
      if (arg !== undefined && arg[0] !== '{') return [];
      const set = arg ? propertiesOf(here, getCode(file), args[i][0]) : [];
      if (set.some(p => p.key === '...')) return [];
      return argsOf(there, a).flatMap(([x, y]) => {
        const [, key, name = key, preset = 'undefined'] = /^([\w$]+)\s*(?::\s*([\w$]+))?\s*(?:=\s*([\s\S]*))?$/.exec(there.slice(x, y)) || [];
        const own = set.find(p => p.key === key);
        return key && isEmpty(own ? (own.method ? '' : here.slice(own.from, own.to)) : preset) ? [name] : [];
      });
    }).filter(Boolean);
  };

  /** Judges the expression in [from, to): a function, a name, a call that makes a middleware, or a list of them. */
  const expression = (file, from, to, depth = 0, more = []) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const spread = skel.startsWith('...', from) ? 3 : 0;
    if (spread) return expression(file, from + spread, to, depth + 1, more);
    const text = skel.slice(from, to).trim();
    if (!text || depth > 5) return { state: 'other' };
    if (text[0] === '(' && closeOf(skel, from) >= to - 1) return expression(file, from + 1, closeOf(skel, from), depth + 1, more);
    const either = sometimes(file, from, to, depth, more);
    if (either) return either;
    if (text[0] === '[') return all(argsOf(skel, skel.indexOf('[', from)).map(([a, b]) => expression(file, a, b, depth + 1, more)));
    if (extraAuth && extraAuth.test(text)) return { state: 'checked' };
    const fn = functionAt(skel, from);
    if (fn) {
      // (c, next) => jwt({ secret: c.env.JWT_SECRET })(c, next), { const auth = jwt({ ... }); return auth(c, next); }
      const inner = skel.slice(fn.from, fn.to + 1);
      const [ctx, next] = paramsOf(skel, fn);
      if (/^[\w$]+$/.test(ctx || '') && /^[\w$]+$/.test(next || '')) {
        const handed = `\\(\\s*${escapeRe(ctx)}\\s*,\\s*${escapeRe(next)}\\s*\\)\\s*;?\\s*\\}?\\s*$`;
        const made = new RegExp(`^\\s*(?:\\{\\s*)?(?:(?:const|let)\\s+([\\w$]+)\\s*=|return\\b)?\\s*(?:await\\s+)?(?=[A-Za-z_$][\\w$.]*\\s*\\()`).exec(inner);
        const open = made ? inner.indexOf('(', made[0].length) : -1;
        const end = open === -1 ? -1 : closeOf(inner, open) + 1;
        const after = end === -1 ? '' : inner.slice(end);
        const tail = made?.[1] ? new RegExp(`^\\s*;?\\s*return\\s+(?:await\\s+)?${escapeRe(made[1])}\\s*${handed}`) : new RegExp(`^\\s*${handed}`);
        if (end !== -1 && tail.test(after)) return expression(file, fn.from + made[0].length, fn.from + end, depth + 1, more);
      }
      return middlewareFunction(file, fn, depth, more);
    }
    const head = text.match(/^(?:await\s+|new\s+)?([A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*)\s*(<[^()]*>\s*)?(\()?/);
    if (!head) return { state: 'other' };
    const callee = head[1].replace(/[\s?]+/g, '');
    const open = head[3] ? skel.indexOf('(', skel.indexOf(head[1], from) + head[1].length) : -1;
    const args = open === -1 ? [] : argsOf(skel, open);
    let own = code.slice(from, to);
    // expressjwt(options), with const options = { credentialsRequired: false }
    for (const [a, b] of args) {
      const name = skel.slice(a, b).trim();
      const value = /^[A-Za-z_$][\w$]*(?:\.[\w$]+)?$/.test(name) ? names.valueOf(file, name, a) : null;
      if (value && getSkeleton(value.file)[value.from] === '{') own += ` ${getCode(value.file).slice(value.from, value.to)}`;
    }
    const [first, ...members] = callee.split('.');

    const packaged = names.packagesOf(file).get(first);
    // asyncHandler(async (req, res, next) => ...) of a package: errors go to next()
    if (packaged && /^(?:express_?)?(?:async_?(?:handler|wrap(?:per)?|middleware|error\w*)|catch_?(?:async|errors?)\w*|wrap_?async|try_?catch)$/i.test(callee) && args.length === 1 && functionAt(skel, args[0][0])) return { where: null, ...expression(file, ...args[0], depth + 1, more) };
    // const app = require('fastify')(); app.signedIn is what app.decorate('signedIn', ...) has put there
    if (packaged && !names.bindingsOf(file).has(first) && !(inHook && members.length && decoration(members.at(-1)))) {
      const known = packages({ ...packaged, name: packaged.name === '*' || packaged.name === null ? members[0] || packaged.name : packaged.name }, own);
      if (known === 'inner') return all(args.map(([a, b]) => expression(file, a, b, depth + 1, more)));
      // createMiddleware().middleware([auth]).server(async ({ next }) => ...)
      if (known === 'chain') {
        const parts = open === -1 ? [] : chainFrom(skel, closeOf(skel, open) + 1).calls.filter(c => c.at < to && /^(?:server|middleware)$/.test(c.name));
        return all(parts.flatMap(c => argsOf(skel, c.open)).map(([a, b]) => expression(file, a, b, depth + 1, more)));
      }
      if (known === 'any') return any(args.map(([a, b]) => expression(file, a, b, depth + 1, more)));
      if (known) return optsOut(own) ? { state: 'open', optedOut: true } : { state: known, unless: unlessPaths(own) };
      // '../init', '@/lib/x': a file of the project that could not be found says nothing
      if (!(args.length && /^(?:compose|sequence)$/.test(callee)) && !AUTH_WORD.test(`${packaged.spec} ${callee}`) && !/^(?:\.|[@~#$]\/|~|#)/.test(packaged.spec)) return { state: 'open' };
    }
    // import { clerkMiddleware as auth } from '@clerk/express'
    if (optsOut(packaged?.name && packaged.name !== '*' ? own.replace(first, packaged.name) : own)) return { state: 'open', optedOut: true };
    // const { expressjwt: jwt } = require('express-jwt'), whatever it is called here
    if (packaged && open !== -1 && !members.length && GUARD_PACKAGES.test(packaged.spec) && /^(?:null|\*|expressjwt|auth)$/.test(packaged.name)) return { state: 'checked', where: null, library: true, unless: unlessPaths(own) };
    if (HARMLESS_NAME.test(callee)) return { state: 'open' };
    // isAuthed.unstable_pipe(({ ctx, next }) => ...): both run
    if (/^(?:unstable_)?pipe$/.test(members[members.length - 1] || '') && open !== -1) {
      const until = from + skel.slice(from).search(/\.\s*(?:unstable_)?pipe\b/);
      return all([expression(file, from, until, depth + 1, more), ...args.map(([a, b]) => expression(file, a, b, depth + 1, more))]);
    }
    // fastify.auth([verifyJwt, verifyApiKey]) of @fastify/auth: one of them is enough, unless told otherwise
    if (inHook && /^auth$/.test(members.at(-1) || '') && args.length && skel[args[0][0]] === '[') {
      const list = argsOf(skel, args[0][0]).map(([a, b]) => expression(file, a, b, depth + 1, more));
      return /\brelation\s*:\s*['"`]and\b/.test(own) ? all(list) : any(list);
    }
    if (members.length < 4) {
      const value = names.valueOf(file, callee, from) || (inHook && members.length ? decoration(members.at(-1)) : null);
      if (value) {
        const key = `${inHook ? 'hook ' : ''}${relOf(value.file)}:${value.from}`;
        if (!memo.has(key)) {
          memo.set(key, { state: 'other' }); // recursion
          const made = (value.method ? methodAt : functionAt)(getSkeleton(value.file), value.from);
          // Read afresh (depth 0): what is kept here must not depend on where it was asked for first
          nested++;
          memo.set(key, nested > 30 ? { state: 'other' } : made ? middlewareFunction(value.file, made, 0, more) : expression(value.file, value.from, value.to, 0, more));
          nested--;
          // let requireAuth = check; if (process.env.OPEN) requireAuth = (req, res, next) => next();
          const there = getSkeleton(value.file);
          const again = value.file === file && !members.length && new RegExp(`\\b(?:let|var)\\s+${escapeRe(first)}(?![\\w$])`).test(there)
            ? [...there.matchAll(new RegExp(`(?<![\\w$.]|\\b(?:let|var)\\s{1,3})${escapeRe(first)}\\s*=(?![=>])\\s*`, 'g'))].map(m => m.index + m[0].length) : [];
          if (/^(?:checked|partly)$/.test(memo.get(key).state) && again.some(at => expression(file, at, expressionEnd(there, at), depth + 1, more).state !== 'checked')) memo.set(key, { state: 'partly', doubted: true, why: `${first} is set again, to something that does not check the caller` });
        }
        const verdict = memo.get(key);
        // requireAuth() that was read, but whose check has a form not known here
        const passes = args.length && /^(?:checked|partly)$/.test(verdict.state) ? passesWith(file, callee, from, args) : null;
        if (!args.length && verdict.byCall) return { ...verdict, state: 'partly', why: `${callee} lets everyone pass under a condition that could not be read` };
        if (passes === 'open') return { state: 'open' };
        if (passes) return { ...verdict, state: 'partly', why: `${callee}() lets everyone pass for some of its arguments, and what it is given here could not be read` };
        if (verdict.state !== 'other') {
          // A function made for this call: requireRole('admin'), or a wrapper around an inline function
          if (verdict.state === 'open' && args.length) {
            const inner = all(args.filter(([a]) => functionAt(skel, a)).map(([a, b]) => expression(file, a, b, depth + 1, more)));
            if (inner.state !== 'open') return inner;
          }
          // requireAuth(false), of a function that checks `if (required && !req.user)`; requireRole() of requireRole(roles = [])
          const made = verdict.state === 'checked' ? (value.method ? methodAt : functionAt)(getSkeleton(value.file), value.from) : null;
          switchedOff = made && open !== -1 ? emptyIn(value.file, made, file, args) : [];
          if (switchedOff.length) {
            const other = middlewareFunction(value.file, made, depth + 1, more);
            switchedOff = [];
            if (other.state !== 'checked') return { ...other, state: 'partly', doubted: true, where: value.file === file ? null : relOf(value.file) };
          }
          return { ...leavingOut(file, open, verdict), unless: unlessPaths(own), where: value.file === file ? null : relOf(value.file) };
        }
      }
    }
    // createMiddleware(async (c, next) => ...), factory.createMiddleware(...), t.middleware(...)
    if (/(?:^|\.)(?:create|define)?_?middleware$|(?:^|\.)create\w*Middleware$|(?:^|\.)(?:compose|sequence|convert|combine)$/i.test(callee) && args.length) {
      return all(args.map(([a, b]) => expression(file, a, b, depth + 1, more)));
    }
    if (NOT_AUTH_MIDDLEWARE.test(text)) return { state: 'open' };
    if (isAuthName(callee)) {
      // module.exports = makeAuth(): the project has it, and what it does could not be read
      // auth.requireAuth, of module.exports = {} without that name: the name is all there is
      const bound = names.bindingsOf(file).get(first);
      const asked = members.length ? callee : /^(?:\*|default)?$/.test(bound?.exported || '') ? null : first;
      const value = bound && asked ? names.valueOf(file, asked, from) : null;
      // exports.requireAuth = ClerkExpressRequireAuth(): a package made it
      const maker = value && /^([A-Za-z_$][\w$]*)[\w$.]*\s*\(/.exec(getSkeleton(value.file).slice(value.from, value.to))?.[1];
      const packed = maker && names.packagesOf(value.file).has(maker) && !names.bindingsOf(value.file).has(maker);
      const home = packed || (bound && asked && !value && /\bmodule\s*\.\s*exports\s*=\s*\{/.test(getSkeleton(bound.file))) ? null : bound;
      if (home) return { state: 'partly', doubted: true, where: relOf(home.file), unless: unlessPaths(own), why: `what ${callee} does could not be read in ${relOf(home.file)}` };
      return { state: 'checked', unless: unlessPaths(own), byName: true };
    }
    return { state: 'other' };
  };

  /**
   * process.env.AUTH ? requireAuth : (req, res, next) => next(), enabled && requireAuth, [requireAuth].filter(() => enabled):
   * a guard that is there under a condition only; null when there is none.
   */
  const sometimes = (file, from, to, depth, more) => {
    const skel = getSkeleton(file);
    if (!/[?&|]|\]\s*\.\s*filter/.test(skel.slice(from, to)) || functionAt(skel, from)) return null;
    const doubtful = (v) => /^(?:checked|partly)$/.test(v.state) ? { state: 'partly', doubted: true, where: null, why: `${skel.slice(from, to).trim().replace(/\s+/g, ' ').slice(0, 60)} is a check only under a condition` } : v;
    const list = skel[from] === '[' ? closeOf(skel, from) + 1 : 0;
    if (list && /^\s*\.\s*filter\s*\(/.test(skel.slice(list, to))) return /^\s*\.\s*filter\s*\(\s*Boolean\s*\)\s*$/.test(skel.slice(list, to)) ? expression(file, from, list, depth + 1, more) : doubtful(expression(file, from, list, depth + 1, more));
    const marks = ternary(skel, from, to);
    if (marks) {
      const both = [[marks[0] + 1, marks[1]], [marks[1] + 1, to]].map(([a, b]) => expression(file, skipSpace(skel, a), b, depth + 1, more));
      if (both.every(v => v.state === 'checked')) return both[0];
      const checked = both.find(v => v.state === 'checked') || both.find(v => v.state === 'partly');
      // On a development machine only
      if (checked?.state === 'checked' && /\bNODE_ENV\b/.test(skel.slice(from, marks[0]))) return checked;
      return doubtful(checked || both.find(v => v.state === 'other') || both[0]);
    }
    const all = splitTop(skel, from, to, '&&');
    if (all.length > 1) return doubtful(expression(file, skipSpace(skel, all.at(-1)[0]), all.at(-1)[1], depth + 1, more));
    return null;
  };

  /** fastify.decorate('authenticate', async (request, reply) => { ... }): what the name stands for, when the project says it once. */
  let decorations = null;
  const decoration = (name) => {
    if (!decorations) {
      decorations = new Map();
      for (const file of project?.filesByRel?.values?.() || []) {
        if (!JS_EXTS.has(file.ext) || isTestSource(file.relative)) continue;
        const skel = getSkeleton(file) || '';
        if (!/\.\s*decorate\b/.test(skel)) continue;
        for (const m of skel.matchAll(/\.\s*decorate\s*(?:<[^()]*>\s*)?\(/g)) {
          const [key, value] = argsOf(skel, m.index + m[0].length - 1);
          const text = key && names.textOf(file, ...key);
          if (text && value) decorations.set(text, [...(decorations.get(text) || []), { file, from: value[0], to: value[1] }]);
        }
      }
    }
    const found = decorations.get(name);
    return found?.length === 1 ? found[0] : null;
  };

  /** Middleware that runs one after the other: one check is enough. */
  const all = (list) => list.find(v => v.state === 'checked' && !v.covers && !v.unless && !v.leaves) || list.find(v => v.state === 'checked') || list.find(v => v.state === 'partly') || list.find(v => v.state === 'other') || { state: 'open' };
  /** some(a, b): one of them is enough to get in. */
  const any = (list) => list.length && list.every(v => v.state === 'checked') ? list[0] : list.some(v => v.state !== 'open') ? { state: 'partly' } : { state: 'open' };

  /** The verdict on the functions inside a wrapper that call the handler given to it. */
  const around = (file, name, at, args, depth) => {
    const value = names.valueOf(file, name, at);
    const fn = value && functionAt(getSkeleton(value.file), value.from);
    if (!fn) return null;
    const skel = getSkeleton(value.file);
    const nth = args.findIndex(([a]) => functionAt(getSkeleton(file), a));
    const param = paramsOf(skel, fn)[nth === -1 ? args.length - 1 : nth];
    const calls = !param || !/^[\w$]+$/.test(param) ? [] : [...skel.slice(fn.from, fn.to).matchAll(new RegExp(`(?<![\\w$.])${param.replace(/\$/g, '\\$')}\\s*\\(`, 'g'))].map(m => fn.from + m.index);
    // methods: { POST: { handler } }
    if (nth === -1) calls.push(...[...skel.slice(fn.from, fn.to).matchAll(/(?:\.\s*|(?<![\w$]))handler\s*\(/g)].map(m => fn.from + m.index));
    const inner = [];
    // makeLoader(options) returns the loader
    const own = innerFunctions(skel, fn);
    for (const m of skel.slice(fn.from, fn.to).matchAll(/\breturn\s+(?=async\b|function\b|\()|^\s*(?=async\b|\()/g)) {
      const at = fn.from + m.index + m[0].length;
      const made = own.some(([a, b]) => a < at && at < b) ? null : functionAt(skel, at);
      if (made && made.to <= fn.to + 1) inner.push(made);
    }
    if (calls.length) for (const m of skel.slice(fn.from, fn.to).matchAll(/(?<![\w$.])(?:async\s+)?(?:function\b|\((?=[^()]*(?:\([^()]*\)[^()]*)*\)\s*(?::[^=;{]+)?=>))/g)) {
      const made = functionAt(skel, fn.from + m.index);
      if (made && made.to <= fn.to && calls.some(c => made.from < c && c < made.to)) inner.push(made);
    }
    if (!inner.length) return null;
    const label = `${name}() (${relOf(value.file)})`;
    let doubt = null;
    for (const made of inner) {
      let verdict = body(value.file, made.from, made.to + 1);
      // const done = await handler(event); await requireUser(event): the work is done by then
      const first = verdict.checked ? calls.filter(c => made.from < c && c < made.to).sort((a, b) => a - b)[0] : undefined;
      if (first !== undefined && !/\breturn\s+(?:await\s+)?$/.test(skel.slice(made.from, first)) && !innerFunctions(skel, made).some(([a, b]) => a < first && first < b) && depthAt(skel, made.from, first) === 1) verdict = body(value.file, made.from, first);
      if (verdict.checked) return { checked: true, helper: label };
      if (verdict.doubt) doubt = `${label} checks the caller, but not provably on every path to the handler; if it does, list its name under "authIdentifiers"`;
    }
    return { checked: false, doubt };
  };

  /** runChain(c, chain, answer) with chain = [requireAuth, ...]: the name of a list of guards that a handler hands on. */
  const guardList = (file, fn) => {
    const own = getSkeleton(file).slice(fn.from, fn.to + 1);
    for (const m of own.matchAll(/[(,]\s*([A-Za-z_$][\w$]*)\s*(?=[,)])/g)) {
      const value = names.valueOf(file, m[1], fn.from + m.index);
      const items = value && getSkeleton(value.file).slice(value.from, value.to).match(/^\s*\[([^\]]*)\]/);
      if (items && items[1].split(',').some(x => isAuthName(x.trim().replace(/\([\s\S]*$/, '')))) return m[1];
    }
    return null;
  };

  /** The verdict on a handler written as a function. */
  const ofFunction = (file, fn, options, depth) => {
    const skel = getSkeleton(file);
    let verdict = body(file, fn.from, fn.to + 1, options);
    const own = skel.slice(fn.from, fn.to + 1);
    // () => listOrders(): what the arrow returns is awaited by whoever calls it
    if (verdict.floating && new RegExp(`^\\s*(?:[\\w$]+\\.)*${escapeRe(verdict.floating)}\\s*\\(`).test(own)) verdict = { ...verdict, floating: null, checked: true, helper: `${verdict.floating}()` };
    if (verdict.checked) return verdict;
    // async (c) => listOrders(c.req.raw): all it does is hand the request over
    const only = own.match(/^\s*(?:\{\s*return\s+)?(?:await\s+)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*(?=\()/);
    const end = only ? closeOf(own, only[0].length) + 1 : -1;
    if (only && /^\s*;?\s*\}?\s*$/.test(own.slice(end))) {
      const at = fn.from + only[0].indexOf(only[1]);
      const onward = handler(file, at, at + only[1].length, options, depth + 1);
      if (onward) return onward;
      // const answer = createHandler({ tokens }); (c) => answer(c.req.raw): made by a function that is not read here
      const given = own.slice(only[0].length + 1, end - 1).trim();
      if (!verdict.doubt && !verdict.late && /^(?:c\.req\.raw|request|req|event)$/.test(given)) return { ...verdict, doubt: `${only[1]}() is given the whole request, and what it does with it could not be read` };
    }
    const list = !verdict.doubt && !verdict.late ? guardList(file, fn) : null;
    if (list) return { ...verdict, doubt: `${list} is run by the handler itself, and whether it is run for every caller could not be read` };
    // return worker.fetch(request): another service answers, and only that one can say who is calling
    if (!verdict.doubt && !verdict.late && FORWARDS.test(own)) return { ...verdict, doubt: 'the request is handed on to another service, and whether that one checks the caller is not visible here' };
    return verdict.demands && !verdict.doubt && !verdict.late ? { ...verdict, doubt: verdict.demands } : verdict;
  };

  /**
   * The verdict on a route handler: a function, a name, or a function handed to a wrapper. null when it cannot be read.
   */
  const handler = (file, from, to, options = {}, depth = 0) => {
    if (depth > 4) return null;
    const skel = getSkeleton(file);
    const text = skel.slice(from, to);
    const fn = functionAt(skel, from) || (options.method && depth === 0 ? methodAt(skel, from) : null);
    if (fn) return ofFunction(file, fn, options, depth);
    const name = text.match(/^\s*([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*(?:\.\s*bind\s*\([\s\S]*\)\s*)?(?:as\s[\s\S]*)?$/);
    if (name) {
      const value = names.valueOf(file, name[1], from);
      if (!value) {
        // const route = createRoute(...); export const action = route.action
        const owner = name[1].includes('.') ? names.valueOf(file, name[1].split('.')[0].trim(), from) : null;
        return owner && /^(?:await\s+)?[A-Za-z_$][\w$.]*\s*[<(]/.test(getSkeleton(owner.file).slice(owner.from)) ? handler(owner.file, owner.from, owner.to, options, depth + 1) : null;
      }
      const made = (value.method ? methodAt : functionAt)(getSkeleton(value.file), value.from);
      if (!made) return handler(value.file, value.from, value.to, options, depth + 1);
      const verdict = ofFunction(value.file, made, options, depth + 1);
      return value.file === file || !verdict.checked ? verdict : { ...verdict, helper: `${value.name}() (${relOf(value.file)})${verdict.helper ? `, ${verdict.helper}` : ''}` };
    }
    const call = text.match(/^\s*(?:await\s+)?([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*(?:<[^()]*>\s*)?\(/);
    if (!call) return null;
    const made = project ? helperAuth(project, extraAuth).wrapper(file, text, getCode(file).slice(from, to)) : null;
    if (made?.checked) return { checked: true, helper: made.label };
    // createAction({ ... }, handler): what the project's own function does before it calls the handler
    const own = made ? null : around(file, call[1].replace(/\s+/g, ''), from, argsOf(skel, skel.indexOf('(', from + call[0].length - 1)), depth);
    if (own?.checked) return own;
    let verdict = own?.doubt ? own : made ? { checked: false, doubt: `${made.label} checks the caller, but not provably on every path to the handler; if it does, list its name under "authIdentifiers"` } : null;
    if (!made && isAuthName(call[1]) && !isIdle(file, call[1].replace(/\s+/g, ''), from) && !optsOut(getCode(file).slice(from, from + call[0].length))) return { checked: true, helper: `${call[1].replace(/\s+/g, '')}()` };
    for (const [a, b] of argsOf(skel, skel.indexOf('(', from + call[0].length - 1))) {
      const inner = handler(file, a, b, options, depth + 1);
      if (inner?.checked) return inner;
      verdict = verdict || inner;
    }
    return verdict;
  };

  /** Judges a hook that lets a request on by returning nothing: Nitro's server/middleware, onRequest, beforeLoad. */
  const hook = (file, fn, options = {}) => {
    const skel = getSkeleton(file).slice(fn.from, fn.to + 1);
    const verdict = body(file, fn.from, fn.to + 1, { ...options, flow: false });
    const covers = pathScope(skel, getCode(file).slice(fn.from, fn.to + 1));
    if (verdict.checked) {
      const goesOn = options.goesOn?.test(skel) ? options.goesOn : GOES_ON.test(skel) ? GOES_ON : LEAVES;
      const lets = letsPast(skel, goesOn);
      const around = lets === 'all' ? null : wayAround({ file, skel, code: getCode(file).slice(fn.from, fn.to + 1), base: fn.from, project, goal: 'end', callers: options.more, trusted: trustedName(verdict.helper), everyPath: !covers });
      if (around?.why) return { state: 'partly', covers, doubted: true, why: `${relOf(file)}:${lineAt(getCode(file), around.at)} lets a request go on without a caller being known` };
      return lets === 'all' ? { state: 'open' } : { state: lets === 'some' ? 'partly' : 'checked', covers, leaves: methodsLeftOut(skel, getCode(file).slice(fn.from, fn.to + 1), goesOn) };
    }
    if (verdict.doubt) return { state: covers ? 'checked' : 'partly', covers, ...(covers ? {} : { why: verdict.doubt }) };
    return { state: 'open' };
  };

  const label = (file, from, to) => functionAt(getSkeleton(file), from) ? 'function' : getSkeleton(file).slice(from, to).trim().replace(/\s+/g, ' ').slice(0, 40);
  const argument = (file, from, to, values = null, { hook = false } = {}) => {
    given = values;
    inHook = hook;
    try { return judged(file, from, to); } finally { given = null; inHook = false; }
  };
  const judged = (file, from, to) => ({ ...expression(file, from, to), label: label(file, from, to), line: lineAt(getCode(file), from), file });

  /** Judges fn as a middleware that is given (context, next), for the method of a class. */
  const asMiddleware = (file, fn, { more = [] } = {}) => middlewareFunction(file, fn, 0, more);

  /**
   * withAccount(fn), of const withAccount = (fn) => async (req, res) => { ...; return fn(req, res); }: true when it calls
   * the handler only for somebody it knows.
   */
  const wraps = (file, from) => {
    const skel = getSkeleton(file);
    const callee = /^\s*([A-Za-z_$][\w$.]*)\s*\(/.exec(skel.slice(from, from + 200));
    const value = callee && names.valueOf(file, callee[1], from);
    const there = value && getSkeleton(value.file);
    const handedBack = (fn) => {
      const back = there[fn.from] === '{' ? /\breturn\s+(?=async\b|function\b|\()/.exec(there.slice(fn.from, fn.to)) : null;
      return functionAt(there, back ? fn.from + back.index + back[0].length : fn.from);
    };
    let outer = value && (value.method ? methodAt : functionAt)(there, value.from);
    let open = callee ? from + callee[0].length - 1 : -1;
    // withRole('admin')(fn)
    const second = outer ? skipSpace(skel, closeOf(skel, open) + 1) : -1;
    if (skel[second] === '(') { outer = handedBack(outer); open = second; }
    if (!outer) return false;
    const params = paramsOf(there, outer);
    const at = argsOf(skel, open).findLastIndex(([a, b]) => functionAt(skel, a) || /^[\w$.]+$/.test(skel.slice(a, b).trim()));
    const inner = handedBack(outer);
    if (!inner || !/^[\w$]+$/.test(params[at] || '')) return false;
    return Boolean(wayAround({
      file: value.file, skel: there.slice(inner.from, inner.to + 1), code: getCode(value.file).slice(inner.from, inner.to + 1), base: inner.from, project,
      goal: 'next', next: [params[at]], everyPath: true, prove: true
    })?.proven);
  };

  return { argument, handler, hook, wraps, asMiddleware, body, names, all, extraAuth, isAuthName };
}
