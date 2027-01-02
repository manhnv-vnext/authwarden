import { getCode, getSkeleton } from '../utils/fileContext.js';
import { LOOKUP_ARGS, patternBindings } from './authContext.js';
import { BOOKKEEPING, DB_WRITE } from './helperAuth.js';
import { argsOf, closeOf, escapeRe, expressionEnd, functionAt, jsNames, methodAt, paramsOf, propertiesOf, relOf, skipSpace } from './frameworks/jsSource.js';

/**
 * Follows a JavaScript / TypeScript function statement by statement, and says whether a request can come
 * through it although nothing has told who is calling:
 *
 *   if (!req.user) { res.status(401).json({}); }  next();             there is no return
 *   try { req.user = verify(token); } catch (e) { log(e); }  next();  the error is lost
 *   if (!session) { if (wantsHtml) return redirect('/login'); }       everybody else goes on
 *
 * bodyEnforces() finds a check; this looks at the ways around it. A value is one of
 *   'caller'  says who is calling, and is empty for somebody unknown: await getUser(token), req.user
 *   'fails'   says what went wrong, and is empty for a known caller: { error } of such a call
 *   'raw'     what the request says about itself: a header, a decoded token
 *   'always'  never empty: { id: 'guest' }        'empty'   null, undefined, false
 *   'given'   depends on how the function was made: requireAuth(options)
 *   'path'    the path      'method'      'dev'  whether this is a development machine
 *   'holder'  an object that is always there, with the caller in it: { data } of Supabase, auth() of Clerk
 *   'promise' the caller, once it is awaited
 *   'other'
 */
const MAX_DEPTH = 40;
const MAX_STEPS = 6000;
const MAX_CALLS = 3;

const CALLER_PART = /^(?:(?:is|has|get)_?)?(?:(?:current|auth|authed|authenticated|logged_?in|signed_?in|session|request|acting|jwt|token|db|the|found?|verified|valid|remote|api)_?)?(?:user|users|session|auth|account|member|principal|identity|viewer|caller|actor|accountability|claims|payload|jwt|permissions?|abilit(?:y|ies)|roles?|scopes?|admin|staff|owner|tenant|workspace|organi[sz]ation|team|customer|credentials?|uid|decoded(?:token)?|token_?(?:data|info|payload)|api_?(?:key|token)_?(?:data|record|info)|logged_?in|signed_?in|authenticated|authorized|authorised|allowed|permitted)(?:_?(?:id|name|info|data|context|ctx|email|type|record|row|doc|object|obj|result))?$/i;
// What tells one caller from another, for a proof: not a cart, a tenant or a form token
const IDENTITY_PART = /^(?:(?:is|has|get)_?)?(?:(?:current|auth|authed|authenticated|logged_?in|signed_?in|session|request|acting|jwt|token|db|verified|valid|remote|api)_?)?(?:user|auth|account|member|principal|identity|viewer|caller|actor|accountability|claims|jwt|permissions?|abilit(?:y|ies)|roles?|scopes?|admin|staff|credentials?|uid|decoded(?:token)?|token_?(?:data|info|payload)|logged_?in|signed_?in|authenticated|authorized|authorised|passport)(?:_?(?:id|name|info|data|context|ctx|email|type|record|row|doc|object|obj|result))?$/i;
const CREDENTIAL_PART = /auth|token|jwt|api_?key|access_?key|^x_?key$|secret|signature|credential|sess|^sid$|bearer|password/i;
const NOT_AN_IDENTITY = /csrf|xsrf|captcha|origin|host|tenant|nonce|consent|locale/i;
// What a session keeps for somebody who has not signed in
const NOT_SIGNED_IN = /cart|basket|flash|views?(?![a-z])|visit|(?<!ac)count|lang|theme|return|redirect|referr|next|captcha|step|stage|wizard|otp|pending|2fa|mfa|two_?factor|te?mp|draft|messages?$|msg|error|cookie|plan|order|checkout|guest|anonymous|state|verifier|challenge|reset|attempt|expires|created|started|selected|form|age_?verified/i;
// A guard that sends strangers away to sign in, or that is named for it
const SENDS_TO_SIGN_IN = /\b401\b|unauthori[sz]ed|unauthenticated|\bredirect\w*\s*\([^;]*(?:log|sign)[-_]?in/i;
const NAMED_FOR_IT = /auth(?!or(?!i))|logged_?in|signed_?in|login/i;
const RAW_PART = /^(?:headers?|cookies?|signed_?cookies|authorization|auth_?header|authorization_?header|bearer|bearer_?token|raw_?token|raw_?headers)$/i;
// req.api_key.id: the record that was found for the key
const RECORD_OF_KEY = /^(?:req|request|ctx|context|c)\??\.api_?key\??\.(?:_?id|user_?id|owner|role|roles|scopes?|permissions?)$/i;
const SAID_PART = /^(?:body|query|params|payload|search_?params|input|args|data|form)$/i;
const FAIL_PART = /^(?:\w*error\w*|\w*err|e|denied|denial|failure|fail|failed|refused|refusal|rejected|rejection|unauthorized|forbidden|response|redirect|problem|issue|reason|deny|blocked|\w*Response)$/i;
const TOKEN_NAME = /^(?:\w*token|\w*api_?key|\w*secret|\w*signature|key|credential)$/i;
// verifyToken(), requireRole(), checkAccess(), hasPermission(), auth(), findByApiKey(), can()
const ASKS = /auth|session|user|token|jwt|jws|permi|access|role|\bacl|admin|member|api_?key|signature|secret|credential|logged_?in|signed_?in|login|allow|verif|valid|identity|principal|account|guard|polic(?:y|ies)|\bcan(?=[A-Z_]|$)|owner|protect|rbac|abilit|scope|caller|viewer|actor|entitle|safe_?equal|compare/i;
const ASKS_ELSE = /captcha|turnstile|csrf|xsrf|rate_?limit|throttl|origin|user_?agent|schema|\bvalidat(?:e|or|ion)(?:_?(?:body|input|request|query|params|schema|result))?$|password|email|locale|optional|maybe|\bparse|content|mime/i;
const READS_HEADER = /^(?:header|get_?(?:request_?)?headers?|get_?(?:signed_?)?cookies?|parse_?cookies?|cookie|cookies)$|(?:^|_)(?:extract|parse|read|pick)(?!_?(?:session|user))\w*|from_?(?:header|request|req|cookie|query|auth_?header)s?$|^get_?(?:bearer|access|auth|jwt|raw|session|request|id)?_?(?:token|authorization|api_?key|credentials?)$/i;
const ON_TEXT = /^(?:split|replace|replaceAll|trim|slice|substring|substr|toString|at|pop|shift|toLowerCase|toUpperCase|startsWith|endsWith|includes|match|indexOf|test|exec|padEnd|normalize|concat|get|has)$/;
const PASSES_ON = /^(?:String|Boolean|Number|atob|decodeURIComponent|structuredClone|Promise\.resolve|(?:Array|Buffer|Date|JSON|Math|Number|Object)\.\w+)$/;
// Refuses by itself, unless it is known to do something else
const THROWS = /^(?:require|ensure|assert|must|verify|protect|enforce|authenticate|authori[sz]e|validate|check|demand|deny|reject|throw)/i;
const THROWS_PLAIN = /^(?:authenticate|authori[sz]e|protect|verify|verifyAsync|jwtVerify|jwtDecrypt)$/;
const REFUSAL = /\b40[13]\b|unauthori[sz]ed|unauthenticated|forbidden|not_?allowed|access_?denied|\bredirect\w*\s*\(/i;
const SAYS_NO = /\b[45]\d\d\b|error|not_?found|unauthori[sz]ed|unauthenticated|forbidden|bad_?request|not_?allowed|denied|invalid|redirect\w*\s*\(|\bnotFound|\bthrow\b/i;
// These throw: the statement after them is not reached
const STOPS = /^(?:await\s+)?(?:(?:ctx|c|context|this|res|app)\s*\.\s*throw|abort|notFound|redirect|permanentRedirect|unauthorized|forbidden|redirectToSignIn|process\s*\.\s*exit)\s*\(/;
// Their callback runs at another time, or its error goes nowhere
const LATER = /(?:^|\.)(?:after|setTimeout|setInterval|setImmediate|nextTick|queueMicrotask|on|once|addEventListener|waitUntil|subscribe|forEach|map|filter|some|every|find|reduce|catch|finally|then|allSettled|effect|defer|emit|register)$/;
const COMPARES_SECRET = /secret|token|key|password|(?<!by|com)pass(?![a-z])|pwd|hash|digest|signature|hmac|expected/i;
const KEYWORD = /^(?:if|for|while|switch|return|catch|function|await|new|typeof|async|super|import|void|delete|in|of|case|else|do|try|throw|yield|instanceof)$/;

const KNOWN = 2;
const SPARED = 1;

const RANK = { always: 0, other: 1, promise: 1, holder: 2, path: 2, dev: 2, method: 2, given: 2, raw: 3, fails: 4, caller: 5, empty: 6 };
const weaker = (a, b) => a === undefined ? b : b === undefined ? a : RANK[a] <= RANK[b] ? a : b;
/** A property of what is always there: the caller, an error, or one more object around them. */
const within = (part) => FAIL_PART.test(part) ? 'fails' : part === 'data' ? 'holder' : 'caller';
const flat = (s) => s.replace(/[\s?!]+/g, '');

// Order.create(body), orderRepository.save(order), await order.save(), pool.query('INSERT INTO orders ...')
const OTHER_WRITE = /(?<![\w$.])(?:([A-Z][\w$]*|[\w$]+(?:Model|Repository|Repo))\s*\.\s*(?:create|insert|insertMany|insertOne|save|bulkCreate|update|updateOne|updateMany|upsert|delete|deleteOne|deleteMany|destroy|findByIdAnd(?:Update|Delete)|findOneAnd(?:Update|Delete))|([a-z][\w$]*)\s*\.\s*save(?=\s*\(\s*\))|(?:[\w$]+\s*\.\s*)+(?:query|execute))\s*\(/g;
const NOT_A_TABLE = /^(?:Object|Array|Map|Set|WeakMap|Date|Reflect|Hash|Buffer|URL|Response|Error|Promise|Math|JSON|Intl|Schema|Logger|Yup|Joi)$/;
const SQL_WRITE = /^\s*['"`]\s*(?:insert|update|delete|replace|merge)\b/i;

const EMPTY_ENV = new Map();
/** Two ways that come together: what is known holds only when both know it. */
function join(a, b) {
  if (!a) return b;
  if (!b) return a;
  let env = a.env;
  if (a.env !== b.env) {
    env = new Map(a.env);
    for (const [k, v] of b.env) env.set(k, weaker(env.get(k), v));
  }
  return { known: a.known && b.known, fine: a.fine && b.fine, asked: a.asked || b.asked, env };
}
const knowing = (s, more) => (more && !s.known ? { ...s, known: true, fine: true, asked: true } : s);
const setting = (s, names, value) => {
  const env = new Map(s.env);
  for (const n of [].concat(names)) { for (const k of env.keys()) if (k.startsWith(`${n}.`)) env.delete(k); env.set(n, value); }
  return { ...s, env };
};

/** Splits [a, b) at an operator outside of brackets. */
export function splitTop(skel, a, b, operator) {
  const out = [];
  let depth = 0;
  let from = a;
  for (let i = a; i < b; i++) {
    const ch = skel[i];
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) depth--;
    else if (depth === 0 && ch === operator[0] && skel.startsWith(operator, i)) { out.push([from, i]); i += operator.length - 1; from = i + 1; }
  }
  out.push([from, b]);
  return out;
}

/** The `?` and `:` of a conditional expression at the top of [a, b), or null. */
export function ternary(skel, a, b) {
  let depth = 0;
  let mark = -1;
  let open = 0;
  for (let i = a; i < b; i++) {
    const ch = skel[i];
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) depth--;
    else if (depth) continue;
    else if (ch === '=' && skel[i + 1] === '>') return null;
    else if (ch === '?') {
      if (skel[i + 1] === '?') { i++; continue; }
      if (skel[i + 1] === '.' && !/\d/.test(skel[i + 2] || '')) continue;
      if (mark === -1) mark = i; else open++;
    } else if (ch === ':' && mark !== -1) { if (open) open--; else return [mark, i]; }
  }
  return null;
}

/** A comparison at the top of [a, b): { at, op, end }, or null. */
function comparison(skel, a, b) {
  let depth = 0;
  for (let i = a; i < b; i++) {
    const ch = skel[i];
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) depth--;
    else if (!depth) {
      const m = /^(?:[=!]==?|[<>]=?(?=\s)|instanceof\b)/.exec(skel.slice(i, i + 11));
      if (m && !(m[0][0] === '>' && skel[i - 1] === '=') && !(m[0] === 'instanceof' && /[\w$]/.test(skel[i - 1]))) return { at: i, op: m[0], end: i + m[0].length };
    }
  }
  return null;
}

/**
 * wayAround({ file, skel, code, base, fn, goal, ... }) -> { why, at } for the first way on that knows no caller,
 * or null; `.reached` of the options object says how many ways on there are.
 *   skel, code   the text of the function body, `base` is its offset in the file
 *   goal         'next'     a call of `next` (names) without an error
 *                'end'      the end of the function, unless it has given an answer
 *                'yes'      `return true`, for a function that is asked whether a request may pass
 *                'work'     a database write, or the answer at the end of a handler
 *                'summary'  every end: ends: [{ known, value }]
 */
function follow(o) {
  const { code, goal, project } = o;
  // await promisify(jwt.verify)(token, secret)
  const skel = o.skel.replace(/(?<![\w$.])(?:util\s*\.\s*)?promisify\s*\(\s*(?:jwt|jsonwebtoken)\.verify\s*\)(?=\s*\()/g, x => 'jwt.verifyAsync'.padEnd(x.length));
  const base = o.base || 0;
  const next = o.next?.length ? new RegExp(`(?<![\\w$.])(?:(?:opts|options|args|params|input|p|o)\\s*\\.\\s*)?(?:${o.next.map(n => n.replace(/\$/g, '\\$')).join('|')})\\s*(?:\\.\\s*handle\\s*)?\\(`, 'g') : null;
  const given = new Set(o.given || []);
  const callers = (o.callers || []).length ? new RegExp(`^(?:${o.callers.join('|')})$`) : null;
  const names = project ? jsNames(project) : null;
  const locals = new Map(); // functions declared in here
  const running = new Set();
  let steps = 0;
  const result = { leak: null, reached: 0, ends: [], tired: false };
  const said = (a, b) => code.slice(a, b);

  const leak = (at, why) => { if (!result.leak || at < result.leak.at) result.leak = { at: base + at, why }; };

  /* ───────────── values ───────────── */

  const trim = (a, b) => { while (a < b && /\s/.test(skel[a])) a++; while (b > a && /[\s;]/.test(skel[b - 1])) b--; return [a, b]; };
  /** Without brackets around it, `await`, `as User` and the `!` of TypeScript. */
  const bare = (a, b) => {
    for (;;) {
      [a, b] = trim(a, b);
      if (skel[a] === '(' && closeOf(skel, a) === b - 1) { a++; b--; continue; }
      const type = /\s+(?:as|satisfies)\s+[\w$.[\]<>|&\s,'"]+$/.exec(skel.slice(a, b));
      if (type && !/[()]/.test(type[0]) && type.index > 0) { b = a + type.index; continue; }
      if (skel[b - 1] === '!' && /[\w$)\]]/.test(skel[b - 2] || '')) { b--; continue; }
      return [a, b];
    }
  };

  /** What a call of a project function does: 'throws' | 'answers' | 'hollow' | 'raw' | null when it could not be told. */
  const callKind = (callee, at) => {
    if (!names || !/^[\w$.]+$/.test(callee)) return null;
    if (locals.has(callee)) return null;
    const value = names.valueOf(o.file, callee, base + at);
    return value ? summary(value, project, o.trail || [], o.strict) : null;
  };

  /**
   * What the calls of well-known libraries give back: 'promise' when somebody forgot to wait for it, 'holder' when
   * the object is there for everybody.
   */
  const libraryAnswer = (callee) => {
    const name = callee.split('.').pop();
    const root = callee.split('.')[0];
    const spec = names?.packagesOf(o.file).get(root)?.spec || '';
    if (/^@clerk\//.test(spec) && /^(?:auth|getAuth)$/.test(callee)) return 'holder';
    if (/^(?:getUserSession|getIronSession)$/.test(callee) || /^lucia\.validateSession$/.test(callee) || /session_?storage\.getSession$/i.test(callee)) return 'holder';
    if (/\.auth\.get(?:User|Session|Claims)$/.test(callee) && /supabase|\bcreateClient\b/i.test(getCode(o.file) || '')) return 'holder';
    if (name === 'getSession' && !callee.includes('.')) {
      const home = names?.bindingsOf(o.file).get(callee)?.file || o.file;
      if (/\bgetSession\b[^{}=]*\}\s*=\s*create\w*SessionStorage\b/.test(getSkeleton(home))) return 'holder';
    }
    return callee === 'getServerSession' || /\.api\.getSession$/.test(callee) || (callee === 'auth' && /(?:^|\/)auth$/.test(spec)) ? 'promise' : null;
  };

  const value = (a, b, st, depth = 0) => {
    const v = read(a, b, st, depth);
    // permissions = (Array.isArray(permission) ? permission : [permission]).filter(p => p !== NONE)
    return v === 'other' && depth < 3 && isGiven(a, b, st) ? 'given' : v;
  };
  const isGiven = (a, b, st) => {
    const all = [...skel.slice(a, b).matchAll(/(?<![\w$.])[A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*(?!\s*[:(\w$])/g)].map(m => named(flat(m[0]), st));
    return all.includes('given') && !all.some(v => v === 'caller' || v === 'raw' || v === 'fails') && !(o.strict && saysSo(a, b, st));
  };
  /** req.headers.origin, a role from a header: what a request says and anybody can write is no proof, whatever the guard was made with. */
  const saysSo = (a, b, st) => [...skel.slice(a, b).matchAll(/(?<![\w$.])(?:(?:req|request|ctx|context|event|c)\s*\??\.|[A-Za-z_$][\w$]*)/g)].some(m => /\.$/.test(m[0]) || /^(?:other|raw|always)$/.test(st.env.get(m[0])));
  const read = (a, b, st, depth) => {
    [a, b] = bare(a, b);
    const text = skel.slice(a, b);
    if (!text || depth > 12) return text ? 'other' : 'empty';
    if (/^(?:null|undefined|false|0|void\b.*|(['"`])\1)$/.test(said(a, b).trim())) return 'empty';
    if (/^(?:true|-?\d|['"`]|\[|new\b|\/)/.test(text)) {
      const list = text[0] === '[' ? [...text.matchAll(/(?<![\w$.])[A-Za-z_$][\w$.?]*/g)].map(m => value(a + m.index, a + m.index + m[0].length, st, depth + 1)) : [];
      // ['/login', '/signup'].includes(req.path)
      const listed = text[0] === '[' && /^\s*\.\s*includes\s*\(/.exec(skel.slice(closeOf(skel, a) + 1, b));
      if (listed) return value(closeOf(skel, a) + 1 + listed[0].length, b - 1, st, depth + 1).replace('raw', 'other');
      // query('... WHERE hash = $1', [hash(req.get('x-api-key'))])
      if (text[0] === '[' && argsOf(skel, a).some(x => value(...x, st, depth + 1) === 'raw')) return 'raw';
      return list.includes('given') ? 'given' : 'always';
    }
    if (text[0] === '{') {
      // { ...payload, id: payload.sub }: made of the caller
      const parts = [...text.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)(?:\s*\??\.\s*[\w$]+)*(?!\s*[:\w$])/g)].map(m => {
        const key = keyAt(a + m.index + m[0].length);
        return key ? named(flat(m[0]) + key, st) : value(a + m.index, a + m.index + m[0].length, st, depth + 1);
      });
      if (parts.includes('raw')) return 'raw';
      // { user: null, session: null } has a place for the caller
      const none = parts.every(v => v === 'empty') && propertiesOf(skel, code, a).some(p => !p.method && CALLER_PART.test(p.key) && /^\s*(?:null|undefined)\s*$/.test(skel.slice(p.from, p.to)));
      return parts.includes('caller') ? (st.known ? 'caller' : 'holder') : none ? 'holder' : 'always';
    }
    if (functionAt(skel, a)) return 'always';
    if (/^await\b/.test(text)) { const v = value(a + 5, b, st, depth + 1); return v === 'promise' ? 'caller' : v; }
    if (/^!!/.test(text)) return value(a + 2, b, st, depth + 1);
    if (text[0] === '!') { const v = value(a + 1, b, st, depth + 1); return v === 'caller' ? 'fails' : v === 'fails' ? 'caller' : v === 'raw' ? 'other' : v; }
    if (/^typeof\b/.test(text)) return 'other';
    const parts3 = ternary(skel, a, b);
    if (parts3) {
      const test = cond(a, parts3[0], st, depth + 1);
      const [x, y] = [value(parts3[0] + 1, parts3[1], st, depth + 1), value(parts3[1] + 1, b, st, depth + 1)];
      if (test[0] === KNOWN && y === 'empty') return 'caller';
      if (test[1] === KNOWN && x === 'empty') return 'caller';
      return x === 'empty' ? y : y === 'empty' ? x : weaker(x, y);
    }
    for (const operator of ['||', '??']) {
      const parts = splitTop(skel, a, b, operator);
      // req.user?.roles ?? []: always a list, with nothing in it for nobody
      if (parts.length === 2 && /^\[\s*\]$/.test(skel.slice(...bare(...parts[1]))) && value(...parts[0], st, depth + 1) === 'caller') return 'holder';
      if (parts.length > 1) return parts.map(p => value(...p, st, depth + 1)).reduce((x, y) => x === 'empty' ? y : y === 'empty' ? x : weaker(x, y));
    }
    const all = splitTop(skel, a, b, '&&');
    if (all.length > 1) { const v = all.map(p => value(...p, st, depth + 1)); return v.includes('caller') ? 'caller' : v.includes('empty') ? 'empty' : v.at(-1); }
    if (comparison(skel, a, b)) {
      const [yes, no] = cond(a, b, st, depth + 1);
      if (yes && no) return /\bmethod\b/i.test(text) ? 'method' : 'given';
      return yes ? 'caller' : no ? 'fails' : 'other';
    }
    return chain(a, b, st, depth);
  };

  /** req.user?.id, await repository.findOne(token), session.get('userId') */
  const chain = (a, b, st, depth) => {
    const text = skel.slice(a, b);
    const calls = [];
    let path = '';
    let i = a;
    while (i < b) {
      const rest = skel.slice(i, b);
      const word = /^\s*(?:\??\.\s*)?([#A-Za-z_$][\w$]*)\s*!?\s*/.exec(rest);
      if (word) { path += (path && !path.endsWith('.') ? '.' : '') + word[1]; i += word[0].length; continue; }
      const types = /^<[^()]*>\s*(?=\()/.exec(rest);
      if (types) { i += types[0].length; continue; }
      if (/^(?:\?\.\s*)?\(/.test(rest)) {
        const open = skel.indexOf('(', i);
        calls.push({ callee: path, open, at: a, close: closeOf(skel, open) });
        i = closeOf(skel, open) + 1;
        path += '()';
        continue;
      }
      if (/^(?:\?\.\s*)?\[/.test(rest)) {
        const open = skel.indexOf('[', i);
        const close = closeOf(skel, open);
        const key = /^\s*['"`]([\w-]+)['"`]\s*$/.exec(said(open + 1, close))?.[1];
        path += key ? `.${key.replace(/-/g, '_')}` : '[]';
        i = close + 1;
        continue;
      }
      return 'other';
    }
    if (!calls.length) return path.includes('[]') ? named(path.slice(0, path.indexOf('[]')), st) : named(path, st);
    // the chain ends with .catch(() => null): what the call before it says
    let last = calls.length - 1;
    while (last > 0 && /\)\.(?:catch|then|finally|unwrap|json|lean|exec|toPromise|select|populate|limit|get|first)$/.test(calls[last].callee)) {
      const { open, callee } = calls[last];
      if (/\.catch$/.test(callee)) { const [arg] = argsOf(skel, open); const fn = arg && functionAt(skel, arg[0]); if (fn && skel[skipSpace(skel, fn.from)] === '(' && /^\(\s*\{/.test(skel.slice(skipSpace(skel, fn.from)))) return 'always'; }
      last--;
    }
    const call = calls[last];
    const callee = call.callee;
    const args = argsOf(skel, call.open);
    const tail = path.slice(callee.length + 2);
    const segments = callee.replace(/\(\)/g, '').split('.').filter(Boolean);
    const name = segments.at(-1) || '';
    const receiver = callee.includes('()') ? null : callee.slice(0, -name.length - 1);
    const waits = /^\s*await\b/.test(skel.slice(Math.max(0, a - 12), a).match(/await\s*\(?\s*$/)?.[0] || '');
    if (/^is_?(?:prod|dev|test|local)\w*$/i.test(name)) return 'dev';
    // options.skip?.(ctx); but roles.includes(req.user.role) asks about the caller
    const inList = /^(?:includes|has|indexOf)$/.test(name) && args.some(x => value(...x, st, depth + 1) === 'caller');
    if (receiver && !inList && st.env.get(segments[0]) === undefined && given.has(segments[0])) {
      const says = o.strict && /^(?:includes|has|indexOf|some|test)$/.test(name) && args.some(x => saysSo(...x, st));
      return says && !args.some(x => mentions(...x, st) || /^(?:raw|caller)$/.test(value(...x, st, depth + 1))) ? 'raw' : 'given';
    }
    if (/eflector\./.test(callee)) return 'given'; // what @Public() and @Roles() say about the route
    if (/public|exempt|whitelist|allow_?list|open_?path|^skip/i.test(name)) return 'path';
    if (callee === 'atob' || (callee === 'Buffer.from' && args.length === 2 && /base64/.test(said(...args[1])))) return 'raw'; // anybody can write that
    if (PASSES_ON.test(callee) && args.length) return value(...args[0], st, depth + 1);
    if (/decode/i.test(name) && !/verif/i.test(name)) return 'raw';
    if (/^is[A-Z]\w*(?:Error|Exception)$/.test(name)) return 'other'; // isDirectusError(error) has no user in it
    if (/^(?:from_?(?:request|req|token|session|cookie|header)s?|validate)$/i.test(name) && CALLER_PART.test(segments.at(-2) || '')) return 'caller'; // users.fromRequest(req), auth.validate(id)
    const literal = args[0] && /^\s*['"`]([\w.:-]+)['"`]\s*$/.exec(said(...args[0]))?.[1];
    if (o.strict && /^(?:get|var|header|cookie|cookies)$/.test(name) && literal && NOT_AN_IDENTITY.test(literal)) return 'other';
    if (o.strict && name === 'get' && literal && /(?:^|\.)session$/i.test(receiver || '') && isSessionKey(literal)) return 'caller';
    if (o.strict && /^(?:header|cookie|cookies)$|^get$/.test(name) && literal && ![CREDENTIAL_PART, IDENTITY_PART].some(x => x.test(literal.replace(/-/g, '_')))) return 'other';
    if (/^(?:get|var|header|cookie|cookies)$/.test(name) && literal) return !/^header|^cookie/.test(name) && !/header/i.test(receiver || callee.slice(0, -name.length)) && (o.optimistic || !/cookie/i.test(receiver || callee.slice(0, -name.length))) && CALLER_PART.test(literal.split(/[.:]/).pop().replace(/-/g, '_')) ? 'caller' : 'raw';
    let own = null;
    // (await auth()).userId
    if (!callee && args.length === 1 && args[0][1] >= skipSpace(skel, call.close) - 1) {
      const v = value(...args[0], st, depth + 1);
      const part = tail.split('.').filter(Boolean).at(-1);
      if (v === 'holder') return part ? within(part) : v;
      if (v === 'raw') return v; // (await cookies()).get('t')
    }
    if (receiver) own = value(a, a + skel.slice(a, call.open).search(new RegExp(`\\s*!?\\s*\\??\\.\\s*${name.replace(/\$/g, '\\$')}\\s*(?:<[^()]*>\\s*)?(?:\\?\\.\\s*)?$`)), st, depth + 1);
    if (own === null && calls[last - 1] && ON_TEXT.test(name)) return value(a, calls[last - 1].close + 1, st, depth + 1);
    if (own && !inList && ON_TEXT.test(name) && own !== 'other' && !(/^(?:caller|holder)$/.test(own) && /^(?:get|has|includes)$/.test(name))) return own;
    // API_KEYS.includes(key), TOKENS.find(t => t === given)
    if (/^(?:includes|has|some|find|indexOf)$/.test(name) && COMPARES_SECRET.test(segments.at(-2) || '') && own !== 'raw' && args.some(x => mentions(...x, st))) return 'caller';
    if (/^(?:includes|has|some|every|test|equals?)$/.test(name) || /safe_?equal|compare|^eq/i.test(name)) {
      const v = args.map(x => value(...x, st, depth + 1));
      if (o.strict && /safe_?equal|compare/i.test(name) && (NOT_AN_IDENTITY.test(args.map(x => said(...x)).join()) || !v.some(x => /^(?:raw|caller)$/.test(x)) && !args.some(x => COMPARES_SECRET.test(skel.slice(...x))))) return 'other';
      if (v.includes('caller') || /^(?:caller|holder)$/.test(own) || /safe_?equal|compare/i.test(name) || args.some(([x, y]) => functionAt(skel, x) && mentions(x, y, st))) return 'caller';
      return v.includes('path') || own === 'path' ? 'path' : v.includes('method') || own === 'method' ? 'method' : 'other';
    }
    const kind = callKind(callee, call.at);
    if (/^getRequest(?:URL|Path)$/.test(callee) && !/searchParams|search/.test(tail)) return 'path';
    if (kind === 'raw' || kind === 'hollow') return kind === 'raw' ? 'raw' : 'other';
    const held = kind === 'holds' || kind === null && callee === 'validateRequest' && !args.length || kind === null && libraryAnswer(callee);
    if (held === 'promise') return held;
    if (held) { const part = tail.split('.').filter(Boolean).at(-1); return part ? within(part) : 'holder'; }
    if (kind === 'answers' || kind === 'throws') return FAIL_PART.test(tail.split('.').filter(Boolean).at(-1) || '') ? 'fails' : 'caller';
    if (READS_HEADER.test(name) && !/^(?:get|find|load|fetch)_?(?:current_?)?user_?from/i.test(name) && !(kind === null && /^(?:get)_?token$/i.test(name) && /^\{/.test(skel.slice(...(args[0] || [0, 0]))))) return 'raw';
    if (FAIL_PART.test(tail.split('.').filter(Boolean).at(-1) || '')) return 'fails';
    if (ASKS_ELSE.test(name)) return 'other';
    const about = args.map(x => value(...x, st, depth + 1));
    if (about.includes('raw') && /^(?:sha\d+|md5|hash(?:ed)?(?:_?\w+)?|digest|hmac)$/i.test(name)) return 'raw';
    if (about.some(v => /^(?:caller|holder|raw)$/.test(v)) || args.some(x => mentions(...x, st))) return 'caller';
    const words = segments.slice(-2).join('.');
    if (ASKS.test(words)) {
      if (o.strict && (NOT_AN_IDENTITY.test(words) || args.length && args.every(([x, y]) => /\b(?:headers?|cookies?)\b/.test(skel.slice(x, y))))) return 'other';
      // getUser(body.id): somebody the request names
      if (args.length && args.every(x => LOOKUP_ARGS.test(skel.slice(...x))) && !/verif|valid|check|require|permi|access|can/i.test(name)) return 'other';
      return !waits && /Async$/.test(name) ? 'always' : 'caller';
    }
    // const u = lookup(req); if (!u) return res.status(401).end();
    if ((!o.strict || /^(?:look_?up|identify|who_?am_?i|who_?is)$/i.test(name)) && args.some(x => /^(?:req|request|ctx|event|c)$/.test(skel.slice(...x).trim())) && !/body|param|quer|lang|ip$|agent|device|url|path|log|read|host|locale|page|count|limit|flag|feature/i.test(name)) return 'caller';
    if (about.includes('path') || args.some(([x, y]) => /\b(?:path\w*|url|originalUrl|baseUrl)\b/i.test(skel.slice(x, y)))) return 'path';
    if (about.includes('given') || own === 'given' || given.has(segments[0])) return 'given';
    return /^(?:this\.)?(?:auth|session|acl|guard)/i.test(text) ? 'caller' : 'other';
  };

  const mentions = (a, b, st) => [...skel.slice(a, b).matchAll(/(?<![\w$.])[A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*(?!\s*[:(\w$])/g)].some(m => /^(?:caller|raw)$/.test(named(flat(m[0]) + keyAt(a + m.index + m[0].length), st)));
  /** req.headers['x-tenant']: the name of the header, for a proof */
  const keyAt = (at) => {
    const m = o.strict && /^\s*(?:\?\.\s*)?\[\s*['"`]([\w-]+)['"`]\s*\]/.exec(said(at, at + 80));
    return m ? `.${m[1].replace(/-/g, '_')}` : '';
  };

  /** A name, or a property of one. */
  const named = (path, st) => {
    path = path.replace(/^this\./, '');
    const parts = path.split('.');
    for (let n = parts.length; n > 0; n--) {
      const v = st.env.get(parts.slice(0, n).join('.'));
      if (v === undefined) continue;
      const last = parts.at(-1);
      if (n === parts.length) return v;
      if (v === 'caller') return FAIL_PART.test(last) ? 'fails' : 'caller';
      if (v === 'holder') return within(last);
      if (/^(?:raw|given|fails|path|dev)$/.test(v) || (v === 'empty' && o.empty?.includes(parts[0]))) return v;
      break;
    }
    if (parts.some(p => /^(?:NODE_ENV|APP_ENV|DEV|PROD|__DEV__|is_?(?:dev|prod|test|local)\w*)$/i.test(p))) return 'dev';
    if (parts.some(p => /^(?:path|pathname|url|originalUrl|baseUrl|route|nextUrl|\$action|\$endpoint|\w*Path|\w*Pathname|\w*Url)$/.test(p) || /public|exempt|whitelist/i.test(p)) && !parts.some(p => /^(?:searchParams|query|search)$/.test(p))) return 'path';
    if (parts.some(p => /^(?:method|verb)$/i.test(p))) return 'method';
    if (given.has(parts[0]) || (parts.length === 2 && settingsOn(o.project).has(parts[1]))) return 'given';
    if (parts[0] === 'process' || /^(?:config|env|settings)$/i.test(parts[0])) return 'other';
    if (o.strict) return provable(parts, path);
    if (callers?.test(path) || (parts.length > 1 && callers?.test(parts.slice(0, 2).join('.')))) return 'caller';
    if (RECORD_OF_KEY.test(path)) return 'caller';
    if (parts.some(p => RAW_PART.test(p))) return 'raw';
    if (parts.length > 1 && parts.slice(0, -1).some(p => SAID_PART.test(p)) && !parts.slice(0, -1).some(p => CALLER_PART.test(p) && !SAID_PART.test(p))) return 'other';
    if (parts.some(p => CALLER_PART.test(p)) || /auth|logged_?in|signed_?in/i.test(path)) return parts.length > 1 || !SAID_PART.test(path) ? 'caller' : 'other';
    if (TOKEN_NAME.test(parts.at(-1))) return 'raw';
    return 'other';
  };

  /** Whether this function is there to turn away who has not signed in */
  const signsIn = () => seeksLogin ??= SENDS_TO_SIGN_IN.test(code) || NAMED_FOR_IT.test(/([\w$]+)\s*(?::[^=;{}]*)?(?:=\s*)?(?:async\s*)?(?:function\s*)?(?:<[^()]*>)?\([^()]*\)\s*(?::[^;{}]*)?(?:=>\s*)?$/.exec(getSkeleton(o.file).slice(Math.max(0, base - 300), base))?.[1] || '');
  let seeksLogin;
  /** req.session.customerId: the server wrote it, and the guard says that it stands for a login */
  const isSessionKey = (key) => !NOT_SIGNED_IN.test(key) && !NOT_AN_IDENTITY.test(key) && signsIn();

  /** What a name is worth in a proof: req.user, req.session.userId, a credential; not req.session or a header such as Host. */
  const provable = (parts, path) => {
    if (NOT_AN_IDENTITY.test(parts.at(-1))) return 'other';
    if (callers?.test(path)) return 'caller';
    if (parts.some((p, i) => /^session$/i.test(parts[i - 1]) && NOT_SIGNED_IN.test(p) && !IDENTITY_PART.test(p))) return 'other';
    if (parts.some((p, i) => /^session$/i.test(parts[i - 1]) && isSessionKey(p)) || (/^(?:req|request)$/.test(parts[0]) && /^customer(?:_?id)?$/i.test(parts[1]) && signsIn())) return 'caller';
    if (RAW_PART.test(parts.at(-1))) return 'raw';
    if (RECORD_OF_KEY.test(path)) return 'caller';
    if (parts.some(p => RAW_PART.test(p))) return parts.some((p, i) => (i === parts.length - 1 || RAW_PART.test(parts[i - 1])) && CREDENTIAL_PART.test(p)) ? 'raw' : 'other';
    if (parts.length > 1 && parts.slice(0, -1).some(p => SAID_PART.test(p))) return 'other';
    if (parts.some((p, i) => IDENTITY_PART.test(p) || (/^session$/i.test(parts[i - 1]) && /^(?:e?mail|login|user_?name)$/i.test(p))) || /auth|logged_?in|signed_?in/i.test(path)) return parts.length > 1 || !SAID_PART.test(path) ? 'caller' : 'other';
    return TOKEN_NAME.test(parts.at(-1)) ? 'raw' : 'other';
  };

  /**
   * [when it holds, when it does not]: KNOWN when the caller is known then, SPARED when the condition is about
   * something that is judged elsewhere (the path, an option of the guard), 0 when it says nothing.
   */
  const cond = (a, b, st, depth = 0, alone = depth === 0) => {
    [a, b] = bare(a, b);
    if (depth > 12 || a >= b) return [0, 0];
    if (/^await\b/.test(skel.slice(a, a + 6)) && !splitTop(skel, a, b, '||')[1] && !splitTop(skel, a, b, '&&')[1] && !comparison(skel, a, b)) return value(a, b, st, depth + 1) === 'caller' ? means('caller', alone) : cond(a + 5, b, st, depth + 1, alone);
    const either = splitTop(skel, a, b, '||');
    if (either.length > 1) { const v = either.map(p => cond(...p, st, depth + 1, false)); return neutral(v) || [every(v.map(x => x[0])), v.some(x => x[1] === KNOWN) ? KNOWN : 0]; }
    const all = splitTop(skel, a, b, '&&');
    if (all.length > 1) { const v = all.map(p => cond(...p, st, depth + 1, false)); return neutral(v) || [v.some(x => x[0]) ? KNOWN : 0, every(v.map(x => x[1]))]; }
    if (skel[a] === '!' && skel[a + 1] !== '=') return cond(a + 1, b, st, depth + 1, alone).reverse();
    const c = ternary(skel, a, b) ? null : comparison(skel, a, b);
    if (!c) return means(value(a, b, st, depth + 1), alone);
    const left = said(a, c.at).trim();
    const right = said(c.end, b).trim();
    const [l, r] = [value(a, c.at, st, depth + 1), value(c.end, b, st, depth + 1)];
    const flip = (x) => (c.op[0] === '!' ? [x[1], x[0]] : x);
    if (/^typeof\b/.test(left)) {
      const v = value(a + 6, c.at, st, depth + 1);
      const yes = v === 'caller' && !/undefined/.test(right);
      const out = v === 'caller' ? (yes ? [KNOWN, 0] : [0, KNOWN]) : v === 'given' ? [SPARED, SPARED] : [0, 0];
      return c.op[0] === '!' ? out.reverse() : out;
    }
    if (c.op === 'instanceof') return l === 'caller' || l === 'fails' ? [0, KNOWN] : [0, 0];
    // req.user.role === role, with the role that the guard was made for
    if ((l === 'caller' && r === 'given' || l === 'given' && r === 'caller') && /^[=!]=/.test(c.op)) return flip([KNOWN, 0]);
    if (l === 'given' || r === 'given') return o.strict && (/^(?:other|always)$/.test(l) && saysSo(a, c.at, st) || /^(?:other|always)$/.test(r) && saysSo(c.end, b, st)) ? [0, 0] : [SPARED, SPARED];
    if (/^[<>]/.test(c.op)) {
      if (l !== 'caller' && r !== 'caller') return means(l === 'path' || r === 'path' ? 'path' : 'other', alone);
      return /^0$/.test(right) || /\blength\b/.test(left) ? (c.op[0] === '>' ? [KNOWN, 0] : [0, KNOWN]) : /\?\./.test(left + right) ? (c.op[0] === '>' ? [KNOWN, 0] : [0, KNOWN]) : [KNOWN, KNOWN];
    }
    const nothing = (v, text) => v === 'empty' || /^(?:null|undefined|false|0|-1|(['"`])\1)$/.test(text);
    if (nothing(r, right)) return flip([...means(l, alone)].reverse());
    if (nothing(l, left)) return flip([...means(r, alone)].reverse());
    if (right === 'true') return flip(means(l, alone));
    // role === 'admin', token === process.env.API_KEY
    const literal = (t) => /^(?:['"`][^$]*['"`]|\d+)$/.test(t);
    // A proof needs a kept secret on one side: not a header compared with a cookie, or a form token with the session
    if (o.strict && l !== 'caller' && r !== 'caller' && ![l, r].some(v => /^(?:path|method|dev)$/.test(v))) {
      const kept = (v, t) => v !== 'raw' && !literal(t) && COMPARES_SECRET.test(t) && /\benv\b|config|settings|secret|expected|hash|digest|signature|(?<![a-z])[A-Z_]{3,}(?![a-z])/.test(t);
      return !NOT_AN_IDENTITY.test(left + right) && !literal(left) && !literal(right) && l !== 'fails' && r !== 'fails' && (kept(l, left) || kept(r, right)) ? flip([KNOWN, 0]) : [0, 0];
    }
    const secret = !literal(left) && !literal(right) && (COMPARES_SECRET.test(left) || COMPARES_SECRET.test(right));
    if (l === 'fails' || r === 'fails') return [0, 0];
    if (l === 'caller' || r === 'caller' || ((l === 'raw' || r === 'raw') && !literal(left) && !literal(right)) || secret) return flip([KNOWN, 0]);
    if (l === 'dev' || r === 'dev') return [SPARED, SPARED];
    if (l === 'path' || r === 'path') return means('path', alone);
    if (l === 'method' || r === 'method') return means('method', alone);
    return [0, 0];
  };
  const means = (v, alone) => v === 'caller' || v === 'empty' ? [KNOWN, 0] : v === 'fails' ? [0, KNOWN]
    : v === 'given' || v === 'dev' || (v === 'path' && !o.everyPath) || (v === 'method' && alone) ? [SPARED, SPARED] : [0, 0];
  const every = (list) => list.every(Boolean) ? KNOWN : 0;
  const neutral = (list) => list.every(x => x[0] === SPARED && x[1] === SPARED) ? [SPARED, SPARED] : null;

  /* ───────────── statements ───────────── */

  /**
   * Two branches of a condition that is judged elsewhere: if (isPublic) return next(); if (options.required) check(req);
   * one of them may let everybody through, when the other one does not.
   */
  const apart = (st, first, second) => {
    const { leak: before, reached } = result;
    const a = first(st);
    if (result.leak !== before) {
      result.leak = before;
      const b = second(st);
      return a && b ? { ...join(a, b), known: b.known } : b;
    }
    const checks = a ? a.known : result.reached > reached;
    const b = second(checks ? knowing(st, true) : st);
    return a && b ? { ...join(a, b), known: a.known || b.known } : a || b;
  };

  /** What runs in an expression: the state after it. */
  const run = (a, b, st, depth, returned = false) => {
    [a, b] = trim(a, b);
    if (a >= b) return st;
    if (++steps > MAX_STEPS || depth > MAX_DEPTH) { result.tired = true; return st; }
    const text = skel.slice(a, b);
    if (skel[a] === '(' && closeOf(skel, a) === b - 1) return run(a + 1, b - 1, st, depth + 1, returned);
    const set = /^(?:(?:const|let|var)\s+)?(\{[^=;]*\}|\[[^=;\]]*\]|[A-Za-z_$][\w$]*(?:\s*!?\??\.\s*[A-Za-z_$][\w$]*)*)\s*(?::(?![^=;]*=>)[^=;]+)?=(?![=>])\s*/.exec(text)
      || /^\(\s*([A-Za-z_$][\w$]*)\s+as\s+[^()]*\)\s*(\.\s*[A-Za-z_$][\w$]*)\s*=(?![=>])\s*/.exec(text);
    if (set) {
      const from = a + set[0].length;
      const fn = functionAt(skel, from);
      const target = set[2] ? flat(set[1] + set[2]) : set[1];
      if (fn && /^[\w$]+$/.test(target)) { locals.set(target, fn); return setting(st, target, 'always'); }
      const held = refused;
      const after = run(from, b, st, depth + 1);
      // const session = await auth(); if (!session) return no(): the answer for somebody unknown is empty, not an error
      if (!held && /^[\w$]+$/.test(target) && new RegExp(`^\\s*;?\\s*if\\s*\\(\\s*!\\s*${escapeRe(target)}(?![\\w$])`).test(skel.slice(b, b + 200))) refused = false;
      const v = given.has(target) ? 'given' : value(from, b, st);
      if (target[0] !== '{' && target[0] !== '[') return setting(after, flat(target).replace(/^this\./, ''), v);
      const plain = /^[\w$.\s?]+$/.test(skel.slice(from, b)) ? flat(skel.slice(...bare(from, b))) : null;
      return patternBindings(target).reduce((s, n) => setting(s, n, plain ? named(`${plain}.${n}`, st) : v === 'holder' ? within(n) : v === 'caller' && FAIL_PART.test(n) ? 'fails' : v), after);
    }
    if (/^(?:const|let|var)\b/.test(text)) return patternBindings(text.replace(/^\w+\s+/, '')).reduce((s, n) => setting(s, n, 'empty'), st);
    const first = /^(?:await|void)\s+/.exec(text);
    if (first && skel[a + first[0].length] === '(' && closeOf(skel, a + first[0].length) === b - 1) return run(a + first[0].length, b, st, depth + 1, returned);
    const choice = functionAt(skel, a) ? null : ternary(skel, a, b);
    if (choice) {
      const [yes, no] = cond(a, choice[0], st);
      const s = leaf(a, choice[0], st, depth, returned);
      if (yes === SPARED && no === SPARED) return apart(s, x => run(choice[0] + 1, choice[1], x, depth + 1, returned), x => run(choice[1] + 1, b, x, depth + 1, returned));
      return join(run(choice[0] + 1, choice[1], knowing(s, yes), depth + 1, returned), run(choice[1] + 1, b, knowing(s, no), depth + 1, returned));
    }
    if (!functionAt(skel, a)) {
      for (const operator of ['||', '??', '&&']) {
        const parts = splitTop(skel, a, b, operator);
        if (parts.length < 2) continue;
        let s = run(...parts[0], st, depth + 1, returned);
        const sure = s;
        parts.slice(1).forEach((p, i) => {
          const now = cond(...parts[i], st);
          s = now[0] === SPARED && now[1] === SPARED ? apart(s, x => run(...p, x, depth + 1, returned), x => x) : run(...p, knowing(s, now[operator === '&&' ? 0 : 1]), depth + 1, returned);
        });
        return { ...join(sure, s), known: sure.known };
      }
    }
    return leaf(a, b, st, depth, returned);
  };

  /** An expression without a choice in it: the calls that it makes. */
  const leaf = (a, b, st, depth, returned) => {
    // await (async () => { ... })()
    const open = a + (/^(?:(?:await|void)\s+)?/.exec(skel.slice(a, a + 40))[0].length);
    const own = skel[open] === '(' ? functionAt(skel, skipSpace(skel, open + 1)) : null;
    if (own && /^\)\s*\(/.test(skel.slice(closeOf(skel, open), b))) return { ...st, known: body(own, st, depth + 1)?.known ?? true };
    if (functionAt(skel, a)) return st;
    let s = st;
    let text = skel.slice(a, b);
    // sessions[tokenOf(req)].userId: there is no userId of nothing, so it throws for a token that is not known
    for (const m of text.matchAll(/(?<=[\w$])\s*\[(?=[^\]'"`]*[A-Za-z])/g)) {
      const from = a + m.index + m[0].length;
      const to = closeOf(skel, from - 1);
      if (/^\s*\.\s*\w/.test(skel.slice(to + 1, to + 20)) && /^(?:raw|caller)$/.test(value(from, to, st)) && /session|token|key|user/i.test(text.slice(Math.max(0, m.index - 30), m.index + 1))) { s = knowing(s, true); refused = true; }
    }
    const inner = [];
    for (const m of text.matchAll(/(?<![\w$.])(?:async\s+)?function\b|(?<![\w$.])(?:async\s*)?(?:\([^()]*(?:\([^()]*\)[^()]*)*\)|[A-Za-z_$][\w$]*)\s*(?::[^=;(){}]+)?=>/g)) {
      if (inner.some(f => a + m.index < f.to)) continue;
      const fn = functionAt(skel, a + m.index);
      if (fn) inner.push({ at: a + m.index, from: fn.from, to: fn.to + 1, fn });
    }
    for (const f of [...inner].reverse()) text = text.slice(0, f.at - a) + ' '.repeat(f.to - f.at) + text.slice(f.to - a);
    const calls = [];
    for (const m of text.matchAll(/(?<![\w$.)\]])(new\s+)?([A-Za-z_$][\w$]*(?:\s*!?\??\.\s*[A-Za-z_$][\w$]*)*)\s*(?:<[^()]*?>\s*)?(?:\?\.\s*)?\(|(?<=[)\]]\s*)\.\s*([A-Za-z_$][\w$]*)\s*\(/g)) {
      if ((m[1] && m[2] !== 'Promise') || KEYWORD.test(m[2] || '')) continue;
      const open = a + m.index + m[0].length - 1;
      calls.push({ callee: flat(m[2] || m[3]), chained: Boolean(m[3]), at: a + m.index, open, close: closeOf(skel, open) });
    }
    for (const c of calls.sort((x, y) => x.close - y.close)) {
      const name = c.callee.split('.').pop();
      // new Promise((resolve, reject) => { passport.authenticate('jwt', verified(resolve, reject))(req, res); }).then(() => next())
      if (c.callee === 'Promise') { if (c.close < b && ASKS.test(skel.slice(c.open, c.close)) && /\breject\b/.test(skel.slice(c.open, c.close)) && !swallowed(c, a, b, calls)) s = knowing(s, true); continue; }
      // ctx.assert(ctx.state.user, 401)
      if (/\.assert$/.test(c.callee) && !s.known) { const [asked, status] = argsOf(skel, c.open); if (status && /^\s*40[13]\s*$/.test(skel.slice(...status))) { s = knowing(s, cond(...asked, st)[0] === KNOWN); continue; } }
      const mine = inner.filter(f => c.open < f.at && f.at < c.close && !calls.some(x => x !== c && c.open < x.open && x.open < f.at && f.at < x.close));
      if (name === 'then') {
        c.first = mine.find(f => f.at === skipSpace(skel, c.open + 1));
        const before = (x) => calls.find(y => y !== x && y.close < x.at && !skel.slice(y.close + 1, x.at).trim());
        for (c.after = before(c); c.after?.chained && c.after.callee === 'then';) c.after = before(c.after);
      }
      for (const f of mine) s = callback(c, name, f, s, depth);
      const own = locals.get(c.callee);
      if (own && !running.has(c.callee)) {
        running.add(c.callee);
        s = { ...s, known: body(own, s, depth + 1)?.known ?? true };
        running.delete(c.callee);
      } else if (!s.known && refusesAlone(c, name, a, b, calls, returned, st)) { s = knowing(s, true); refused = true; }
      else if (goal === 'work' && !s.known && !own && writesFor(c, name)) { result.reached++; result.wrote = true; leak(c.at, 'can be reached'); }
    }
    if (next && new RegExp(next.source).test(text)) for (const m of text.matchAll(next)) {
      const open = a + m.index + m[0].length - 1;
      const arg = said(open + 1, closeOf(skel, open)).trim();
      // next(new Error()), next(err)
      if (arg && !/^(?:\{|null$|undefined$|['"]route|event\b|request\b|req\b|input\b|ctx\b|c\b)/.test(arg)) continue;
      result.reached++;
      if (!s.known) leak(a + m.index, 'can be reached');
    }
    if (goal === 'work') for (const m of [...text.matchAll(DB_WRITE), ...text.matchAll(OTHER_WRITE)]) {
      const table = m[1] || m[2];
      if (table && (BOOKKEEPING.test(table) || NOT_A_TABLE.test(table))) continue;
      if (/(?:query|execute)\s*\($/.test(m[0]) && !SQL_WRITE.test(said(a + m.index + m[0].length, b))) continue;
      result.reached++;
      result.wrote = true;
      if (!s.known) leak(a + m.index, 'can be reached');
    }
    const words = [...inner].reverse().reduce((t, f) => t.slice(0, f.at - a) + ' '.repeat(f.to - f.at) + t.slice(f.to - a), said(a, b));
    return o.answers !== false && REFUSAL.test(words) || (/(?<![\w$.])(?:reply|h|res|response)\s*\.\s*(?:\w+\s*\([^()]*\)\s*\.\s*)*(?:send|redirect)\s*\(/.test(text)) ? { ...s, fine: true } : s;
  };

  const callback = (c, name, f, s, depth) => {
    const params = paramsOf(skel, f.fn).map(p => p.replace(/^\.\.\./, ''));
    const about = !/decode/i.test(name) && ASKS.test(c.callee) && !ASKS_ELSE.test(name);
    const promised = /^(?:then|catch|finally)$/.test(name);
    let into = s;
    params.forEach((p, i) => {
      const bound = p[0] === '{' || p[0] === '[' ? patternBindings(p) : [p];
      for (const n of bound) into = setting(into, n, promised ? (name === 'then' ? value(startOf(c), c.at, s).replace('promise', 'caller') : 'other') : about ? (i === 0 && params.length > 1) || FAIL_PART.test(n) ? 'fails' : 'caller' : 'other');
    });
    // verifyIdToken(token).then(user => ...): it only runs when the token is good
    if (name === 'then' && c.first === f && c.after && refusesAlone(c.after, c.after.callee.split('.').pop(), 0, 0, [], true, s)) into = knowing(into, true);
    const end = body(f.fn, into, depth + 1);
    if (LATER.test(`.${name}`)) return s;
    if (goal === 'work' && about && (!end || end.fine)) return { ...s, fine: true }; // it answers in there
    return end && end.known && !s.known && !about && c.callee ? knowing(s, true) : s;
  };
  const startOf = (c) => { let i = c.at - 1; let depth = 0; while (i >= 0) { if (')]}'.includes(skel[i])) depth++; else if ('([{'.includes(skel[i])) { if (!depth) break; depth--; } else if (!depth && /[;=,\n]/.test(skel[i]) && !/^\s*\./.test(skel.slice(i + 1))) break; i--; } return i + 1; };

  /** A call that throws, or answers, for everybody it does not know. */
  const refusesAlone = (c, name, a, b, calls, returned, st) => {
    if (/\balgorithms\s*:\s*\[[^\]]*['"]none['"]/i.test(said(c.open, c.close))) return false; // a token without a signature
    // passport.authenticate('saml', ...)(req, res): it sends the caller to sign in, or signs them in
    if (/^\s*(?:as\s+\w+\s*)?\)?\s*\(/.test(skel.slice(c.close + 1, b)) && /authenticate$/.test(name)) return false;
    if (o.trusted?.has(c.callee) || o.trusted?.has(name)) return !swallowed(c, a, b, calls);
    const kind = callKind(c.callee, c.at);
    if (kind === 'answers' || kind === 'hollow' || kind === 'raw' || kind === 'open') return false;
    // await service.acceptInvite(body.token): it throws for a bad invitation, and says nothing about who is signed in
    if (o.strict && kind === 'throws' && !ASKS.test(c.callee)) return false;
    const lead = skel.slice(a, c.at);
    const waits = returned || /\bawait\s*(?:\(\s*)?(?:[\w$.]+\s*\(\s*(?:\[[^\]]*)?)?$/.test(lead) || /\bawait\b/.test(lead);
    // requireUser().then(log); it goes on before that is known
    if (!waits && calls.some(x => x.chained && x.callee === 'then' && x.open > c.close && x.open < b)) return false;
    if (kind !== 'throws') {
      const plain = THROWS_PLAIN.test(name) || /^(?:get|current|load)?_?(?:user|session)_?or_?(?:throw|fail|401|redirect)$/i.test(name) || /or_?(?:throw|fail|redirect)$/i.test(name);
      if (!plain && !(THROWS.test(name) && ASKS.test(name.replace(THROWS, '')) && !ASKS_ELSE.test(name))) return false;
      if (/decode/i.test(name) || /^verify$/.test(name) && /captcha|turnstile/i.test(c.callee)) return false;
      const args = skel.slice(c.open + 1, c.close);
      // jwt.verify(token, key, (err, user) => { ... }) hands the error to the function
      if (/=>|\bfunction\b/.test(args) && /^(?:verify|authenticate)$/i.test(name)) return false;
      if (LOOKUP_ARGS.test(args) && !/(?:token|req|request|ctx|context|header|auth)/i.test(args) && !/perm|role|access|owner/i.test(name)) return false;
      if (/Async$|^jwtVerify$/.test(name) && !waits) return false;
    } else if (!waits && callIsAsync(c)) return false;
    return !swallowed(c, a, b, calls);
  };
  /** await saveOrder(body), with a function of the project that writes to the database and asks nobody */
  const writesFor = (c, name) => {
    if (!/^(?:create|save|insert|update|delete|remove|store|write)(?=[A-Z_])/.test(name) || BOOKKEEPING.test(name) || /user|account|customer|cache|cookie/i.test(name)) return false;
    const v = names && /^[\w$.]+$/.test(c.callee) && !locals.has(c.callee) ? names.valueOf(o.file, c.callee, base + c.at) : null;
    const there = v && getSkeleton(v.file);
    const fn = v && (v.method ? methodAt : functionAt)(there, v.from);
    const text = fn ? there.slice(fn.from, fn.to + 1) : '';
    return !ASKS.test(text) && [...text.matchAll(DB_WRITE)].some(m => !BOOKKEEPING.test(m[1] || m[2] || ''));
  };
  const callIsAsync = (c) => { const v = names?.valueOf(o.file, c.callee, base + c.at); const s = v && getSkeleton(v.file); const fn = v && (v.method ? methodAt : functionAt)(s, v.from); return Boolean(fn?.async); };
  /** requireUser().catch(() => null), Promise.allSettled([requireUser()]) */
  const swallowed = (c, a, b, calls) => {
    if (calls.some(x => /(?:^|\.)allSettled$/.test(x.callee) && x.open < c.at && c.at < x.close)) return true;
    const rest = calls.filter(x => x.chained && x.callee === 'catch' && x.open > c.close && x.open < b && !/[;,]/.test(skel.slice(c.close + 1, x.at).replace(/\([^()]*(?:\([^()]*\)[^()]*)*\)/g, '')));
    return rest.some(x => { const arg = skel.slice(x.open + 1, x.close); return !/\bthrow\b|\bredirect\w*\s*\(|\breject\s*\(/.test(arg) && !/^\s*next\s*$/.test(arg) && !/\bnext\s*\(\s*\w/.test(arg); });
  };

  const body = (fn, st, depth) => {
    if (depth > MAX_DEPTH) { result.tired = true; return st; }
    const from = fn.from;
    if (skel[from] !== '{') return run(from, fn.to + 1, st, depth, true);
    const held = returns;
    returns = [];
    const end = statements(from + 1, closeOf(skel, from), st, depth);
    const out = [end, ...returns].filter(Boolean).reduce((x, y) => join(x, y), null);
    returns = held;
    return out;
  };
  let returns = [];
  let refused = false; // somebody unknown was turned away by an error
  let breaks = [];

  const statements = (a, b, st, depth) => {
    let s = st;
    let i = a;
    while (s && i < b) {
      while (i < b && /[\s;,]/.test(skel[i])) i++;
      if (i >= b) break;
      const [end, after] = statement(i, b, s, depth);
      s = after;
      i = Math.max(end, i + 1);
    }
    return s;
  };

  const statement = (i, b, st, depth) => {
    if (++steps > MAX_STEPS || depth > MAX_DEPTH) { result.tired = true; return [b, st]; }
    if (skel[i] === '{') { const c = closeOf(skel, i); return [c + 1, statements(i + 1, c, st, depth + 1)]; }
    const word = /^[a-z]+(?![\w$])/.exec(skel.slice(i, i + 12))?.[0];
    const at = word ? skipSpace(skel, i + word.length) : i;
    if (word === 'if') {
      const close = closeOf(skel, at);
      let [yes, no] = cond(at + 1, close, st);
      const s = run(at + 1, close, st, depth + 1);
      const k = skipSpace(skel, close + 1);
      // const refused = await requireAdmin(req); if (refused) return refused;
      const what = flat(skel.slice(at + 1, close));
      if (yes && !no && /^[\w$.]+$/.test(what) && new RegExp(`^\\{?\\s*(?:return|throw)\\s+(?:${[what, what.split('.')[0]].map(escapeRe).join('|')})(?![\\w$]|\\s*\\??\\.)`).test(skel.slice(k, k + 200))) [yes, no] = [no, yes];
      if (yes === SPARED && no === SPARED) {
        let end = k;
        const after = apart(s, x => { const [to, y] = statement(k, b, x, depth + 1); end = to; return y; }, x => {
          const e = skipSpace(skel, skel[skipSpace(skel, end)] === ';' ? skipSpace(skel, end) + 1 : end);
          if (!/^else(?![\w$])/.test(skel.slice(e, e + 5))) return x;
          const [to, y] = statement(skipSpace(skel, e + 4), b, x, depth + 1);
          end = to;
          return y;
        });
        return [end, after];
      }
      const [end, then] = statement(k, b, knowing(s, yes), depth + 1);
      const e = skipSpace(skel, skel[skipSpace(skel, end)] === ';' ? skipSpace(skel, end) + 1 : end);
      if (/^else(?![\w$])/.test(skel.slice(e, e + 5))) {
        const [last, other] = statement(skipSpace(skel, e + 4), b, knowing(s, no), depth + 1);
        return [last, join(then, other)];
      }
      return [end, join(then, knowing(s, no))];
    }
    if (word === 'return') {
      const end = Math.min(b, skel[at] === ';' || /\n/.test(skel.slice(i + 6, at)) && !/[({[]/.test(skel[at]) ? at : expressionEnd(skel, at));
      const s = run(at, end, st, depth + 1, true);
      ended(at, end, s, depth);
      if (s) returns.push(s);
      return [end, null];
    }
    if (word === 'throw') { if (!st.known) refused = true; return [expressionEnd(skel, at), null]; }
    if (word === 'break' || word === 'continue') { if (breaks.length && word === 'break') breaks.at(-1).push(st); return [expressionEnd(skel, at), null]; }
    if (word === 'try') {
      const close = closeOf(skel, at);
      const held = refused;
      refused = false;
      const tried = statements(at + 1, close, st, depth + 1);
      // try { if (!session) return no(); await send(); } catch (e) { WRITE }: nobody unknown is sent to the catch
      const sent = goal === 'work' && tried?.known && !refused ? knowing(st, true) : st;
      refused = refused || held;
      let end = close + 1;
      let out = tried;
      const caught = /^\s*catch\s*(?:\(\s*([\w$]*)[^)]*\)\s*)?\{/.exec(skel.slice(end, end + 200));
      if (caught) {
        const open = end + caught[0].length - 1;
        end = closeOf(skel, open) + 1;
        out = join(tried, statements(open + 1, end - 1, caught[1] ? setting(sent, caught[1], 'other') : sent, depth + 1));
      }
      const last = /^\s*finally\s*\{/.exec(skel.slice(end, end + 60));
      if (last) {
        const open = end + last[0].length - 1;
        end = closeOf(skel, open) + 1;
        const s = statements(open + 1, end - 1, out && !caught ? out : st, depth + 1);
        out = out && s ? { ...out, env: s.env } : null;
      }
      return [end, out];
    }
    if (word === 'for' || word === 'while') {
      const open = skel.indexOf('(', at);
      const close = closeOf(skel, open);
      breaks.push([]);
      const [end] = statement(skipSpace(skel, close + 1), b, word === 'while' ? knowing(st, cond(open + 1, close, st)[0]) : st, depth + 1);
      breaks.pop();
      return [end, st];
    }
    if (word === 'do') { const [end, s] = statement(at, b, st, depth + 1); return [expressionEnd(skel, end), s]; }
    if (word === 'switch') {
      const open = skel.indexOf('{', closeOf(skel, at));
      const close = closeOf(skel, open);
      const about = value(at + 1, closeOf(skel, at), st);
      const marks = splitCases(open + 1, close);
      breaks.push([]);
      let s = null;
      const start = knowing(st, about === 'given' || about === 'dev' || about === 'path');
      for (const [from, to] of marks) s = statements(from, to, join(s, start), depth + 1);
      const out = [...breaks.pop(), s, marks.some(m => m[2]) ? null : start].filter(Boolean).reduce((x, y) => join(x, y), null);
      return [close + 1, out && about === 'given' ? { ...out, known: st.known || out.known } : out];
    }
    if (word === 'class') { const open = skel.indexOf('{', i); return [open === -1 ? b : closeOf(skel, open) + 1, st]; }
    const declared = /^(?:async\s+)?function\s*\*?\s*([\w$]+)\s*(?:<[^()]*>\s*)?\(/.exec(skel.slice(i, i + 200));
    if (declared) {
      const fn = functionAt(skel, i);
      if (!fn) return [b, st];
      locals.set(declared[1], fn);
      return [fn.to + 1, st];
    }
    let end = expressionEnd(skel, i);
    if (/^(?:type|interface|enum)\s+[A-Z]/.test(skel.slice(i, i + 30))) { const open = skel.indexOf('{', i); return [open !== -1 && open < end + 200 && /^interface|^enum/.test(skel.slice(i, i + 9)) ? closeOf(skel, open) + 1 : end, st]; }
    end = Math.min(b, Math.max(end, i + 1));
    const after = run(i, end, st, depth + 1);
    if (!STOPS.test(skel.slice(i, end))) return [end, after];
    if (!st.known) refused = true;
    return [end, null];
  };

  const splitCases = (a, b) => {
    const at = [];
    let depth = 0;
    for (let i = a; i < b; i++) {
      if ('([{'.includes(skel[i])) depth++;
      else if (')]}'.includes(skel[i])) depth--;
      else if (!depth && /[\s;}{:]/.test(skel[i - 1] || ' ')) {
        const m = /^(?:case\b[^:]*|default\s*):/.exec(skel.slice(i, i + 300));
        if (m) { at.push([i + m[0].length, i, m[0].startsWith('default')]); i += m[0].length - 1; }
      }
    }
    return at.map(([from, , usual], n) => [from, at[n + 1]?.[1] ?? b, usual]);
  };

  /** The function returns [a, b), or comes to its end when a is null. */
  const ended = (a, b, st, depth) => {
    if (!st || inner()) return;
    if (goal === 'summary') result.ends.push({ known: st.known, fine: st.fine, value: a === null || a >= b ? 'empty' : value(a, b, st).replace('promise', 'caller'), text: a === null ? '' : said(a, b) });
    if (goal === 'end') { result.reached++; if (st.asked) result.knew = true; if (!st.known && !st.fine && !(a !== null && a < b && SAYS_NO.test(said(a, b)))) leak(a ?? skel.length - 1, 'can be reached'); }
    if (goal === 'yes' && a !== null && a < b && !st.known) {
      result.reached++;
      const text = said(...bare(a, b));
      if (text === 'true' || !(cond(a, b, st)[0] || value(a, b, st) === 'empty' || /^(?:of|from)\s*\(/.test(text))) leak(a, 'can be reached');
    }
    if (goal === 'work' && depth === 0 && !result.wrote && !st.known && !st.fine && !(a !== null && (a >= b || SAYS_NO.test(said(a, b)) || /^(?:null|undefined|false|(['"`])\1)$/.test(said(a, b).trim())))) { result.reached++; leak(a ?? skel.length - 1, 'can be reached'); }
  };
  let top = 0;
  const inner = () => returns !== outer;
  const outer = returns;

  const start = { known: false, fine: false, env: o.empty?.length ? new Map(o.empty.map(n => [n, 'empty'])) : EMPTY_ENV };
  top = skipSpace(skel, 0);
  if (skel[top] === '{') {
    const s = statements(top + 1, closeOf(skel, top), start, 0);
    if (s) ended(null, null, s, 0);
  } else { const s = run(top, skel.length, start, 0, true); ended(top, skel.length, s, 0); }
  return result;
}

const summaries = new WeakMap();
/** What a function of the project says to its caller: see callKind(). */
function summary(value, project, trail, strict = false) {
  const skel = getSkeleton(value.file);
  const key = `${relOf(value.file)}:${value.from}${strict ? '!' : ''}`;
  if (trail.length >= MAX_CALLS || trail.includes(key)) return null;
  if (!summaries.has(project)) summaries.set(project, new Map());
  const known = summaries.get(project);
  if (known.has(key)) return known.get(key);
  known.set(key, null);
  // cache(async () => ...) of React
  const cached = /^(?:React\s*\.\s*)?cache\s*(?:<[^()]*>\s*)?\(\s*/.exec(skel.slice(value.from, value.from + 200));
  const fn = (value.method ? methodAt : functionAt)(skel, value.from + (cached ? cached[0].length : 0));
  if (!fn) return null;
  const text = getCode(value.file).slice(fn.from, fn.to + 1);
  const r = follow({ file: value.file, skel: skel.slice(fn.from, fn.to + 1), code: text, base: fn.from, goal: 'summary', project, strict, trail: [...trail, key] });
  const open = r.ends.filter(e => !e.known);
  const calls = [...text.matchAll(/(?<![\w$.])([\w$]+(?:\s*\??\.\s*[\w$]+)*)\s*\(/g)].map(m => flat(m[1])).filter(c => !KEYWORD.test(c) && !/^(?:console|log(?:ger)?|this\.log(?:ger)?)\b/.test(c));
  const kind = r.tired ? null
    : !open.length ? (r.ends.length || /\bthrow\b/.test(text) ? 'throws' : null)
      : open.every(e => e.value === 'raw' || e.value === 'empty') && open.some(e => e.value === 'raw') ? 'raw'
        : open.some(e => e.value === 'always' || e.value === 'other') ? (!calls.length ? 'hollow' : null)
          : open.every(e => e.value === 'empty') && !calls.length && !/\bthrow\b/.test(text) && r.ends.length === open.length ? 'hollow'
            : r.ends.some(e => e.value === 'holder') && r.ends.every(e => /^(?:holder|caller)$/.test(e.value)) ? 'holds'
            : r.ends.some(e => e.value === 'caller' || e.value === 'holder' || e.value === 'always' || e.known) ? 'answers' : null;
  known.set(key, kind);
  return kind;
}

/** server.decorateRequest('readOnly', Boolean(options.readOnly)): the same on every request. */
const settingsMemo = new WeakMap();
function settingsOn(project) {
  if (!project?.filesByRel) return EMPTY_ENV;
  if (!settingsMemo.has(project)) {
    const found = new Set();
    for (const file of project.filesByRel.values()) {
      if (!/^\.[cm]?[jt]sx?$/.test(file.ext)) continue;
      const code = getCode(file) || '';
      if (code.includes('decorateRequest')) for (const m of code.matchAll(/\bdecorateRequest\s*\(\s*['"](\w+)['"]\s*,\s*Boolean\s*\(\s*(?:opts?|options|config|env\w*)\s*\./g)) if (!CALLER_PART.test(m[1])) found.add(m[1]);
    }
    settingsMemo.set(project, found);
  }
  return settingsMemo.get(project);
}

/**
 * The first way through a function that knows no caller: { at, why }, or null; { proven: true } when there is
 * at least one way on and all of them know who is calling. That is asked with `prove`, and takes more than
 * finding no way through: a tenant that was found, or a form token that fits, says nothing about the caller.
 */
export function wayAround({ prove = false, ...options }) {
  const r = follow(options);
  if (r.tired) return null;
  if (r.leak || !r.reached || !prove) return r.leak;
  const strict = follow({ ...options, strict: true });
  if (options.goal === 'end' && !strict.leak && !strict.knew) return null; // it answers everybody: no check, but a handler
  return strict.tired || !strict.reached ? null : strict.leak ? { unproven: strict.leak.at } : { proven: true };
}
