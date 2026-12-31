import { getCode, getSkeleton } from '../../utils/fileContext.js';
import { assignment, chainOf, closeAt, literalAt, split, statements, textOf, trim } from './goSource.js';

/**
 * Finds out whether Go code lets somebody through who has not signed in.
 *
 * It walks the statements of a middleware or a handler for a caller without credentials. A value is known by its kind:
 *   user     who is calling: nil, zero or false for this caller; userErr is the error that comes with it
 *   raw      a header, cookie or token as sent: the caller writes there what they like; rawErr alike
 *            a KEY is the whole password or API key, so that comparing it with a text of the code is a check
 *   session  the session itself, which everybody has, signed in or not
 *   data     a parameter, a body: says nothing about the caller
 *   left     what an earlier middleware put in the context instead of the user: an error
 *   verdict  the answer of another service that was asked about the token
 * A condition is then T, F, A (the caller picks) or U (has to do with something else), and the walk shows
 * whether the request gets through, is stopped because of who is calling, or depends on something else.
 */

const USER_NAME = /user|session|token|auth|claims|account|principal|identity|member|perm|jwt|api_?key|credential|viewer|admin|role|access|actor|caller|login|owner/i;
const NOT_ASKING = /create|^new|generate|sign(?!ature|ed)|issue|login|sign_?in|sign_?up|register|password|passwd|reset|forgot|refresh|logout|save|^set|delete|remove|count|optional|config|settings|provider|^make|build|url|page|update|insert|append|clear|expire/i;
const USER_KEY = /user|auth|account|role|claims|session|token|admin|member|identity|principal|\buid\b|subject|viewer|actor|customer|operator|\bid\b|jwt|perm|login|caller|owner/i;
const CREDENTIAL = /auth|token|key|secret|signature|\bsig\b|session|cookie|passw|hmac|jwt|bearer|credential/i;
// Keys and tokens that say nothing about who is calling: Idempotency-Key, X-CSRF-Token, a captcha, the id of a request
const ELSEWISE = /idempot|csrf|xsrf|nosurf|captcha|turnstile|limiter|throttl|request_?id|correlation|trace|nonce|version|content|object|cache|partition|device|webhook_?id|(?:^|[^a-z])(?:cart|basket|locale|lang(?:uage)?|flash|theme|currency|return|redirect|state|captcha|agent|ip|time_?zone|tz)(?:$|[^a-z])|(?:Cart|Locale|Lang(?:uage)?|Agent|IP|Ip|TimeZone|Timezone|Theme|Currency|Limiter|Logger|Ready)(?![a-z])/;
const aside = (name) => ELSEWISE.test(name) || /csrf|xsrf|captcha|idempot/i.test(name);
// A regular expression, uuid.Parse(key), time.Parse(...): how it is written, not whose it is
const FORM = /^(?:uuid|ulid|xid|ksuid|time|net|netip|mail|regexp|semver|language|mime|template|url|json|xml|yaml)\.|(?:^|\.)(?:\w*(?:[rR]egexp?|Re|RE|[pP]attern)|re)\.\w+$|\.(?:FindString|FindAll|Match)\w*$/;
// What is put next to the user in a context or a session: r.Context().Value("account_db")
const TOOL = /(?:_|\b)(?:db|conn|pool|store|repo|service|svc|client|logger|config|limiter)\b|(?:DB|Store|Repo|Service|Client|Logger|Config|Limiter)\b/;
const COOKIE = /sess|auth|token|jwt|sid|user|login|remember|access|refresh/i;
const STATUS = { 'http.StatusOK': '200', 'http.StatusCreated': '201', 'http.StatusAccepted': '202', 'http.StatusNoContent': '204' };
const TOKEN_PARAM = /^"(?:access_?|api_?|auth_?)?(?:token|key|secret|signature|sig|hmac)"$/i;
const PURE = /^(?:strings|bytes|strconv|fmt|base64|hex|sha\d*|md5|url|path|filepath|utf8|unicode|slices|html|binary)\.|^(?:string|len|int|int64|uint|byte|append|copy|min|max)$|hash|trim|decode|encode|normali[sz]e|sum\d*$|extract|split/i;
const FINDS = /get|find|validate|verify|parse|check|lookup|load|authenticate|authorize|fetch|first|scan|query|resolve|take|introspect|by/i;
const NEGATIVE = /disabled|blocked|banned|expired|black|revoked|locked|limit|inactive|deleted/i;
const ABSENT = /anonymous|guest|empty|zero|missing|invalid|unauth|not_?/i;
export const CONTEXT_TYPE = /\b(?:gin\.Context|echo\.Context|fiber\.Ctx|http\.Request|http\.ResponseWriter|context\.Context|fasthttp\.RequestCtx|app\.RequestContext|iris\.Context|ghttp\.Request|huma\.Context)\b/;
export const HANDLER_TYPE = /\bhttp\.(?:Handler|HandlerFunc)\b|\becho\.HandlerFunc\b|\bgin\.HandlerFunc\b|\bfiber\.Handler\b|^\*?(?:\w+\.)?\w*[hH]andler?(?:Func|r)?$|^func\s*\(/;
// A context type of the project's own around the one of the framework
const OWN_CONTEXT = /^\*(?:\w+\.)?(?:\w*Context|Ctx)$/;
// a function that takes the request is not the request
const isContext = (type) => !/^func\s*\(/.test(type) && (CONTEXT_TYPE.test(type) || OWN_CONTEXT.test(type));
const REFUSAL = /\b[45]\d\d\b|Unauthori[sz]ed|Forbidden|NotFound|Redirect|\b[eE]rr\w*|[eE]rror|Abort|[dD]enied|NoAuth|Fail|[lL]ogin|Deny/;
// An answer that only somebody who has not signed in gets
const SIGN_IN = /\b401\b|Unauthori[sz]ed|Unauthenticated|NotAuthenticated|[aA]uthErr|NoAuth/;
const COMPARES = /(?:&&|\|\||[=!<>]=|(?<!<)<(?![-<])|(?<![->])>(?!>))/;
const ANSWERS = /\.\s*(?:I?JSON|XML|HTML|String|Blob|Data|File|Render|Execute(?:Template)?|Encode|Write|WriteString|SendString|Stream)\s*\(/;
const WRITES = /\bhttp\.(?:Error|Redirect|NotFound)\s*\(|\b(?:c|ctx|context)\s*\.\s*(?:\w*(?:Error|NotFound|Redirect|Forbidden|Unauthori[sz]ed|Denied)\w*|Status|(?:I?JSON|XML|HTML|String|Blob|PlainText|Render|WriteHeader|Write)|Output\s*\.\s*(?:Body|JSON|Context\.\w+)|ResponseWriter\s*\.\s*Write\w*|(?:Ctx\s*\.\s*)?(?:Redirect|WriteString)|ServeJSON|Response(?:Error|Unauthorized))\s*\(/;
const REFUSED = /\b40[13]\b|Unauthori[sz]ed|Forbidden|NoAuth|[dD]enied/;
const CHANGES = /(?<!\b(?:session|sess|log|logger|c|ctx|w|audit|cookie|cache|metrics|span)\s*)\.\s*(?:Delete|Destroy|Remove|Insert|Create|Update|Exec|Save)\w*\s*\(/;

const T = { v: 'T' }, F = { v: 'F' }, A = { v: 'A' }, U = { v: 'U' };
const not = (x) => ({ ...x, v: { T: 'F', F: 'T' }[x.v] || x.v });
const or = (list) => list.find(x => x.v === 'T' && x.user) || list.find(x => x.v === 'T') || list.find(x => x.v === 'U' && x.asks) || list.find(x => x.v === 'U') || list.find(x => x.v === 'A') || list.find(x => x.user) || F;
const and = (list) => not(or(list.map(not)));
const ASKS = { v: 'U', asks: true };
const YES = { v: 'T', user: true }, NO = { v: 'F', user: true };
const USER = { k: 'user' }, USER_ERR = { k: 'userErr' }, RAW = { k: 'raw' }, KEY = { k: 'raw', secret: true }, RAW_ERR = { k: 'rawErr' }, DATA = { k: 'data' }, OTHER = { k: 'other' }, NIL = { k: 'nil' }, SESSION = { k: 'session' }, CONTEXT = { k: 'context' }, NEXT = { k: 'next' };
const ASKED = { k: 'other', asks: true }; // says something about the caller, but not what
const ZERO = { k: 'zero' }; // a field that a configuration leaves out
const TOKEN = { k: 'user', token: true }; // what a parser gives back next to its error, also for a token that is wrong
const LEFT = { k: 'left' }, VERDICT = { k: 'verdict' }, OUTGOING = { k: 'outgoing' };
const ERROR_TYPE = /^\*?(?:error|(?:\w+\.)?\w*(?:Err|Error))$/;
const EMPTY = new Set(['', '0', 'false']);

const NOTHING = new Set();

export function createCaller(go, { extraAuth = null, known = () => null } = {}) {
  const memo = new Map();
  let brought = NOTHING; // what the middleware before this one has put in the context for a caller without credentials
  let byRoute = false; // whether the verdict being worked out depends on the path or the method

  const env = (scope, name) => scope.env.get(name);
  const bind = (scope, params, args, from) => {
    const out = new Map();
    params.forEach((p, i) => {
      const arg = args[i] || (/^\.\.\./.test(p.type) ? args[args.length - 1] : null);
      let value = arg ? { ...valueOf(from, ...arg), code: { scope: from, at: arg } } : null;
      if (isContext(p.type)) value = CONTEXT;
      else if (value && value.k !== 'nil' && HANDLER_TYPE.test(p.type) && from.next) value = NEXT;
      out.set(p.name, value || (HANDLER_TYPE.test(p.type) ? NEXT : /^(?:id|\w*(?:I[dD]|[eE]mail|[nN]ame|[sS]lug))$/.test(p.name) ? DATA : OTHER));
    });
    return out;
  };

  /** The key of c.Set(key, value): its text, or the name of the constant, which may stand in another package. */
  const keyOf = (scope, range) => {
    const text = textOf(go, scope.file, ...range);
    return text !== null ? `"${text}"` : getSkeleton(scope.file).slice(...range).trim().split('.').pop();
  };
  /** u.(*echo.HTTPError), u.(User), when u is the error that was left there: [value, ok] */
  const asserted = (scope, seg) => ERROR_TYPE.test(getSkeleton(scope.file).slice(...seg.at).trim()) ? [LEFT, { k: 'bool', ...YES }] : [USER, { k: 'bool', ...NO }];

  const written = new Map();
  /** open["/x"] = true, open = append(open, ...): what a package variable holds is not only what it starts with */
  const changes = (file, name) => {
    const dir = go.dirOf(file);
    const key = `${dir}#${name}`;
    if (!written.has(key)) written.set(key, (go.byDir.get(dir) || []).some(f => new RegExp(`(?<![\\w.])(?<!\\b(?:var|const)[ \\t]+)${name}\\s*(?:\\[[^\\]\\n]*\\]\\s*)?=(?!=)\\s*(?!\\s*(?:\\[\\]|map\\[)\\w*[^\\n]*\\{)|\\bdelete\\s*\\(\\s*${name}\\b`).test(getSkeleton(f))));
    return written.get(key);
  };
  const listAt = (file, from, to) => {
    const skel = getSkeleton(file);
    const chain = chainOf(skel, from, to);
    const open = skel[from] === '[' || skel[from] === 'm' ? skel.indexOf('{', from) : chain?.segs.find(s => s.kind === 'literal')?.open ?? -1;
    if (open === -1 || open >= to || !/^(?:\[[^\]]*\]string|map\[string\](?:bool|struct\{\}))$/.test(skel.slice(from, open).trim())) return null;
    const items = split(skel, open + 1, to - 1, ',').map(([a, b]) => { const colon = split(skel, a, b, ':')[0]; return textOf(go, file, colon[0], colon[1]); });
    return items.some(x => x === null) ? null : { k: 'list', items };
  };

  /** The kinds of the values an expression gives; one entry for most of them. */
  const valuesOf = (scope, from, to) => {
    const skel = getSkeleton(scope.file);
    [from, to] = trim(skel, from, to);
    const text = skel.slice(from, to);
    if (!text) return [OTHER];
    if (text === 'nil') return [NIL];
    if (text === 'true' || text === 'false' || /^[\d.]+$/.test(text)) return [{ k: 'text', v: text }];
    if (text[0] === '"' || text[0] === '`') {
      // "Bearer " + key is only a text when key is one
      const parts = split(skel, from, to, '+');
      if (parts.length === 1 || parts.every(r => textOf(go, scope.file, ...r) !== null)) return [{ k: 'text', v: textOf(go, scope.file, from, to) }];
    }
    if (text[0] === '(' && chainless(skel, from, to)) return valuesOf(scope, from + 1, to - 1);
    const list = listAt(scope.file, from, to);
    if (list) return [list];
    const bytes = /^\[\](?:byte|rune)\(/.exec(text);
    if (bytes) return valuesOf(scope, from + bytes[0].length, to - 1);
    if (literalAt(skel, from, to)) return [{ k: 'function', code: { scope, at: [from, to] } }];
    if (text[0] === '!' || COMPARES.test(outside(skel, from, to))) return [{ k: 'bool', ...truth(scope, from, to) }];
    if (split(skel, from, to, '+').length > 1) return [split(skel, from, to, '+').map(r => valueOf(scope, ...r)).find(x => x.k === 'raw' || x.k === 'data') || OTHER];
    const chain = chainOf(skel, from, to);
    return chain ? chained(scope, chain, from, to) : [OTHER];
  };
  const valueOf = (scope, from, to) => valuesOf(scope, from, to)[0] || OTHER;

  const refusesItself = (scope, dotted) => {
    const list = go.lookup(scope, dotted);
    return list.length > 0 && list.every(fn => fn.body && fn.result === 'bool' && /\breturn true\b/.test(getSkeleton(fn.file).slice(...fn.body)) &&
      /\.\s*Abort(?:With\w+)?\s*\(/.test(getSkeleton(fn.file).slice(...fn.body)) && REFUSED.test(getCode(fn.file).slice(...fn.body)) && !/guest|anonymous|public|optional/i.test(getSkeleton(fn.file).slice(...fn.body)));
  };
  const outside = (skel, from, to) => {
    let out = '';
    for (let i = from; i < to; i++) {
      if ('([{'.includes(skel[i])) { let depth = 0; for (; i < to; i++) { if ('([{'.includes(skel[i])) depth++; else if (')]}'.includes(skel[i]) && --depth === 0) break; } out += '()'; } else out += skel[i];
    }
    return out;
  };

  /** What a session holds under a key: the user, a cart, or something that has to be asked about */
  const inSession = (key) => aside(key) || TOOL.test(key) ? OTHER : /^"?(?:id|ID)"?$/.test(key) ? ASKED : USER_KEY.test(key) || /mail|logged|signed|authenticated|profile|person/i.test(key) ? USER : ASKED;
  /** Whether a key in the context stands for the caller */
  const ofCaller = (key) => USER_KEY.test(key) && !aside(key) && !TOOL.test(key);
  const chained = (scope, chain, from, to) => {
    const skel = getSkeleton(scope.file);
    const code = getCode(scope.file).slice(from, to);
    const { base, segs } = chain;
    const own = env(scope, base);
    if (!segs.length) {
      if (own) return [own];
      const at = go.variable(go.dirOf(scope.file), base);
      if (!at) return [OTHER];
      const list = listAt(at.file, at.from, at.to);
      if (list && changes(at.file, base)) return [OTHER];
      const constant = list ? null : textOf(go, at.file, at.from, at.to);
      return [list || (constant !== null ? { k: 'text', v: constant } : OTHER)];
    }
    const last = segs[segs.length - 1];
    const calls = segs.filter(s => s.kind === 'call');
    const dotted = [base, ...segs.filter(s => s.kind === 'field').map(s => s.name)].join('.');
    const context = own?.k === 'context' || (!own && /^(?:c|ctx|r|req|w)$/.test(base));
    if (/^[\w.()]*(?:\bURL(?:\(\))?\.(?:Path|EscapedPath\(\))|\.(?:RequestURI|FullPath\(\))|^c\.Path\(\))$/.test(code) && context) { byRoute = true; return [{ k: 'path', v: scope.path }]; }
    if (/^[\w.()]+\.Method(?:\(\))?$/.test(code) && context) { byRoute = true; return [{ k: 'method', v: scope.method }]; }
    if (!last || !calls.length) {
      if (Object.hasOwn(STATUS, code)) return [{ k: 'text', v: STATUS[code] }];
      if (/^http\.Method(\w+)$/.test(code)) return [{ k: 'text', v: code.slice(11).toUpperCase() }];
      if (own?.k === 'context' && segs.length === 1 && /^(?:Current)?(?:User|Session|Account|Claims|Auth|Viewer|Member|Principal|Identity)(?:I[dD])?$/.test(segs[0].name)) return [USER];
      // ctx.IsSigned, ctx.Doer.IsAdmin on a context of the project's own
      if (own?.k === 'context' && segs.length === 1 && /^(?:Is)?(?:Signed(?:In)?|Authenticated|LoggedIn)$/.test(segs[0].name)) return [{ k: 'bool', ...NO }];
      if (own?.k === 'context' && segs[0].kind === 'field' && segs[0].name === 'Doer') return segs.length === 1 ? [USER] : segs.length === 2 && /^Is[A-Z]\w*(?:Admin|Owner)?$/.test(segs[1].name || '') ? [{ k: 'bool', ...NO }] : [USER];
      if (own?.k === 'session') {
        const kept = [...segs].reverse().find(x => x.kind === 'index');
        if (kept) { const x = inSession(getCode(scope.file).slice(...kept.at)); return [x, x]; }
        return [/Values$/.test(code) ? SESSION : /IsNew$/.test(code) ? { k: 'bool', ...YES } : inSession(last.name)];
      }
      if (last.kind === 'index' && /\bpublic|allow|skip|open|exempt|white/i.test(base)) {
        const list = valueOf(scope, from, from + base.length);
        const at = valueOf(scope, ...last.at);
        if (list.k === 'list' && at.k === 'path') return [{ k: 'bool', ...(list.items.includes(at.v) ? T : F) }, { k: 'bool', ...(list.items.includes(at.v) ? T : F) }];
      }
      const set = own?.code && segs.length === 1 && last.kind === 'field' && !go.functions.has(last.name) ? fieldOf(own.code, last.name) : null;
      if (set) return [set];
      if (own?.k === 'left') return last.kind === 'assert' ? asserted(scope, last) : [OTHER];
      if (own?.k === 'verdict') return segs.length === 1 && last.name === 'StatusCode' ? [VERDICT] : [OTHER];
      // user, ok := o.users[token]: there is none for a token that was made up
      if (last.kind === 'index' && valueOf(scope, ...last.at).k === 'raw' && !/count|limit|rate|visit|hits|attempt|header|part|query|param/i.test(dotted)) return [USER, { k: 'bool', ...NO }];
      // Token{Token: raw}
      if (last.kind === 'literal' && split(skel, last.open + 1, closeAt(skel, last.open), ',').some(([a, b]) => { const m = /^\w+\s*:(?!=)\s*/.exec(skel.slice(a, b)); return valueOf(scope, a + (m ? m[0].length : 0), b).k === 'raw'; })) return [RAW];
      if (own && ['user', 'raw', 'data'].includes(own.k)) return own.token && last.kind === 'assert' ? [own, { k: 'bool', ...ASKS }] : last.kind === 'assert' || last.kind === 'index' ? [own, own] : [own];
      // c.Locals and the like are calls; h.user is nobody's session
      return go.importsOf(scope.file).get(base)?.dir ? [constantOf(scope, dotted)] : [OTHER];
    }

    // What the request brings along
    const at = calls[calls.length - 1];
    let key = at.args.length ? getCode(scope.file).slice(...at.args[at.args.length > 1 && /Cookies?$|Locals$/.test(dotted) ? 0 : at.args.length > 1 && /^(?:chi|mux)\./.test(dotted) ? 1 : 0]) : '';
    const named = at.args.length === 1 && env(scope, key)?.code;
    if (named) key = getCode(named.scope.file).slice(...named.at);
    // keys := r.URL.Query(); keys.Get("token")
    if (context && /\.URL\.Query$/.test(dotted) && last === at) return [{ k: 'query' }];
    if (own?.k === 'query') return [/\.(?:Get|Has)$/.test(dotted) && TOKEN_PARAM.test(key) ? RAW : DATA];
    if (context && scope.kind === 'beego') {
      // c.GetString("user_id") is a parameter; c.GetSession("user_id") is not
      if (/\.(?:Get(?:String|Strings|Int\d*|Uint\d*|Bool|Float)|Input\.(?:Query|Param))$/.test(dotted)) return [TOKEN_PARAM.test(key) ? RAW : DATA, RAW_ERR];
      if (/\.(?:GetSession|Input\.(?:Session|GetData|CruSession\.Get)|Session\.Get)$/.test(dotted)) return ofCaller(getCode(scope.file).slice(...at.args[at.args.length - 1] || [0, 0])) ? [USER, USER] : [OTHER, OTHER];
      if (/\.GetSecureCookie$/.test(dotted)) return [USER, { k: 'bool', ...NO }];
    }
    if (context || /^r(?:eq(?:uest)?)?\.|^(?:chi|mux|jwtauth|c)\./.test(dotted)) {
      if (/\.BasicAuth$/.test(dotted)) return [RAW, KEY, { k: 'bool', ...A }];
      if (/\.Header(?:s)?\.(?:Get|Values|Peek)$|\.(?:GetHeader|GetReqHeaders)$/.test(dotted) || (/\.Header$/.test(dotted) && last === at && at.args.length === 1) || (/^c\.Get$/.test(dotted) && /fiber/.test(scope.kind || ''))) return [CREDENTIAL.test(key) && !aside(key.toLowerCase()) ? RAW : DATA];
      if (/\.(?:Cookie|Cookies|GetCookie)$/.test(dotted) || /\.Cookies\.Get$/.test(dotted)) return [(COOKIE.test(key) || !/^"/.test(key)) && !aside(key) ? RAW : DATA, RAW_ERR];
      if (/\.(?:Query|DefaultQuery|GetQuery|QueryParam|QueryParams|FormValue|PostForm|PostFormValue|Param|Params|PathValue|URLParam|Vars|FormFile)$|(?:URL\.Query|Form|PostForm)\.Get$/.test(dotted)) return [TOKEN_PARAM.test(key) ? RAW : DATA, RAW_ERR];
      if (brought.size && /\.(?:Get|MustGet|Locals)$/.test(dotted) && at.args.length === 1 && brought.has(keyOf(scope, at.args[0]))) return last.kind === 'assert' ? asserted(scope, last) : last === at ? [LEFT, { k: 'bool', ...T }] : [OTHER];
      if (/\.(?:Get|MustGet|Locals|Value|UserValue|Get(?:String|Int|Int64|Uint|Uint64|Bool))$/.test(dotted) && at.args.length === 1 && last.kind !== 'field') return ofCaller(key) ? [USER, USER] : [OTHER, OTHER];
      if (/Locals$/.test(dotted) && at.args.length === 1) return ofCaller(key) ? [USER] : [OTHER];
      if (/\.(?:Bind\w*|ShouldBind\w*|BodyParser|ParseForm|ParseMultipartForm)$/.test(dotted)) return [RAW_ERR];
      if (/\.(?:Body|GetRawData|Decode)$/.test(dotted)) return [OTHER, RAW_ERR];
    }
    const args = at.args.map(r => valueOf(scope, ...r));
    const has = (...kinds) => args.some(x => kinds.includes(x.k));
    const name = [...segs].reverse().find(s => s.kind === 'field')?.name || base;
    const after = segs.slice(segs.indexOf(at) + 1);

    if (own?.k === 'session' || /^sessions?\.(?:Default|Get|Start|New)$/.test(dotted) || /[sS]ess\w*\.(?:Start|New|Open|Init)\w*$|[sS]tore\w*\.(?:Get|New)$|\b[sS]ess\w*\.Acquire$/.test(dotted)) {
      if (own?.k === 'session') { const x = /^(?:Get\w*|Values|Pop\w*|Exists)$/.test(name) ? inSession(getCode(scope.file).slice(...at.args[at.args.length - 1] || [0, 0])) : OTHER; return [x, x]; }
      if (!go.lookup(scope, dotted).length && has('context')) {
        const kept = after.find(s => s.kind === 'index');
        return after.some(s => s.kind === 'field' && /^(?:Get|Values)/.test(s.name)) ? [kept ? inSession(getCode(scope.file).slice(...kept.at)) : ASKED] : [SESSION, RAW_ERR];
      }
    }
    // sessions.Default(c).Get("user")
    if (/^sessions?\.(?:Default|Get|Start)\.(?:Get\w*|Values)$/.test(dotted)) { const x = inSession(getCode(scope.file).slice(...at.args[at.args.length - 1] || [0, 0])); return [x, x]; }
    if (/ConstantTimeCompare$|hmac\.Equal$/.test(dotted) && has('raw')) return [{ k: 'bool', ...NO, number: true }];
    if (/ParseUnverified$|^ParseInsecure$|^UnsafeClaims/.test(name) || (has('raw', 'context') && /\bWithVerify\s*\(\s*false\b|\bWithoutVerif\w+|\bUnsafeAllowNoneSignatureType\b/.test(getCode(scope.file).slice(...at.args[0] ? [at.args[0][0], at.args[at.args.length - 1][1]] : [0, 0])))) return [RAW, RAW, RAW_ERR];
    // go-jose: jwt.ParseSigned(raw) reads it, tok.Claims(key, &claims) verifies it
    if (/^ParseSigned$/.test(name) && has('raw')) return [RAW, RAW_ERR];
    if (own?.k === 'raw' && name === 'Claims' && args.length > 1) return [USER_ERR];
    if (/^len$/.test(dotted) && args[0]) return [args[0]];
    if (/^(?:strings|slices)\.(?:HasPrefix|HasSuffix|Contains|EqualFold)$/.test(dotted) && args.length === 2) {
      const [x, y] = args;
      const path = x.k === 'path' ? x : y.k === 'path' ? y : null;
      const items = [x, y].map(v => v.k === 'list' || v.k === 'each' ? v.items : v.k === 'text' ? [v.v] : null).find(Boolean);
      if (!path || !items) return [{ k: 'bool', ...(has('raw') ? A : U) }];
      const test = /HasPrefix/.test(dotted) ? 'startsWith' : /HasSuffix/.test(dotted) ? 'endsWith' : /^strings\.Contains/.test(dotted) ? 'includes' : null;
      return [{ k: 'bool', ...(items.some(i => test ? path.v[test](i) : path.v.toLowerCase() === i.toLowerCase()) ? T : F) }];
    }
    // Whoever has no valid token does not get as far as 'expired'
    if (/^errors\.Is$/.test(dotted) && args[0]?.k === 'userErr' && /Expired$/.test(skel.slice(...at.args[1]))) return [{ k: 'bool', ...NO }];
    if (/^errors\.(?:Is|As)$/.test(dotted)) return [{ k: 'bool', ...(args[0]?.k === 'rawErr' ? A : U) }];
    if (/^(?:errors\.New|fmt\.Errorf|errors\.\w+|echo\.NewHTTPError|fiber\.NewError)$/.test(dotted)) return [{ k: 'error' }];

    if (extraAuth && extraAuth.test(dotted)) return [USER, USER_ERR];
    // resp, err := http.Post(verifyURL, "application/json", token): no error does not mean that the token was accepted
    if (/^json\.Marshal(?:Indent)?$/.test(dotted)) return [has('raw') ? RAW : has('data') ? DATA : OTHER, OTHER];
    if (/^http\.NewRequest(?:WithContext)?$/.test(dotted)) return [has('raw') ? RAW : OUTGOING, OTHER];
    if (/^http\.(?:Get|Post|PostForm)$/.test(dotted) || (/\.Do$/.test(dotted) && at.args.length === 1 && !go.lookup(scope, dotted).length)) return [has('raw') ? VERDICT : OTHER, OTHER];
    // request.ParseFromRequest(r, extractor, key) of golang-jwt
    if (/^Parse/.test(name) && has('context', 'raw') && /jwt/i.test(go.importsOf(scope.file).get(base)?.path || base)) return [TOKEN, USER_ERR];
    // write := func(...) {...}; write(401, ...)
    if (own?.code && segs.length === 1 && scope.depth < 5) {
      const made = own.code;
      const l = literalAt(getSkeleton(made.scope.file), ...made.at);
      const out = l && results(made.scope, l, resultOf(getSkeleton(made.scope.file), ...made.at, l.body[0]), at.args, scope);
      if (out) return out;
    }
    // s := Auth(c, resource); if s.Abort(c) { return }: the session turns the caller away by itself, and tells
    if (segs.length === 2 && (own?.k === 'user' || own?.asks) && args.length === 1 && args[0].k === 'context' && refusesItself(scope, dotted)) return [{ k: 'bool', ...YES, helped: true }];
    // s := Auth(c, resource); if s.Invalid() { AbortForbidden(c); return }
    if (segs.length === 2 && (own?.k === 'user' || own?.asks) && !at.args.length && /^(?:Is)?(?:Invalid|Anonymous|Unauthori[sz]ed|Unauthenticated)$/.test(name)) return [{ k: 'bool', ...YES }];
    // A function of the project: walk it
    if (has('context', 'raw', 'user', 'session', 'path') && scope.depth < 4 && after.length === 0) {
      const asks = USER_NAME.test(name) && !NOT_ASKING.test(name);
      const found = go.lookup(scope, dotted).slice(0, 4).map(fn => given(fn, at.args, scope)?.map(x => asks && (x.k === 'other' || (x.k === 'bool' && x.v === 'U')) ? { ...x, asks } : x));
      if (found.length && found.every(x => x)) {
        if (/visible|viewable|readable|public/i.test(name)) return [ASKED, ASKED];
        if (found.every(x => same(x, found[0]))) return found[0];
        return [OTHER, OTHER];
      }
    }
    // ctx.IsUserSiteAdmin(): a method of the project's own context
    if (own?.k === 'context' && segs.length === 2 && scope.depth < 4) {
      const [fn, more] = go.lookup(scope, dotted);
      const out = fn && !more && fn.self ? given(fn, at.args, scope, own) : null;
      if (out) return out;
    }
    // ExtractAPIKey(w, r, cfg)
    if (PURE.test(name) && has('context') && !has('raw', 'data') && USER_NAME.test(name)) return [ASKED, ASKED, ASKED];
    if (PURE.test(dotted) || PURE.test(name)) return has('raw') ? [RAW, RAW_ERR] : has('data') ? [DATA] : [OTHER, OTHER];
    if (own?.k === 'user' && !at.args.length) return [NEGATIVE.test(name) ? OTHER : /visible|viewable|readable|public/i.test(name) ? ASKED : USER];
    const whole = [...segs.filter(s => s.kind === 'call').flatMap(s => s.args)].map(r => valueOf(scope, ...r));
    const error = after.some(s => s.kind === 'field' && /^(?:Error|Err)$/.test(s.name)) || /^Err$/.test(name);
    if (whole.some(x => x.k === 'raw') && FINDS.test(dotted) && !/log|print/i.test(base) && !aside(dotted) && !FORM.test(dotted)) return error ? [USER_ERR] : [USER, USER_ERR];
    if (has('user') && /visible|viewable|readable|public/i.test(name)) return [ASKED, ASKED];
    if (aside(name) || FORM.test(dotted) || (TOOL.test(name) && !/authenticat|authoriz|verif|valid|check|require/i.test(name))) return [OTHER, OTHER];
    if (!has('data') && has('context', 'raw', 'user', 'session') && USER_NAME.test(dotted) && !NOT_ASKING.test(name) && args.every(x => x.k !== 'function')) {
      if (NEGATIVE.test(name)) return [OTHER, OTHER];
      // user_model.SearchUsers(ctx, options), IsProfileVisible(ctx, owner, doer): about users, not about who is asking
      if (/^(?:Search|List|Count)|two_?factor|2fa/i.test(name) || (/^(?:Find|Get|Load|Query)\w*s$/.test(name) && args.some(x => x.k === 'other'))) return [OTHER, OTHER];
      if (/visible|viewable|readable|public|scope/i.test(name)) return [ASKED, ASKED];
      if (args.some((x, i) => x.k === 'other' && !literalAt(skel, ...at.args[i])) && !USER_NAME.test(name) && go.lookup(scope, dotted).length) return [ASKED, ASKED];
      // users.Get(ctx, id): what is looked up is not the caller; FromContext(ctx) is
      const plain = at.args.every((r, i) => args[i].k !== 'other' || !/(?:^|\.)(?:id|\w*(?:I[dD]|[eE]mail|[nN]ame|[sS]lug|[uU]uid))$/.test(skel.slice(...r)));
      if (plain) return ABSENT.test(name) ? [{ k: 'bool', ...YES }] : [USER, USER_ERR];
    }
    return [OTHER, OTHER];
  };

  /** cfg.Optional with cfg := Config{ Optional: true }: what the field holds; null when cfg cannot be read. */
  const fieldOf = ({ scope, at }, name, depth = 0) => {
    const skel = getSkeleton(scope.file);
    const chain = chainOf(skel, ...at);
    if (!chain || depth > 5) return null;
    if (!chain.segs.length) { const next = env(scope, chain.base)?.code; return next ? fieldOf(next, name, depth + 1) : null; }
    const literal = chain.segs[chain.segs.length - 1];
    if (literal.kind !== 'literal' || chain.segs.some(s => s.kind === 'call')) return null;
    const parts = split(skel, literal.open + 1, closeAt(skel, literal.open), ',');
    if (parts.some(([a, b]) => !/^\w+\s*:/.test(skel.slice(a, b)))) return parts.length ? null : ZERO;
    const found = parts.find(([a, b]) => new RegExp(`^${name}\\s*:`).test(skel.slice(a, b)));
    if (!found) return ZERO;
    const range = [found[0] + /^\w+\s*:\s*/.exec(skel.slice(...found))[0].length, found[1]];
    const value = valueOf(scope, ...range);
    return value.k === 'other' ? { ...value, code: { scope, at: range } } : value;
  };

  const same = (a, b) => a.length === b.length && a.every((x, i) => x.k === b[i].k && x.v === b[i].v);
  const constantOf = (scope, dotted) => {
    const [pkg, name] = dotted.split('.');
    const dir = go.importsOf(scope.file).get(pkg)?.dir;
    const at = dir ? go.variable(dir, name) : null;
    if (!at) return OTHER;
    const list = listAt(at.file, at.from, at.to);
    return list ? (changes(at.file, name) ? OTHER : list) : { k: 'text', v: textOf(go, at.file, at.from, at.to) };
  };

  /** Whether a condition holds for this caller: { v: 'T' | 'F' | 'A' | 'U', user: decided by who is calling }. */
  const truth = (scope, from, to) => {
    const skel = getSkeleton(scope.file);
    [from, to] = trim(skel, from, to);
    if (skel[from] === '(' && chainless(skel, from, to)) return truth(scope, from + 1, to - 1);
    const any = split(skel, from, to, '||');
    if (any.length > 1) return or(any.map(r => truth(scope, ...r)));
    const every = split(skel, from, to, '&&');
    if (every.length > 1) return and(every.map(r => truth(scope, ...r)));
    if (skel[from] === '!' && skel[from + 1] !== '=') return not(truth(scope, from + 1, to));
    for (const op of ['==', '!=', '<=', '>=', '<', '>']) {
      const parts = split(skel, from, to, op);
      if (parts.length === 2) return compared(valueOf(scope, ...parts[0]), op, valueOf(scope, ...parts[1]));
    }
    // half a comparison: code that does not compile
    if (skel[from] === '!' || COMPARES.test(outside(skel, from, to))) return U;
    return holds(valueOf(scope, from, to));
  };
  const chainless = (skel, from, to) => { let depth = 0; for (let i = from; i < to; i++) { if ('([{'.includes(skel[i])) depth++; else if (')]}'.includes(skel[i]) && --depth === 0) return i === to - 1; } return false; };
  const holds = (x) => x.k === 'user' ? NO : x.k === 'raw' ? A : x.k === 'bool' ? x : x.k === 'text' ? (x.v === 'true' ? T : x.v === 'false' ? F : U) : x.k === 'zero' ? F : x.asks ? ASKS : U;
  const compared = (l, op, r) => {
    const empty = (x) => x.k === 'nil' || x.k === 'zero' || (x.k === 'text' && EMPTY.has(x.v));
    if (empty(l) && !empty(r)) return compared(r, { '<': '>', '>': '<', '<=': '>=', '>=': '<=' }[op] || op, l);
    if (l.k !== 'user' && r.k === 'user') return compared(r, { '<': '>', '>': '<', '<=': '>=', '>=': '<=' }[op] || op, l);
    if (!['user', 'raw'].includes(l.k) && r.k === 'raw') return compared(r, op, l);
    if (!['user', 'raw', 'path'].includes(l.k) && r.k === 'path') return compared(r, op, l);
    const equal = (yes) => op === '==' ? yes : op === '!=' ? not(yes) : U;
    switch (l.k) {
      case 'user': return l.token && r.k === 'nil' ? ASKS : empty(r) ? (op === '==' || op === '<=' ? YES : op === '!=' || op === '>' ? NO : U) : op === '==' || op === '>' || op === '>=' ? NO : YES;
      case 'userErr': return r.k === 'nil' ? equal(NO) : U;
      case 'left': return r.k === 'nil' ? equal(F) : U;
      // resp.StatusCode == 200: not for a token that is missing or made up
      case 'verdict': return r.k === 'text' && /^2\d\d$/.test(r.v) ? equal(NO) : U;
      case 'error': return r.k === 'nil' ? equal(F) : U;
      case 'raw': return l.secret && r.k === 'text' && !empty(r) ? equal(NO) : empty(r) || r.k === 'text' || r.k === 'raw' || r.k === 'data' || r.k === 'nil' ? A : equal(NO);
      case 'rawErr': return A;
      case 'nil': case 'zero': return empty(r) ? equal(T) : U;
      case 'session': return r.k === 'nil' ? equal(F) : U;
      case 'bool': return r.k === 'text' ? equal(r.v === 'true' || (l.number && r.v === '1') ? l : r.v === 'false' || (l.number && r.v === '0') ? not(l) : U) : U;
      case 'method': case 'path': {
        const items = r.k === 'text' ? [r.v] : r.k === 'each' ? r.items : null;
        return items ? equal(items.includes(l.v) ? T : F) : U;
      }
      default: return l.asks || r.asks ? ASKS : U;
    }
  };

  /** What a function of the project returns to this caller: kinds of its values, or null when that cannot be told. */
  const given = (fn, args, from, self = null) => {
    if (!fn.body) return null;
    const scope = { file: fn.file, fn, env: bind(from, fn.params, args, from), path: from.path, method: from.method, kind: from.kind, depth: from.depth + 1 };
    if (self) scope.env.set(fn.self, self);
    const key = `${fn.file.relative}:${fn.at}:${[...scope.env.values()].map(v => `${v.k}${v.v ?? ''}${v.asks ? '?' : ''}${originOf(v)}`).join()}`;
    return once(key, scope, null, () => returned(scope, fn.body, fn.result));
  };
  /** Where the code behind a value stands: Config{...}, also when it was handed on under other names. */
  const originOf = (value) => {
    let code = value.code;
    for (let i = 0; code && i < 6; i++) {
      const name = getSkeleton(code.scope.file).slice(...code.at).trim();
      const next = /^\w+$/.test(name) ? env(code.scope, name)?.code : null;
      if (!next) return `@${code.scope.file.relative}:${code.at[0]}`;
      code = next;
    }
    return '';
  };
  /** Works something out once for all routes, or once per path and method when it looks at those. */
  const once = (key, scope, meanwhile, work) => {
    if (brought.size) key += `|${[...brought].join()}`;
    const own = `${key}:${scope.method} ${scope.path}`;
    if (memo.has(key)) return memo.get(key);
    if (memo.has(own)) { if (memo.get(own) !== undefined) byRoute = true; return memo.get(own) ?? meanwhile; }
    const outer = byRoute;
    byRoute = false;
    memo.set(own, undefined); // calls itself
    const out = work();
    if (byRoute) memo.set(own, out); else { memo.delete(own); memo.set(key, out); }
    byRoute = byRoute || outer;
    return out;
  };
  const resultOf = (skel, from, to, body) => skel.slice(closeAt(skel, skel.indexOf('(', from)) + 1, body - 1).trim();
  /** The same for a function literal, which also sees the names around it. */
  const results = (made, l, result, args, from) => {
    const env = new Map(made.env);
    for (const [k, v] of bind(from, l.params, args, from)) env.set(k, v);
    return returned({ ...made, env, fn: { result }, path: from.path, method: from.method, depth: from.depth + 1 }, l.body, result);
  };
  const returned = (scope, body, result) => {
    const walk = newWalk('value');
    run(scope, walk, start(), ...body);
    const { returns } = walk;
    if (!returns.length) return null;
    const width = Math.max(...returns.map(r => r.values.length));
    const out = [];
    const decided = returns.some(r => r.forced || r.values.some(x => x.k === 'user' || x.k === 'userErr' || x.user));
    for (let i = 0; i < width; i++) {
      const col = returns.map(r => r.values[i] || OTHER);
      const isError = i === width - 1 && /\berror\)?$/.test(result);
      if (isError) {
        const bad = col.map((x, n) => x.k === 'userErr' || x.k === 'error' || (returns[n].forced && returns[n].failed) || (x.k !== 'nil' && returns[n].values.slice(0, -1).every(v => v.k === 'nil' || (v.k === 'text' && EMPTY.has(v.v)))));
        out.push(bad.every(Boolean) && decided ? USER_ERR : col.every(x => x.k === 'nil') ? NIL : returns.every((r, n) => bad[n] || r.values.slice(0, -1).every(v => ['nil', 'user'].includes(v.k))) ? RAW_ERR : OTHER);
      } else if (/^\(?bool\b/.test(result) || col.every(x => x.k === 'bool' || (x.k === 'text' && /^(?:true|false)$/.test(x.v)))) {
        const all = returns.map((r, n) => ({ ...holds(col[n]), forced: r.forced }));
        const v = all.every(x => x.v === 'F') ? 'F' : all.every(x => x.v === 'T') ? 'T' : all.some(x => x.v === 'U') ? 'U' : all.some(x => x.v === 'A') ? 'A' : 'U';
        out.push({ k: 'bool', v, user: 'TF'.includes(v) && all.some(x => x.user || x.forced), asks: v === 'U' && all.some(x => x.asks) });
      } else if (col.every(x => ['nil', 'user'].includes(x.k) || (x.k === 'text' && EMPTY.has(x.v)))) out.push(decided ? USER : OTHER);
      else out.push(col.every(x => x.k === 'raw' || (x.k === 'text' && x.v === '')) ? RAW : col.every(x => x.k === 'data') ? DATA : OTHER);
    }
    // Nothing learned: let its name speak
    return out.every(x => x.k === 'other' || (x.k === 'bool' && x.v === 'U' && !x.asks)) ? null : out;
  };

  const newWalk = (mode, more = {}) => ({ mode, stop: 0, pass: 0, maybe: 0, asked: 0, refused: 0, ended: 0, barred: 0, returns: [], steps: 0, ...more });
  const start = () => ({ forced: false, unsure: false, gated: false, aborted: null, changed: false, sets: NOTHING });

  const shared = (a, b) => new Set([...a].filter(x => b.has(x)));
  const passes = (walk, st) => {
    if (st.aborted) return;
    walk.leaves = walk.leaves ? shared(walk.leaves, st.sets) : st.sets;
    if (st.asked) walk.asked++; else if (st.unsure || st.gated) walk.maybe++; else walk.pass++;
  };
  /** The walk of a function or branch comes to its end. */
  const ends = (walk, st, text) => {
    if (walk.mode === 'value') return;
    if (walk.mode === 'guard') {
      if (walk.gin) { if (st.aborted) walk[st.aborted === 'user' ? 'stop' : 'ended']++; else if (st.helped) walk.ended++; else passes(walk, st); }
      else walk[st.forced ? 'stop' : !st.picks && SIGN_IN.test(text) ? 'refused' : 'ended']++;
      return;
    }
    const refusal = st.helped || REFUSAL.test(text);
    if (st.forced && refusal) { if (st.changed) walk.late = true; walk.stop++; }
    else if ((st.unsure || st.picks) && refusal) walk.ended++;
    else passes(walk, st);
  };

  /** Walks a block; false when the walk never gets past its end. */
  const run = (scope, walk, st, from, to, since = from) => {
    const skel = getSkeleton(scope.file);
    const list = statements(skel, from, to);
    for (const s of list) {
      if (walk.mode === 'handler' && walk.top === from && s === list[list.length - 1] && (s.type === 'simple' || s.type === 'return')) {
        const v = delegated(scope, ...(s.type === 'return' ? s.value : s.at));
        if (v) {
          if (v.state === 'stop') walk.stop++; else if (v.state === 'pass' || v.state === 'ended') passes(walk, st); else { walk.stop++; walk.maybe++; }
          walk.wrapper = v.wrapper;
          return false;
        }
      }
      if (++walk.steps > 1500) { walk.maybe++; walk.stop++; return false; }
      if (!step(scope, walk, st, s, since)) return false;
    }
    return true;
  };
  const inside = (scope, walk, st, node, more, since) => {
    const own = { ...st, ...more };
    const inner = { ...scope, env: new Map(scope.env), local: new Set() };
    const before = walk.stop;
    const falls = node.type === 'block' ? run(inner, walk, own, ...node.body, since) : step(inner, walk, own, node, since);
    return { falls, st: own, env: inner.env, local: inner.local, stopped: walk.stop > before };
  };
  const adopt = (scope, st, b, keep = false) => {
    for (const k of scope.env.keys()) if (b.env.get(k) !== scope.env.get(k) && !b.local?.has(k)) scope.env.set(k, keep ? joined(scope.env.get(k), b.env.get(k)) : b.env.get(k));
    st.changed = b.st.changed;
    st.sets = keep ? shared(st.sets, b.st.sets) : b.st.sets;
    st.aborted = keep ? st.aborted : b.st.aborted;
    st.gated = st.gated || b.st.gated;
    st.asked = st.asked || b.st.asked;
  };
  const joined = (x, y) => {
    if (x.k === y.k && x.v === y.v) return x;
    const blank = (v) => v.k === 'nil' || (v.k === 'text' && EMPTY.has(v.v));
    if ((blank(x) && y.k === 'user') || (blank(y) && x.k === 'user')) return USER;
    if ((blank(x) && y.k === 'raw') || (blank(y) && x.k === 'raw')) return RAW;
    return OTHER;
  };

  /** if cond { then } else { other }: `rest` tells whether anything runs when neither does */
  const either = (scope, walk, st, cond, then, other, at) => {
    const block = then;
    if (cond.v === 'T' || cond.v === 'F') {
      const taken = cond.v === 'T' ? block : other;
      const skipped = cond.v === 'T' ? other : block;
      if (cond.user && walk.mode === 'guard' && !walk.probe && skipped && goesOn(scope, walk, skipped)) walk.barred++;
      if (!taken) {
        // if user != nil { next(); return }: what follows is for those who have none
        if (cond.user && skipped && !quiet(scope, walk, skipped)) { st.forced = true; st.since = at; }
        return true;
      }
      const b = inside(scope, walk, st, taken, { forced: st.forced || Boolean(cond.user), ...(cond.helped && taken === block ? { helped: true } : {}) });
      if (b.falls) adopt(scope, st, b);
      return b.falls;
    }
    const loose = cond.v === 'U' ? { unsure: true } : { picks: true };
    const one = inside(scope, walk, st, block, cond.helped ? { ...loose, helped: true } : loose);
    const two = other ? inside(scope, walk, st, other, loose) : null;
    if (cond.v === 'U' && ((one.stopped && !one.falls) || (two?.stopped && !two.falls))) st.gated = true;
    if (cond.v === 'U' && cond.asks && (!one.falls || (walk.gin && one.st.aborted && !st.aborted))) st.asked = true;
    if (!one.falls && two && !two.falls) return false;
    if (!one.falls) { if (two) adopt(scope, st, two); } else if (two && !two.falls) adopt(scope, st, one);
    else { const mine = { env: one.env, st: one.st, local: one.local }; adopt(scope, st, mine, true); if (two) adopt(scope, st, two, true); }
    return true;
  };
  const abortsInside = (scope, from, to) => {
    const skel = getSkeleton(scope.file);
    for (const m of skel.slice(from, to).matchAll(/(?<![\w.])([a-z]\w*(?:\.\w+)*)\s*\(\s*(?:c|ctx|context|g)\s*[,)]/g)) {
      if (go.lookup(scope, m[1]).some(fn => fn.body && /\.\s*Abort(?:With\w+)?\s*\(/.test(getSkeleton(fn.file).slice(...fn.body)))) return true;
    }
    return false;
  };
  /** Whether a block answers with a 401, also through a function of the project: a.abort401(ctx) */
  const refuses401 = (scope, [from, to]) => {
    if (SIGN_IN.test(getCode(scope.file).slice(from, to))) return true;
    return [...getSkeleton(scope.file).slice(from, to).matchAll(/(?<![\w.])([a-z]\w*(?:\.\w+)*)\s*\(/g)].some(m =>
      go.lookup(scope, m[1]).some(fn => fn.body && SIGN_IN.test(getCode(fn.file).slice(...fn.body)) && !/\bif\b/.test(getSkeleton(fn.file).slice(...fn.body))));
  };
  const probed = (scope, walk, node) => {
    const probe = newWalk(walk.mode, { gin: walk.gin, plain: walk.plain, probe: true });
    const { falls } = inside({ ...scope }, probe, start(), node, {});
    return { falls, pass: probe.pass };
  };
  /** Whether a block that is not taken would have carried on. */
  const quiet = (scope, walk, node) => { const p = probed(scope, walk, node); return p.falls && !p.pass; };
  /** if claims, err := parse(token); err == nil { next(w, r) }: whether a block that is not taken is where the request goes on */
  const goesOn = (scope, walk, node) => probed(scope, walk, node).pass > 0;

  const step = (scope, walk, st, s, since) => {
    const { file } = scope;
    const skel = getSkeleton(file);
    switch (s.type) {
      case 'block': return run(scope, walk, st, ...s.body);
      case 'if': {
        const made = s.init && assignment(skel, ...s.init);
        const outer = made?.declares ? made.names.map(([a, b]) => skel.slice(a, b)).map(name => [name, scope.env.get(name)]) : [];
        const mine = new Set(scope.local);
        if (s.init) step(scope, walk, st, { type: 'simple', at: s.init }, since);
        const cond = { ...truth(scope, ...s.cond) };
        const text = skel.slice(...s.cond);
        if (cond.v === 'U' && USER_NAME.test(text) && !/passw|cred|bcrypt|limit/i.test(text) && REFUSED.test(getCode(file).slice(...s.then))) cond.asks = true;
        // if !a.evaluate(ctx, checks...) { a.abort401(ctx) }: a question about the request, and a 401 for the wrong answer
        if (cond.v === 'U' && /^\s*!\s*[\w.]+\(\s*(?:c|ctx|context|r|req|w)\s*[,)]/.test(text) && refuses401(scope, s.then)) cond.asks = true;
        // if refused(c) { return }: the function has called Abort by itself
        if (walk.gin && !cond.helped) cond.helped = [s.init, s.cond].some(x => x && abortsInside(scope, ...x));
        const falls = either(scope, walk, st, cond, { type: 'block', body: s.then }, s.other, s.then[1]);
        // if c := r.Header.Get("Cookie"); c != "" {...}: outside, c is what it was before
        for (const [name, value] of outer) if (value) scope.env.set(name, value); else scope.env.delete(name);
        if (scope.local) for (const [name] of outer) if (!mine.has(name)) scope.local.delete(name);
        return falls;
      }
      case 'switch': {
        if (s.init) step(scope, walk, st, { type: 'simple', at: s.init }, since);
        const tag = s.tag && !/\.\(\s*type\s*\)$/.test(skel.slice(...s.tag)) ? valueOf(scope, ...s.tag) : null;
        const known = !s.tag || tag;
        const plain = s.cases.filter(c => c.exprs);
        const last = s.cases.find(c => !c.exprs);
        const chain = (i) => {
          if (i === plain.length) return last ? { type: 'block', body: last.body } : null;
          return { type: 'case', cond: plain[i], next: () => chain(i + 1) };
        };
        const first = chain(0);
        return first ? step(scope, walk, st, { ...first, tag, known, plainSwitch: !s.tag }, since) : true;
      }
      case 'case': {
        const cond = !s.known ? U : or(s.cond.exprs.map(r => s.plainSwitch ? truth(scope, ...r) : compared(s.tag, '==', valueOf(scope, ...r))));
        const next = s.next();
        return either(scope, walk, st, cond, { type: 'block', body: s.cond.body }, next && next.type === 'case' ? { ...next, tag: s.tag, known: s.known, plainSwitch: s.plainSwitch } : next, s.cond.body[1]);
      }
      case 'for': {
        const m = /^(?:(\w+)\s*,\s*)?(\w+)\s*:=\s*range\s+/.exec(skel.slice(...s.head));
        const over = m ? valueOf(scope, s.head[0] + m[0].length, s.head[1]) : OTHER;
        const env = new Map(scope.env);
        const local = new Set(m ? [m[2]] : []);
        if (m) env.set(m[2], over.k === 'list' ? { k: 'each', items: over.items } : over.k === 'user' || over.k === 'raw' ? over : OTHER);
        const inner = { ...scope, env, local };
        if (over.k === 'list') { const own = { ...st }; const falls = run(inner, walk, own, ...s.body); return falls || !walk.pass; }
        const before = walk.stop;
        const falls = run(inner, walk, { ...st, unsure: true }, ...s.body);
        if (!falls && walk.stop > before) st.gated = true;
        for (const k of scope.env.keys()) if (env.get(k) !== scope.env.get(k) && !local.has(k)) scope.env.set(k, joined(scope.env.get(k), env.get(k)));
        return true;
      }
      case 'return': {
        const values = s.value[1] > s.value[0] ? split(skel, ...s.value, ',') : [];
        if (walk.mode === 'factory') { walk.returns.push({ scope: { ...scope, env: new Map(scope.env) }, at: values[0], unsure: st.unsure || st.gated }); return false; }
        if (walk.mode === 'value') {
          const kinds = values.length === 1 ? valuesOf(scope, ...values[0]) : values.length ? values.map(r => valueOf(scope, ...r)) : named(scope);
          // return s, nil, authn.ErrUnauthorized
          const failed = values.length > 0 && /^(?:\w+\.)?(?:[eE]rr[A-Z]\w*|New|Errorf)\b/.test(skel.slice(...values[values.length - 1]).trim());
          walk.returns.push({ values: kinds, forced: st.forced, failed });
          return false;
        }
        const went = walk.mode === 'guard' && values.some(r => onward(scope, walk, st, ...r));
        // user, ok := authorize(w, r); if !ok { return }: the helper has answered, and nothing else was sent or done
        const start = blockStart(skel, s.value[0]);
        if (walk.mode === 'handler' && st.forced && !values.length && start > walk.top && /^\{\s*return\s*$/.test(skel.slice(start, s.value[0])) && !ANSWERS.test(skel.slice(walk.top, start))) st.helped = true;
        if (!went) ends(walk, st, getCode(file).slice(Math.max(st.since ?? 0, since ?? 0, blockStart(skel, s.value[0])), s.value[1]));
        return false;
      }
      // defer next.ServeHTTP(w, r): it runs whatever comes after it
      case 'later': if (walk.mode === 'guard') onward(scope, walk, st, ...s.at); return true;
      default: return simple(scope, walk, st, s.at, since);
    }
  };
  const blockStart = (skel, at) => { let depth = 0; for (let i = at; i > 0; i--) { if (')]}'.includes(skel[i])) depth++; else if ('([{'.includes(skel[i]) && --depth < 0) return i; } return 0; };
  const named = (scope) => {
    const m = /^\(\s*(.*)\)$/s.exec(scope.fn?.result || '');
    return m ? m[1].split(',').map(p => scope.env.get(p.trim().split(/\s+/)[0]) || NIL) : [];
  };

  /** What a handler hands over to, when that is all that is left to do: { state } or null. */
  const delegated = (scope, from, to) => {
    if (scope.depth > 6) return null;
    const skel = getSkeleton(scope.file);
    const chain = chainOf(skel, from, to);
    const last = chain?.segs[chain.segs.length - 1];
    if (last?.kind !== 'call' || !last.args.length || !last.args.some(r => valueOf(scope, ...r).k === 'context')) return null;
    const before = chain.segs[chain.segs.length - 2];
    const deeper = { ...scope, depth: scope.depth + 1 };
    // RequireAdmin(list)(w, r)
    if (before?.kind === 'call') return handler(deeper, from, last.open, 1);
    if (before?.kind === 'field' && before.name === 'ServeHTTP') return handler(deeper, from, skel.lastIndexOf('.', last.open), 1);
    const dotted = [chain.base, ...chain.segs.filter(s => s.kind === 'field').map(s => s.name)].join('.');
    const targets = go.lookup(scope, dotted);
    if (env(scope, chain.base)?.k === 'context' || !targets.length || !targets.every(fn => fn.params.some(p => DIRECT.test(p.type) || OWN_CONTEXT.test(p.type)))) return null;
    return handler(deeper, from, last.open, 1);
  };

  /** One line of var ( pair []string; sep = ":" ) */
  const grouped = (scope, from, to) => {
    const m = /^(\w+)/.exec(getSkeleton(scope.file).slice(from, to));
    const eq = getSkeleton(scope.file).slice(from, to).search(/=(?!=)/);
    if (!m) return;
    if (eq === -1) { if (/^\w+\s+\S/.test(getSkeleton(scope.file).slice(from, to))) scope.env.set(m[1], NIL); } else scope.env.set(m[1], valueOf(scope, from + eq + 1, to));
  };

  /** wipe(): a function of the project that deletes something, whoever is calling */
  const changesByCall = (scope, from, to) => {
    const m = /^([\w.]+)\s*\([^&]*\)$/.exec(getSkeleton(scope.file).slice(from, to));
    if (!m || /audit|log|metric|track|record|seen/i.test(m[1])) return false;
    const [fn, more] = go.lookup(scope, m[1]);
    return Boolean(fn?.body) && !more && !fn.params.some(p => isContext(p.type)) && CHANGES.test(getSkeleton(fn.file).slice(...fn.body));
  };

  const simple = (scope, walk, st, [from, to], since) => {
    const skel = getSkeleton(scope.file);
    const text = skel.slice(from, to);
    if (/^(?:panic|log\.(?:Fatal|Panic)\w*|os\.Exit)\s*\(/.test(text)) { if (walk.mode !== 'value') walk.ended++; return false; }
    if (/^(?:break|continue|goto)\b/.test(text)) return true;
    // Beego: these panic, and nothing after them runs
    const halts = scope.kind === 'beego' && /^(\w+)(?:\.Ctx)?\.(?:Abort|CustomAbort|StopRun|ServeJSONWithStop)\s*\(/.exec(text);
    if (halts && env(scope, halts[1])?.k === 'context') {
      if (walk.mode === 'value') return false;
      if (walk.mode === 'guard') walk[st.forced ? 'stop' : 'ended']++; else ends(walk, st, getCode(scope.file).slice(Math.max(st.since ?? 0, since ?? 0), to) + ' Abort');
      return false;
    }
    if (/^var\s*\(/.test(text)) {
      const open = from + text.indexOf('(') + 1;
      for (const m of skel.slice(open, to - 1).matchAll(/[^\n;]+/g)) if (m[0].trim()) grouped(scope, ...trim(skel, open + m.index, open + m.index + m[0].length));
      return true;
    }
    const declared = /^var\s+(\w+)\s+[^=]+$/.exec(text);
    if (declared) { scope.env.set(declared[1], NIL); return true; }
    const set = assignment(skel, /^var\s/.test(text) ? from + 4 : from, to);
    if (set) {
      const values = set.names.length > 1 && split(skel, ...set.value, ',').length === set.names.length ? split(skel, ...set.value, ',').map(r => valueOf(scope, ...r)) : valuesOf(scope, ...set.value);
      set.names.forEach(([a, b], i) => {
        const name = (/^\w+/.exec(skel.slice(a, b)) || ['_'])[0];
        if (skel.slice(a, b) !== name || name === '_') return;
        if (set.declares) scope.local?.add(name);
        const before = scope.env.get(name);
        const around = before?.code && !set.declares ? chainOf(skel, ...set.value) : null;
        if (around?.segs[0]?.kind === 'call' && around.segs[0].args.some(r => skel.slice(...r) === name) && !go.lookup(scope, around.base).length && !scope.env.get(around.base)?.code) return;
        let value = values[i] || (values[0]?.k === 'user' || values[0]?.k === 'raw' ? values[values.length - 1] : OTHER);
        if (i > 0 && value.k === 'user' && /err/i.test(name)) value = USER_ERR;
        if (i > 0 && value.k === 'userErr' && !/err/i.test(name)) value = USER;
        if (i > 0 && value.k === 'rawErr' && !/err/i.test(name)) value = { k: 'bool', ...A };
        if (set.names.length === 1 && value.k === 'user' && /^err\d*$|Err$/.test(name)) value = USER_ERR;
        // token := r.Form.Get("T")
        if (value.k === 'data' && /token|api_?key|secret|signature|credential/i.test(name)) value = RAW;
        if (value.k === 'other') value = { ...value, code: { scope: { ...scope, env: new Map(scope.env) }, at: set.value } };
        scope.env.set(name, value);
      });
      filled(scope, set.value);
    } else filled(scope, [from, to]);
    if (walk.mode === 'handler' && (CHANGES.test(text) || changesByCall(scope, from, to))) st.changed = true;
    if (walk.mode === 'guard') keeps(scope, st, from, to);
    if (walk.mode === 'guard') onward(scope, walk, st, ...(set ? set.value : [from, to]));
    if (walk.gin && walk.mode === 'guard') {
      if ((walk.plain ? WRITES : /\.\s*Abort(?:With\w+)?\s*\(/).test(text)) st.aborted = st.forced ? 'user' : st.aborted || 'other';
      else {
        // authHelper(c, minRole)
        const chain = chainOf(skel, ...(set ? set.value : [from, to]));
        const call = chain?.segs[chain.segs.length - 1];
        if (call?.kind === 'call' && scope.depth < 4 && call.args.some(r => valueOf(scope, ...r).k === 'context')) {
          const dotted = [chain.base, ...chain.segs.filter(x => x.kind === 'field').map(x => x.name)].join('.');
          const [fn, more] = go.lookup(scope, dotted);
          if (fn?.body && !more && env(scope, chain.base)?.k !== 'context') {
            const inner = newWalk('guard', { gin: true, plain: walk.plain });
            const verdict = walked(inner, { ...scope, file: fn.file, fn, env: bind(scope, fn.params, call.args, scope), depth: scope.depth + 1 }, fn.body);
            if (verdict === 'stop') st.aborted = 'user';
            // abortWithMessage(c, 401, ...): always
            else if (verdict === 'ended') st.aborted = st.forced ? 'user' : st.aborted || 'other';
            else if (verdict === 'maybe') st.gated = true;
            else if (verdict === 'asked') st.asked = true;
            if (verdict === 'maybe') walk.stop++;
          }
        }
      }
    }
    return true;
  };

  /** c.Set("user", echo.NewHTTPError(403)): nobody is turned away yet, but whoever reads it can */
  const keeps = (scope, st, from, to) => {
    const chain = chainOf(getSkeleton(scope.file), from, to);
    const [field, call] = chain?.segs || [];
    if (chain?.segs.length !== 2 || field.kind !== 'field' || !/^(?:Set|Locals)$/.test(field.name) || call.kind !== 'call' || call.args.length !== 2 || env(scope, chain.base)?.k !== 'context') return;
    const key = keyOf(scope, call.args[0]);
    const sets = new Set(st.sets);
    if (valueOf(scope, ...call.args[1]).k === 'error') sets.add(key); else sets.delete(key);
    st.sets = sets;
  };

  /** db.Where("token = ?", token).First(&user) fills in user */
  const filled = (scope, [from, to]) => {
    const skel = getSkeleton(scope.file);
    const text = skel.slice(from, to);
    // req.Header.Set("Authorization", token): what is sent carries the token
    const sent = /^(\w+)\.(?:Header\.(?:Set|Add)|SetBasicAuth|AddCookie)\s*\(/.exec(text);
    if (sent && env(scope, sent[1])?.k === 'outgoing') {
      const call = chainOf(skel, from, to)?.segs.find(s => s.kind === 'call');
      if (call?.args.some(r => valueOf(scope, ...r).k === 'raw')) scope.env.set(sent[1], RAW);
      return;
    }
    if (!text.includes('&')) return;
    const names = [...text.matchAll(/[(,]\s*&(\w+)/g)].map(m => m[1]).filter(n => scope.env.has(n));
    if (!names.length) return;
    const raw = [...text.matchAll(/(?<![\w.&])(\w+)\b(?!\s*\()/g)].some(m => scope.env.get(m[1])?.k === 'raw');
    const body = /Bind|Decode|Unmarshal|BodyParser|Body\(/.test(text);
    for (const n of names) if (raw && FINDS.test(text) && !FORM.test(text.slice(0, text.indexOf('(')))) scope.env.set(n, USER); else if (body) scope.env.set(n, DATA); else if (scope.env.get(n).k !== 'user') scope.env.set(n, OTHER);
  };

  /** The request goes on from here: next.ServeHTTP(w, r), next(c), c.Next(), other(next)(c), serve(w, r, next). */
  const onward = (scope, walk, st, from, to) => {
    const skel = getSkeleton(scope.file);
    const chain = chainOf(skel, from, to);
    if (!chain) return false;
    const { base, segs } = chain;
    const own = env(scope, base);
    if (own?.k === 'next' && (segs[0]?.kind === 'call' || (segs[0]?.name === 'ServeHTTP'))) { passes(walk, st); return true; }
    if (segs[0]?.name === 'Next' && segs[1]?.kind === 'call' && own?.k === 'context') { passes(walk, st); return true; }
    if (own?.k === 'context' && segs[0]?.name === 'Middleware' && segs[1]?.name === 'Next') { passes(walk, st); return true; } // GoFrame
    if (/^(?:middleware|chain)$/.test(base) && segs[0]?.name === 'Next') { passes(walk, st); return true; }
    const i = segs.findIndex(s => s.kind === 'call' && s.args.some(r => valueOf(scope, ...r).k === 'next'));
    if (i === -1) return segs.filter(s => s.kind === 'call').flatMap(s => s.args).some(r => onward(scope, walk, st, ...r));
    const dotted = [base, ...segs.slice(0, i).filter(s => s.kind === 'field').map(s => s.name)].join('.');
    if (segs.length === i + 1 && !/HandlerFunc$/.test(dotted)) {
      const [fn, more] = go.lookup(scope, dotted);
      if (fn?.body && !more && fn.params.some(p => isContext(p.type)) && scope.depth < 4) {
        const inner = newWalk('guard', { gin: walk.gin, plain: walk.plain });
        const verdict = walked(inner, { ...scope, file: fn.file, fn, env: bind(scope, fn.params, segs[i].args, scope), depth: scope.depth + 1 }, fn.body);
        if (verdict === 'stop') walk.stop++; else if (verdict === 'maybe') { walk.stop++; walk.maybe++; } else passes(walk, st);
        return true;
      }
    }
    const callee = segs[i].open;
    const g = guard(scope, from, callee, 1);
    if (g.state === 'checked') walk.stop++; else if (g.state === 'other') { walk.stop++; walk.maybe++; } else passes(walk, st);
    return true;
  };

  const walked = (walk, scope, body) => {
    const st = start();
    walk.top = body[0];
    if (run(scope, walk, st, ...body)) ends(walk, st, '');
    if (walk.late) return 'late';
    if (walk.pass) return 'pass';
    if (walk.barred && !walk.maybe && !walk.asked) return 'stop'; // the only way on is behind a check
    if (walk.asked || (walk.refused && (walk.maybe || !walk.stop))) return walk.stop ? 'maybe' : 'asked';
    if (walk.maybe) return walk.stop ? 'maybe' : 'pass';
    return walk.stop ? 'stop' : 'ended';
  };

  const ELSE = /csrf|rate|log|cors|session|optional|context|config/i;
  const DIRECT = /^(?!func\s*\().*\b(?:gin\.Context|echo\.Context|fiber\.Ctx|http\.ResponseWriter|fasthttp\.RequestCtx|app\.RequestContext|iris\.Context|ghttp\.Request|huma\.Context)\b/;
  // return func(w, r) { http.Error(w, "no key is set", 401) }: nobody gets past it
  const SHUT = { state: 'shut' };
  const REFUSES = /\b(?:40[134]|50[013])\b|\bStatus(?:Unauthorized|Forbidden|NotFound|InternalServerError|NotImplemented|ServiceUnavailable)\b/;
  const combine = (all) => {
    const list = all.filter(x => x !== SHUT);
    if (!list.length) return { state: 'open' };
    if (list.length === 1) return list[0];
    if (list.every(x => x.state === 'checked')) return list[0];
    return list.some(x => x.state === 'checked' || x.state === 'other') ? { state: 'other', why: list.find(x => x.why)?.why || 'it only refuses under some settings' } : { state: 'open' };
  };

  /** The middleware an expression stands for: { state: 'checked' | 'open' | 'other', why }. */
  const guard = (scope, from, to, depth = 0) => {
    const skel = getSkeleton(scope.file);
    [from, to] = trim(skel, from, to);
    if (depth > 8) return { state: 'other' };
    const lit = literalAt(skel, from, to);
    if (lit) return ofFunction({ ...scope }, lit.params, lit.body, depth);
    const chain = chainOf(skel, from, to);
    if (!chain) return { state: 'open' };
    const { base, segs } = chain;
    const own = env(scope, base);
    if (!segs.length) {
      if (own?.k === 'next') return { state: 'open' };
      if (own?.code) return guard(own.code.scope, ...own.code.at, depth + 1);
    }
    const last = segs[segs.length - 1];
    const called = last?.kind === 'call';
    const fields = (called ? segs.slice(0, -1) : segs);
    const dotted = [base, ...fields.filter(s => s.kind === 'field').map(s => s.name)].join('.');
    // Middleware(logged).toEcho(): a conversion to a type of the project
    if (segs[0]?.kind === 'call' && segs.length > 1 && segs[0].args.length === 1 && /^[A-Z]/.test(base) && !go.lookup(scope, base).length) return guard(scope, ...segs[0].args[0], depth + 1);
    // http.HandlerFunc(fn), echo.WrapMiddleware(mw)
    if (called && last.args.length === 1 && /^(?:http\.HandlerFunc|gin\.Wrap[HF]|gin\.HandlerFunc|echo\.(?:WrapMiddleware|WrapHandler|MiddlewareFunc|HandlerFunc)|adaptor\.\w+|\w*\.?(?:MiddlewareFunc|HandlerFunc))$/.test(dotted) && !go.lookup(scope, dotted).length) return guard(scope, ...last.args[0], depth + 1);
    const text = getCode(scope.file).slice(from, to);
    let list = own && !segs.some(s => s.kind === 'field') && own.code ? [] : go.lookup(scope, dotted);
    if (!called && last?.kind === 'field' && segs[segs.length - 2]?.kind === 'call') {
      // middleware.NewAdminCheck(c).Handle
      const made = go.methodOfResult(scope, dotted.slice(0, dotted.lastIndexOf('.')), last.name).map(go.opened);
      if (made.length) list = made;
    }
    if (!list.length && !called && segs.length && segs.every(s => s.kind === 'field')) {
      // svcCtx.AdminCheck: a field that is filled in where the struct is made
      const at = go.fieldValue(scope, dotted);
      if (at) return guard({ file: at.file, env: new Map(), path: scope.path, method: scope.method, kind: scope.kind, depth: 0 }, at.from, at.to, depth + 1);
    }
    // bearer(key)(next): the function by that name gets the key
    const before = segs[segs.length - 2];
    const given = called && before?.kind === 'call' ? before.args : last?.args;
    if (!list.length) {
      if (own?.code && called) {
        const made = own.code;
        const l = literalAt(getSkeleton(made.scope.file), ...made.at);
        if (l) return ofFunction({ ...made.scope }, l.params, l.body, depth + 1, { args: last.args, from: scope });
        if (calls(made)) return guard(made.scope, ...made.at, depth + 1);
      }
      if (!called && !fields.some(s => s.kind !== 'field')) {
        const at = segs.length ? (go.importsOf(scope.file).get(base)?.dir ? go.variable(go.importsOf(scope.file).get(base).dir, segs[0].name) : null) : go.variable(go.dirOf(scope.file), base);
        if (at) return guard({ file: at.file, env: new Map(), path: scope.path, method: scope.method, kind: scope.kind, depth: 0 }, at.from, at.to, depth + 1);
      }
      if (extraAuth && extraAuth.test(dotted)) return { state: 'checked' };
      return library(scope, chain, dotted, text) || (USER_NAME.test(dotted.split('.').pop()) && !ELSE.test(dotted) ? { state: 'other', why: 'its code is not in this project' } : { state: 'open' });
    }
    const passedOn = combine(list.slice(0, 4).map(fn => {
      if (!fn.body) return { state: 'other' };
      const inner = { file: fn.file, fn, env: new Map(), path: scope.path, method: scope.method, kind: scope.kind, depth: 0 };
      return ofFunction(inner, fn.params, fn.body, depth + 1, called ? { args: given, from: { ...scope, next: true } } : null);
    }));
    if (passedOn.state !== 'checked' && called) for (const a of last.args) {
      const inner = literalAt(skel, ...a);
      if (!inner?.params.some(p => DIRECT.test(p.type))) continue;
      const g = guard(scope, ...a, depth + 1);
      if (g.state === 'checked') return g;
    }
    return passedOn;
  };

  /** middleware.KeyAuth(func(key string, c echo.Context) (bool, error) { ... }): the library asks, the function answers */
  const library = (scope, { base, segs }, dotted, text) => {
    const g = known(go.importsOf(scope.file).get(base)?.path || null, dotted, text);
    if (g?.state !== 'checked') return g;
    const skel = getSkeleton(scope.file);
    const functions = [];
    for (const r of segs.filter(s => s.kind === 'call').flatMap(s => s.args)) {
      if (literalAt(skel, ...r)) { functions.push(['Validator', { scope, at: r }]); continue; }
      for (const name of ['Validator', 'Authorizer', 'ErrorHandler', 'ErrorHandlerWithContext', 'Skipper', 'Next', 'Filter']) {
        const value = fieldOf({ scope, at: r }, name);
        if (!value || value === ZERO || value.k === 'nil') continue;
        if (/^(?:Skipper|Next|Filter)$/.test(name)) return { state: 'other', why: 'it leaves some requests out' };
        functions.push([name, value.code || { scope, at: r }]);
      }
    }
    for (const [name, { scope: there, at }] of functions) {
      const file = getSkeleton(there.file);
      const l = literalAt(file, ...at);
      const [fn, more] = l ? [] : go.lookup(there, file.slice(...at).trim());
      const body = l ? [there.file, l.body] : fn?.body && !more ? [fn.file, fn.body] : null;
      if (!body) continue;
      if (/^ErrorHandler/.test(name)) {
        if (/\.\s*Next\s*\(|\bnext\s*\(/.test(getSkeleton(body[0]).slice(...body[1]))) return { state: 'other', why: 'its ErrorHandler lets the request go on' };
        continue;
      }
      const params = l ? l.params : fn.params;
      const env = new Map(l ? there.env : []);
      for (const p of params) env.set(p.name, isContext(p.type) ? CONTEXT : params.filter(x => !isContext(x.type)).length === 1 || /pass|pwd|secret|key|token/i.test(p.name) ? KEY : RAW);
      const result = l ? resultOf(file, ...at, l.body[0]) : fn.result;
      const answer = returned({ ...there, file: body[0], fn: fn || { result }, env, path: scope.path, method: scope.method, depth: 1 }, body[1], result)?.[0];
      if (!answer || !(holds(answer).v === 'F' || holds(answer).asks || answer.asks)) return { state: 'other', why: 'what its callback says could not be followed to a check' };
    }
    return g;
  };

  /** auth := bearer(key) */
  const calls = ({ scope, at }) => { const segs = chainOf(getSkeleton(scope.file), ...at)?.segs; return segs?.[segs.length - 1]?.kind === 'call'; };
  const shuts = (file, body) => {
    const text = getCode(file).slice(...body);
    return REFUSES.test(text) && !/\b(?:if|switch|for|select|go)\b|\bServeHTTP\b/.test(getSkeleton(file).slice(...body));
  };
  const ofFunction = (scope, params, body, depth, call = null) => {
    const own = new Map(scope.env);
    const bound = call ? bind(scope, params, call.args, call.from) : new Map(params.map(p => [p.name, isContext(p.type) ? CONTEXT : HANDLER_TYPE.test(p.type) ? NEXT : OTHER]));
    for (const [k, v] of bound) own.set(k, v);
    const inner = { ...scope, env: own };
    if (params.some(p => DIRECT.test(p.type) || OWN_CONTEXT.test(p.type))) {
      const gin = params.some(p => /\b(?:gin\.Context|app\.RequestContext)\b/.test(p.type));
      // func(ctx *Context) in a router of the project's own: the request goes on, unless this has answered it
      const plain = !gin && params.length === 1 && OWN_CONTEXT.test(params[0].type) && ![...own.values()].some(v => v.k === 'next') && !/\.\s*Next\s*\(/.test(getSkeleton(inner.file).slice(...body));
      const w = newWalk('guard', { gin: gin || plain, plain });
      const v = walked(w, inner, body);
      const leaves = w.leaves?.size ? { leaves: w.leaves } : {};
      return v === 'stop' ? { state: 'checked' } : v === 'maybe' ? { state: 'other', why: 'it only refuses under some conditions', ...leaves } : v === 'asked' ? { state: 'other', why: 'what it asks could not be read', ...leaves } : v === 'ended' && shuts(inner.file, body) ? SHUT : { state: 'open', ...leaves };
    }
    const walk = newWalk('factory');
    run(inner, walk, start(), ...body);
    const made = walk.returns.filter(r => r.at && getSkeleton(inner.file).slice(...r.at) !== 'nil');
    return combine(made.map(r => guard(r.scope, ...r.at, depth + 1)));
  };

  /**
   * The handler an expression stands for: { state: 'stop' | 'maybe' | 'late' | 'asked' | 'pass', wrapper }.
   * `wrapper` is the function around it that does the checking.
   */
  const handler = (scope, from, to, depth = 0) => {
    const skel = getSkeleton(scope.file);
    [from, to] = trim(skel, from, to);
    if (depth > 8) return { state: 'pass' };
    const lit = literalAt(skel, from, to);
    if (lit) return ofHandler(scope, lit.params, lit.body, depth);
    const chain = chainOf(skel, from, to);
    if (!chain) return { state: 'pass' };
    const { base, segs } = chain;
    const own = env(scope, base);
    if (!segs.length && own?.code) return handler(own.code.scope, ...own.code.at, depth + 1);
    const last = segs[segs.length - 1];
    const called = last?.kind === 'call';
    const dotted = [base, ...(called ? segs.slice(0, -1) : segs).filter(s => s.kind === 'field').map(s => s.name)].join('.');
    if (segs[0]?.kind === 'call' && segs.length > 1 && segs[0].args.length === 1 && /^[A-Z]/.test(base) && !go.lookup(scope, base).length) return handler(scope, ...segs[0].args[0], depth + 1);
    // alice.New(auth, log).Then(h)
    if (called && /\.Then(?:Func)?$/.test(dotted)) {
      const first = own?.code ? chainOf(getSkeleton(own.code.scope.file), ...own.code.at) : chain;
      const from1 = own?.code ? own.code.scope : scope;
      for (const s of (first?.segs || []).filter(x => x.kind === 'call' && x !== last)) for (const r of s.args) {
        const g = guard(from1, ...r, depth + 1);
        if (g.state === 'checked') return { state: 'stop', wrapper: getCode(from1.file).slice(...r) };
      }
      return last.args.length ? handler(scope, ...last.args[0], depth + 1) : { state: 'pass' };
    }
    const list = own?.code && !segs.some(x => x.kind === 'field') ? [] : go.lookup(scope, dotted);
    if (!list.length && own?.code && called) {
      const l = literalAt(getSkeleton(own.code.scope.file), ...own.code.at);
      if (l) return wrapped({ ...own.code.scope }, l.params, l.body, last.args, scope, base, depth);
      if (last.args.length && segs.length === 1 && calls(own.code)) return behind(guard(own.code.scope, ...own.code.at, depth + 1), scope, last.args, base, depth);
    }
    // bearer(key)(h)
    if (list.length && called && last.args.length && segs[segs.length - 2]?.kind === 'call') return behind(guard(scope, from, last.open, depth + 1), scope, last.args, getCode(scope.file).slice(from, last.open), depth);
    if (!list.length) {
      if (called) {
        const g = library(scope, chain, dotted, getCode(scope.file).slice(from, to));
        if (g?.state === 'checked') return { state: 'stop', wrapper: dotted };
        for (const r of last.args) { const v = handler(scope, ...r, depth + 1); if (v.state !== 'pass') return v; }
        // requireAdmin(list), when requireAdmin is given by somebody else
        if (last.args.length && USER_NAME.test(dotted.split('.').pop()) && !NOT_ASKING.test(dotted.split('.').pop()) && !ELSE.test(dotted)) return { state: 'maybe', wrapper: dotted };
      } else {
        const at = segs.length ? (go.importsOf(scope.file).get(base)?.dir ? go.variable(go.importsOf(scope.file).get(base).dir, segs[0].name) : null) : go.variable(go.dirOf(scope.file), base);
        if (at) return handler({ file: at.file, env: new Map(), path: scope.path, method: scope.method, kind: scope.kind, depth: 0 }, at.from, at.to, depth + 1);
        if (!segs.length) return { state: 'unread' };
      }
      return { state: 'pass' };
    }
    const found = list.slice(0, 5).map(fn => {
      if (!fn.body) return { state: 'pass' };
      const inner = { file: fn.file, fn, env: new Map(), path: scope.path, method: scope.method, kind: scope.kind, depth: scope.depth };
      return called ? wrapped(inner, fn.params, fn.body, last.args, scope, dotted, depth) : ofHandler(inner, fn.params, fn.body, depth);
    });
    return found.every(x => x.state === found[0].state) ? found[0] : { state: found.some(x => x.state !== 'pass') ? 'maybe' : 'pass' };
  };
  /** The handlers in args, behind a middleware */
  const behind = (g, scope, args, name, depth) => {
    if (g.state === 'checked') return { state: 'stop', wrapper: name };
    for (const r of args) { const v = handler(scope, ...r, depth + 1); if (v.state !== 'pass') return v; }
    return g.state === 'other' ? { state: 'maybe', wrapper: name } : { state: 'pass' };
  };
  /** withUser(fn) checks and calls fn; listOrders(db) gives a handler back */
  const wrapped = (inner, params, body, args, from, name, depth) => {
    const takes = params.map((p, i) => HANDLER_TYPE.test(p.type) ? i : -1).filter(i => i !== -1 && args[i]);
    if (takes.length) {
      const g = ofFunction(inner, params, body, depth + 1, { args, from: { ...from, next: true } });
      if (g.state === 'checked') return { state: 'stop', wrapper: name };
      for (const i of takes) { const v = handler(from, ...args[i], depth + 1); if (v.state !== 'pass') return v; }
      return g.state === 'other' ? { state: 'maybe', wrapper: name } : { state: 'pass' };
    }
    const walk = newWalk('factory');
    const scope = { ...inner, env: new Map([...inner.env, ...bind(inner, params, args, from)]) };
    run(scope, walk, start(), ...body);
    const made = walk.returns.filter(r => r.at);
    const all = made.map(r => handler(r.scope, ...r.at, depth + 1));
    if (!all.length) return { state: 'pass' };
    return all.every(x => x.state === all[0].state) ? all[0] : { state: 'maybe' };
  };
  const ofHandler = (scope, params, body, depth) => {
    if (params.length && !params.some(p => isContext(p.type))) {
      const walk = newWalk('factory');
      run({ ...scope, env: new Map(scope.env) }, walk, start(), ...body);
      return walk.returns.length === 1 && walk.returns[0].at ? handler(walk.returns[0].scope, ...walk.returns[0].at, depth + 1) : { state: 'pass' };
    }
    const own = new Map(scope.env);
    for (const p of params) own.set(p.name, isContext(p.type) ? CONTEXT : OTHER);
    const walk = newWalk('handler');
    return { state: walked(walk, { ...scope, env: own }, body), wrapper: walk.wrapper };
  };

  const judge = (scope, from, to) => { const g = guard(scope, from, to); return g === SHUT ? { state: 'open' } : g; };
  /** Runs `work` for a request that comes through middleware which has left `keys` in its context. */
  const after = (keys, work) => {
    const outer = brought;
    brought = keys || NOTHING;
    try { return work(); } finally { brought = outer; }
  };
  return {
    guard: (key, scope, from, to, keys) => after(keys, () => once(key, scope, { state: 'other' }, () => judge(scope, from, to))),
    handler: (scope, from, to, keys) => after(keys, () => handler(scope, from, to)),
    /** A method that is a handler by its type: func (c *Users) Get(ctx, req) */
    method: (fn, scope, keys, self = false) => after(keys, () => ofHandler({ ...scope, file: fn.file, fn, env: new Map(self ? [[fn.self, CONTEXT]] : []) }, fn.params, fn.body, 0)),
    /** func (c *Base) Prepare(), which Beego runs before each action: once it has answered, there is no action */
    prepare: (fn, scope, keys) => after(keys, () => {
      const inner = { ...scope, file: fn.file, fn, env: new Map([[fn.self, CONTEXT]]) };
      const v = walked(newWalk('guard', { gin: true, plain: true }), inner, fn.body);
      return v === 'stop' ? { state: 'checked' } : v === 'maybe' || v === 'asked' ? { state: 'other', why: v === 'maybe' ? 'it only refuses under some conditions' : 'what it asks could not be read' } : { state: 'open' };
    }),
    valueOf
  };
}
