import { getCode, getSkeleton } from '../utils/fileContext.js';
import { splitTopLevel, splitWord, statementEnd, blockEnd, argumentFor, parametersOf } from './fastapiScopes.js';

/**
 * What a dependency function does with a caller who is not signed in. FastAPI runs it before the
 * handler, so a dependency that always raises for such a caller protects the route:
 *
 *   def worker(authorization: str | None = Header(default=None)):
 *       return verify_service_token(bearer(authorization))        raises for a wrong token
 *
 * The statements are read in order. Two kinds of names matter: `cred`, what the request brings
 * (a header, a cookie, a token), and `id`, what was found for it (a user, a session row, claims).
 * Seeing that a credential is present proves nothing; a check needs the result of a lookup, a
 * verification, or a comparison. Every way out before that check has to be for a caller already known.
 */

const words = (name) => String(name || '').split('.').pop().replace(/([a-z0-9])([A-Z])|([A-Z])(?=[A-Z][a-z])/g, (_, a, b, c) => (c ? `${c}_` : `${a}_${b}`)).toLowerCase().split(/_+/).filter(Boolean);
const hasWord = (name, set) => words(name).some(w => set.has(w));
const setOf = (text) => new Set(text.split(' '));

const CREDENTIAL = setOf('auth authorization token key apikey secret session cookie credential credentials bearer jwt sid signature');
const PLAIN_CREDENTIAL = setOf('authorization token apikey jwt bearer secret credentials'); // without Header() / Cookie(): not session_id or key
const IDENTITY = setOf('user identity principal account member admin claims payload session caller login auth person staff');
const PERSON = setOf('user identity principal account member admin claims caller person staff');
// verify_page_token, check_csrf_token: a token that says nothing about who is calling
export const OTHER_TOKENS = new Set(['page', 'cursor', 'continuation', 'csrf', 'xsrf', 'captcha', 'recaptcha', 'turnstile', 'upload', 'push', 'unsubscribe', 'invite', 'invitation']);
// Idempotency-Key, X-CSRF-Token: written into the request by whoever sends it, and no proof of who that is
const ELSEWISE = setOf('idempotency idempotent csrf xsrf captcha recaptcha turnstile cache sort partition');
// X-User-Id: 7, X-Email: ...: says who somebody wants to be. Not X-Auth-User-Token
const claimsToBe = (name) => (hasWord(name, SESSION_KEY) || /^user_?id$/i.test(name)) && !hasWord(name, CREDENTIAL);
const isCredential = (name, set) => !hasWord(name, ELSEWISE) && hasWord(name, set) && !(words(name).includes('token') && words(name).some(w => OTHER_TOKENS.has(w)));
const CALLER_TYPE = setOf('auth subject identity principal caller');
const SESSION_KEY = setOf('profile role roles user identity principal account member admin claims person staff uid userid username email sub');
const CARRIER = setOf('bearer header scheme token cookie key');
const UNVERIFIED = setOf('unverified insecure');
const VERIFY = setOf('verify check valid validate validated authenticate authenticated authorize authorized decode introspect');
const ENDS = /^(?:(?:flask\.)?abort\s*\(\s*4\d\d|raise\b|return\b)/;
const LIBRARY_GUARD = /^(?:[\w.]+\.)?(?:login_required|fresh_login_required|jwt_required|auth_required)$/;
const LOOKUP = setOf('get find fetch load lookup resolve one first scalar select query');
const EXTRACT = setOf('bearer header headers scheme param params cookie cookies token extract parse read split strip hash digest str int len lower encode');
const RESOLVE = setOf('resolve lookup introspect'); // resolve_token() asks for the token's owner, get_token() cuts it out of a header
const UNRELATED = setOf('unverified insecure rate limit csrf xsrf origin host ip captcha tenant quota feature maintenance version content size throttle locale region path method agent bot format uuid ulid guid length len turnstile recaptcha referer referrer regex pattern syntax shape checksum idempotency language timezone nonce');
// How a text is written: its length, its first letters. Whose it is takes a comparison, a list or a store
const FORM = setOf('len str int bool strip lstrip rstrip lower upper split rsplit partition startswith endswith isinstance match fullmatch compile uuid isalnum isdigit isalpha isascii info debug warning warn error exception log print');
const RAISING = /^(?:[\w.]+\.)?(?:jwt\.decode|verify_oauth2_token|verify_id_token|verify_firebase_token|verify_session_cookie)$/;
const SENT_DATA = /\brequest\s*\.\s*(?:json|args|form|values|data|files|get_json|get_data|view_args|query_params|path_params|query|body|match_info|rel_url|params|matchdict|json_body|POST|GET)\b/;
const LIBRARY_CHECK = /^(?:[\w.]+\.)?verify_jwt_in_request$/;
const REJECTS = /\b40[13]\b|\bstatus_code\s*=\s*(?:\w+\.)*(?:HTTP_)?30[237]|\bHTTP_40[13]_|^raise\s+[\w.]*(?:auth|unauthor|forbidden|permission|credential|denied|login)|^raise\b[\s\S]*\.(?:UNAUTHORI[SZ]ED|UNAUTHENTICATED|FORBIDDEN|PERMISSION_DENIED|ACCESS_DENIED)\b/i;
const SAYS_401 = /^raise\b(?:[\s\S]*\b(?:HTTP_)?401(?:_|\b)|[\s\S]*\.(?:UNAUTHORI[SZ]ED|UNAUTHENTICATED)\b|\s+[\w.]*(?:unauthori[sz]ed|unauthenticated|notauthenticated|credential|login))/i;
const GUEST = /\bdefault\s*=(?!=)(?!\s*None\b)|\b\w*(?:guest|anonymous)\w*\b/i;
const EMPTY_DEFAULT = /\bor\b|\bget(?:env)?\s*\([^(),]*,(?!\s*None\b)/;
const REQUEST_TYPE = /(?:^|[\s.[])(?:Request|HTTPConnection|WebSocket)\b/;
// Flask: authed(), is_admin(), current_user.is_authenticated, get_current_user()
const SIGNED_IN = /^(?:[\w.]+\.)?(?:(?:is_|user_is_|is_user_)?(?:user_)?(?:authed|authenticated|logged_?in|signed_?in|admin|superuser|staff|moderator)(?:_user)?|_*(?:get_|load_|fetch_|resolve_)?(?:current|logged_?in|session|authenticated)_(?:user|admin|account|member)|get_jwt_identity)\s*\(\s*(?:request|session|g\.user|current_user)?\s*\)$|^self\.current_user$|^(?:flask_login\.)?current_user\.(?:is_)?(?:authenticated|admin|superuser|staff|moderator)$|^(?:flask\.)?g\.(?:current_)?(?:user|account|member|admin|identity|user_id|uid)$/;
// current_user.can(EDIT), g.user.role: false, or an error, for somebody who is not signed in
const ASKS_USER = /^(?:flask_login\.|flask\.)?(?:current_user|g\.(?:current_)?user)\.(?!is_(?:anonymous|active)\b)\w+(?:\s*\([^()]*\))?$/;
const FLASK_REFUSAL = /\b40[13]\b|\bHTTP_40[13]_|^raise\s+[\w.]*(?:PermissionDenied|NotAuthenticated|AuthenticationFailed)\b|\bredirect\s*\(|\bHTTP(?:Found|SeeOther|TemporaryRedirect)\b|\b(?:HTTP)?unauthori[sz]ed\b|\b(?:HTTP)?forbidden\b|^raise\s+[\w.]*NotAuthori[sz]ed\w*/i;
const RETURNS_REFUSAL = /^return\b(?=[\s\S]*(?:\b40[13]\b|\bHTTP_40[13]_))/; // return JSONResponse(..., status_code=401)
// Work done before the caller is checked: it happens for everybody
const CHANGES_DATA = /\.(?:add|commit|delete|save|create|insert|update_one|execute|publish|enqueue|send)\w*\s*\(/;
const READS = /^_*(?:get|find|load|fetch|read|select|query|parse|json|loads|dumps|decode|encode|b64|hex|digest|sha\d|new|body|form|stream|auth|is|has|check|validate|verify|require|ensure|from|to|str|int|len|bool|bytes|dict|list|set|tuple|hash|hmac|strip|split|join|lower|upper|startswith|endswith|removeprefix|format|time|now|utcnow|first|one|all|filter|where|log|debug|info|warn|error|exception|print|url_for|redirect|bearer|request|page|browser|session|current|cast|getattr|isinstance)(?![a-z])|^_*(?:get|find|load|fetch|read|is|has|check|verify|validate)[a-z]*(?:_|$)|_from_|(?:digest|identity|headers?|signature)$/;
// Django: the headers that say who is calling, in request.META
const META_CREDENTIAL = /^(?:HTTP_(?:\w+_)?(?:AUTHORIZATION|TOKEN|API_?KEY|SIGNATURE|COOKIE|SECRET)|HTTP_X_\w*AUTH\w*)$/;
const ASKS_REMOTE = /^(?:requests|httpx)\.(?:get|post|put|request)$/;
const OK_STATUS = String.raw`(?:200|(?:\w+\.)*(?:HTTP_200_OK|OK)|requests\.codes\.(?:ok|OK))`;
/** What Flask-Login lets through itself: OPTIONS requests, and everything when a test turns the check off */
const SWITCHED_OFF = /^request\.method\s+in\s+(?:\w+\.)*EXEMPT_METHODS$|^(?:\w+\.)+LOGIN_DISABLED$/;
/** self.send_error(403), resp.status = 401: the answer is given, and a bare return follows */
const ANSWERED = /^(?:\w+\.)+(?:send_error|set_status|redirect)\s*\(|^\w+\.status(?:_code)?\s*=.*\b(?:HTTP_)?40[13]\b/;
/** self.set_status(401), resp.status = 401: only a status, the request goes on until something ends it */
const STATUS_ONLY = /^(?:\w+\.)+set_status\s*\(|^\w+\.status(?:_code)?\s*=/;
const ENDS_IT = /^(?:\w+\.)+(?:finish|send_error|redirect|abort)\s*\(|^\w+\.complete\s*=\s*True$/;
const PERMITS = /^(?:\w+\.)*Permission\s*\([\s\S]*\bidentity\s*=\s*current_user\b/;
const FLASK_LEAVES = /^(?:return\b|raise\b|(?:flask\.)?abort\s*\()/;
/** get_auth_manager().is_authorized_dag(...), security_manager.has_access("can_read", "Dag"): asked of what decides on access */
const DECIDES = /^(?:not\s+)?(?:\w+(?:\s*\([^()]*\))?\s*\.\s*)*\w*(?:auth|security|access|permission)\w*(?:\s*\([^()]*\))?\s*\.\s*(?:is_(?:authorized|logged_in|authenticated)|has_(?:access|permission))\w*\s*\(/;
const ABOUT_ACCESS = /(?:^|[._])(?:auth|authori[sz]\w*|authenticat\w*|access|permissions?|protect\w*|login|guard(?:s|ed)?|admission|admitted)(?:_|$)/;
/** API_KEYS, settings.api_keys, SESSIONS, a list or a set: what a key can be in */
const ROLE_OF = /(?:\.|_)(?:role|type|kind|level|rank)$/;
const COLLECTION = /^(?:[A-Za-z_][\w.]*(?:s|_set|_list|_map|_dict|_db)|[[{(][\s\S]*)$/i;
const MAX_DEPTH = 6;
const MAX_BODY = 50_000;
const MAX_STATEMENT = 5_000;

const BLOCK = /^(?:async[ \t]+)?(if|elif|else|try|except|finally|with|for|while|def|class|match|case)\b/;

/** The statements in [start, end): { kw, head, text, at, block }. */
export function statements(skeleton, start, end) {
  const out = [];
  let at = start;
  while (at < end) {
    const lead = skeleton.slice(at, end).match(/^\s*/)[0].length;
    at += lead;
    if (at >= end) break;
    const indent = at - (skeleton.lastIndexOf('\n', at - 1) + 1);
    const stop = statementEnd(skeleton, at, end);
    const text = skeleton.slice(at, stop);
    const kw = (text.match(BLOCK) || [])[1];
    let colon = -1;
    for (let i = 0, depth = 0; kw && i < text.length && colon === -1; i++) {
      if ('([{'.includes(text[i])) depth++;
      else if (')]}'.includes(text[i])) depth--;
      else if (text[i] === ':' && depth === 0 && text[i + 1] !== '=') colon = i;
    }
    if (colon === -1) { out.push({ kw: '', text: text.trim(), at }); at = stop + 1; continue; }
    const inline = /\S/.test(text.slice(colon + 1));
    const from = inline ? at + colon + 1 : stop + 1;
    const to = inline ? stop : blockEnd(skeleton, stop + 1, indent, end);
    out.push({ kw, head: text.slice(text.indexOf(kw) + kw.length, colon).trim(), text: text.slice(0, colon), at, block: kw === 'def' || kw === 'class' ? [] : statements(skeleton, from, to) });
    at = Math.max(to, stop + 1);
  }
  return out;
}

const LOGGED_IN = /^(?:id|(?:is_?)?(?:log(?:ged)?_?in|sign(?:ed)?_?in|auth(?:enticated)?))$/i;
/** True when all a function reads from the signed session cookie names a person: session["user_id"], not session["cart"]. */
function keepsUser(code) {
  const keys = [...code.matchAll(/\.session\s*(?:\.\s*get\s*\(|\[)\s*(?:['"]([^'"]*)['"]|([\w.]+))|['"]([^'"]*)['"]\s+(?:not\s+)?in\s+\w+\.session\b/g)].map(m => m[1] ?? m[2] ?? m[3]);
  return keys.length > 0 && keys.every(k => LOGGED_IN.test(k) || hasWord(k.replace(/-/g, '_'), SESSION_KEY));
}

/** The same for Flask, also "user_id" in session. */
function sessionNamesUser(code) {
  const keys = [...code.matchAll(/\bsession\s*(?:\.\s*get\s*\(|\[)\s*['"]([^'"]*)['"]|['"]([^'"]*)['"]\s+(?:not\s+)?in\s+(?:flask\.)?session\b/g)].map(m => m[1] ?? m[2]);
  return keys.length > 0 && keys.every(k => LOGGED_IN.test(k) || hasWord(k.replace(/-/g, '_'), SESSION_KEY));
}

const closes = (text, open) => {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if ('([{'.includes(text[i])) depth++;
    else if (')]}'.includes(text[i]) && --depth === 0) return i;
  }
  return text.length;
};
const bare = (text) => {
  let t = text.trim();
  while (t.startsWith('(') && closes(t, 0) === t.length - 1) t = t.slice(1, -1).trim();
  return t;
};
/** Every call in a text: { callee, args, end }, outermost first. */
const callsIn = (text) => [...text.matchAll(/([A-Za-z_][\w.]*|\.\w+|\))\s*\(/g)].map(m => {
  const open = m.index + m[0].length - 1;
  const end = closes(text, open);
  // a.query(X).filter(...).first(): the name before the bracket is .filter, .first
  return { callee: m[1], at: m.index, args: text.slice(open + 1, end), end };
});
const mentions = (text, names) => names.size > 0 && [...text.matchAll(/(?<![\w.])[A-Za-z_]\w*\b(?!\s*=(?!=))/g)].some(m => names.has(m[0]));

/**
 * resolve(file, name, at) gives the definitions of a name, functionAt(file, index) the def they point
 * to, inheritedBy(file, at, name) the method that super().name() calls there, decide(file, cond, at, from)
 * whether a condition on the options of a guard holds.
 */
export function createPyBodies({ resolve, member, functionAt, functionsOf, inheritedBy, decide, extraAuth = null, setLoosely = () => false, isAuthName = () => false, isSetValue = () => false, someAsync = () => true }) {
  const memo = new Map();
  const decorators = new WeakMap(); // function -> Map(way it is used -> verdict)

  /**
   * { checked, doubt } for a function, given which of its parameters carry the credential.
   * from: the definition it was found by, with the object or the call that it belongs to.
   */
  const judge = (file, fn, carried = null, depth = 0, from = null) => {
    const skeleton = getSkeleton(file);
    const key = `${file.relative}@${fn.index}<${carried ? [...carried].join() : ''}<${from?.frame?.id || ''}${from?.object?.id || ''}`;
    if (memo.has(key)) return memo.get(key);
    const unknown = { checked: false, doubt: depth > 0 };
    if (depth > MAX_DEPTH) return unknown;
    memo.set(key, unknown); // functions that call each other prove nothing
    const st = { file, depth, from, named: isAuthName(fn.name), at: fn.index, cred: new Set(), id: new Set(), who: new Set(), req: new Set(), bad: new Set(), sessionUser: keepsUser(getCode(file).slice(...fn.body)), users: new Set(), answers: new Map(), clients: new Set(), open: false, refuses: false, doubt: false, seen: false, optional: false };
    readParameters(file, fn, carried, st);
    st.options = new Set(parametersOf(skeleton, fn).map(p => p.name).filter(n => !st.cred.has(n) && !st.id.has(n) && !st.req.has(n)));
    if (fn.body[1] - fn.body[0] > MAX_BODY) return unknown;
    // def get_db(): raise NotImplementedError is a slot that the app fills in, not a refusal
    const list = statements(skeleton, ...fn.body);
    if (fn.name === '__init__') ownNames(list);
    const closed = run(list, st);
    const checked = closed && !st.open && st.refuses;
    // some callers are let through first, the others are turned away
    const partly = closed && st.open && st.refuses && (st.cred.size + st.req.size + st.id.size + st.who.size > 0);
    const result = { checked, doubt: !checked && (st.doubt || st.puzzled || st.seen || partly || (closed && st.refuses && st.optional)) };
    memo.set(key, result);
    return result;
  };

  /** def get_current_user(token): return decode(token): somebody else's code verifies it, and the name says what for */
  const leavesIt = (file, fn) => {
    const list = statements(getSkeleton(file), ...fn.body).filter(s => !/^['"]/.test(s.text));
    const call = list.length === 1 && list[0].kw === '' && callsIn(list[0].text)[0];
    const defs = call && /^return\s+(?:await\s+)?$/.test(list[0].text.slice(0, call.at)) ? resolve(file, call.callee, list[0].at) : [{}];
    if (defs.some(Boolean) || !hasWord(call.callee, VERIFY) || hasWord(call.callee, UNVERIFIED) || hasWord(call.callee, UNRELATED)) return false;
    const names = parametersOf(getSkeleton(file), fn).map(p => p.name).filter(n => isCredential(n, CREDENTIAL));
    return mentions(call.args, new Set(names)) && !/verify_signature|\bverify\s*=\s*False/.test(getCode(file).slice(...fn.body));
  };

  /** True when all that a piece of code takes from request.META is what the caller proves himself with. */
  const metaNamesCaller = (code) => {
    const keys = [...code.matchAll(/\.META\s*(?:\.\s*get\s*\(|\[)\s*(?:['"]([^'"]*)['"])?/g)].map(m => m[1] || '');
    return keys.length > 0 && keys.every(k => META_CREDENTIAL.test(k));
  };

  /**
   * { checked, doubt } for a decorator of a Flask or Django view: does its wrapper call the view only for a
   * caller who is signed in? configured: it is used with brackets, @role_required("staff").
   */
  const judgeDecorator = (file, fn, configured, functions, django = false, depth = 0, askers = new Set()) => {
    const no = { checked: false, doubt: false };
    if (!fn || depth > 6 || fn.body[1] - fn.body[0] > MAX_BODY) return no;
    const key = `${configured ? 1 : 0}${django ? 1 : 0}<${[...askers].join()}`;
    if (!decorators.has(fn)) decorators.set(fn, new Map());
    const known = decorators.get(fn);
    if (known.has(key)) return known.get(key);
    known.set(key, no); // decorators that are made of each other prove nothing
    const verdict = readDecorator(file, fn, configured, functions, django, depth, askers);
    known.set(key, verdict);
    return verdict;
  };
  const readDecorator = (file, fn, configured, functions, django, depth, askers) => {
    const no = { checked: false, doubt: false };
    const skeleton = getSkeleton(file);
    const inside = functions.filter(f => fn.body[0] <= f.index && f.index < fn.body[1]);
    const direct = inside.filter(f => !inside.some(o => o !== f && o.body[0] <= f.index && f.index < o.body[1]));
    const list = statements(skeleton, ...fn.body);
    const returned = returnsOf(list);
    const own = parametersOf(skeleton, fn)[0]?.name;
    const named = direct.filter(f => returned.some(r => new RegExp(`\\b${f.name}\\b`).test(r.text)));
    if (configured) {
      if (named.length === 1) return judgeDecorator(file, named[0], false, functions, django, depth + 1, askers);
      return !named.length && returned.length === 1 ? judgeMaker(file, returned[0], django, depth) : no;
    }
    if (!own || !returned.length) return no;
    // if view: return decorator(view) / return decorator: used with and without brackets
    if (named.length === 1 && returned.some(r => new RegExp(`^${named[0].name}\\s*\\(\\s*${own}\\s*\\)$`).test(r.text))) return judgeDecorator(file, named[0], false, functions, django, depth + 1, askers);

    /* What a value that stands for the view does with a caller who is not signed in: `state` for a name, `layers` for calls around one */
    const values = new Map([[own, no]]); // name -> { checked, doubt }, for the names that stand for the view
    const local = new Map(direct.map(f => [f.name, f]));
    const either = (x, y) => ({ checked: x.checked || y.checked, doubt: !(x.checked || y.checked) && (x.doubt || y.doubt) });
    const state = (name) => {
      if (local.has(name)) {
        if (!values.has(name)) { values.set(name, no); values.set(name, judgeWrapper(name)); }
        return values.get(name);
      }
      return values.get(name) || null;
    };
    const layers = (written, at) => {
      const text = bare(written);
      if (/^\w+$/.test(text)) return state(text);
      const m = /^([A-Za-z_][\w.]*)\s*\(/.exec(text);
      if (!m) return null;
      const end = closes(text, m[0].length - 1);
      const more = /^\s*\(/.exec(text.slice(end + 1)); // role_required("staff")(view)
      const open = more ? end + more[0].length : m[0].length - 1;
      const stop = closes(text, open);
      if (/\S/.test(text.slice(stop + 1))) return null;
      const parts = splitTopLevel(text.slice(open + 1, stop)).map(p => p.replace(/^\w+\s*=(?!=)\s*/, ''));
      const held = parts.map(p => ({ p: p.trim(), v: layers(p, at) })).filter(x => x.v);
      if (!held.length) return null;
      // update_wrapper(wrapper, view), cast(T, wrapper): the function that was written here, not the view it copies the name of
      const { v: inner } = held.find(x => local.has(x.p)) || held.find(x => x.p !== own) || held[0];
      if (LIBRARY_GUARD.test(m[1])) return { checked: true, doubt: false };
      const defs = local.has(m[1]) ? [{ file, index: local.get(m[1]).index }] : withBody(member(file, m[1], at) || resolve(file, m[1], at));
      if (defs.length !== 1 || !defs[0] || (defs[0].index === undefined && !defs[0].made)) return either(inner, { checked: false, doubt: ABOUT_ACCESS.test(m[1]) });
      return either(inner, judgeDefinition(defs[0], Boolean(more), django, depth + 1));
    };
    const judgeWrapper = (name) => {
      const wrapper = local.get(name);
      const code = getCode(file).slice(...wrapper.body);
      // def call(): return view() inside the wrapper: calling it runs the view as well
      const runs = inside.filter(f => wrapper.body[0] <= f.index && f.index < wrapper.body[1]).map(f => f.name);
      const safe = [];
      for (const n of new Set([...values.keys(), ...local.keys()])) {
        if (n === name || !new RegExp(`(?<![\\w.])${n}\\b`).test(code)) continue;
        const v = state(n);
        // authenticated = login_required(inner): calling that one is as good as asking
        (v?.checked ? safe : runs).push(n);
      }
      const st = {
        file, depth: 0, at: wrapper.index, cred: new Set(), id: new Set(), who: new Set(), req: new Set(['request']), bad: new Set(),
        sessionUser: django ? keepsUser(code) : sessionNamesUser(code), django, users: new Set(), answers: new Map(),
        meta: django && metaNamesCaller(code), open: false, refuses: false, doubt: false, seen: false,
        hands: own, askers,
        safe: safe.length ? new RegExp(`(?<![\\w.])(?:${safe.join('|')})\\s*\\(`) : null,
        view: runs.length ? new RegExp(`(?<![\\w.])(?:${runs.join('|')})\\b`) : /(?!)/
      };
      // def wrapper(self, request, ...), def wrapper(view, info): the request goes by its place there
      if (django) for (const p of parametersOf(skeleton, wrapper).slice(0, 2)) if (/^_?(?:req|request)$/.test(p.name)) st.req.add(p.name);
      run(statements(skeleton, ...wrapper.body), st);
      const checked = !st.open && st.refuses;
      return { checked, doubt: !checked && (st.refuses || st.doubt) };
    };

    /* admitted = login_required(admitted), in the order that it is written */
    for (const s of list) {
      const set = s.kw === '' && /^(\w+)\s*(?::[^=]*)?=(?!=)\s*([\s\S]+)$/.exec(s.text);
      if (set) {
        const v = layers(set[2], s.at);
        if (v && !local.has(set[1])) values.set(set[1], v); else if (!local.has(set[1])) values.delete(set[1]);
        continue;
      }
      if (!s.block) continue;
      // under an `if` it counts for less: what was there may stay, or be replaced
      for (const m of textOf(s.block).matchAll(/^(\w+)\s*(?::[^=\n]*)?=(?!=)\s*([\s\S]+?)$/gm)) {
        const before = values.get(m[1]);
        if (!before) continue;
        const keeps = new RegExp(`\\(\\s*${m[1]}\\s*\\)$`).test(m[2]);
        if (!keeps) values.set(m[1], { checked: false, doubt: before.checked || before.doubt || Boolean(layers(m[2], s.at)?.checked) });
        else if (!before.checked) { const v = layers(m[2], s.at); values.set(m[1], { checked: false, doubt: before.doubt || Boolean(v?.checked || v?.doubt) }); }
      }
    }
    const ends = returned.map(r => layers(r.text, r.at));
    if (ends.some(v => !v)) return { checked: false, doubt: ends.some(v => v?.checked || v?.doubt) };
    if (ends.every(v => v.checked)) return { checked: true, doubt: false };
    return { checked: false, doubt: ends.some(v => v.checked || v.doubt) };
  };
  /** The values that a function returns, not those of the functions inside it: [{ text, at }] */
  const returnsOf = (list) => list.flatMap(s => {
    const m = s.kw === '' && /^return\b\s*([\s\S]*)$/.exec(s.text);
    return m ? [{ text: m[1].trim(), at: s.at }] : s.block ? returnsOf(s.block) : [];
  });
  /** What a decorator does, from its definition: a function, or can_edit = role_required("editor"). */
  const judgeDefinition = (d, configured, django = false, depth = 0) => {
    const no = { checked: false, doubt: false };
    if (!d || depth > 6) return no;
    if (d.index !== undefined) return judgeDecorator(d.file, functionAt(d.file, d.index), configured, functionsOf(d.file), django, depth);
    const made = !configured && /^Depends\(([A-Za-z_][\w.]*)\s*\(/.exec(d.made || '');
    if (!made) return no;
    const defs = withBody(resolve(d.file, made[1], null));
    return defs.length === 1 && defs[0]?.index !== undefined ? judgeDefinition(defs[0], true, django, depth + 1) : no;
  };

  /** Definitions with something in them: not the ones that @overload only declares. */
  const withBody = (defs) => {
    if (defs.length < 2) return defs;
    const real = defs.filter(d => !d || d.index === undefined || !/^\s*\.\.\.\s*$/.test(getSkeleton(d.file).slice(...(functionAt(d.file, d.index)?.body || [0, 0]))));
    return real.length ? real : defs;
  };

  /** True for a value that says whether the caller has access: the answer itself, or a function that gives it. */
  const decides = (text, callable = false) => {
    const t = bare(text);
    if (callable) return /^lambda\b[^:]*:/.test(t) && decides(t.replace(/^lambda\b[^:]*:/, ''));
    const m = DECIDES.exec(t);
    return Boolean(m && !/^not\b/.test(t) && closes(t, m[0].length - 1) === t.length - 1);
  };

  /** def has_access_x(method): return _has_access(lambda: manager.is_authorized_x(method)): a decorator made by another function. */
  const judgeMaker = (file, { text, at }, django, depth) => {
    const no = { checked: false, doubt: false };
    const call = callsIn(text)[0];
    if (!call || call.at !== 0 || depth > 6) return no;
    const defs = withBody(resolve(file, call.callee, at));
    const made = defs.length === 1 && defs[0]?.index !== undefined ? functionAt(defs[0].file, defs[0].index) : null;
    if (!made) return { checked: false, doubt: ABOUT_ACCESS.test(call.callee) };
    const parameters = parametersOf(getSkeleton(defs[0].file), made);
    const askers = new Set(parameters.filter(p => decides(argumentFor(parameters, p.name, call.args)?.text || '', true)).map(p => p.name));
    const v = judgeDecorator(defs[0].file, made, true, functionsOf(defs[0].file), django, depth + 1, askers);
    return v.checked || v.doubt || !ABOUT_ACCESS.test(call.callee) ? v : { checked: false, doubt: true };
  };

  /**
   * return _has_access(is_authorized=..., func=view, args=args, kwargs=kwargs): a wrapper that leaves calling the view to
   * another function of the project. { checked, doubt } for that function, null when the view is not handed over.
   */
  const handedOn = (s, st) => {
    if (!st.hands || st.depth > 2) return null;
    for (const c of callsIn(s.text)) {
      const parts = splitTopLevel(c.args);
      // self._execute(spec, partial(view, *args, **kwargs))
      const at = parts.findIndex(p => p.replace(/^\w+\s*=(?!=)\s*/, '').replace(/^\s*(?:functools\s*\.\s*)?partial\s*\(\s*(\w+)\s*(?:,[\s\S]*)?\)\s*$/, '$1').trim() === st.hands);
      if (at === -1 || c.callee === ')') continue;
      const doubt = { checked: false, doubt: ABOUT_ACCESS.test(c.callee) };
      const defs = member(st.file, c.callee, s.at) || resolve(st.file, c.callee, s.at);
      if (defs.length !== 1 || defs[0]?.index === undefined) return doubt;
      const { file } = defs[0];
      const fn = functionAt(file, defs[0].index);
      if (!fn || fn.async !== /\bawait\s+$/.test(s.text.slice(0, c.at)) || fn.body[1] - fn.body[0] > MAX_BODY) return doubt;
      const parameters = parametersOf(getSkeleton(file), fn).filter(p => p.name !== 'self');
      const named = parts[at].match(/^(\w+)\s*=(?!=)/);
      const view = named ? named[1] : parts.slice(0, at).some(p => p.startsWith('*')) ? null : parameters[at]?.name;
      if (!view) return doubt;
      const code = getCode(file).slice(...fn.body);
      const next = {
        file, depth: st.depth + 1, at: fn.index, cred: new Set(), id: new Set(), who: new Set(), req: new Set(['request']), bad: new Set(),
        sessionUser: st.django ? keepsUser(code) : sessionNamesUser(code), django: st.django, users: new Set(), answers: new Map(),
        meta: st.django && metaNamesCaller(code), open: false, refuses: false, doubt: false, seen: false, hands: view, askers: new Set(),
        view: new RegExp(`(?<![\\w.])${view}\\b`)
      };
      for (const p of parameters) {
        if (p.name === view) continue;
        const arg = argumentFor(parameters, p.name, c.args)?.text?.trim();
        if (!arg) continue;
        if (st.req.has(arg)) next.req.add(p.name);
        else if (st.cred.has(arg)) next.cred.add(p.name);
        else if (decides(arg) || (/^\w+\s*\(\s*\)$/.test(arg) && st.askers.has(arg.match(/^\w+/)[0])) || (st.id.has(arg) && !st.bad.has(arg))) next.id.add(p.name);
        else if (decides(arg, true) || st.askers.has(arg)) next.askers.add(p.name);
      }
      run(statements(getSkeleton(file), ...fn.body), next);
      const checked = !next.open && next.refuses;
      return { checked, doubt: !checked && (next.refuses || next.doubt || doubt.doubt) };
    }
    return null;
  };

  /**
   * { checked, doubt } for a route handler that checks the caller itself:
   *   if not hmac.compare_digest(expected, x_signature): raise HTTPException(403)
   * Refusing for any other reason (a closed account, a quota) says nothing about the caller, so a
   * handler has to ask who is calling before its refusals count.
   */
  const judgeView = (file, fn, flask) => { // flask: true, or the names that the request goes by
    const no = { checked: false, doubt: false };
    if (fn.body[1] - fn.body[0] > MAX_BODY) return no;
    const skeleton = getSkeleton(file);
    const st = { file, depth: 0, from: null, at: fn.index, cred: new Set(), id: new Set(), who: new Set(), req: new Set(), bad: new Set(), options: new Set(), open: false, refuses: false, doubt: false, seen: false, optional: false, asked: false };
    const code = getCode(file).slice(...fn.body);
    st.sessionUser = flask ? sessionNamesUser(code) : keepsUser(code);
    if (flask) Object.assign(st, { view: /(?!)/, handler: true, req: new Set(Array.isArray(flask) ? flask : ['request']) });
    else readParameters(file, fn, null, st);
    const list = statements(skeleton, ...fn.body);
    if (!flask) refusalsRaise(list);
    const closed = run(list, st);
    const before = skeleton.slice(fn.body[0], st.at);
    const early = CHANGES_DATA.test(before) || worksIn(before, file, fn.body[0]);
    const checked = closed && !st.open && st.refuses && st.asked && !early;
    if (flask) return { checked, doubt: !checked && !early && st.asked && st.doubt && st.refuses };
    return { checked, doubt: !checked && st.asked && (st.doubt || st.seen || st.refuses) };
  };
  /** True when a view may do its work in this code: it calls something that does not just read or compute. */
  const worksIn = (text, file, at, depth = 0) => callsIn(text.replace(/^[ \t]*(?:if|elif|from|import)\b.*$/gm, ''))
    .some(c => {
      const name = c.callee.split('.').pop();
      if (/^(?:abort|r?partition|removeprefix|removesuffix|casefold)$/.test(name) || READS.test(name) || /^_*[A-Z]/.test(name)) return false;
      // _runtime(): a function of the project, read as well
      const defs = depth < 3 && /^\w+$/.test(c.callee) ? withBody(resolve(file, c.callee, at)) : [];
      const fn = defs.length === 1 && defs[0]?.index !== undefined ? functionAt(defs[0].file, defs[0].index) : null;
      if (!fn || fn.body[1] - fn.body[0] > 4000) return true;
      const body = getSkeleton(defs[0].file).slice(...fn.body);
      return CHANGES_DATA.test(body) || worksIn(body, defs[0].file, fn.body[0], depth + 1);
    });
  /** return redirect("/orders/done"): how a view ends when all went well. Only the way to the login page turns somebody away. */
  const leadsOn = (s, st) => /\bredirect\s*\(/.test(s.text) &&
    !/log_?in|sign_?in|\bsso\b/i.test(getCode(st.file).slice(s.at, getCode(st.file).indexOf('\n', s.at) >>> 0));
  /** A handler may answer 401 with a return: it is read like a raise. */
  const refusalsRaise = (list) => list.forEach(s => {
    if (s.kw === '' && RETURNS_REFUSAL.test(s.text)) s.text = s.text.replace(/^return/, 'raise ');
    if (s.block) refusalsRaise(s.block);
  });

  const readParameters = (file, fn, carried, st) => {
    const code = getCode(file);
    const skeleton = getSkeleton(file);
    const inner = [fn.params[0] + 1, fn.params[1]];
    let from = inner[0];
    for (const part of splitTopLevel(skeleton.slice(...inner))) {
      const at = skeleton.indexOf(part, from);
      from = at + part.length;
      const name = (part.match(/^\w+/) || [])[0];
      if (!name) continue;
      const rest = part.slice(name.length);
      const text = code.slice(at, from);
      // caller=Depends(...), subject: AuthSubject: not a value that the client types in
      if (!carried && (/\b(?:Depends|Security)\s*\(/.test(rest) || hasWord((rest.match(/^\s*:\s*(\w+)/) || [])[1], CALLER_TYPE))) st.who.add(name);
      if (carried?.has(`req:${name}`) || REQUEST_TYPE.test(rest) || (!carried && name === 'request')) st.req.add(name);
      else if (carried) {
        if (carried.has(name)) st.cred.add(name);
        if (carried.has(`id:${name}`)) st.id.add(name);
        if (carried.has(`who:${name}`)) st.who.add(name);
      }
      else if (/\b(?:Header|Cookie)\s*\(/.test(rest)) {
        if (isCredential(name, CREDENTIAL) || words((text.match(/alias\s*=\s*['"]?([\w-]+)/) || [])[1]?.replace(/-/g, '_')).some(w => CREDENTIAL.has(w))) st.cred.add(name);
      } else if (/\b(?:Depends|Security)\s*\(/.test(rest)) {
        const on = (rest.match(/\b(?:Depends|Security)\s*\(\s*([\w.]*)/) || [])[1];
        if (isCredential(name, PLAIN_CREDENTIAL) || /HTTP(?:Authorization|Basic)Credentials/.test(rest) || hasWord(on, CARRIER)) st.cred.add(name);
        if (/HTTPBasicCredentials/.test(rest)) (st.basic ??= []).push(name);
        else if (hasWord(on, PERSON)) st.id.add(name);
      } else if (isCredential(name, PLAIN_CREDENTIAL)) st.cred.add(name);
    }
  };

  /** Runs the statements in order. True when a caller who is not signed in cannot get past them. */
  const run = (list, st) => {
    const around = st.blocks || [];
    st.blocks = [...around, list];
    const closed = runAll(list, st);
    st.blocks = around;
    return closed;
  };
  const runAll = (list, st) => {
    for (let i = 0; i < list.length; i++) {
      const s = list[i];
      st.at = s.at;
      if (s.text.length > MAX_STATEMENT) { st.open = true; return false; }
      if (s.kw === '') {
        if (st.view) {
          const handed = handedOn(s, st);
          if (handed?.checked) { st.refuses = true; return true; }
          if (handed?.doubt) st.doubt = true;
          if (st.safe?.test(s.text)) { st.refuses = true; return true; }
          if (st.view.test(s.text)) { st.open = true; return false; } // the view runs, and nobody was asked for yet
          const answer = /^return(?:\s+None)?$/.test(s.text) && list.slice(0, i).reverse().find(x => ANSWERED.test(x.text));
          if (answer && (answer === list[i - 1] || list.slice(0, i).some(x => ENDS_IT.test(x.text)))) {
            st.refuses = true;
            if (!st.hook || !STATUS_ONLY.test(answer.text) || list.slice(0, i).some(x => ENDS_IT.test(x.text))) return true;
            st.doubt = true; // the view still runs
          }
          // return list_entries(kind): what it calls may ask first
          if (st.handler && /^return\b/.test(s.text) && !FLASK_REFUSAL.test(s.text) && verifies(s, st)) { st.refuses = true; return true; }
          if (FLASK_LEAVES.test(s.text)) {
            if (FLASK_REFUSAL.test(s.text) && !(st.handler && leadsOn(s, st))) st.refuses = true;
            else if (st.handler || st.hook) { st.open = true; return false; } // the page itself, for a caller nobody asked about
            return true;
          }
        }
        if (/^raise\b/.test(s.text) || (st.flask && /^(?:flask\.)?abort\s*\(/.test(s.text))) {
          if (REJECTS.test(s.text)) st.refuses = true;
          return true;
        }
        if (verifies(s, st)) {
          st.refuses = true;
          bind(s.text, st); // for the code after a try that catches the failure
          return true;
        }
        if (/^assert\b/.test(s.text) && missing(`not (${splitTopLevel(s.text.slice(6))[0]})`, st)) { st.refuses = true; return true; }
        const reply = /^(\w+)\.raise_for_status\s*\(\s*\)$/.exec(s.text);
        if (reply && st.answers?.get(reply[1]) === 'reply') { st.refuses = true; return true; }
        if (/^return\b|(?:^|=\s*)yield\b/.test(s.text)) { st.open = true; return false; }
        bind(s.text, st);
      } else if (st.view && !/^(?:def|class|if|else|try|except|finally)$/.test(s.kw) && st.view.test(s.text)) {
        st.open = true;
        return false;
      } else if (s.kw === 'if') {
        const branches = [s];
        while (i + 1 < list.length && /^el(?:if|se)$/.test(list[i + 1].kw)) branches.push(list[++i]);
        if (runIf(branches, st)) return true;
      } else if (s.kw === 'try') {
        const wasOpen = st.open;
        const refusedBefore = st.refuses;
        const body = run(s.block, st);
        // the view ran in the try: what its errors lead to is no check
        const ran = st.view && st.open && !wasOpen;
        const refusedInside = st.refuses;
        const proof = !body || st.open ? tellsFailure(s.block, list, i, st) : null;
        let handled = true;
        while (i + 1 < list.length && list[i + 1].kw === 'except') handled = run(list[++i].block, st) && handled;
        if (ran) st.refuses = refusedInside;
        if (body) st.seen = true;
        const after = [];
        while (i + 1 < list.length && /^(?:else|finally)$/.test(list[i + 1].kw)) after.push(...list[++i].block);
        if (leaves(after)) st.open = true; // a return in finally swallows the failure
        if (proof && handled) { // verify(token) in the try, 401 for its error
          st.open = wasOpen;
          st.refuses = true;
          st.asked = true;
          return true;
        }
        if (body && handled) return true;
        if (run(after, st)) return true;
      } else if (s.kw === 'with') {
        const names = s.head.match(/\bas\s+(\w+)/);
        for (const c of s.head.matchAll(/([\w.]+)\s*\([^()]*(?:\([^()]*\)[^()]*)*\)\s+as\s+(\w+)/g)) if (/^httpx\.(?:Async)?Client$|ClientSession$|(?:^|\.)Session$|(?:^|_)client$/.test(c[1])) st.clients?.add(c[2]);
        if (names) bind(`${names[1]} = ${s.head.replace(/\s+as\s+\w+/, '')}`, st);
        const inside = run(s.block, st);
        if (inside) st.seen = true;
        if (inside && !/\bsuppress\b/.test(s.head)) return true;
      } else if (/^(?:for|while|match|case)$/.test(s.kw)) {
        if (run(s.block, st)) st.seen = true; // it may not run at all
      }
    }
    return false;
  };

  /**
   * try: identity = service.authenticate(token) / except InvalidToken: raise Unauthorized(). The error that is answered
   * with 401 shows that the call raises for a wrong credential.
   */
  const tellsFailure = (block, list, i, st) => {
    if (st.view || block.length !== 1 || block[0].kw !== '' || !st.flask) return false;
    const value = block[0].text.replace(/^(?:return\s+|\w+\s*(?::[^=]*)?=(?!=)\s*)/, '')
      .replace(/^(\w+)\[[^[\]]*\](?=\s*\()/, '$1'); // AUTHENTICATORS[kind](token)
    const call = callsIn(value).find(c => /^\s*(?:\.\w+)*\s*$/.test(value.slice(c.end + 1)));
    const proves = call && hasWord(call.callee, VERIFY) && !hasWord(call.callee, UNRELATED) && !hasWord(call.callee, UNVERIFIED) && mentions(call.args, st.req);
    const brings = call && !hasWord(call.callee, UNVERIFIED) && !hasWord(call.callee, UNRELATED) && (mentions(call.args, st.cred) || headerOf(call.args, st));
    const asking = proves ? 'verify' : asks(value, st) || (brings && 'lookup');
    if (!asking) return false;
    for (let k = i + 1; k < list.length && list[k].kw === 'except'; k++) {
      const last = list[k].block[list[k].block.length - 1];
      if (last && SAYS_401.test(last.text) && (asking === 'verify' ? list[k].head !== '' : /(?:Invalid|Unauthori[sz]ed|Expired|Credential|Auth)\w*/.test(list[k].head))) return true;
    }
    return false;
  };

  const runIf = (written, st) => {
    const filled = new Set(st.filled);
    const through = runBranches(written, st);
    st.filled = filled;
    // if not token: raise ...: what comes after this has one
    const last = written[0].block[written[0].block.length - 1]?.text || '';
    if (written[0].kw === 'if' && FLASK_LEAVES.test(last)) for (const alt of splitWord(bare(written[0].head), 'or')) { const m = /^not\s+(\w+)$/.exec(bare(alt)); if (m) filled.add(m[1]); }
    return through;
  };
  const runBranches = (written, st) => {
    let allClosed = true;
    // if Anonymous in self.allowed: ... for an object that was made without it
    const branches = [];
    for (const b of written) {
      const holds = b.kw === 'else' || !st.from ? null : decide(st.file, bare(b.head), st.at, st.from);
      if (holds === false) continue;
      branches.push(holds ? { ...b, kw: 'else' } : b);
      if (holds) break;
    }
    if (!branches.length) return false;
    // if guests: return GUEST / if is_guest(subject): raise Unauthorized(): it depends on how the check was set up
    if (!st.view && branches.some(b => mentions(b.head, st.options))) {
      if (branches.some(b => b.block.some(s => SAYS_401.test(s.text)))) st.doubt = true;
      if (branches.some(b => leaves(b.block))) st.optional = true;
    }
    for (const b of branches) {
      st.at = b.at;
      const cond = b.kw === 'else' ? '' : bindInline(b.head, st);
      if (st.view && cond && splitWord(bare(cond), 'or').every(alt => SWITCHED_OFF.test(bare(alt)))) continue;
      if (st.view?.test(cond)) { st.open = true; return false; }
      if (cond && known(cond, st)) continue; // only for a caller who was found
      if (st.view) {
        const before = st.refuses;
        st.refuses = false;
        st.openBefore = st.open;
        const stops = run(b.block, st);
        const refused = st.refuses;
        st.refuses = before;
        st.at = b.at;
        const why = cond ? missing(cond, st) : null;
        // for a caller who is not known any answer but the view turns him away, also abort(404)
        // if not Permission(IsAdmin, identity=current_user): flash("no"), return redirect("/overview")
        const turned = why === 'checked' && st.handler && !st.openBefore && PERMITS.test(bare(cond).replace(/^not\s+/, '')) && b.block.every((s, i) => (i === b.block.length - 1 ? /^return\s+(?:\w+\.)?redirect\s*\(/ : /^(?:\w+\.)?flash\s*\(/).test(s.text));
        if (turned) st.open = false;
        const away = turned || (stops && why && !refused && st.hands && !st.openBefore && ENDS.test(b.block[b.block.length - 1]?.text || ''));
        if ((stops && refused && (why || !cond)) || away) st.refuses = true;
        if (stops && refused && cond && !why && /\b401\b/.test(textOf(b.block)) && !onlyPresence(cond, st)) st.doubt = true;
        if (stops && refused && cond && !why && splitWord(bare(cond), 'and').some(part => missing(part, st))) st.doubt = true; // if is_setup() and not is_admin()
        if (((stops && refused && why) || away) && allClosed) return true;
        allClosed = allClosed && stops;
        continue;
      }
      const refuses = cond && b.block.length && (st.flask ? /^(?:raise\b|(?:flask\.)?abort\s*\()/ : /^raise\b/).test(b.block[b.block.length - 1].text) && !leaves(b.block);
      const why = refuses ? missing(cond, st) : null;
      if (why === 'checked' || (why === 'found' && REJECTS.test(b.block[b.block.length - 1].text))) {
        st.seen = true;
        st.refuses = true;
        if (allClosed) return true;
      }
      // 401 for a reason that is not understood: more than "there is no token"
      const unread = refuses && !why && SAYS_401.test(b.block[b.block.length - 1].text) && !onlyPresence(cond, st) && !onlyForm(cond, st) && mentions(cond, new Set([...st.cred, ...st.bad, ...st.id]));
      if (unread) st.puzzled = true;
      const { doubt, refuses: before } = st;
      st.at = b.at;
      const nobody = cond && !refuses ? missing(cond, st) : null;
      st.doubt = doubt;
      st.refuses = false;
      const inside = run(b.block, st);
      const refused = st.refuses;
      st.refuses = before || refused;
      if (inside && !refuses) st.seen = true;
      if (inside && refused && nobody && allClosed) return true; // if user is None: with the refusal further inside
      allClosed = allClosed && inside;
    }
    return allClosed && branches[branches.length - 1].kw === 'else';
  };
  /** self.user = find(token), if self.user is None: read like a name of the function */
  const ownNames = (list) => list.forEach(s => {
    for (const k of ['text', 'head']) if (s[k]) s[k] = s[k].replace(/\bself\.(?=\w+\b(?!\s*\())/g, 'self_');
    if (s.block) ownNames(s.block);
  });
  const textOf = (block) => block.map(s => s.text + (s.block ? textOf(s.block) : '')).join('\n');
  /** True when a condition only asks whether the request brings a credential at all. */
  const onlyPresence = (cond, st) => splitWord(bare(cond), 'or').every(alt => {
    const p = bare(bare(alt).replace(/^not\b/, '').replace(/\s*(?:\bis\s+None|==\s*None)$/, ''));
    return st.cred.has(p) || (headerOf(p, st) && callsIn(p).every(c => /\.get$/.test(c.callee)));
  });
  /** if len(parts) != 2, if not token.startswith("Bearer "): how it is written */
  const onlyForm = (cond, st) => {
    const calls = callsIn(cond);
    return (calls.length > 0 && calls.every(c => hasWord(c.callee, FORM))) || /^(?:\w+(?:\.\w+)*)\s*(?:==|!=)\s*(?:\d+|['"][^'"]*['"])$/.test(bare(cond)) ||
      [...st.unverified || []].some(n => new RegExp(`(?<![\\w.])${n}\\b`).test(cond));
  };
  const leaves = (block) => block.some(s => /^(?:return|yield)\b/.test(s.text) || (s.block && leaves(s.block)));

  /** (user := find(token)) is None: binds user and reads as `user is None`. */
  const bindInline = (cond, st) => {
    let out = cond;
    for (;;) {
      const m = out.match(/\(\s*(\w+)\s*:=/);
      if (!m) return bare(out);
      const end = closes(out, m.index);
      bind(`${m[1]} = ${out.slice(m.index + m[0].length, end)}`, st);
      out = out.slice(0, m.index) + m[1] + out.slice(end + 1);
    }
  };

  /** Django: request.user is there for everybody, and says itself whether it stands for somebody. */
  const isDjangoUser = (text, st) => st.users.has(text) || (/^\w+\.user$/.test(text) && st.req.has(text.split('.')[0]));

  const isId = (text, st) => {
    if (st.django) {
      const u = text.match(/^(\w+(?:\.user)?)\.(\w+)((?:\.\w+)*(?:\s*\([\s\S]*\))?)$/);
      // groups, has_perm(): there for everybody, and empty for somebody who is not signed in. Anything else is an error for him
      const nobody = u && (u[2] === 'groups' ? /^\.filter\s*\([\s\S]*\.(?:exists|count|first)\s*\(\s*\)$/.test(u[3]) : /^has_(?:perms?|module_perms)$/.test(u[2]) ? /\(\s*[^\s)]/.test(u[3]) : !/^(?:is_anonymous|user_permissions|get_\w+|_\w*)$/.test(u[2]) && !/\(/.test(u[3]));
      if (nobody && isDjangoUser(u[1], st)) return true;
      if (/^\w+\.user\b/.test(text) || st.users.has(text.split('.')[0])) return false;
    }
    if (st.askers && (decides(text) || st.askers.has((text.match(/^(\w+)\s*\(\s*\)$/) || [])[1]))) return true;
    if ((st.view || st.flask) && !st.django && ASKS_USER.test(text)) return true;
    if ((st.view || st.flask) && (SIGNED_IN.test(text) || (st.sessionUser && /^(?:flask\.)?session\s*(?:\[[^\]]*\]|\.get\s*\([^()]*\))$/.test(text)))) return true;
    const m = text.match(/^(\w+)((?:\.\w+|\[[^\]]*\]|\.get\s*\([^()]*\))*)$/);
    if (m && st.id.has(m[1]) && !st.bad.has(m[1])) return true;
    // set by a middleware, or kept in the signed session cookie
    if (/\.state\./.test(text) && setLoosely(text.split('.').pop())) { st.doubt = true; return false; }
    const r = text.match(/^(\w+)\.(?:session\b|(?:(?:state|ctx|context)\.)?(\w+))/);
    return Boolean(r && st.req.has(r[1]) && (!r[2] ? st.sessionUser && /^\w+\.session\s*(?:\[|\.get\s*\()/.test(text) : /^(?:user|identity|principal|account|claims)$/.test(r[2]) && /^\w+(?:\.\w+)+$/.test(text)));
  };

  /** user.is_anonymous: true for a caller who is not signed in. */
  const isAnonymous = (text, st) => {
    const asked = bare(text).match(/^(?:\w+\.)*is_(?:anonymous|guest)\s*\(\s*(\w+)\s*\)$/); // is_anonymous(caller)
    if (asked) return (st.who.has(asked[1]) || st.id.has(asked[1])) && !st.bad.has(asked[1]);
    const m = bare(text).match(/^(\w+(?:\.\w+)*)\.(?:is_)?(?:anonymous|guest)(?:\s*\(\s*\))?$/);
    return Boolean(m && (st.django ? isDjangoUser(m[1], st) : isId(m[1], st)));
  };

  /** credentials.username of HTTP Basic: anybody knows that name, only the password shows who is calling */
  const withoutName = (text, st) => st.basic ? text.replace(new RegExp(`(?<![\\w.])(?:${st.basic.join('|')})\\.username\\b`, 'g'), '_') : text;

  /** 'lookup' for find_user(token), 'verify' for verify_key(token); null for anything else, also bearer(header). */
  const asks = (text, st) => {
    const t = bare(text).replace(/^await\s+/, '');
    if (!/^[A-Za-z_][\w.]*\s*\(/.test(t)) return null;
    const calls = callsIn(t);
    // a.query(X).filter(...).first() is named after the call it ends in
    const last = calls.filter(c => /^\s*(?:\.\w+|\[[^\]]*\])*\s*$/.test(t.slice(c.end + 1))).pop();
    if (!last) return null;
    const name = last.callee;
    if (/(?:^|\.)decode$/.test(name) && !mentions(last.args, st.cred) && !headerOf(last.args, st)) return null; // bytes to text
    const waits = /^await\b/.test(bare(text));
    const verdict = (says) => !waits && isAsync(name, st) ? null : says; // a coroutine is always truthy
    if (extraAuth?.test(name)) return verdict('verify');
    // flask_allows: Permission(CanBanUser, identity=current_user) is true when the signed-in user may
    if ((st.view || st.flask) && PERMITS.test(`${name}(${last.args}`) && !resolve(st.file, name, st.at).some(d => d?.index !== undefined)) return verdict('verify');
    if (hasWord(name, UNRELATED) || calls.some(c => hasWord(c.callee, UNVERIFIED))) return null;
    const args = withoutName(calls.map(c => c.args).join(' , '), st);
    if (GUEST.test(args)) return null; // get_user(request, default=GUEST) finds somebody for every caller
    // load_prefs(user) may well return something for no user; find_member(user) does not
    const person = (hasWord(name, PERSON) || hasWord(name, VERIFY)) && mentions(args, new Set([...st.id].filter(n => !st.bad.has(n))));
    // db.get(User, payload["sub"]): somebody has to have the number that the token gives
    const byClaim = hasWord(name, LOOKUP) && callsIn(t).some(c => /\b(?:User|Account|Member|Admin|users|accounts)\b/.test(c.args + c.callee)) && [...args.matchAll(/(?<![\w.])(\w+)\s*(?:\[|\.)/g)].some(m => st.id.has(m[1]) && !st.bad.has(m[1]));
    const carries = person || byClaim || mentions(args, st.cred) || headerOf(args, st) || writesIn(t, st);
    const onlyRequest = !carries && mentions(args, st.req);
    if (!carries && !onlyRequest) return null;
    if (/(?:^|\.|_)compare_digest$/.test(name)) {
      if (!EMPTY_DEFAULT.test(args)) return 'verify';
      st.doubt = true; // an empty key equals an empty secret
      return null;
    }
    if (onlyRequest && !hasWord(name, IDENTITY)) return null;
    if (!verdict(true)) return null;
    if (onlyRequest && SENT_DATA.test(args)) { st.doubt = true; return null; } // find_user(request.json["id"]): anybody can write that
    if (answersAnything(st.file, name, st.at)) { st.doubt = true; return null; }
    if (hasWord(name, VERIFY)) return 'verify';
    if (hasWord(name, RESOLVE) && words(name).filter(w => EXTRACT.has(w)).every(w => w === 'token')) return 'lookup';
    if (/(?:^|[._])by_(?:\w+_)?(?:token|key|session|cookie)(?:_\w+)?$/.test(name)) return 'lookup';
    if (hasWord(name, EXTRACT)) return null;
    return hasWord(name, LOOKUP) || hasWord(name, IDENTITY) ? 'lookup' : null;
  };
  /**
   * def check_token(t): return len(t) == 32. A function of the project that says yes without having compared the credential
   * with anything, or looked it up; or that finds somebody for everyone: s = find(sid), if s is None: s = Session().
   */
  const loose = new Map();
  const answersAnything = (file, name, at, depth = 0) => {
    const defs = withBody(resolve(file, name, at));
    if (defs.length !== 1 || defs[0]?.index === undefined) return false;
    const fn = functionAt(defs[0].file, defs[0].index);
    if (!fn || depth > 3 || fn.body[1] - fn.body[0] > MAX_BODY) return false;
    const key = `${defs[0].file.relative}@${fn.index}`;
    if (!loose.has(key)) { loose.set(key, false); loose.set(key, isLoose(defs[0].file, fn, depth)); }
    return loose.get(key);
  };
  const NOTHING = /^(?:None|False|0|\(\s*\)|\[\s*\]|\{\s*\}|(['"])\1)?(?:\s*,\s*(?:None|False|['"][^,]*))*$/;
  const isLoose = (file, fn, depth) => {
    const skeleton = getSkeleton(file);
    if (saysYes(getCode(file).slice(...fn.body))) return true;
    const list = statements(skeleton, ...fn.body);
    const returned = returnsOf(list);
    // return username != "" and password != "": it only looks whether there is something
    const given = parametersOf(skeleton, fn).map(p => p.name);
    if (returned.length && list.every(s => /^(?:return\b|['"])/.test(s.text)) && returned.every(r => splitWord(bare(r.text), 'or').every(o => splitWord(bare(o), 'and').every(p => {
      const m = /^(?:bool\s*\(\s*(\w+)\s*\)|(\w+)(?:\s*(?:!=|\bis\s+not)\s*(?:None|(['"])\3))?)$/.exec(bare(p));
      return m && given.includes(m[1] || m[2]);
    })))) return true;
    const inside = (block, test) => block.some(s => test(s) || (s.block && inside(s.block, test)));
    // except Exception: return {"sub": "anonymous"}
    if (inside(list, s => s.kw === 'except' && returnsOf(s.block).some(r => /^(?:True$|[rbf]?['"]|\{\s*[^\s}]|\w*(?:guest|anonymous)|[A-Z]\w*\s*\()/i.test(r.text) && !NOTHING.test(r.text)))) return true;
    if (inside(list, s => s.kw === 'if' && s.block.some(x => {
      const m = /^(\w+)\s*=(?!=)\s*(?:await\s+)?(?:[A-Z]\w*\s*\(|\{|(?:\w+\.)*(?:create|new|make)\w*\s*\()/.exec(x.text);
      return m && new RegExp(`^(?:not\\s+${m[1]}|${m[1]}\\s+is\\s+None)$`).test(bare(s.head)) && returned.some(r => r.text === m[1]);
    }))) return true;
    if (returned.some(r => /\.setdefault\s*\(/.test(r.text))) return true;
    // every answer is about how the text is written
    const text = textOf(list);
    const calls = callsIn(text).filter(c => !/^(?:raise|return|if|not|and|or|in)$/.test(c.callee));
    const formal = (c) => hasWord(c.callee, FORM) || hasWord(c.callee, UNRELATED) || /(?:Exception|Error)$/.test(c.callee) || answersAnything(file, c.callee, fn.body[0], depth + 1);
    if (!calls.some(c => hasWord(c.callee, FORM) || hasWord(c.callee, UNRELATED)) || !calls.every(formal)) return false;
    if (/(?<![\w.])(?:self|cls|request|g|session)\s*\.|\[|\bin\b(?!\s*['"(])|\byield\b/.test(text.replace(/\bfor\b[^:\n]*/g, ''))) return false;
    return !text.split(/\band\b|\bor\b|\n|:/).some(p => /[^=!<>]==[^=]|!=/.test(p) && !/\blen\s*\(|(?:==|!=)\s*(?:\d|['"]|None|True|False)|\.\s*count\s*\(/.test(p));
  };
  const isAsync = (callee, st) => callee !== ')' && someAsync(callee.split('.').pop()) && (member(st.file, callee, st.at) || resolve(st.file, callee, st.at)).some(d => d?.index !== undefined && functionAt(d.file, d.index)?.async);
  /** request.headers.get("Idempotency-Key"): the names stand in the code, not in the skeleton */
  const otherHeader = (st) => {
    const keys = headerNames(st);
    return keys.length > 0 && keys.every(k => hasWord(k, ELSEWISE) || claimsToBe(k));
  };
  const headerNames = (st) => {
    const code = getCode(st.file);
    const end = code.indexOf('\n', st.at);
    return [...code.slice(st.at, end === -1 ? code.length : end).matchAll(/\.\s*(?:headers|cookies|COOKIES)\s*(?:\.\s*get\s*\(|\[)\s*['"]([^'"]*)['"]/g)].map(m => m[1].replace(/-/g, '_'));
  };
  const headerOf = (text, st) => /headers|cookies|COOKIES|META|authorization/.test(text) && bringsHeader(text, st) && !otherHeader(st);
  const bringsHeader = (text, st) => [...st.req].some(r => new RegExp(`(?<![\\w.])${r}\\s*\\.\\s*(?:headers|cookies|authorization${st.django ? '|COOKIES' : ''}${st.meta ? '|META' : ''})\\b`).test(text));

  /**
   * What a service that was sent the caller's credential has answered: 'yes' for a condition that holds
   * only when it said 200, 'no' for one that holds whenever it did not. answers: name -> 'reply' | 'status'
   */
  const answered = (text, st) => {
    if (!st.answers?.size) return null;
    const ok = text.match(/^(not\s+)?(\w+)\.(ok|is_success|is_error)$/);
    if (ok) return st.answers.get(ok[2]) === 'reply' ? (Boolean(ok[1]) === (ok[3] !== 'is_error') ? 'no' : 'yes') : null;
    const m = text.match(new RegExp(`^(\\w+)(\\.status(?:_code)?)?\\s*(==|!=)\\s*${OK_STATUS}$`));
    return m && st.answers.get(m[1]) === (m[2] ? 'reply' : 'status') ? (m[3] === '==' ? 'yes' : 'no') : null;
  };

  const asksRemote = (callee, st) => ASKS_REMOTE.test(callee) || (st.clients?.has(callee.split('.')[0]) && /^\w+\.(?:get|post|put|request)$/.test(callee));

  /** Notes that a handler looks at who is calling. */
  const asked = (st, verdict) => {
    if (verdict) st.asked = true;
    return verdict;
  };

  /** True when a condition holds only for a caller who was found. */
  const known = (cond, st) => asked(st, isKnown(cond, st));
  const isKnown = (cond, st) => splitWord(bare(cond), 'or').every(alt => splitWord(alt, 'and').some(part => {
    const p = bare(part);
    if (answered(p, st)) return answered(p, st) === 'yes';
    if (/^not\b/.test(p)) return isAnonymous(p.slice(3), st);
    if (isAnonymous(p, st)) return false;
    if (st.view && st.sessionUser && /^(['"])\s*\1\s+in\s+(?:\w+\.)?session$/.test(p)) return true;
    const same = /^([\s\S]+?)\s*(==|\bin\b)\s*([\s\S]+)$/.exec(p);
    if (same && [same[1], same[3]].some(x => isSent(x, st))) {
      const [sent, secret] = isSent(same[1], st) ? [bare(same[1]), bare(same[3])] : [bare(same[3]), bare(same[1])];
      if (same[2] === 'in' ? sent === bare(same[1]) && COLLECTION.test(secret) : !/^(?:None|(['"])\s*\1)$/.test(secret) && (isSet(secret, st) || st.filled?.has(sent) || splitWord(alt, 'and').some(o => bare(o) === sent))) return true;
    }
    if (same && same[2] === '==' && !/^None$/.test(bare(same[3])) && ROLE_OF.test(bare(same[1])) && isId(bare(same[1]), st)) return true;
    return isId(p.replace(/\s+is\s+not\s+None$/, ''), st) || Boolean(asks(p, st));
  }));

  /**
   * Why a condition is true for every caller who is not signed in: 'found' when nobody was found for
   * the credential, 'checked' when it failed a verification, null when that is not certain.
   */
  const missing = (cond, st) => asked(st, whyMissing(cond, st));
  const whyMissing = (cond, st) => {
    for (const alt of splitWord(bare(cond), 'or')) {
      if (splitWord(alt, 'and').length > 1) continue;
      const p = bare(alt);
      if (isAnonymous(p, st)) return 'found';
      if (answered(p, st) === 'no') return 'checked';
      if (st.view && st.sessionUser && /^(['"])\s*\1\s+not\s+in\s+(?:\w+\.)?session$/.test(p)) return 'found';
      if (/^not\b/.test(p)) {
        const inner = bare(p.slice(3));
        const asked = asks(inner, st);
        if (asked === 'verify') return 'checked';
        if (asked || known(inner, st)) return 'found';
        continue;
      }
      const none = p.match(/^([\s\S]+?)\s*(?:\bis\s+None|==\s*None)$/);
      if (none) {
        if (isId(bare(none[1]), st) || asks(none[1], st)) return 'found';
        continue;
      }
      const differs = p.match(/^([\s\S]+?)\s*(?:!=|\bnot\s+in\b|\bis\s+not\b(?!\s*None))\s*([\s\S]+)$/);
      if (!differs) continue;
      if (isId(bare(differs[1]), st)) return 'found';
      if (isSent(differs[1], st) || isSent(differs[2], st)) {
        if (/^(?:['"]\s+['"]|['"]{2,}\s*['"]*)$/.test(bare(differs[2])) && bare(differs[2]).length > 2) return 'checked';
        // not key or key != SECRET: an empty key is out already
        const sent = isSent(differs[1], st) ? bare(differs[1]) : bare(differs[2]);
        const secret = isSent(differs[1], st) ? bare(differs[2]) : bare(differs[1]);
        if (isSet(secret, st) || (/\bnot\s+in\b/.test(p) && COLLECTION.test(secret))) return 'checked';
        if (st.filled?.has(sent) || st.filled?.has(sent.split('.')[0]) || splitWord(bare(cond), 'or').some(o => /^not\b/.test(bare(o)) && [sent, sent.split('.')[0]].includes(bare(bare(o).replace(/^not\s+/, ''))))) return 'checked';
        st.doubt = true; // equal to a secret that may not be set
      }
    }
    return null;
  };

  /** token, auth.password, request.headers.get("X-Api-Key"): what the caller proves himself with, as it was sent */
  const isSent = (text, st) => {
    const t = bare(text);
    if (st.cred.has(t)) return true;
    const part = /^(\w+)\.(?:password|credentials|token|key)$/.exec(t);
    return part ? st.cred.has(part[1]) : /^\w+\.(?:headers|cookies|COOKIES|META)\s*(?:\.\s*get\s*\([^()]*\)|\[[^[\]]*\])$/.test(t) && headerOf(t, st) && headerNames(st).every(k => hasWord(k, CREDENTIAL) || /pass(?:word|code)|apikey/i.test(k));
  };
  /** os.environ["API_KEY"], or a name for that or for a text that is written out: there is something to compare with */
  const isSet = (text, st) => {
    if (/^(?:os\.)?environ\s*\[[^\]]*\]$/.test(text)) return true;
    if (/^(?:\w+\.)*config\s*\[[^\]]*\]$/.test(text)) return !/\bconfig\s*\[[^\]]*\]\s*=(?!=)[^\n]*(?:environ\s*\.\s*get|getenv)\s*\(/.test(getSkeleton(st.file));
    const name = /^(?:(?:\w+\.)*(?:settings|config|conf|Settings|Config)\.)?([A-Za-z]\w*)$/.exec(text);
    return Boolean(name && (text !== name[1] || /^[A-Z][A-Z0-9_]*$/.test(text)) && isSetValue(name[1]));
  };

  /** True when a statement calls something that raises for a wrong or absent credential. */
  const verifies = (s, st) => {
    const conditional = /\b(?:if|or|and|lambda|for)\b/.test(s.text);
    let sure = false;
    let always = false;
    const doubted = st.doubt;
    for (const c of callsIn(s.text)) {
      if (c.callee === ')') continue;
      const optional = (/\boptional\s*=\s*(\w+)/.exec(c.args) || [])[1];
      if (extraAuth?.test(c.callee) || (LIBRARY_CHECK.test(c.callee) && !resolve(st.file, c.callee, s.at).some(d => d?.index !== undefined))) {
        // it raises for a caller without a token; verify_jwt_in_request(optional=True) does not
        if (!optional || optional === 'False') sure = true; else if (optional !== 'True') st.doubt = true;
        continue;
      }
      const reads = st.view || st.flask ? globalCheck(c, s, st) : null;
      if (reads?.checked) {
        // the first call of a statement always runs, whatever its arguments choose between
        if (/^(?:return\s+|\w+\s*(?::[^=]*)?=(?!=)\s*)?(?:await\s+)?$/.test(s.text.slice(0, c.at)) && !/\bif\b/.test(s.text.slice(c.end + 1))) always = true;
        sure = true;
        continue;
      }
      const inherited = /\bsuper\(\s*\)$/.test(s.text.slice(0, c.at)) ? calledCheck(c, s, st, inheritedBy(st.file, s.at, c.callee.slice(1))) : null;
      if (inherited) {
        if (inherited.checked) sure = true;
        else if (inherited.doubt) st.doubt = true;
        continue;
      }
      if (mentions(c.args, st.id)) {
        const found = calledCheck(c, s, st); // return await check_user(user)
        if (found?.checked) { sure = true; continue; }
        if (found?.doubt) st.doubt = true;
      } else if (mentions(c.args, st.who)) {
        // order_access(buyer, guest) turns away who is neither: what `buyer` stands for is not known here
        const found = calledCheck(c, s, st);
        if (found?.checked || found?.doubt) st.doubt = true;
      }
      const carries = mentions(c.args, st.cred) || headerOf(c.args, st);
      if (!carries && !mentions(c.args, st.req)) continue;
      if (RAISING.test(c.callee)) {
        if (!carries) continue;
        const at = s.at + Math.max(0, getSkeleton(st.file).slice(s.at, s.at + 4000).indexOf(c.callee));
        const code = getCode(st.file).slice(at, at + c.callee.length + c.args.length + 40);
        // options=OPTIONS, algorithms=ALGORITHMS: what stands there
        const given = [...c.args.matchAll(/\b(options|algorithms)\s*=\s*([A-Za-z_]\w*)\s*(?=,|$)/g)].map(m => [m[1], new RegExp(`(?:^|\\n)[ \\t]*${m[2]}\\s*(?::[^=\\n]*)?=(?!=)\\s*([\\s\\S]{0,300})`).exec(getCode(st.file))?.[1]]);
        const names = given.map(([k, v]) => (v ? `${k}=${v.slice(0, /^[[({]/.test(v) ? closes(v, 0) + 1 : v.search(/\n|$/))}` : '')).join(' ');
        if (given.some(([k, v]) => k === 'options' && !v)) { st.doubt = true; continue; }
        if (/verify_signature['"]?\s*[:=]\s*False|\bverify\s*=\s*False|algorithms?\s*=\s*\[?[^\])]*['"]none['"]/i.test(`${code} ${names}`)) { st.doubt = true; st.unsafe = s.at; } // what it returns is nobody's word
        else sure = true;
        continue;
      }
      const verdict = calledCheck(c, s, st);
      if (verdict?.checked) sure = true;
      else if (verdict?.doubt || (!verdict && hasWord(c.callee, VERIFY) && !hasWord(c.callee, UNRELATED) && (carries || hasWord(c.callee, IDENTITY)))) st.doubt = true;
    }
    if (sure && conditional) st.seen = true;
    if (sure || (st.doubt && !doubted)) st.asked = true;
    return sure && (always || !conditional);
  };

  /** Flask keeps the request in a global: current_account() may ask who is calling without being given anything. */
  const globalCheck = (call, s, st) => {
    if (st.django || st.depth > 4 || !/^[A-Za-z_]\w*$/.test(call.callee) || (st.view && st.view.test(call.args))) return null;
    const defs = withBody(resolve(st.file, call.callee, s.at));
    if (defs.length !== 1 || defs[0]?.index === undefined) return null;
    const fn = functionAt(defs[0].file, defs[0].index);
    if (!fn || (fn.async && !/\bawait\s+$/.test(s.text.slice(0, call.at)))) return null;
    return judgeGlobal(defs[0].file, fn, st.depth + 1);
  };
  const judgeGlobal = (file, fn, depth) => {
    const key = `${file.relative}@${fn.index}<global`;
    if (memo.has(key)) return memo.get(key);
    const no = { checked: false, doubt: false };
    if (fn.body[1] - fn.body[0] > MAX_BODY) return no;
    memo.set(key, no);
    const st = { file, depth, from: null, at: fn.index, flask: true, cred: new Set(), id: new Set(), who: new Set(), req: new Set(['request']), bad: new Set(), sessionUser: sessionNamesUser(getCode(file).slice(...fn.body)), open: false, refuses: false, doubt: false, seen: false, optional: false };
    st.options = new Set(parametersOf(getSkeleton(file), fn).map(p => p.name));
    const closed = run(statements(getSkeleton(file), ...fn.body), st);
    const result = { checked: closed && !st.open && st.refuses, doubt: false };
    memo.set(key, result);
    return result;
  };

  /** The verdict on a project function that is called with the credential or the request. */
  const calledCheck = (call, s, st, inherited = null) => {
    const defs = inherited ? [inherited] : member(st.file, call.callee, s.at) || resolve(st.file, call.callee, s.at);
    if (!defs.length || defs.some(d => !d || d.index === undefined)) return null;
    const waits = inherited ? functionAt(inherited.file, inherited.index)?.async : isAsync(call.callee, st);
    if (waits && !/\bawait\s+(?:super\(\s*\))?$/.test(s.text.slice(0, call.at))) return { checked: false, doubt: true }; // it may never run
    const verdicts = defs.map(d => {
      const fn = functionAt(d.file, d.index);
      if (!fn) return { checked: false, doubt: true };
      const parameters = parametersOf(getSkeleton(d.file), fn).filter(p => p.name !== 'self');
      const carried = new Set();
      for (const p of parameters) {
        const arg = argumentFor(parameters, p.name, call.args)?.text;
        if (!arg) continue;
        if (mentions(arg, st.cred) || headerOf(arg, st)) carried.add(p.name);
        else if (mentions(arg, st.req) && /^\w+$/.test(arg.trim())) carried.add(`req:${p.name}`);
        else if (isId(arg.trim(), st)) carried.add(`id:${p.name}`);
        if (st.who.has(arg.trim()) && !st.bad.has(arg.trim())) carried.add(`who:${p.name}`);
      }
      return carried.size || inherited ? judge(d.file, fn, carried, st.depth + 1, inherited && st.from ? { ...d, object: st.from.object } : d) : { checked: false, doubt: false };
    });
    return { checked: verdicts.every(v => v.checked), doubt: verdicts.some(v => v.checked || v.doubt) };
  };

  /** Flask: token = extract_bearer_token(), a function of the project that takes it out of the headers itself */
  const cutsOut = (value, st) => {
    const m = (st.view || st.flask) && !st.django && /^([A-Za-z_]\w*)\s*\(\s*(?:request\s*)?\)$/.exec(value);
    if (!m || !isCredential(m[1], PLAIN_CREDENTIAL)) return false;
    return readsHeaders(st.file, m[1], st.at);
  };
  /** True for a project function that reads the headers of the global request, itself or through another one. */
  const readsHeaders = (file, name, at, depth = 0) => {
    const defs = withBody(resolve(file, name, at));
    const fn = defs.length === 1 && defs[0]?.index !== undefined ? functionAt(defs[0].file, defs[0].index) : null;
    if (!fn) return false;
    const body = getSkeleton(defs[0].file).slice(...fn.body);
    return /\brequest\s*\.\s*(?:headers|cookies|authorization)\b/.test(body) || (depth < 3 &&
      [...body.matchAll(/(?<![\w.])([A-Za-z_]\w*)\s*\(\s*(?:request\s*)?\)/g)].some(m => isCredential(m[1], CREDENTIAL) && readsHeaders(defs[0].file, m[1], fn.body[0], depth + 1)));
  };

  /** find(token) if token else None, find(token) or None: there is somebody only when find() found him */
  const withoutNone = (text) => {
    const choice = /^([\s\S]+?)\s+if\s+[\s\S]+?\s+else\s+([\s\S]+)$/.exec(bare(text));
    if (choice && choice[2] === 'None') return bare(choice[1]);
    if (choice && choice[1] === 'None') return bare(choice[2]);
    const either = splitWord(bare(text), 'or');
    return either.length === 2 && bare(either[1]) === 'None' ? bare(either[0]) : bare(text);
  };
  /** SESSIONS[token] */
  const picks = (value, st) => {
    const m = /^[A-Za-z_][\w.]*\s*\[([^[\]]*)\]$/.exec(value);
    return Boolean(m && st.cred.has(m[1].trim()));
  };
  /** f"Bearer {token}": the skeleton does not show what stands in a string */
  const writesIn = (text, st) => /\bf['"]/.test(text) &&
    [...getCode(st.file).slice(st.at, st.at + text.length + 40).matchAll(/\{\s*(\w+)[^{}'"]*\}/g)].some(m => st.cred.has(m[1]));
  /** request.state.token, getattr(request.state, "tunnel", None): a middleware left it for this request */
  const leftForIt = (text, st) => {
    const m = st.named && /\b(\w+)\s*\.\s*state\b\s*(?:\.\s*(\w+)|,\s*['"])/.exec(text);
    return Boolean(m && st.req.has(m[1]) && !(m[2] && setLoosely(m[2])));
  };

  /** Follows an assignment: what was looked up is `id`, what was cut out of the request is `cred`. */
  const bind = (text, st) => {
    const m = text.match(/^\(?([\w*]+(?:\s*,\s*[\w*]+)*)\s*,?\)?\s*(?::[^=]*)?=(?!=)\s*([\s\S]+)$/);
    if (!m) return;
    const names = m[1].split(',').map(n => n.replace(/\*/g, '').trim()).filter(Boolean);
    const given = withoutNone(m[2]);
    const value = withoutName(given.replace(/^await\s+/, ''), st);
    const mixed = splitWord(value, 'or').length > 1 || splitWord(value, 'if').length > 1;
    names.forEach(n => st.filled?.delete(n));
    if (/^None$/.test(value)) return;
    if (st.answers) names.forEach(n => { st.answers.delete(n); st.users.delete(n); });
    if (st.django && names.length === 1 && !mixed) {
      if (/^args\[[01]\]$/.test(value)) { st.req.add(names[0]); return; }
      if (isDjangoUser(value, st)) { st.users.add(names[0]); return; }
    }
    if (st.answers && names.length === 1 && !mixed) {
      const call = callsIn(value)[0];
      const status = value.match(/^(\w+)\.status(?:_code)?$/);
      if (call?.at === 0 && call.end === value.length - 1 && asksRemote(call.callee, st) && (mentions(call.args, st.cred) || headerOf(call.args, st) || writesIn(text, st))) st.answers.set(names[0], 'reply');
      else if (status && st.answers.get(status[1]) === 'reply') st.answers.set(names[0], 'status');
    }
    if (st.unsafe === st.at) { names.forEach(n => st.bad.add(n)); return; }
    const fresh = (n) => { if (st.spoilt?.get(n)?.includes(st.blocks[st.blocks.length - 1])) st.bad.delete(n); }; // bound anew for every way that leads here
    if (!mixed && (asks(given, st) || isId(value, st) || picks(value, st))) names.forEach(n => { fresh(n); st.id.add(n); });
    else if ((headerOf(value, st) || mentions(value, st.cred) || cutsOut(value, st) || (mentions(value, st.req) && /^super\s*\([^()]*\)\s*\.__call__\s*\(/.test(value)) || writesIn(text, st) || leftForIt(text, st)) && !(mixed && asks(splitWord(value, 'or')[0], st))) names.forEach(n => { fresh(n); st.cred.add(n); });
    else names.forEach(n => {
      st.cred.delete(n);
      // caller = Caller(Anonymous()): nobody, but is_anonymous(caller) can still be asked
      if (st.who.has(n) && /^\w+\s*\(\s*(?:Anonymous|Guest)\w*\s*\(/.test(value)) st.id.delete(n);
      else { st.bad.add(n); (st.spoilt ??= new Map()).set(n, st.blocks || []); }
    });
  };

  /**
   * A hook or a middleware that runs in front of the views. view: the name by which it hands the request on,
   * null for a hook that lets it through by coming to its end. prepare: what is left of its statements for a
   * route whose path is known.
   */
  const judgeStep = (file, fn, { view, requests, prepare }) => {
    const no = { checked: false, doubt: false };
    if (fn.body[1] - fn.body[0] > MAX_BODY) return no;
    const code = getCode(file).slice(...fn.body);
    const list = prepare(statements(getSkeleton(file), ...fn.body));
    if (!list) return no;
    const st = {
      file, depth: 0, at: fn.index, cred: new Set(), id: new Set(), who: new Set(), req: new Set(requests), bad: new Set(), options: new Set(),
      sessionUser: sessionNamesUser(code) || keepsUser(code), hook: !view, open: false, refuses: false, doubt: false, seen: false,
      view: view ? new RegExp(`(?<![\\w.])(?:${view})\\b`) : /(?!)/
    };
    const closed = run(list, st);
    const checked = closed && !st.open && st.refuses;
    return { checked, doubt: !checked && (st.refuses || st.doubt), asked: Boolean(st.asked) };
  };

  /** return True, return "anon": a body that gives the same yes to everybody */
  const saysYes = (skeleton) => {
    const given = [...skeleton.matchAll(/\breturn\b[ \t]*([^\n]*)/g)].map(m => m[1].trim());
    return given.length > 0 && !/\b(?:raise|abort)\b/.test(skeleton) && given.every(v => /^(?:True|[1-9]\d*|[rbfu]*(['"]).*\1|\{\s*['"].*\})(?:\s*,\s*(?:None|True|['"]\s*['"]))*$/.test(v));
  };

  return { judge, leavesIt, judgeDefinition, withBody, judgeView, judgeStep, saysYes, answersAnything, isLoose };
}
