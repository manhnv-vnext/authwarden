import { getCode, getSkeleton } from '../../utils/fileContext.js';
import { closeOf, relOf } from './jsSource.js';
import { chainAt, split } from './rust.js';
import { createDecides } from './rustDecides.js';

const REFUSES = /\bUNAUTHORIZED\b|\bFORBIDDEN\b|\b(?:Error)?Unauthori[sz]ed\b|\bForbidden\b|\bNot_?Logged_?In\b|\bIncorrectLogin\b|\bUnauthenticated\b|\b(?:Missing|Invalid|Bad|Wrong|No|Expired)_?(?:Auth\w*|Token|Credentials?|Session|Jwt|Login|Key|ApiKey|Bearer)\b|\bAccessDenied\b|\bAuth(?:entication)?Error\b|\bPermissionDenied\b|\bfrom_u16\s*\(\s*40[13]\s*\)|\berr_handler!|\bRedirect::(?:to|temporary|to_login)\b/i;
const ASKS = /\bAUTHORIZATION\b|"(?:authorization|x-api-key|api-key|x-auth-token|x-[\w-]*(?:token|secret|key))"|\bcookies?\b|\bsession|(?:\b|_)token|\bbearer\b|\bjwt\b|\bclaims\b|\bapi_?key|\bcurrent_?user|\bextensions(?:_mut)?\s*\(\)\s*\.\s*get\b/i;
const CHECKS = /\b\w*(?:decode|verify|valid|compare|ct_eq|constant_time|authenticate|lookup|find|fetch|load|select|query|get_user|get_session|_for_(?:key|token|secret)|by_token|by_id|check)\w*\s*(?:::<[^>]*>)?\s*[(!]|[!=]=|\.\s*(?:get|contains(?:_key)?)\s*\(\s*[&*]*(?:api_)?(?:key|token|secret|session\w*)\b|\bextensions(?:_mut)?\s*\(\)|\bget_private\b|\bsession\b/i;
const SETTING = /\bif\s+!?\s*[\w.:]*(?:config|settings?|cfg|opts|options)\b[\w.:()]*|\b(?:disable|enable|skip|no)_?auth\w*|\bauth_(?:disabled|enabled|required)|\bcfg!\s*\(|\benv::var\b(?!\s*\([^()]*\)\s*(?:\?|\.\s*(?:expect|unwrap|map_err|context|with_context|ok_or(?:_else)?)\s*\())|\bdebug_assertions\b/i;
const ANYBODY = /\bOk\s*\(\s*(?:(?:Self|\w+)\s*(?:\(|\{[^{}]*?:)?\s*)?None\b|\bunwrap_or_default\s*\(|\bDefault::default\s*\(|\banonymous\b|\bguest\b|\bOutcome::Success\s*\(\s*(?:\w+\s*\(\s*)?None\b/i;
const CALLER_TYPE = /user|claims|auth|identity|session|principal|account|token|jwt|bearer|admin|login|member|operator|caller/i;
const HARMLESS = /^(?:TraceLayer|CorsLayer|CompressionLayer|DecompressionLayer|TimeoutLayer|Cors|Logger|Compress|NormalizePath|SessionMiddleware|CookieSession|ServerSession|SessionHandler|FlashHandler|Cache|CatchPanic|Tracing|Affix\w*|RateLimiter|CachingHeaders|Compression|ConditionalRequest|SessionManagerLayer|AuthManagerLayerBuilder|IdentityMiddleware|Extension|DefaultBodyLimit|RequestBodyLimitLayer|SetResponseHeaderLayer|SetRequestIdLayer|PropagateRequestIdLayer|SetSensitive\w+|GovernorLayer|Governor|CatchPanicLayer|ConcurrencyLimitLayer|RateLimitLayer|TracingLogger|ErrorHandlers|DefaultHeaders|PrometheusMetrics\w*|HandleErrorLayer|BufferLayer|LoadShedLayer|OtelAxumLayer|OtelInResponseLayer|CookieManagerLayer|MethodOverrideLayer|NormalizePathLayer|CsrfLayer|Condition|RequestTracing)$/;
const NEXT = /\bnext\s*\.\s*(?:run|call|clone)\s*\(|\b(?:service|svc|inner|srv|ep|endpoint)\s*\.\s*call\s*\(/g;
const CEASES = /\bctrl\s*\.\s*call_next\s*\(/g;

/** Ok(None) => ..., if let Ok(None) = ...: a case that is looked at, not an answer */
const withoutPatterns = (text) => text.replace(/\b(?:Ok|Outcome::Success)\s*\(\s*(?:\w+\s*\(\s*)?None[\s)]*(?=(?:\|[^=;{}]*)?(?:=>|=(?!=)))/g, '');

const found = (auth, evidence) => ({ auth, evidence });

/**
 * Whether code turns away a caller who is not signed in. It is read as text: a refusal that every request
 * without a credential runs into, something it was decided by, and no way around it. Any doubt is `unknown`.
 */
export function createRustCaller(project, extraAuth) {
  const named = (name) => Boolean(extraAuth?.test?.(name));
  const { decides } = createDecides(project);
  const UNDECIDED = 'was not seen to refuse when the verification fails';

  /** Text of a body, with the functions of the project it calls */
  const deep = (file, range, depth = 0, seen = new Set()) => {
    const code = getCode(file).slice(range[0], range[1]);
    if (depth > 1) return code;
    let out = code;
    for (const m of getSkeleton(file).slice(range[0], range[1]).matchAll(/(?<!\w)((?:\w+::)*[a-z_]\w*)\s*\(/g)) {
      if (/^(?:if|match|while|for|Some|Ok|Err|get|new|from|into|clone|map|run|call)$/.test(m[1])) continue;
      const fn = project.resolve(file, m[1].replace(/^Self::/, ''));
      if (!fn?.body || seen.has(fn) || out.length > 60000) continue;
      seen.add(fn);
      out += '\n' + deep(fn.file, fn.body, depth + 1, seen);
    }
    return out;
  };

  /**
   * Where a body refuses a request that has no credential at all. Not counted: a refusal that only stands
   * inside `if let Some(token) = ... { }`, which a request without a token walks past.
   */
  const refusals = (file, [open, close]) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const out = [];
    const add = (at) => {
      // the outermost block around it
      let depth = 0;
      let outer = -1;
      for (let i = open + 1; i < at; i++) {
        if (skel[i] === '{') { if (depth++ === 0) outer = i; } else if (skel[i] === '}' && --depth === 0) outer = -1;
      }
      if (outer !== -1) {
        const head = skel.slice(Math.max(open + 1, Math.max(skel.lastIndexOf(';', outer), skel.lastIndexOf('}', outer)) + 1), outer);
        if (/\bif\s+(?:let\s+(?:Some|Ok)\b|[^{]*\bis_(?:some|ok)\s*\()/.test(head) && !/\belse\b/.test(head)) return;
      }
      out.push(at);
    };
    const text = code.slice(open, close);
    for (const m of text.matchAll(new RegExp(REFUSES.source, 'gi'))) {
      const at = open + m.index;
      const before = skel.slice(Math.max(open, skel.lastIndexOf(';', at), skel.lastIndexOf('{', at), skel.lastIndexOf('}', at)) + 1, at);
      // tracing::warn!("unauthorized request"), let message = "unauthorized": nobody is refused by that
      if (/\b(?:trace|debug|info|warn|error|event|e?println|instrument|span)!\s*\([^)]*$/.test(before)) continue;
      const word = /\w+/.exec(m[0]);
      if (!/\w/.test(skel[at + (word?.index || 0)] || '') && !/\bErr\s*\(|\breturn\b|\bok_or|\bmap_err\b|\b(?:bail|anyhow|ensure|err_handler|abort)!|Response|Status|Error|Outcome/.test(before)) continue;
      add(at);
    }
    // authenticate(&headers).await?
    for (const m of skel.slice(open, close).matchAll(/(?<!\w)((?:\w+::)*[a-z_]\w*)\s*\(/g)) {
      const end = closeOf(skel, open + m.index + m[0].length - 1);
      if (!/^\s*(?:\.\s*await\s*)?(?:\.\s*map_err\s*\([^;]*\)\s*)?\?/.test(skel.slice(end + 1, end + 160))) continue;
      const fn = project.resolve(file, m[1].replace(/^Self::/, ''));
      if (fn?.body && fn.body[0] !== open && REFUSES.test(getCode(fn.file).slice(...fn.body)) && ASKS.test(deep(fn.file, fn.body)) && refusalsIn(fn)) add(open + m.index);
    }
    return out.sort((a, b) => a - b);
  };
  const active = new Set();
  const refusalsIn = (fn) => {
    if (active.has(fn)) return false;
    active.add(fn);
    try { return refusals(fn.file, fn.body).length > 0; } finally { active.delete(fn); }
  };

  /** A body and the refusing functions it calls: what a helper does with an optional value is its own affair. */
  const deciding = (file, [open, close]) => {
    let out = getCode(file).slice(open, close);
    for (const m of getSkeleton(file).slice(open, close).matchAll(/(?<!\w)((?:\w+::)*[a-z_]\w*)\s*\(/g)) {
      const fn = project.resolve(file, m[1].replace(/^Self::/, ''));
      if (fn?.body && fn.body[0] !== open && REFUSES.test(getCode(fn.file).slice(...fn.body))) out += '\n' + getCode(fn.file).slice(...fn.body);
    }
    return out;
  };
  /** req.app_data::<Config>().cloned().unwrap_or_default() is about the answer, not the caller */
  const withoutConfig = (text) => withoutPatterns(text).replace(/\bapp_data\s*::<[^;]*?\bunwrap_or_default\s*\(\s*\)/g, '')
    // let token = req.header("authorization").unwrap_or_default(): no token is an empty one, which is looked at next
    .replace(/\blet\s+(?:mut\s+)?\w*(?:token|auth|key|header|session|cookie|cred)\w*\s*(?::[^=;]*)?=[^;]*\b(?:headers?|cookies?)\b[^;]*\bunwrap_or_default\s*\(\s*\)/gi, '');
  /** What a refusing body leaves open: a reason, or null */
  const loophole = (file, range, text) => /insecure_(?:disable_signature|decode)|\bvalidate_signature\s*[=:]\s*false|\bdangerous\w*::insecure|\bdecode_header\b(?![\s\S]*\bdecode\s*(?:::<|\())/.test(text) ? 'reads a token without verifying it' : SETTING.test(deciding(file, range)) ? 'may be switched off by a setting' : ANYBODY.test(withoutConfig(deciding(file, range))) ? 'also lets callers through without a user' : !CHECKS.test(text) ? 'was not seen to verify the credential' : null;

  /** The body of a middleware, up to where it hands the request on */
  const middleware = (file, range, label, nextRe = NEXT) => {
    const text = deep(file, range);
    const stops = refusals(file, range);
    if (!stops.length) return ASKS.test(text) && REFUSES.test(text) ? found('unknown', `middleware ${label} refuses only some requests without a credential`) : null;
    if (!ASKS.test(text)) return /\b\w*(?:authenticat|authoriz|logged|login|permission|credential)\w*\s*\(/i.test(text) ? found('unknown', `middleware ${label} refuses requests, and it was not seen what for`) : null;
    const why = loophole(file, range, text);
    if (why) return found('unknown', `middleware ${label} ${why}`);
    const skel = getSkeleton(file);
    const own = skel.slice(range[0], range[1]);
    if (/\b(?:uri|path|method)\s*\(\)/.test(own) && /\b(?:if|match)\b[^;{]*\b(?:path|uri|method|starts_with)\b/.test(own)) return found('unknown', `middleware ${label} lets some paths through`);
    // Salvo goes on by itself, unless the answer already is an error
    const nexts = [...own.matchAll(nextRe === 'implicit' ? CEASES : nextRe)].map(m => range[0] + m.index);
    if (!decides(file, range, { implicit: nextRe === 'implicit', until: nexts.length ? nexts[nexts.length - 1] : undefined })) return found('unknown', `middleware ${label} ${UNDECIDED}`);
    if (nextRe === 'implicit' && !nexts.length) return found('protected', `middleware ${label} (${relOf(file)})`);
    const sure = nexts.length > 0 && nexts.every(at => {
      const arm = armOf(skel, range[0], at);
      // match token { Some(t) if valid(t) => next.run(req).await, _ => 401 }
      if (arm) return /^(?:Some|Ok|true)\b/.test(arm.pattern) && (nexts.length === 1 || stops.some(s => s < arm.open)) || (stops.some(s => s < arm.open) && !stops.some(s => s > arm.open && s < arm.close));
      // if token == secret { next.run(req).await } else { 401 }: decides() followed it
      return nexts.length === 1 || stops.some(s => s < at);
    });
    return sure ? found('protected', `middleware ${label} (${relOf(file)})`) : found('unknown', `middleware ${label} could not be followed to its refusal`);
  };

  const memo = new Map();
  /** .layer(...), .wrap(...) */
  const layer = (file, range, implicit = false) => {
    const skel = getSkeleton(file);
    const chain = chainAt(skel, range[0]);
    if (!chain) return null;
    const parts = chain.head.split('::');
    const last = parts[parts.length - 1];
    // let auth = HttpAuthentication::bearer(validator); ... .wrap(auth)
    if (!chain.args && /^[a-z]\w*$/.test(chain.head)) { const v = project.valueOf(file, chain.head, chain.at); if (v && v.value !== range[0]) return layer(file, [v.value, chainAt(skel, v.value)?.end ?? v.value], implicit); }
    const owner = parts.length > 1 ? parts[parts.length - 2] : last;
    if (/^(?:from_fn|from_fn_with_state|map_request|map_request_with_state)$/.test(last)) {
      const arg = chain.args?.[chain.args.length - 1];
      return arg ? byFunction(file, arg) : null;
    }
    if (/^from_extractor/.test(last)) return typed(file, /from_extractor\w*::<\s*([^,>]+)/.exec(skel.slice(range[0], range[1]))?.[1] || '');
    if (owner === 'ServiceBuilder') {
      const inner = chain.calls.filter(c => c.name === 'layer' && c.args?.length).map(c => layer(file, c.args[0])).filter(Boolean);
      return inner.find(x => x.auth === 'protected') || inner[0] || null;
    }
    if (implicit) {
      const known = chain.head.match(/\b(JwtAuth|BasicAuth)\b/)?.[1];
      if (known) return chain.calls.some(c => c.name === 'force_passed' && c.args?.length && /\btrue\b/.test(skel.slice(...c.args[0]))) ? found('unknown', `${known} lets callers without a token through (force_passed), and it was not seen where they are refused`) : found('protected', known);
      if (/^[a-z]\w*$/.test(last) && project.resolve(file, chain.head)?.body) return byFunction(file, range, 'implicit');
    }
    if (owner === 'HttpAuthentication') { const arg = chain.args?.[chain.args.length - 1]; return arg ? byFunction(file, arg, /\bOk\s*\(\s*\w+\s*\)(?!\s*(?:=>|=|if\b))/g) : null; }
    if (/^(?:RequireAuthorizationLayer|ValidateRequestHeaderLayer)$/.test(owner) && /^(?:bearer|basic)$/.test(last)) return found('protected', `${owner}::${last}`);
    if (chain.bang && /^(?:login_required|permission_required|predicate_required)$/.test(last)) return found('protected', `${last}!`);
    if (named(last) || named(owner)) return found('protected', `middleware ${last}`);
    const type = /^[A-Z]/.test(last) ? last : /^[A-Z]/.test(owner) ? owner : last;
    if (HARMLESS.test(type)) return null;
    return custom(type) ?? (CALLER_TYPE.test(type) && !/rate_?limit|cors|csrf/i.test(chain.head) ? found('unknown', `middleware ${type} was not found in the project`) : null);
  };
  const byFunction = (file, range, next) => {
    const chain = chainAt(getSkeleton(file), range[0]);
    const label = chain?.head.split('::').pop();
    if (!label || /^(?:move|async)$/.test(label)) {
      const open = getSkeleton(file).indexOf('{', range[0]);
      return open !== -1 && open < range[1] ? middleware(file, [open, closeOf(getSkeleton(file), open)], 'closure', next) : null;
    }
    if (named(label)) return found('protected', `middleware ${label}`);
    const fn = project.resolve(file, chain.head);
    if (!fn?.body) return found('unknown', `middleware ${label} was not found in the project`);
    if (!memo.has(fn)) memo.set(fn, middleware(fn.file, fn.body, label, next) || [...split(getSkeleton(fn.file), fn.params[0] + 1, fn.params[1])].map(p => typed(fn.file, paramType(getSkeleton(fn.file).slice(...p)))).find(x => x?.auth === 'protected') || null);
    return memo.get(fn);
  };
  /** The type that does the work of a middleware: impl Transform for Auth { type Transform = AuthMiddleware<S>; }. As a pattern. */
  const madeBy = (skel, type) => {
    const m = new RegExp(`\\bimpl\\b[^{;]*\\b(?:Transform|Layer|Middleware)\\b[^{;]*\\bfor\\s+${type}\\b[^{;]*\\{`).exec(skel);
    const body = m ? skel.slice(m.index + m[0].length, closeOf(skel, m.index + m[0].length - 1)) : '';
    const made = /\btype\s+(?:Transform|Service|Output)\s*=\s*(?:\w+::)*(\w+)/.exec(body)?.[1] || /\bfn\s+(?:new_transform|layer|transform)\b[^{]*\{[\s\S]*?\b(?!Self\b|Ok\b|Box\b|Rc\b|Arc\b)([A-Z]\w*)\s*(?:\{|::new\b)/.exec(body)?.[1];
    if (made) return made;
    // one that is not told, and only one there
    const all = new Set([...skel.matchAll(/\bimpl\b[^{;]*\b(?:Service\s*<[^{;]*|Endpoint\s+)\bfor\s+(\w+)/g)].map(x => x[1]));
    return all.size === 1 ? [...all][0] : type;
  };
  /** struct Auth; impl Service for AuthMiddleware<S> { fn call(...) } */
  const custom = (type) => {
    const key = `mw:${type}`;
    if (memo.has(key)) return memo.get(key);
    let out;
    for (const file of project.files) {
      const skel = getSkeleton(file);
      if (!new RegExp(`\\b(?:struct\\s+${type}|fn\\s+${type})\\b`).test(skel)) continue;
      out = null;
      const made = madeBy(skel, type);
      const m = new RegExp(`\\bimpl\\b[^{;]*\\bService\\s*<[^{;]*\\bfor\\s+${made}\\b[^{;]*\\{`).exec(skel)
        // Poem: impl<E: Endpoint> Endpoint for AuthEndpoint<E>; Tide: impl Middleware for Auth; Salvo: #[handler] impl Auth
        || new RegExp(`\\bimpl\\b[^{;]*\\b(?:Middleware|Handler)\\b[^{;]*\\bfor\\s+${type}\\b[^{;]*\\{(?=[^{]*\\bfn\\s+handle\\b)`).exec(skel)
        || new RegExp(`#\\[handler\\]\\s*impl\\s+${type}\\b[^{;]*\\{`).exec(skel)
        || new RegExp(`\\bimpl\\b[^{;]*\\bEndpoint\\s+for\\s+${made}\\b[^{;]*\\{`).exec(skel);
      const call = m ? /\bfn\s+(?:call|handle)\s*(?:<[^({]*>)?\([^{]*\{/.exec(skel.slice(m.index)) : null;
      if (call) { const open = m.index + call.index + call[0].length - 1; out = middleware(file, [open, closeOf(skel, open)], type, /\bFlowCtrl\b/.test(call[0]) || /^#\[handler/.test(m[0]) ? 'implicit' : undefined); }
      break;
    }
    memo.set(key, out);
    return out;
  };

  /** Warp: warp::header("authorization").and_then(check), as a part of a route */
  const filter = (file, range, body) => {
    const label = functionName(file, range[0]) || 'closure';
    const text = getCode(file).slice(...range) + '\n' + deep(body.file, body.range);
    if (named(label)) return found('protected', `filter ${label}`);
    if (!ASKS.test(text) || !/\breject\b|\bErr\s*\(/.test(text)) return null;
    const why = loophole(body.file, body.range, text);
    if (why) return found('unknown', `filter ${label} ${why}`);
    if (!decides(body.file, body.range)) return found('unknown', `filter ${label} ${UNDECIDED}`);
    const stops = refusals(body.file, body.range).length || (/\bErr\s*\(\s*(?:\w+::)*reject\b/.test(text) && CHECKS.test(text) && !/\bheader::optional\b|\bcookie::optional\b/.test(text));
    return stops ? found('protected', `filter ${label} (${relOf(file)})`) : found('unknown', `filter ${label} may reject a caller, which could not be shown`);
  };
  const functionName = (file, at) => { let best = null; for (const list of project.functions.values()) for (const f of list) if (f.file === file && f.body && f.body[0] <= at && at < f.body[1]) best = f.name; return best === 'main' ? null : best; };

  const paramType = (p) => { const m = /^(?:[^:]|::)*?(?<!:):(?!:)\s*([\s\S]+)$/.exec(p); return m ? m[1].trim() : ''; };

  /** The type of a parameter of a handler: does making one refuse a caller who is not signed in? */
  const typed = (file, type) => {
    type = type.replace(/^&\s*(?:'\w+\s+)?(?:mut\s+)?/, '').trim();
    const name = /^(?:\w+::)*(\w+)/.exec(type)?.[1];
    if (!name || /^(?:Option|Result|Data|State|Json|Path|Query|Form|HeaderMap|HttpRequest|Request|Session)$/.test(name)) return null;
    const inner = /<\s*(?:\w+::)*(\w+)/.exec(type)?.[1] || '';
    if (/^(?:Extension|ReqData)$/.test(name)) return CALLER_TYPE.test(inner) ? found('unknown', `takes ${inner} from a middleware that was not found on this route`) : null;
    if (name === 'Identity' && /\bactix_identity\b/.test(getSkeleton(file))) return found('protected', 'Identity (actix-identity)');
    // Loco: auth::JWT, auth::ApiToken<users::Model>
    if (/^(?:JWT|JWTWithUser(?:Opt)?|JWTWithUserT|ApiToken)$/.test(name) && /\bloco_rs\b/.test(getSkeleton(file))) return /Opt$/.test(name) ? null : found('protected', `auth::${name}`);
    const scheme = schemeOf(name);
    if (scheme) return scheme;
    if (/^(?:BearerAuth|BasicAuth)$/.test(name) || (name === 'TypedHeader' && inner === 'Authorization')) return found('unknown', `takes the ${name === 'TypedHeader' ? 'Authorization header' : 'credential'}, but it was not seen where that is verified`);
    if (named(name)) return found('protected', name);
    const own = impl(name);
    if (own !== undefined) return own;
    return CALLER_TYPE.test(name) && !/^(?:web|String|Host)$/.test(name) && declared(name) === false ? found('unknown', `takes ${name}, which was not found in the project`) : !declared(name) && /Headers$|Guard$|Auth/.test(name) ? found('unknown', `takes ${name}, which was not found in the project`) : null;
  };
  /** poem-openapi: #[derive(SecurityScheme)] #[oai(ty = "api_key", ..., checker = "check")] struct ApiKey(User); */
  const schemeOf = (name) => {
    for (const file of project.files) {
      const skel = getSkeleton(file);
      if (!/\bSecurityScheme\b/.test(skel)) continue;
      const m = new RegExp(`\\bSecurityScheme\\b[^\\]]*\\]((?:\\s*#\\[(?:[^\\]]|\\][^\\s#])*\\]|\\s*//[^\\n]*)*)\\s*(?:pub(?:\\([^)]*\\))?\\s+)?(struct|enum)\\s+${name}\\b`).exec(skel);
      if (!m) continue;
      if (m[2] === 'enum') {
        // enum Auth { Bearer(BearerAuth), Key(KeyAuth) }: the weakest one is good enough for a caller
        const open = skel.indexOf('{', m.index + m[0].length);
        if (/\bfallback\b/.test(skel.slice(m.index, closeOf(skel, open)))) return null;
        const each = split(skel, open + 1, closeOf(skel, open)).map(r => /\(\s*(?:\w+::)*(\w+)/.exec(skel.slice(...r).replace(/#\[[^\]]*\]/g, ''))?.[1]).map(t => (t && t !== name ? schemeOf(t) : null));
        return each.length && each.every(x => x?.auth === 'protected') ? found('protected', `security scheme ${name}`) : found('unknown', `security scheme ${name}: it was not seen where each of its credentials is verified`);
      }
      const checker = /\bchecker\s*=\s*"([\w:]+)"/.exec(getCode(file).slice(m.index, m.index + m[0].length))?.[1];
      const check = checker && project.resolve(file, checker);
      if (check?.body && !decides(check.file, check.body, { helper: true })) return found('unknown', `security scheme ${name}: ${checker}() ${UNDECIDED}`);
      return checker ? found('protected', `security scheme ${name}, checked by ${checker}`) : found('unknown', `security scheme ${name} takes a credential, but it was not seen where that is verified`);
    }
    return null;
  };
  const declared = (name) => project.files.some(f => new RegExp(`\\b(?:struct|enum|type)\\s+${name}\\b`).test(getSkeleton(f)));

  /**
   * macro_rules! guard { ($name:ident, $need:expr) => { impl FromRequest for $name { ... } } }
   * guard!(ManageUsers, Permission::Users);
   * Where the macro writes the impl for this type: { file, found }, or null.
   */
  const byMacro = (name) => {
    for (const file of project.files) {
      const skel = getSkeleton(file);
      for (const m of skel.matchAll(/\bmacro_rules!\s*(\w+)\s*\{/g)) {
        const start = m.index + m[0].length;
        const body = skel.slice(start, closeOf(skel, start - 1));
        const written = /\bimpl\b[^{;]*?\b(?:FromRequest|FromRequestParts)\b(?:\s*<[^{;]*?>)?\s+for\s+\$(\w+)\b[^{;]*\{/.exec(body);
        if (!written) continue;
        const pattern = body.slice(0, body.indexOf('=>')).replace(/\$\([^)]*\)[*+?]/g, '');
        const place = pattern.split(',').findIndex(p => p.includes(`$${written[1]}:`));
        if (place === -1) continue;
        for (const other of project.files) {
          const text = getSkeleton(other);
          for (const c of text.matchAll(new RegExp(`\\b${m[1]}!\\s*[({[]`, 'g'))) {
            const open = c.index + c[0].length;
            const arg = split(text, open, closeOf(text, open - 1))[place];
            if (arg && text.slice(...arg).replace(/#\[[^\]]*\]/g, '').trim() === name) return { file, found: { 0: written[0], index: start + written.index } };
          }
        }
      }
    }
    return null;
  };

  /** The types a helper asks for whose refusal is passed on: try_outcome!(member_of(request).await) */
  const behind = (file, body) => {
    const out = [];
    for (const m of body.matchAll(/\btry_outcome!\s*\(\s*((?:\w+::)*[a-z_]\w*)\s*\(/g)) {
      const fn = project.resolve(file, m[1]);
      if (!fn?.body) continue;
      for (const x of getSkeleton(fn.file).slice(...fn.body).matchAll(/\btry_outcome!\s*\(\s*(\w+)::from_request\s*\(/g)) out.push(x[1]);
    }
    return out;
  };

  /** impl FromRequestParts for CurrentUser; undefined when there is none */
  const impl = (name) => {
    const key = `type:${name}`;
    if (memo.has(key)) return memo.get(key);
    memo.set(key, null); // one that asks for itself
    let out;
    const direct = new RegExp(`\\bimpl\\b[^{;]*?\\b(?:FromRequest|FromRequestParts)\\b(?:\\s*<[^{;]*?>)?\\s+for\\s+(?:\\w+::)*${name}\\b[^{;]*\\{`);
    const macro = project.files.some(f => direct.test(getSkeleton(f))) ? null : byMacro(name);
    for (const file of macro ? [macro.file] : project.files) {
      const skel = getSkeleton(file);
      const m = macro ? macro.found : direct.exec(skel);
      if (!m) continue;
      const fn = /\bfn\s+from_request(?:_parts)?\b[^{;]*\{/.exec(skel.slice(m.index + m[0].length - 1));
      if (!fn) { out = null; break; }
      const open = m.index + m[0].length - 1 + fn.index + fn[0].length - 1;
      const range = [open, closeOf(skel, open)];
      const text = deep(file, range);
      const body = skel.slice(...range);
      // User::from_request(req).await.ok(): asked, but nobody is turned away
      const lets = ANYBODY.test(withoutPatterns(getCode(file).slice(...range))) || /::from_request(?:_parts)?\s*\([^;{}]*\)\s*(?:\.\s*await\s*)?\.\s*(?:ok|succeeded|unwrap_or\w*)\s*\(/.test(body);
      // let user = CurrentUser::from_request_parts(parts, state).await?;
      const through = [...body.matchAll(/\b(\w+)::from_request(?:_parts)?\s*\(/g)].map(x => x[1]).concat([...body.matchAll(/\bextract\s*::<\s*(\w+)/g)].map(x => x[1])).concat(behind(file, body)).filter(x => x !== name && x !== 'Self');
      const asked = through.map(x => impl(x)).filter(Boolean);
      const inner = asked.find(x => x.auth === 'protected');
      if (inner && !lets) { out = found('protected', `${name} (${relOf(file)})`); break; }
      const stops = refusals(file, range);
      if (asked.length && !lets) { out = found('unknown', asked[0].evidence); break; }
      if (!ASKS.test(text) || !REFUSES.test(text)) { out = CALLER_TYPE.test(name) && ASKS.test(text) && /\bErr\s*\(|\?/.test(body) && !lets ? found('unknown', `${name} may refuse the request, which could not be shown`) : null; break; }
      const why = !stops.length ? 'refuses only some requests without a credential' : loophole(file, range, text)
        // let Some(token) = .. else { return Ok(Self::empty()) }
        || (/\belse\s*\{\s*return\s+(?:Ok|(?:\w+::)*Success)\b/.test(body) ? 'accepts a request without a credential' : decides(file, range) ? null : UNDECIDED);
      // Option inside: MaybeUser(None)
      out = why === 'also lets callers through without a user' && lets ? null : why ? found('unknown', `${name} ${why}`) : found('protected', `${name} (${relOf(file)})`);
      break;
    }
    memo.set(key, out);
    return out;
  };

  /** The first thing a handler does with bearer.token() is to decode or verify it, and an error ends the request there: `?` */
  const verifies = (fn) => {
    const skel = getSkeleton(fn.file);
    const [open, close] = fn.body;
    const m = /(?<![\w.])(?:\w+::)*(?:decode|verify\w*|validate\w*)\s*(?:::<[^;()]*>)?\s*\(\s*&?\s*\w+(?:\.0)?\s*\.\s*token\s*\(\s*\)/.exec(skel.slice(open + 1, close));
    if (!m) return false;
    const at = open + 1 + m.index;
    const before = skel.slice(open + 1, at);
    if (/[{}]|\breturn\b|\.\s*await\b/.test(before) || !/(?:^|;)\s*(?:let\s+[^=;]+=\s*)?$/.test(before)) return false;
    const end = closeOf(skel, skel.indexOf('(', at + m[0].search(/\(/)));
    if (!/^\s*(?:\.\s*await\s*)?(?:\.\s*(?:map_err|ok_or|ok_or_else|context|with_context)\s*\([^;]*?\)\s*)?\?/.test(skel.slice(end + 1, end + 300))) return false;
    const called = /^(?:\w+::)*\w+/.exec(m[0])[0];
    if (!/^(?:jsonwebtoken::)?decode$/.test(called) && !project.resolve(fn.file, called)?.body) return false;
    return !loophole(fn.file, fn.body, deep(fn.file, fn.body));
  };
  const handler = (fn) => {
    const skel = getSkeleton(fn.file);
    const answers = split(skel, fn.params[0] + 1, fn.params[1]).map(p => typed(fn.file, paramType(skel.slice(...p)))).filter(Boolean);
    const sure = answers.find(a => a.auth === 'protected');
    if (sure) return sure;
    if (fn.body && answers.some(a => /^takes the (?:Authorization header|credential),/.test(a.evidence)) && verifies(fn)) return found('protected', `the token is verified in ${fn.name}()`);
    if (answers.length) return answers[0];
    if (!fn.body) return null;
    const text = deep(fn.file, fn.body);
    if (refusals(fn.file, fn.body).length && ASKS.test(text)) return found('unknown', `${fn.name}() has a refusal in it that was not judged`);
    return null;
  };
  return { layer, handler, filter };
}

/** The arm of the innermost `match` a position stands in: { pattern, open, close } of the match, or null */
function armOf(skel, from, at) {
  for (let open = enclosing(skel, from, at), inner = at; open > from; inner = open, open = enclosing(skel, from, open)) {
    const head = skel.slice(Math.max(from, skel.lastIndexOf(';', open), skel.lastIndexOf('{', open - 1), skel.lastIndexOf('}', open)) + 1, open);
    if (!/\bmatch\b/.test(head)) { if (/\bif\b/.test(head)) return null; continue; }
    // back from the position to the start of its arm
    let depth = 0;
    let arrow = -1;
    let i = inner - 1;
    for (; i > open; i--) {
      const c = skel[i];
      if (')]}'.includes(c)) { if (c === '}' && depth === 0 && arrow !== -1) break; depth++; } else if ('([{'.includes(c)) depth--;
      else if (depth <= 0 && c === '>' && skel[i - 1] === '=') arrow = i - 1;
      else if (depth <= 0 && c === ',' && arrow !== -1) break;
    }
    return { pattern: skel.slice(i + 1, arrow === -1 ? i + 1 : arrow).trim(), open, close: closeOf(skel, open) };
  }
  return null;
}

/** The "{" of the innermost block around a position */
function enclosing(skel, from, at) {
  let depth = 0;
  for (let i = at - 1; i > from; i--) { if (skel[i] === '}') depth++; else if (skel[i] === '{' && depth-- === 0) return i; }
  return from;
}
