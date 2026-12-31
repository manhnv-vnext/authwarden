import { getCode, getSkeleton, getLines, lineAt, isTestPath, balancedRange, readText } from '../../utils/fileContext.js';
import { branchesAround } from '../../utils/branches.js';
import { aspnetGuardsFor } from '../authContext.js';
import { openByPolicy, policiesOf } from '../aspnetPolicies.js';
import { ADMIN_ROUTE_PATTERNS } from '../apiAuthScanner.js';
import { relOf } from './jsSource.js';
import { joinUrl } from './report.js';
import { splitArgs } from './jvmSource.js';
import { csNames, csTypesOf, endOfExpression } from './csSource.js';

/**
 * ASP.NET Core and ASP.NET MVC / Web API: controllers with attribute and conventional routes and what they inherit,
 * and Minimal API endpoints with the groups they are mapped on, followed through extension methods.
 * [AllowAnonymous] at any level wins over [Authorize], as it does in the framework.
 */

const HTTP = /^Http(Get|Post|Put|Delete|Patch|Head|Options)$/;
const AUTH_LIKE = /Authori[sz]|Authenticat|Permission|RequireRole|RequireLogin|RequireAuth|ApiKey|RequiresClaim|RequireClaim|AccessControl|LoggedIn|SignedIn/i;
const IDENTITY = /IsAuthenticated|Authori[sz]e|IsInRole|\bClaims?\b|FindFirst|CurrentUser|GetUser|\bUser\b|\b\w*(?:token|apikey|session|permission|principal)\w*\b/i;
const REFUSAL = /\bResult\s*=\s*(?:new\s+)?(?:\w+\.)*(?:Unauthorized|Forbid|Forbidden|Challenge|HttpUnauthorized|Redirect)\w*|\bResult\s*=\s*new\s+(?:StatusCodeResult|ObjectResult|JsonResult|ContentResult)\s*\(|\bResult\s*=\s*\w+\s+switch\b|\bHandleUnauthorizedRequest\s*\(|\bthrow\s+new\s+\w*(?:Unauthori[sz]ed|Forbidden|Authentication|Security)\w*|\breturn\s+(?:\w+\.)*(?:Unauthorized|Forbid|Challenge)\s*\(|\bStatusCodes?\s*(?:\.\s*Status|=\s*|\(\s*)40[13]/g;
const NOT_SIGNED_IN = /!\s*(?:\(\s*)?(?:await\s+)?[\w.?!()]*?(?:IsAuthenticated|IsSignedIn|Authori[sz]e\w*\s*\(|IsInRole\s*\()|IsAuthenticated\s*(?:!=\s*true|==\s*false|is\s+(?:false|not\s+true))|\bis\s+not\s*\{\s*IsAuthenticated\s*:\s*true\s*\}|\b\w*(?:user|token|account|session|principal|claim|key|identity)\w*(?:\??\.\w+)*\s*(?:==\s*null|is\s+null)|\bIsNullOr(?:Empty|WhiteSpace)\s*\(\s*\w*(?:user|token|key|auth)\w*\s*\)/i;

export function scanAspnet(files, ctx) {
  const own = files.filter(f => f.ext === '.cs' && !isTestPath(relOf(f)));
  if (!own.some(f => /Controller\b|\bMap(?:Get|Post|Put|Delete|Patch|Methods|Hub|Group)\b/.test(getSkeleton(f) || ''))) return [];
  const project = ctx.project;
  const findings = [];

  /* ── projects ── */

  const dirs = [...(project?.aspnetProjectDirs || [])].sort((a, b) => b.length - a.length);
  const moduleOf = (rel) => dirs.find(d => d === '' || rel.startsWith(`${d}/`)) ?? '';
  const names = csNames(own, moduleOf);
  const { typeNamed, partsOf, lineage, textOf, looseText, textsOf, argsOf } = names;

  const inModule = new Map();
  for (const f of own) { const m = moduleOf(relOf(f)); inModule.set(m, [...(inModule.get(m) || []), f]); }
  const references = new Map(); // project dir -> dirs of the projects it references
  for (const f of files) {
    if (f.ext !== '.csproj') continue;
    const dir = relOf(f).split('/').slice(0, -1);
    const to = [...String(readText(f) || '').matchAll(/<ProjectReference\s+Include\s*=\s*"([^"]+)"/g)].map(m => {
      const parts = [...dir];
      for (const p of m[1].replace(/\\/g, '/').split('/').slice(0, -1)) { if (p === '..') parts.pop(); else if (p !== '.') parts.push(p); }
      return parts.join('/');
    });
    references.set(dir.join('/'), to);
  }
  const STARTS = /\b(?:MapControllers|MapControllerRoute|MapDefaultControllerRoute|MapAreaControllerRoute|UseMvc|UseMvcWithDefaultRoute|UseEndpoints|MapHttpRoute|MapHttpAttributeRoutes|MapMvcAttributeRoutes|RegisterRoutes)\s*[(<]/;
  const startsMemo = new Map();
  const starts = (m) => { if (!startsMemo.has(m)) startsMemo.set(m, (inModule.get(m) || []).some(f => STARTS.test(getSkeleton(f)))); return startsMemo.get(m); };
  /** The projects that serve the code of a project: itself, or those that reference it. */
  const hostMemo = new Map();
  const hostsOf = (m) => {
    if (hostMemo.has(m)) return hostMemo.get(m);
    const seen = new Set([m]);
    for (let next = [m]; next.length;) {
      next = [...references].filter(([d, to]) => !seen.has(d) && to.some(t => next.includes(t))).map(([d]) => d);
      for (const d of next) seen.add(d);
    }
    const hosts = starts(m) ? [m] : [...seen].filter(starts);
    hostMemo.set(m, hosts.length ? hosts : [m]);
    return hostMemo.get(m);
  };

  /** What applies to every endpoint of a file: { state, evidence } for `kind` 'controllers' or 'fallback'. */
  const globalGuard = (file, controllers) => {
    const all = hostsOf(moduleOf(relOf(file))).map(d => {
      const g = aspnetGuardsFor(project, d ? `${d}/x.cs` : relOf(file));
      const maybe = g.maybe || (controllers && g.maybeControllers);
      return g.fallback || (controllers && g.controllers) || (maybe ? { maybe } : controllers && g.partly ? { partly: g.partly } : null);
    });
    if (all.length && all.every(g => typeof g === 'string')) return { state: 'protected', by: all[0] };
    const some = all.find(Boolean);
    return some ? { state: 'unknown', evidence: some.partly ? `authorization is added to some controllers by code (${some.partly})` : some.maybe ? `a global authorization policy is only there under a condition, or lets some callers in without a login (${some.maybe})` : `a global authorization policy applies in one of the applications that serve this (${some})` } : null;
  };

  const policyMemo = new Map();
  /** Whether [Authorize(...)] or RequireAuthorization(...) stands for a policy that lets everybody in. */
  const opened = (file, args) => {
    const m = moduleOf(relOf(file));
    if (!policyMemo.has(m)) policyMemo.set(m, policiesOf(hostsOf(m).length === 1 && hostsOf(m)[0] === m && !references.get(m)?.length ? inModule.get(m) || [] : own));
    return openByPolicy(policyMemo.get(m), file, args);
  };
  const required = (file, args, evidence) => (opened(file, args) ? verdict('unknown', `${evidence} asks for a policy that lets callers in without a login`) : verdict('protected', evidence));

  /** app.UseMiddleware<T>() at the level of the program, not in UseWhen(), a branch or behind an endpoint that is mapped with app.Map() */
  const appliesToAll = (file, at) => {
    const skel = getSkeleton(file);
    if (/\.\s*(?:MapWhen|UseWhen)\s*\(/.test(skel) || !/^\s*$/.test(skel.slice(skel.lastIndexOf('\n', at) + 1, at).replace(/^\s*\w+$/, ''))) return false;
    const level = (i) => { let d = 0; for (let k = 0; k < i; k++) { if (skel[k] === '{') d++; else if (skel[k] === '}') d--; } return d; };
    const method = csTypesOf(file).flatMap(t => t.methods).find(m => m.body && m.body[0] <= at && at < m.body[1]);
    return method ? level(at) === level(method.body[0]) + 1 : level(at) === 0;
  };
  /** Middleware written in the project that refuses callers. For which paths is not read when it asks for one. */
  const middlewareMemo = new Map();
  const middlewareOf = (file) => {
    const m = moduleOf(relOf(file));
    if (!middlewareMemo.has(m)) {
      let found = null;
      for (const f of hostsOf(m).flatMap(h => inModule.get(h) || [])) {
        const skel = getSkeleton(f);
        if (found || !/\.\s*Use(?:Middleware)?\s*[(<]/.test(skel)) continue;
        for (const c of skel.matchAll(/\.\s*Use(?:Middleware\s*<\s*(?:\w+\.)*(\w+)\s*>)?\s*\(/g)) {
          const open = c.index + c[0].length - 1;
          const type = c[1] && typeNamed(c[1], f);
          const method = type && partsOf(type).flatMap(t => t.methods).find(x => /^Invoke(?:Async)?$/.test(x.name) && x.body);
          const range = method ? method.body : c[1] ? null : bodyOfLambda(f, [open + 1, balancedRange(skel, open, skel.length)[1]]);
          const text = range && getCode(method ? method.type.file : f).slice(...range);
          if (range && text.search(REFUSAL) !== -1 && (IDENTITY.test(text) || /api[-_]?key|authori[sz]ation|secret|cookie/i.test(text))) {
            const every = appliesToAll(f, c.index) && !/\b(?:Path|PathBase|GetEndpoint|Method|RouteValues)\b/.test(text) && judge(method ? method.type.file : f, range) === 'checked';
            const label = c[1] ? `middleware ${c[1]}` : 'a middleware';
            found = every ? verdict('protected', `${label} (${relOf(f)})`) : verdict('unknown', `${label} refuses callers, but for which paths was not read (${relOf(f)})`);
            break;
          }
        }
      }
      middlewareMemo.set(m, found);
    }
    return middlewareMemo.get(m);
  };

  /* ── filters and authorization attributes ── */

  /** Whether code refuses callers who are not signed in: 'checked', 'partly' or null when it does not look at them. */
  const judge = (file, [from, to]) => {
    const skel = getSkeleton(file);
    const body = skel.slice(from, to);
    const said = [...body.matchAll(REFUSAL)];
    // Response.StatusCode = 401 alone: the action runs all the same, unless the filter does not call next()
    const ends = (at) => { const c = conditionOf(at); return /\b_?next\w*(?:\.Invoke)?\s*\(/i.test(body) && Boolean(c) && (/\breturn\s*;/.test(body.slice(at, c.end)) || /^\s*\}?\s*else\b/.test(body.slice(c.end))); };
    if (!said.length || !IDENTITY.test(body)) return null;
    const depthTo = (at) => { let d = 0; for (let i = 0; i < at; i++) { if (body[i] === '{') d++; else if (body[i] === '}') d--; } return d; };
    const conditionOf = (at) => {
      for (const m of [...body.slice(0, at).matchAll(/\b(else\s+)?if\s*\(/g)].reverse()) {
        const open = m.index + m[0].length - 1;
        const close = balancedRange(body, open, body.length)[1];
        const block = body.slice(close + 1).match(/^\s*\{/);
        const end = block ? balancedRange(body, close + block[0].length, body.length)[1] : close + 1 + body.slice(close + 1).search(/;|$/);
        if (close < at && at <= end) return { text: body.slice(open + 1, close), at: m.index, depth: depthTo(m.index), chained: Boolean(m[1]), block: Boolean(block), end };
      }
      return null;
    };
    const refusals = said.filter(m => !/\bResponse\s*\.\s*$/.test(body.slice(0, m.index)) || ends(m.index));
    if (!refusals.length) return 'partly';
    /** 'proof' when a condition holds for whoever is not signed in, 'presence' when only for whoever sends nothing. */
    const missing = (text) => {
      const kinds = splitArms(text).map(part => {
        const name = /^\s*(?:string\s*\.\s*|String\s*\.\s*)?IsNullOr(?:Empty|WhiteSpace)\s*\(\s*([\s\S]+)\)\s*$/.exec(part)?.[1] || /^\s*([\s\S]+?)\s*(?:==\s*null|is\s+null)\s*$/.exec(part)?.[1] || /^\s*!\s*([\s\S]*\bTryGetValue\s*\([\s\S]*)$/.exec(part)?.[1];
        if (name) return sent(name) ? 'presence' : NOT_SIGNED_IN.test(part) ? 'proof' : null;
        if (NOT_SIGNED_IN.test(part)) return 'proof';
        // var hasClaim = user.Claims.Any(...); if (!hasClaim)
        const flag = /^\s*!\s*(\w+)\s*$/.exec(part);
        const made = flag && [...body.matchAll(new RegExp(`\\b${flag[1]}\\s*=(?!=)\\s*`, 'g'))];
        if (made?.length === 1) { const from = made[0].index + made[0][0].length; const value = body.slice(from, endOfExpression(body, from)); if (!/\|\||\?/.test(value.replace(/\?\./g, '.')) && /^(?:\w+\.)*User\s*\??\.\s*(?:Claims\s*\.\s*Any|HasClaim|IsInRole)\s*\(/.test(value)) return 'proof'; }
        // key != expected, !keys.Contains(key), !key.Equals(expected)
        const other = /^\s*([\w.?!\[\]"\s]+?)\s*!=\s*(?!null\b|-?\d)([\w.?!\[\]"\s]+?)\s*$/.exec(part);
        if (other) return (sent(other[1]) || sent(other[2])) && !/\.\s*(?:Length|Count)\s*$|^\s*"[^"]*"\s*$/.test(other[1]) && !/^\s*"[^"]*"\s*$/.test(other[2]) ? 'proof' : null;
        const asked = /^\s*!\s*(?:\(?\s*await\s+)?([\w.?]+)\s*\(([\s\S]*)\)\s*$/.exec(part);
        return asked && !/(?:StartsWith|EndsWith|Any|TryParse|IsMatch)$/.test(asked[1]) && !/^\s*"[^"]*"\s*$/.test(asked[2]) && (sent(asked[2]) || sent(asked[1].replace(/\??\.\w+$/, ''))) ? 'proof' : null;
      });
      return kinds.includes('proof') ? 'proof' : kinds.includes('presence') ? 'presence' : null;
    };
    const SENT = /\b(?:Headers|Cookies|Query|QueryString|Form)\b/;
    const FOUND = /\b(?!TryGet|GetValue|Get(?:First|Header|Cookie|Values))\w*(?:Find|Fetch|Lookup|Validate|Verify|Authenticate|Load|Resolve|Decode|Read|Get)\w*\s*\(|\bawait\b/;
    /** Whether a text is what the request brings, and not what was found for it. */
    const sent = (text) => {
      if (SENT.test(text)) return !FOUND.test(text);
      const name = /^\s*!?\s*([A-Za-z_]\w*)(?:\s*[!?]?\.\s*(?!Id\b)\w+(?:\(\s*\))?)*\s*$/.exec(text)?.[1];
      if (!name) return splitArgs(text, 0, text.length).length > 1 && splitArgs(text, 0, text.length).some(([a, b]) => sent(text.slice(a, b)));
      const at = [...body.matchAll(new RegExp(`\\b${name}\\s*=(?!=)|\\bout\\s+(?:[\\w?]+\\s+)?${name}\\b`, 'g'))][0];
      if (!at) return false;
      const from = at[0].startsWith('out') ? Math.max(body.lastIndexOf(';', at.index), body.lastIndexOf('{', at.index)) + 1 : at.index + at[0].length;
      const made = body.slice(from, at[0].startsWith('out') ? at.index : endOfExpression(body, from));
      return (SENT.test(made) && !FOUND.test(made)) || (made !== text && !new RegExp(`\\b${name}\\b`).test(made) && !/\(/.test(made) && sent(made));
    };
    const base = body.trimStart()[0] === '{' ? 1 : 0;
    // Installing the application, and whether the filter is in use at all
    const APART = /^\s*!?\s*(?:[\w.]*Is\w*Installed\s*\(\s*\)|\w+\.Filters\.Any\s*\((?:[^()]|\([^()]*\))*\))\s*$/;
    // How deep a place is, without the blocks that do not depend on the caller
    const depthOf = (at) => { let d = depthTo(at); for (let c = conditionOf(at); c; c = conditionOf(c.at)) if (c.block && APART.test(c.text) && !/^\s*!/.test(c.text)) d--; return d; };
    // A way out before the check: fine when it is about the call itself, or an option of the attribute
    let optional = false;
    const early = (at) => [...body.slice(0, at).matchAll(/\breturn\b\s*(?!new|(?:\w+\.)*(?:Unauthorized|Forbid|Challenge))[^;]*;|\bawait\s+next\s*\(|\bbase\.On\w+\s*\(/g)].some(m => {
      const c = conditionOf(m.index);
      if (!c) return true;
      if (refusals.some(r => r.index > c.at && r.index < m.index && conditionOf(r.index)?.at === c.at)) return false;
      if (/(?:ignore|skip|disabled|optional)\w*\s*$/i.test(c.text) && !/\|\||&&/.test(c.text)) { optional = true; return false; }
      // Signed in, or allowed: the way in
      if (/^\s*(?:await\s+)?[\w.]*(?:Authori[sz]e\w*\s*\((?:[^()]|\([^()]*\))*\)|IsAuthenticated(?:\s*==\s*true)?)\s*$/.test(c.text)) return false;
      return !APART.test(c.text) && !/^\s*(?:!?\s*)?(?:(?!\w*(?:user|token|key|principal|account|session|claim|identity))\w+\s*(?:==|is)\s*null|[\w.]*IsChildAction|[\w.]*AllowAnonymous[^&|]*|.*\bAllowAnonymous\w*[^&]*)\s*$/i.test(c.text);
    });
    for (const r of refusals) {
      const c = conditionOf(r.index);
      const first = c ? c.at : r.index;
      if (c && (c.chained || depthOf(c.at) !== base || missing(c.text) !== 'proof' || /&&/.test(c.text.replace(/\([^()]*(?:\([^()]*\)[^()]*)*\)/g, '')))) continue;
      if (!c && depthTo(r.index) !== base) continue;
      // A permission that guests have as well says nothing about who is calling
      if (/public|guest|anonym/i.test((c ? c.text : body.slice(0, r.index)).replace(/\bAllowAnonymous\w*/g, ''))) return 'partly';
      if (!early(first)) return optional ? 'optional' : 'checked';
    }
    return 'partly';
  };
  const FILTER_METHOD = /^(?:OnAuthorization|OnAuthorizationAsync|OnActionExecuting|OnActionExecutionAsync|OnResourceExecuting|OnResourceExecutionAsync|AuthorizeCore|IsAuthorized|InvokeAsync)$/;
  const FILTER_BASE = /(?:AuthorizationFilter|ActionFilter|ResourceFilter|EndpointFilter)(?:Attribute)?$/;
  const filterMemo = new Map();
  /** What a filter class does with the caller. */
  const judgeFilter = (type) => {
    if (filterMemo.has(type)) return filterMemo.get(type);
    filterMemo.set(type, null);
    let out = null;
    for (const t of lineage(type)) for (const m of t.methods) {
      if (!FILTER_METHOD.test(m.name) || !m.body || out === 'checked') continue;
      out = judge(t.file, m.body) || out;
      // OnAuthorizationAsync(context) => await CheckAsync(context);
      const only = out ? null : getSkeleton(t.file).slice(...m.body).match(/^\s*\{?\s*(?:return\s+|await\s+)?(?:this\.)?(\w+)\s*\([^()]*\)(?:\.\w+\([^()]*\))*\s*;?\s*\}?\s*$/);
      const helper = only && lineage(type).flatMap(x => x.methods.map(y => ({ y, x }))).find(({ y }) => y.name === only[1] && y.body);
      if (helper) out = judge(helper.x.file, helper.y.body);
    }
    filterMemo.set(type, out);
    return out;
  };
  const attributeType = (name, file) => { const t = typeNamed(`${name}Attribute`, file) || typeNamed(name, file); return t && t.kind === 'class' ? t : null; };
  const basesOf = (type, seen = new Set()) => {
    if (!type || seen.has(type)) return [];
    seen.add(type);
    return partsOf(type).flatMap(p => p.bases).flatMap(b => [b.name, ...basesOf(typeNamed(b.name, type.file), seen)]);
  };
  const verdict = (state, evidence) => ({ state, evidence });
  const ofFilter = (type, how, label) => (how === 'checked' ? verdict('protected', `${label} (${relOf(type.file)})`)
    : how ? verdict('unknown', `${label} checks the caller, but not provably on every path (${relOf(type.file)})`) : null);

  /** HandleUnauthorizedRequest of System.Web: without a result, or a call of the base class, the action runs. */
  const stillRefuses = (m) => {
    const skel = getSkeleton(m.type.file);
    const [from, to] = m.body;
    const answers = [...skel.slice(from, to).matchAll(/\b(?:Result|Response|StatusCode)\s*=(?!=)|\bbase\s*\.\s*HandleUnauthorizedRequest\s*\(|\bthrow\b|\bRedirect\w*\s*\(/g)].map(x => from + x.index);
    if ([...skel.slice(from, to).matchAll(/\breturn\s*;/g)].some(r => { const [a] = branchesAround(skel, from, from + r.index).pop() || [from]; return !answers.some(x => x > a && x < from + r.index); })) return false;
    return answers.some(x => !branchesAround(skel, from, x).length || /\belse\s*\{?[^{}]*$/.test(skel.slice(from, x)));
  };
  /** What an attribute says about access: { anonymous } | { state, evidence } | null. */
  const accessOf = (a, file) => {
    if (a.name === 'AllowAnonymous') return { anonymous: true };
    if (/^(?:Authorize|Abp(?:Mvc|Api)?Authorize)$/.test(a.name) && !attributeType(a.name, file)) return opened(file, a.args) ? verdict('unknown', `[${a.name}] asks for a policy that lets callers in without a login`) : verdict('protected', `[${a.name}]`);
    if (/^(?:TypeFilter|ServiceFilter)$/.test(a.name)) {
      const code = a.args ? getCode(file).slice(...a.args) : getSkeleton(file).slice(a.at, a.at + 200);
      const name = (code.match(/typeof\s*\(\s*(?:\w+\.)*(\w+)/) || code.match(/^\w+\s*<\s*(?:\w+\.)*(\w+)/) || [])[1];
      const type = name && typeNamed(name, file);
      if (type) return ofFilter(type, judgeFilter(type), `filter ${name}`);
      return name && AUTH_LIKE.test(name) ? verdict('unknown', `filter ${name} is not in this project`) : null;
    }
    const type = attributeType(a.name, file);
    if (!type) return AUTH_LIKE.test(a.name) && !/AntiForgery/i.test(a.name) ? verdict('unknown', `[${a.name}] is not in this project`) : null;
    const bases = basesOf(type);
    if (bases.some(b => /^AllowAnonymous(?:Attribute)?$|^IAllowAnonymous$/.test(b))) return { anonymous: true };
    const isAuthorize = bases.some(b => /^(?:Abp\w*)?Authorize(?:Attribute)?$|^IAuthorizeData$/.test(b));
    // System.Web: a class that overrides the check decides on its own
    const overrides = lineage(type).flatMap(t => t.methods).filter(m => /^(?:AuthorizeCore|IsAuthorized|OnAuthorization)$/.test(m.name) && /\boverride\b/.test(m.modifiers) && m.body);
    const answer = lineage(type).flatMap(t => t.methods).find(m => m.name === 'HandleUnauthorizedRequest' && /\boverride\b/.test(m.modifiers) && m.body);
    if (isAuthorize && answer && !stillRefuses(answer)) return verdict('unknown', `[${a.name}] does not provably refuse in HandleUnauthorizedRequest (${relOf(type.file)})`);
    if (isAuthorize && overrides.length === 0) return verdict('protected', `[${a.name}]`);
    if (isAuthorize && judgeFilter(type) !== 'checked') return verdict('unknown', `[${a.name}] replaces the check of [Authorize] with its own (${relOf(type.file)})`);
    let how = judgeFilter(type);
    let by = type;
    if (!how) {
      // class RequireAdminAttribute : TypeFilterAttribute { ctor : base(typeof(Filter)) }, or IFilterFactory
      const inner = [...new Set([...getCode(type.file).slice(type.open, type.close).matchAll(/typeof\s*\(\s*(?:\w+\.)*(\w+)\s*\)|\bnew\s+(\w+)\s*\(|GetRequiredService<(\w+)>/g)].map(m => m[1] || m[2] || m[3]))]
        .map(n => typeNamed(n, type.file)).find(t => t && t !== type && basesOf(t).some(b => FILTER_BASE.test(b)));
      if (inner) { how = judgeFilter(inner); by = inner; }
    }
    // [RequireAdmin(ignore: true)] on an action switches off the one of the controller
    const given = Boolean(how === 'optional' && a.args && getSkeleton(file).slice(...a.args).trim());
    if (how === 'optional') how = given ? 'partly' : 'checked';
    const out = ofFilter(by, how, `[${a.name}]`);
    return out && given ? { ...out, switches: a.name } : out;
  };
  /** The strongest answer of several attributes. */
  const strongest = (list) => {
    const known = list.filter(Boolean);
    return { anonymous: known.some(x => x.anonymous), guard: known.find(x => x.state === 'protected') || known.find(x => x.state) || null };
  };

  /* ── recording ── */

  const PUBLIC = /login|register|signup|forgot|webhook|callback|health|auth/i;
  const ENTITY = /\[FromBody\]\s*(?:User|Account|Order|Payment|Role|Permission)\b|\b(?:User|Account|Order|Payment|Role|Permission)\s+[a-z]\w*(?:\s*,|\s*$)/i;
  const UPLOAD = /\b(?:IFormFile|IFormFileCollection|IEnumerable<IFormFile>|List<IFormFile>)\b/i;
  const UPLOAD_CALL = /\b(?:Request\.Form\.Files|InitiateMultipartUpload|UploadPart|CompleteMultipartUpload|GetPreSignedURL)/i;
  const reported = new Set();
  const listed = new Set();
  const finding = (route, { ruleId, severity }, title, description, remediation) => {
    const key = `${ruleId}:${route.file}:${route.line}:${route.method}`;
    if (reported.has(key)) return;
    reported.add(key);
    const lines = getLines(route.source);
    findings.push({ ruleId, severity, title, file: route.file, line: route.line, snippet: lines[route.line - 1]?.trim(), ...(route.auth === 'unknown' ? { confidence: 'LOW' } : {}), description, remediation });
  };
  const list = (file, at, method, path, framework, auth, evidence) => {
    const route = { method, path, line: lineAt(getCode(file), at), framework, file: relOf(file), auth, evidence };
    const key = `${route.file}:${route.line}:${method}:${path}:${auth}`;
    if (listed.has(key)) return null;
    listed.add(key);
    ctx.routes?.push(route);
    return { ...route, source: file };
  };

  /* ── controllers ── */

  const isController = (t) => t.kind === 'class' && !t.generic && !t.owner && !/\b(?:abstract|static|private|internal)\b/.test(t.modifiers) &&
    (/Controller$/.test(t.name) || lineage(t).some(p => p.attributes.some(a => /^(?:ApiController|Controller)$/.test(a.name))) || basesOf(t).some(b => /^(?:Controller|ControllerBase|ApiController)$/.test(b))) &&
    !lineage(t).flatMap(partsOf).some(p => p.attributes.some(a => a.name === 'NonController'));

  /** A constructor of an attribute class with its values: Map(name -> text). */
  const bindParams = (type, args, file, env) => {
    const ctors = partsOf(type).flatMap(t => t.constructors);
    const given = argsOf(file, args);
    const ctor = ctors.find(c => splitArgs(getSkeleton(c.type.file), ...c.params).length >= given.positional.length) || ctors[0];
    const out = new Map();
    if (!ctor) return { ctor: null, env: out };
    const skel = getSkeleton(ctor.type.file);
    splitArgs(skel, ...ctor.params).forEach(([a, b], i) => {
      const m = skel.slice(a, b).match(/(\w+)\s*(?:=\s*([\s\S]*))?$/);
      if (!m) return;
      const from = given.named.get(m[1].toLowerCase()) || given.positional[i];
      const text = from ? textOf(file, ...from, env) : m[2] ? textOf(ctor.type.file, b - m[2].length, b) : null;
      if (text !== null) out.set(m[1], text);
    });
    return { ctor, env: out };
  };
  const KNOWN = /^(?:Http(?:Get|Post|Put|Delete|Patch|Head|Options)|Route|AcceptVerbs|RoutePrefix)$/;
  /** { verbs, template, known, prefix, path } of a routing attribute, of the framework or of the project; null for others. */
  const routingOf = (name, args, file, env = null, depth = 0) => {
    if (KNOWN.test(name)) {
      const given = argsOf(file, args);
      const verb = (name.match(HTTP) || [])[1];
      if (name === 'AcceptVerbs') {
        const verbs = given.positional.flatMap(p => /HttpVerbs\./.test(getSkeleton(file).slice(...p)) ? [...getSkeleton(file).slice(...p).matchAll(/HttpVerbs\.(\w+)/g)].map(m => m[1]) : textsOf(file, ...p)).filter(Boolean).flatMap(v => v.split(/\s*,\s*/)).map(v => v.toUpperCase());
        const at = given.named.get('route');
        return { verbs, template: at ? looseText(file, ...at, env) : null };
      }
      const at = given.positional[0] || given.named.get('template');
      return { verbs: verb ? [verb.toUpperCase()] : [], template: at ? looseText(file, ...at, env) ?? '{template}' : null, route: name === 'Route', prefix: name === 'RoutePrefix' };
    }
    const type = depth < 4 ? attributeType(name, file) : null;
    if (!type) return null;
    const bases = basesOf(type);
    const std = bases.map(b => b.replace(/Attribute$/, '')).find(b => KNOWN.test(b));
    const provider = bases.some(b => /^(?:IRouteTemplateProvider|IActionHttpMethodProvider|IDirectRouteFactory)$/.test(b));
    if (!std && !provider) return null;
    const { ctor, env: values } = bindParams(type, args, file, env);
    if (ctor?.base && !ctor.base.own) return routingOf(partsOf(type).flatMap(p => p.bases)[0].name.replace(/Attribute$/, ''), ctor.base.args, ctor.type.file, values, depth + 1);
    if (std) return routingOf(std, null, file);
    let template = null;
    const verbs = [];
    for (const t of lineage(type)) {
      for (const p of t.properties) {
        if (p.from === -1) continue;
        if (p.name === 'Template' && template === null) template = looseText(t.file, p.from, p.to, values);
        if (p.name === 'HttpMethods') verbs.push(...textsOf(t.file, p.from, p.to).filter(Boolean));
      }
      if (ctor?.body && template === null && ctor.type === t) {
        const skel = getSkeleton(t.file);
        const m = skel.slice(...ctor.body).match(/\bTemplate\s*=(?!=)\s*/);
        if (m) { const at = ctor.body[0] + m.index + m[0].length; template = looseText(t.file, at, endOfExpression(skel, at), values); }
      }
    }
    return { verbs, template, route: !verbs.length };
  };

  /** Conventional routes of a project: [{ pattern, defaults, area, guard, http, file }]. */
  const conventionMemo = new Map();
  const conventionsOf = (m) => {
    if (conventionMemo.has(m)) return conventionMemo.get(m);
    const out = [];
    for (const f of hostsOf(m).flatMap(h => inModule.get(h) || [])) {
      const skel = getSkeleton(f);
      const areaName = () => { const p = csTypesOf(f).find(t => t.bases.some(b => b.name === 'AreaRegistration'))?.properties.find(x => x.name === 'AreaName'); return p ? getCode(f).slice(p.from, p.to).match(/"([^"]*)"/)?.[1] : null; };
      for (const c of skel.matchAll(/\.\s*(MapControllerRoute|MapAreaControllerRoute|MapRoute|MapHttpRoute|MapDefaultControllerRoute|MapAreaRoute|UseMvcWithDefaultRoute)\s*\(/g)) {
        const open = c.index + c[0].length - 1;
        const close = balancedRange(skel, open, skel.length)[1];
        const chain = chainFrom(f, close + 1);
        const guard = chain.some(x => x.name === 'RequireAuthorization' && !opened(f, x.args)) ? 'protected' : null;
        const anonymous = chain.some(x => x.name === 'AllowAnonymous');
        const base = { file: f, at: c.index, guard, anonymous, http: c[1] === 'MapHttpRoute', defaults: new Map(), area: null };
        if (/Default/.test(c[1])) { out.push({ ...base, pattern: '{controller=Home}/{action=Index}/{id?}' }); continue; }
        const given = argsOf(f, [open + 1, close]);
        const areaRoute = /Area/.test(c[1]);
        const pick = (keys, i) => { for (const k of keys) if (given.named.has(k)) return given.named.get(k); return given.positional[i]; };
        const at = pick(['pattern', 'template', 'url', 'routetemplate'], areaRoute ? 2 : 1);
        const pattern = at ? textOf(f, ...at) : null;
        if (pattern === null) continue;
        const from = pick(['defaults'], areaRoute ? 3 : 2);
        if (from) for (const [a, b] of objectFields(f, from)) base.defaults.set(a, b);
        const area = areaRoute ? textOf(f, ...(pick(['areaname'], 1) || [0, 0])) : base.defaults.get('area') || areaName();
        out.push({ ...base, pattern, area });
      }
    }
    conventionMemo.set(m, out);
    return out;
  };
  /** new { controller = "Home", id = UrlParameter.Optional } -> [[key, text | null]] */
  const objectFields = (file, [from, to]) => {
    const skel = getSkeleton(file);
    const open = skel.indexOf('{', from);
    if (open === -1 || open > to) return [];
    return splitArgs(skel, open + 1, balancedRange(skel, open, skel.length)[1]).map(([a, b]) => {
      const m = skel.slice(a, b).match(/^\[?"?\s*(\w+)\s*"?\]?\s*=\s*/);
      return m ? [m[1].toLowerCase(), textOf(file, a + m[0].length, b)] : null;
    }).filter(Boolean);
  };

  /** The calls chained behind a position: [{ name, args: [from, to], at }]. */
  const chainFrom = (file, at) => {
    const skel = getSkeleton(file);
    const out = [];
    for (let pos = at; ;) {
      const m = skel.slice(pos, pos + 400).match(/^\s*(?:!\s*)?[?]?\.\s*(\w+)\s*(?:<[^>()]*>)?\s*\(/);
      if (!m) return out;
      const open = pos + m[0].length - 1;
      const close = balancedRange(skel, open, skel.length)[1];
      out.push({ name: m[1], args: [open + 1, close], at: pos + m[0].indexOf('.'), end: close + 1, generic: (m[0].match(/<\s*(?:\w+\.)*(\w+)/) || [])[1] });
      pos = close + 1;
    }
  };

  const plain = (path) => path.replace(/\{(\w+)\s*:(?:[^{}]|\{\{|\}\}|\{[^{}]*\})*[({](?:[^{}]|\{\{|\}\}|\{[^{}]*\})*\}/g, (all, id) => (/regex\(/i.test(all) || /\{\d/.test(all) ? `{${id}}` : all));
  const isWebStack = (file) => /\busing\s+System\.Web\.(?:Mvc|Http)\b/.test(getSkeleton(file));

  const actionsOf = (type) => {
    const done = [];
    const chain = [...new Set(lineage(type).flatMap(t => partsOf(t)))];
    const paramTypes = (m) => splitArgs(getSkeleton(m.type.file), ...m.params).map(r => getSkeleton(m.type.file).slice(...r).replace(/^(?:\s*\[[^\]]*\]\s*)+/, '').replace(/=[\s\S]*$/, '').trim().split(/\s+/).slice(0, -1).pop() || '');
    for (const t of chain) for (const m of t.methods) {
      const types = paramTypes(m);
      const same = done.find(d => d.method.name === m.name && d.types.length === types.length && d.types.every((x, i) => x === types[i] || /^T[A-Z]?\w*$/.test(types[i])) && (d.method.type !== t));
      if (same) { if (/\boverride\b/.test(same.method.modifiers)) same.overridden.push(m); continue; }
      done.push({ method: m, types, overridden: [] });
    }
    return done.filter(({ method, overridden }) => /\bpublic\b/.test(method.modifiers) && !/\b(?:static|abstract)\b/.test(method.modifiers) &&
      ![method, ...overridden].some(m => m.attributes.some(a => /^NonAction$/.test(a.name))) && !/^(?:Dispose|DisposeAsync|OnActionExecut\w+|ToString|Equals|GetHashCode)$/.test(method.name) && !/\boperator\b/.test(method.returns));
  };

  const scanController = (type) => {
    const line = lineage(type);
    const parts = [...new Set(line.flatMap(t => partsOf(t)))];
    const file = type.file;
    const web = parts.some(p => isWebStack(p.file));
    const api = web && basesOf(type).includes('ApiController');
    const classAttributes = parts.flatMap(p => p.attributes.map(a => ({ ...a, file: p.file, type: p })));
    // The nearest class with routes gives the prefix
    let classRoutes = [];
    for (const t of line) {
      classRoutes = partsOf(t).flatMap(p => p.attributes.map(a => routingOf(a.name, a.args, p.file))).filter(r => r && r.template !== null);
      if (classRoutes.length) break;
    }
    const controller = type.name.replace(/Controller$/, '');
    const textArg = (a) => { const g = a.args ? argsOf(a.file, a.args).positional[0] : null; return g ? textOf(a.file, ...g) : null; };
    const areaAttribute = classAttributes.find(a => /^(?:Area|RouteArea)$/.test(a.name));
    const derivedArea = !areaAttribute && classAttributes.map(a => { const t = attributeType(a.name, a.file); if (!t || !basesOf(t).includes('AreaAttribute')) return null; const { ctor, env } = bindParams(t, a.args, a.file, null); return ctor?.base ? textOf(ctor.type.file, ...(splitArgs(getSkeleton(ctor.type.file), ...ctor.base.args)[0] || [0, 0]), env) : null; }).find(Boolean);
    const folderArea = web ? (relOf(file).match(/(?:^|\/)Areas\/(\w+)\/Controllers\//) || [])[1] : null;
    const area = areaAttribute ? textArg(areaAttribute) || '{area}' : derivedArea || folderArea || null;

    const accessList = classAttributes.map(a => ({ ...(accessOf(a, a.file) || {}), attribute: a }));
    const classAccess = strongest(accessList.map(x => (x.anonymous || x.state ? x : null)));

    for (const { method: m, overridden } of actionsOf(type)) {
      const all = [m, ...overridden];
      const attributes = all.flatMap(x => x.attributes.map(a => ({ ...a, file: x.type.file })));
      let routing = [];
      for (const x of all) {
        const found = x.attributes.map(a => routingOf(a.name, a.args, x.type.file)).filter(r => r && !r.prefix);
        if (found.length) { routing = found; break; }
      }
      const given = attributes.find(a => a.name === 'ActionName');
      const action = (given && textArg(given)) || (web ? m.name : m.name.replace(/(.)Async$/, '$1'));
      const silent = routing.filter(r => r.template === null).flatMap(r => r.verbs);
      let selectors = [];
      for (const r of routing) if (r.template !== null) selectors.push({ template: r.template, verbs: r.verbs.length ? r.verbs : silent });
      if (!selectors.length) selectors = [{ template: null, verbs: silent }];
      if (web && !selectors[0].verbs.length) {
        const byName = api ? (m.name.match(/^(Get|Post|Put|Delete|Patch|Head|Options)/i) || ['', 'Post'])[1].toUpperCase() : null;
        if (byName) selectors.forEach(s => { if (!s.verbs.length) s.verbs = [byName]; });
      }
      const fill = (t) => plain(t.replace(/\[\s*controller\s*\]/gi, controller).replace(/\[\s*action\s*\]/gi, action).replace(/\[\s*area\s*\]/gi, area || '').replace(/\?\}/g, '}'));

      const places = [];
      const prefixes = classRoutes.filter(r => !web || r.prefix);
      for (const s of selectors) {
        const template = s.template ?? (web ? classRoutes.find(r => !r.prefix)?.template : null) ?? null;
        if (template !== null && /^~?\//.test(template)) { places.push({ verbs: s.verbs, path: fill(template.replace(/^~/, '')) }); continue; }
        const before = web && areaAttribute?.name === 'RouteArea' ? area : '';
        if (template !== null || (prefixes.length && !web)) {
          for (const p of prefixes.length ? prefixes : [{ template: '' }]) places.push({ verbs: s.verbs, path: fill(joinUrl(before, p.template.replace(/^~?\//, ''), template || '')).replace(/\{(controller|action)(?:=\w+)?\}/gi, (x, k) => (/^c/i.test(k) ? controller : action)) });
          continue;
        }
        const own = conventionsOf(moduleOf(relOf(file)));
        const placed = places.length;
        for (const c of own) {
          if (c.http !== api) continue;
          if (c.area && c.area.toLowerCase() !== (area || '').toLowerCase()) continue;
          const path = conventional(c, controller, action, area, m);
          if (path !== null) places.push({ verbs: s.verbs, path, convention: c });
        }
        // Without a convention that leads to it an action with a verb is still listed
        if (places.length === placed && (s.verbs.length || (web && !own.length))) places.push({ verbs: s.verbs, path: joinUrl(area || '', controller, api ? '' : action), guessed: true });
      }
      if (!places.length) continue;

      const access = attributes.map(a => accessOf(a, a.file));
      const onMethod = strongest(access);
      const off = access.find(x => x?.switches)?.switches;
      const onClass = off ? strongest(accessList.filter(x => x.attribute.name !== off)) : classAccess;
      const global = globalGuard(file, true);
      const inside = m.body && getSkeleton(m.type.file)[m.body[0]] === '{' ? checkedFirst(m.type.file, m.body) : false;
      const params = getSkeleton(m.type.file).slice(...m.params);
      const at = m.type === type || m.type.name === type.name ? firstRouting(m) : type.at;
      const where = m.type === type || m.type.name === type.name ? m.type.file : file;
      for (const p of places) {
        const viaRoute = p.convention?.guard ? { state: 'protected', evidence: `.RequireAuthorization() where the routes are mapped (${relOf(p.convention.file)})` } : null;
        const anonymous = onMethod.anonymous || onClass.anonymous || p.convention?.anonymous;
        const custom = [onMethod.guard, onClass.guard].find(g => g && !/^\[(?:Abp\w*)?Authorize\]$/.test(g.evidence));
        const guard = onMethod.guard || onClass.guard;
        const best = [onMethod.guard, onClass.guard, viaRoute].find(g => g?.state === 'protected');
        let auth = 'unprotected';
        let evidence = 'no [Authorize] attribute';
        if (anonymous) {
          evidence = onMethod.anonymous ? '[AllowAnonymous]' : '[AllowAnonymous] on controller';
          if (custom) { auth = 'unknown'; evidence += `, but ${custom.evidence} may still refuse`; }
        } else if (best) {
          auth = 'protected';
          const from = accessList.find(x => x.state === 'protected')?.attribute;
          evidence = best === viaRoute ? viaRoute.evidence : best.evidence !== '[Authorize]' ? best.evidence : best === onMethod.guard ? '[Authorize] on action' : from && from.type.name !== type.name ? `[Authorize] inherited from ${from.type.name}` : '[Authorize] on controller';
        } else if (global?.state === 'protected') { auth = 'protected'; evidence = `global authorization policy (${global.by})`; } else if (inside) { auth = 'protected'; evidence = 'the action refuses callers who are not signed in'; } else if (guard || global) { auth = 'unknown'; evidence = (guard || global).evidence; } else if (middlewareOf(file)) { auth = middlewareOf(file).state; evidence = middlewareOf(file).evidence; }
        for (const verb of p.verbs.length ? [...new Set(p.verbs)] : ['ANY']) {
          const route = list(where, at, verb, p.path || '/', web ? 'ASP.NET MVC' : 'ASP.NET Core', auth, evidence);
          if (!route || auth === 'protected') continue;
          const admin = ADMIN_ROUTE_PATTERNS.some(x => x.test(p.path)) || /admin/i.test(m.name);
          const after = getLines(m.type.file).slice(route.line - 1, route.line + 25).join('\n');
          const upload = UPLOAD.test(params) || UPLOAD_CALL.test(after);
          if (admin) finding(route, { ruleId: 'AUTH-001', severity: 'CRITICAL' }, `ASP.NET Core Admin Endpoint Missing [Authorize]: ${verb} ${p.path}`, `Action "${m.name}" at route "${p.path}" contains administrative keywords but lacks the [Authorize] attribute, allowing unauthenticated caller access.`, 'Add [Authorize] or [Authorize(Roles = "Admin")] attribute to the action method or controller class.');
          if (auth === 'unknown') continue;
          if (upload) finding(route, { ruleId: 'AUTH-008', severity: 'HIGH' }, `Unauthenticated File Upload Endpoint: ${verb} ${p.path}`, `Endpoint "${verb} ${p.path}" accepts file uploads or initiates multipart upload without authentication ([Authorize]). Anonymous upload endpoints enable storage exhaustion, malware hosting, and denial of service.`, 'Add [Authorize] attribute to the upload action method or require caller authentication before processing uploads.');
          else if (['POST', 'PUT', 'DELETE'].includes(verb) && !PUBLIC.test(p.path + m.name)) finding(route, { ruleId: 'AUTH-002', severity: 'HIGH' }, `State-Modifying ASP.NET Core Route Without [Authorize]: ${verb} ${p.path}`, `State-altering endpoint "${verb} ${p.path}" lacks [Authorize] attribute. Attackers can execute mutations anonymously.`, 'Decorate the endpoint with [Authorize].');
        }
      }
      if (ENTITY.test(params) && !/DTO|Request|Model|Input|Vm/i.test(params)) {
        finding({ file: relOf(m.type.file), source: m.type.file, line: lineAt(getCode(m.type.file), firstRouting(m)), method: '' }, { ruleId: 'AUTH-005', severity: 'MEDIUM' }, `Mass Assignment Risk in ASP.NET Core Controller: ${m.name}()`, 'Action binds request body directly to a core database entity type. Attackers can tamper with sensitive model properties (e.g. IsAdmin, Role, Balance).', 'Use dedicated Input/DTO classes instead of direct entity binding, or specify [Bind("AllowedProp1,AllowedProp2")].');
      }
    }
  };
  /** The attribute that makes a method a route, or its name. */
  const firstRouting = (m) => { const a = m.attributes.find(x => routingOf(x.name, x.args, m.type.file)); return a ? a.at : m.at; };

  /**
   * An action that turns callers away before it does anything:
   *   var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
   *   if (userId == null) return Unauthorized();
   */
  const checkedFirst = (file, [from, to]) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const values = new Map();
    const valueOf = (text) => { const t = text.trim().replace(/^\(\s*(?:int|Guid|string)\??\s*\)\s*/, ''); return values.get(t) || t; };
    /** What is there only for a caller who is signed in */
    const ofCaller = (text) => /^(?:await\s+)?(?:\w+\??\.)*(?:User\??\.\s*FindFirst(?:Value)?\s*\(|\w*[uU]serManager\.Get(?:UserAsync|UserId)\s*\(\s*(?:\w+\.)*User\s*\))/.test(valueOf(text)) ||
      /^(?:\w+\??\.)*Session\??\s*(?:\.\s*Get(?:String|Int32)\s*\(|\[)\s*"[^"]*(?:user|account|login|logged|admin|member|customer|uid|email)[^"]*"\s*[)\]](?:\??\.ToString\(\))?$/i.test(valueOf(text));
    const nobody = (test) => splitArms(test).some(arm => {
      const t = arm.trim();
      if (/^(?:!\s*\(?(?:\w+\.)*[uU]ser\??\.Identity[?!]?\.IsAuthenticated|(?:\w+\.)*[uU]ser\??\.Identity\??\.IsAuthenticated\s*(?:!=\s*true|==\s*false|is\s+not\s+true)|(?:\w+\.)*[uU]ser\??\.Identity\s+is\s+not\s*\{\s*IsAuthenticated\s*:\s*true\s*\})(?:\s*\?\?\s*false\s*\))?$/.test(t)) return true;
      if (/^!\s*(?:\w+\.)*User\.IsInRole\s*\([^()]*\)$/.test(t)) return true;
      const nothing = /^([\s\S]+?)\s*(?:==\s*null|is\s+null)$/.exec(t) || /^(?:string|String)\.IsNullOr(?:Empty|WhiteSpace)\s*\(([\s\S]+)\)$/.exec(t) || /^!\s*(?:int|long|Guid)\.TryParse\s*\(([\s\S]+?),\s*out\b[^,()]*\)$/.exec(t) || /^!\s*(\w+)\.HasValue$/.exec(t);
      if (nothing) return ofCaller(nothing[1]);
      const asked = /^!\s*(\w+)\.Succeeded$/.exec(t);
      return Boolean(asked && /^await\s+\w*\.?\w+\.AuthorizeAsync\s*\(\s*(?:\w+\.)*User\s*,/.test(valueOf(asked[1])));
    });
    let at = from + 1;
    for (let n = 0; n < 12; n++) {
      at += skel.slice(at, to).match(/^\s*/)[0].length;
      const isIf = /^if\s*\(/.exec(skel.slice(at, at + 40));
      if (!isIf) {
        const set = /^(?:var|[\w.]+(?:<[^<>;]*>)?\??)\s+(\w+)\s*=(?!=)\s*/.exec(skel.slice(at, at + 200));
        const end = set ? endOfExpression(skel, at + set[0].length) : -1;
        if (!set || end > to || /\b\w*(?:Save|Delete|Create|Add|Update|Remove|Send|Insert|Publish|Execute)\w*\s*\(/.test(skel.slice(at, end))) return false;
        values.set(set[1], code.slice(at + set[0].length, end).trim());
        at = end + 1;
        continue;
      }
      const open = at + isIf[0].length - 1;
      const close = balancedRange(skel, open, skel.length)[1];
      const next = close + 1 + skel.slice(close + 1, to).match(/^\s*/)[0].length;
      const end = skel[next] === '{' ? balancedRange(skel, next, skel.length)[1] : endOfExpression(skel, next);
      const block = skel.slice(next, end).replace(/^\{/, '').trim();
      const last = block.replace(/;$/, '').split(';').pop();
      const single = !/\b(?:if|for|foreach|while|try)\b/.test(block) && (block.match(/\breturn\b/g) || []).length < 2;
      if (single && nobody(code.slice(open + 1, close)) && /^\s*(?:return\s+(?:(?:Typed)?Results\s*\.\s*)?(?:Unauthorized|Forbid|Challenge|RedirectToAction|RedirectToPage|Redirect|LocalRedirect|StatusCode\s*\(\s*(?:StatusCodes\s*\.\s*Status)?40[13])|throw\s+new\s+\w*Unauthori[sz]ed)/.test(last)) return true;
      if (!single || !/^\s*return\s+(?:NotFound|BadRequest|ValidationProblem|UnprocessableEntity)\s*\(/.test(last) || /;/.test(block.replace(/;$/, ''))) return false;
      at = end + 1;
    }
    return false;
  };
  const splitArms = (text) => {
    const out = [];
    let from = 0;
    for (let i = 0; i < text.length; i++) {
      if ('([{'.includes(text[i])) i = balancedRange(text, i, text.length)[1];
      else if (text.startsWith('||', i)) { out.push(text.slice(from, i)); from = i + 2; i++; }
    }
    return [...out, text.slice(from)];
  };

  /** The path of an action under a conventional route, or null when the route cannot lead to it. */
  const conventional = (c, controller, action, area, method) => {
    const params = splitArgs(getSkeleton(method.type.file), ...method.params).map(r => getSkeleton(method.type.file).slice(...r).replace(/\s*=[\s\S]*$/, '').match(/(\w+)\s*$/)?.[1]?.toLowerCase());
    const given = { controller, action, area };
    const used = new Set();
    let fits = true;
    let path = c.pattern.replace(/\{(\*{0,2})(\w+)(?::[^{}=]*)?(?:=([^{}?]*))?(\?)?(?::[^{}]*)?\}/g, (all, star, name, preset, optional) => {
      const key = name.toLowerCase();
      used.add(key);
      if (key === 'controller' || key === 'action') return given[key];
      if (key === 'area') { if (!area) fits = false; return area || ''; }
      const isOptional = optional || preset !== undefined || c.defaults.has(key);
      if (isOptional && !params.includes(key)) return '';
      return `{${name}}`;
    });
    for (const key of ['controller', 'action']) if (!used.has(key) && (c.defaults.get(key) || '').toLowerCase() !== given[key].toLowerCase()) { if (!(key === 'action' && c.http)) fits = false; }
    if (area && !used.has('area') && !c.area) fits = false;
    path = joinUrl(path);
    return fits ? path : null;
  };

  /* ── Minimal APIs ── */

  // A group: { prefix, guard: { state, evidence } | null, anonymous }
  const ROOT = { prefix: '', guard: null, anonymous: false };
  const allMethods = own.flatMap(f => csTypesOf(f).flatMap(t => t.methods.concat(t.constructors)).map(m => ({ ...m, file: f })));
  const methodsByFile = new Map();
  for (const m of allMethods) methodsByFile.set(m.file, [...(methodsByFile.get(m.file) || []), m]);
  const enclosing = (file, at) => (methodsByFile.get(file) || []).filter(m => m.body && m.body[0] <= at && at <= m.body[1]).sort((a, b) => b.body[0] - a.body[0])[0] || null;
  const paramsOf = (m) => splitArgs(getSkeleton(m.file), ...m.params).map(r => { const text = getSkeleton(m.file).slice(...r); return { name: (text.replace(/=[\s\S]*$/, '').match(/(\w+)\s*$/) || [])[1], extends: /^\s*(?:\[[^\]]*\]\s*)*this\b/.test(text), type: text }; });

  // Calls of the methods that map endpoints, by name
  const BUILDER = /\b(?:I?EndpointRouteBuilder|RouteGroupBuilder|WebApplication|RouteBuilder)\b/;
  const mappers = new Map();
  for (const m of allMethods) if (paramsOf(m).some(p => BUILDER.test(p.type))) mappers.set(m.name, [...(mappers.get(m.name) || []), m]);
  const callSites = new Map();
  if (mappers.size) for (const f of own) {
    const skel = getSkeleton(f);
    for (const c of skel.matchAll(/(\.\s*)?\b(\w+)\s*(?:<[^<>()]*>)?\(/g)) {
      if (!mappers.has(c[2]) || mappers.get(c[2]).some(m => m.file === f && m.at === c.index + (c[1] || '').length)) continue;
      const open = c.index + c[0].length - 1;
      callSites.set(c[2], [...(callSites.get(c[2]) || []), { file: f, dot: c[1] ? c.index : -1, at: c.index, open, close: balancedRange(skel, open, skel.length)[1] }]);
    }
  }

  /** Where the receiver in front of a "." begins: app.MapGroup("/x") | group | new Foo(). */
  const receiverStart = (skel, dot) => {
    let i = dot;
    for (;;) {
      while (i > 0 && /[\s!?]/.test(skel[i - 1])) i--;
      if (skel[i - 1] === ')' || skel[i - 1] === ']') {
        let depth = 0;
        for (i--; i >= 0; i--) { if (')]'.includes(skel[i])) depth++; else if ('(['.includes(skel[i]) && --depth === 0) break; }
      }
      if (skel[i - 1] === '>') { const a = skel.lastIndexOf('<', i - 1); if (a !== -1) i = a; }
      const m = skel.slice(Math.max(0, i - 120), i).match(/[A-Za-z_]\w*\s*$/);
      if (!m) return i;
      i -= m[0].length;
      const before = skel.slice(Math.max(0, i - 60), i).match(/\.\s*$/);
      if (!before) return i;
      i -= before[0].length;
    }
  };

  const merge = (group, guard) => (guard?.anonymous ? { ...group, anonymous: true } : guard?.state && group.guard?.state !== 'protected' ? { ...group, guard } : group);
  /** What a chained call adds to a group or an endpoint. */
  const conventionCall = (file, call, via) => {
    if (call.name === 'AllowAnonymous') return { anonymous: true };
    if (call.name === 'RequireAuthorization') return required(file, call.args, via);
    if (/^(?:AddEndpointFilter|AddEndpointFilterFactory)$/.test(call.name)) {
      const type = call.generic && typeNamed(call.generic, file);
      if (type) return ofFilter(type, judgeFilter(type), `endpoint filter ${call.generic}`);
      if (call.generic) return AUTH_LIKE.test(call.generic) ? verdict('unknown', `endpoint filter ${call.generic} is not in this project`) : null;
      const how = judge(file, bodyOfLambda(file, call.args));
      return how === 'checked' ? verdict('protected', 'endpoint filter refuses callers who are not signed in') : how ? verdict('unknown', 'endpoint filter checks the caller, but not provably on every path') : null;
    }
    if (call.name === 'WithMetadata') { const text = getSkeleton(file).slice(...call.args); return /\bnew\s+AllowAnonymousAttribute\b/.test(text) ? { anonymous: true } : /\bnew\s+AuthorizeAttribute\b/.test(text) ? verdict('protected', via) : null; }
    // An extension of the project around RequireAuthorization()
    const made = allMethods.filter(m => m.name === call.name && m.body && paramsOf(m)[0]?.extends);
    if (made.length) {
      if (made.some(m => paramsOf(m).some(p => BUILDER.test(p.type)) && /\bMap[A-Z]\w*\s*\(/.test(getSkeleton(m.file).slice(...m.body)))) return null;
      const place = relOf(made[0].file);
      const fits = made.filter(m => paramsOf(m).length === splitArgs(getSkeleton(file), ...call.args).length + 1);
      const how = (fits.length ? fits : made).map(m => decides(m));
      if (how.every(h => h === 'requires')) return verdict('protected', `.${call.name}() requires authorization (${place})`);
      if (how.every(h => h === 'opens')) return { anonymous: true };
      if (how.some(Boolean)) return verdict('unknown', `.${call.name}() requires authorization in some cases (${place})`);
      return null;
    }
    return AUTH_LIKE.test(call.name) && !/^(?:DisableAntiforgery|UseAuth\w*)$/.test(call.name) ? verdict('unknown', `.${call.name}() is not in this project`) : null;
  };
  /** Whether an extension method 'requires' authorization of what it is called on, 'opens' it, or does so 'sometimes'. */
  const decides = (m, depth = 0) => {
    const b = getSkeleton(m.file).slice(...m.body);
    const branches = /\bif\s*\(|\?[^?.]|\bswitch\b/.test(b);
    const opens = /\.\s*AllowAnonymous\s*\(/.test(b);
    let requires = /\.\s*RequireAuthorization\s*\(/.test(b);
    if (!requires && !opens && depth < 4) for (const c of b.matchAll(/\.\s*(\w+)\s*(?:<[^<>()]*>)?\(/g)) {
      const open = m.body[0] + c.index + c[0].length - 1;
      const count = splitArgs(getSkeleton(m.file), open + 1, balancedRange(getSkeleton(m.file), open, getSkeleton(m.file).length)[1]).length;
      const next = allMethods.filter(x => x !== m && x.name === c[1] && x.body && paramsOf(x)[0]?.extends && paramsOf(x).length === count + 1);
      const how = next.map(x => decides(x, depth + 1));
      if (how.some(h => h && h !== 'requires')) return 'sometimes';
      if (how.length && how.every(h => h === 'requires')) requires = true;
    }
    if (!requires && !opens) return null;
    return branches || (requires && opens) ? 'sometimes' : requires ? 'requires' : 'opens';
  };
  const bodyOfLambda = (file, [from, to]) => { const m = getSkeleton(file).slice(from, to).match(/=>\s*/); return m ? [from + m.index + m[0].length, to] : [from, to]; };

  const busy = new Set();
  const valueMemo = new Map();
  /** The groups an expression stands for. */
  const groupsAt = (file, from, to) => {
    const skel = getSkeleton(file);
    while (from < to && /\s/.test(skel[from])) from++;
    const text = skel.slice(from, to);
    const word = text.match(/^(?:this\s*\.\s*)?([A-Za-z_]\w*)/);
    if (!word || /^(?:new|await)\b/.test(text)) return [ROOT];
    // app.NewVersionedApi().MapGroup("/x").RequireAuthorization()
    const tail = from + word[0].length;
    let groups = null;
    let calls;
    if (/^\s*(?:<[^<>()]*>)?\s*\(/.test(skel.slice(tail, to))) return [ROOT];
    calls = chainFrom(file, tail);
    if (/\?[^?.]/.test(text) && !calls.length) return [{ ...ROOT, guard: verdict('unknown', 'the group these endpoints are mapped on could not be read') }];
    groups = variable(file, word[1], from);
    for (const call of calls) {
      if (call.at >= to) break;
      groups = applied(file, groups, call);
    }
    return groups;
  };
  const applied = (file, groups, call) => {
    const given = argsOf(file, call.args).positional[0];
    if (call.name === 'MapGroup') {
      const at = argsOf(file, call.args).named.get('prefix') || given;
      const text = at ? looseText(file, ...at) ?? '' : '';
      return groups.map(g => ({ ...g, prefix: joinUrl(g.prefix, text).replace(/^\/$/, '') }));
    }
    const extra = conventionCall(file, call, '.RequireAuthorization() on the group');
    if (extra) return groups.map(g => merge(g, extra));
    // var api = app.MapApiV1(): an extension method that returns the group it made
    const made = (mappers.get(call.name) || []).find(m => m.body && paramsOf(m)[0]?.extends);
    if (made) {
      const skel = getSkeleton(made.file);
      const r = [...skel.slice(...made.body).matchAll(/\breturn\s+/g)].pop();
      const at = r ? made.body[0] + r.index + r[0].length : skel[made.body[0]] !== '{' ? made.body[0] : -1;
      const first = paramsOf(made)[0].name;
      if (at !== -1 && skel.slice(at, at + 200).match(/^\w+/)?.[0] !== first) {
        const key = `${relOf(made.file)}:${at}:returned`;
        if (busy.has(key)) return groups;
        busy.add(key);
        try { return groupsAt(made.file, at, endOfExpression(skel, at)); } finally { busy.delete(key); }
      }
    }
    return groups;
  };
  /** Where a name is assigned, and where a statement starts with it: name -> [{ at, end }], once per file. */
  const indexMemo = new Map();
  const indexOf = (file) => {
    if (!indexMemo.has(file)) {
      const skel = getSkeleton(file);
      const put = (map, name, x) => { if (!map.has(name)) map.set(name, []); map.get(name).push(x); };
      const assigned = new Map();
      const statements = new Map();
      for (const m of skel.matchAll(/(?<![\w.])([A-Za-z_]\w*)\s*=(?![=>])\s*/g)) put(assigned, m[1], { at: m.index, end: m.index + m[0].length });
      for (const m of skel.matchAll(/(?<=(?:^|[;{})]|=>)\s*)([A-Za-z_]\w*)\s*(?=\.)/g)) if (!/^\s*\.\s*Map[A-Z]/.test(skel.slice(m.index + m[0].length, m.index + m[0].length + 20))) put(statements, m[1], { at: m.index, end: m.index + m[0].length });
      indexMemo.set(file, { assigned, statements });
    }
    return indexMemo.get(file);
  };
  /** The last one before `at` and not before `from`. */
  const lastBefore = (list = [], at, from) => {
    let lo = 0;
    let hi = list.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (list[mid].at < at) lo = mid + 1; else hi = mid; }
    return lo && list[lo - 1].at >= from ? list[lo - 1] : null;
  };
  /** Name(app) inside a class means the method of that class, when it has one. */
  const leadsTo = (site, method) => {
    if (site.dot !== -1) return true;
    const around = enclosing(site.file, site.at)?.type;
    return !around || around.name === method.type.name || !partsOf(around).some(t => t.methods.some(m => m.name === method.name));
  };
  const variable = (file, name, at) => {
    const skel = getSkeleton(file);
    const method = enclosing(file, at);
    const scope = method ? method.body : [0, skel.length];
    const decl = lastBefore(indexOf(file).assigned.get(name), at, scope[0]);
    const key = `${relOf(file)}:${name}:${decl ? decl.at : `p${scope[0]}`}`;
    if (valueMemo.has(key)) return valueMemo.get(key);
    if (busy.has(key)) return [ROOT];
    busy.add(key);
    let out = [ROOT];
    try {
      if (decl) {
        const from = decl.end;
        out = groupsAt(file, from, endOfExpression(skel, from));
      } else if (method) {
        const params = paramsOf(method);
        const i = params.findIndex(p => p.name === name);
        if (i !== -1) {
          const isExtension = params[0]?.extends;

          const sites = (callSites.get(method.name) || []).filter(s => leadsTo(s, method)).flatMap(s => {
            const sk = getSkeleton(s.file);
            const args = splitArgs(sk, s.open + 1, s.close);
            const viaDot = isExtension && s.dot !== -1 && !(typeNamed((sk.slice(Math.max(0, s.dot - 80), s.dot).match(/(\w+)\s*$/) || [])[1] || '', s.file)?.name === method.type.name);
            if (viaDot && i > 0 && !args[i - 1]) return [];
            const values = viaDot && i === 0 ? groupsAt(s.file, receiverStart(sk, s.dot), s.dot) : args[viaDot ? i - 1 : i] ? groupsAt(s.file, ...args[viaDot ? i - 1 : i]) : [];
            // .RequireAuthorization() behind the call applies to what the method returns
            const returned = getSkeleton(method.file).slice(...method.body).match(/\breturn\s+(\w+)\s*;/)?.[1];
            let gs = values;
            if (!returned || returned === name) for (const call of chainFrom(s.file, s.close + 1)) {
              if (/^Map[A-Z]/.test(call.name)) break;
              const extra = conventionCall(s.file, call, `${method.name}().RequireAuthorization() where the endpoints are mapped`);
              if (extra && returned === name) gs = gs.map(g => merge(g, extra));
            }
            return gs;
          });
          const seen = new Set();
          out = sites.filter(g => { const k = `${g.prefix}:${g.guard?.state}:${g.anonymous}`; if (seen.has(k)) return false; seen.add(k); return true; }).slice(0, 20);
          if (!out.length) out = [ROOT];
        }
      }
      // group.RequireAuthorization(); as a statement covers every endpoint of the group
      for (const { at: stated, end: from } of indexOf(file).statements.get(name) || []) {
        if (stated < scope[0] || stated > scope[1] || (decl && from < decl.at)) continue;
        const sometimes = branchesAround(skel, decl ? decl.at : scope[0], from).length > 0 || [...skel.slice(decl ? decl.at : scope[0] + 1, from)].reduce((d, ch) => d + (ch === '{' ? 1 : ch === '}' ? -1 : 0), 0) > 0;
        for (const call of chainFrom(file, from)) {
          if (/^Map[A-Z]/.test(call.name)) break;
          const extra = conventionCall(file, call, `.RequireAuthorization() on group ${name}`);
          if (extra) out = out.map(g => merge(g, sometimes && extra.state ? verdict('unknown', `authorization is added to group ${name} in some cases`) : extra));
        }
      }
      // The group the method returns: what callers chain behind the call covers it
      if (decl && method) {
        const returned = skel.slice(...method.body).match(/\breturn\s+(\w+)\s*;/)?.[1];
        if (returned === name && paramsOf(method).some(p => BUILDER.test(p.type))) {
          const sites = (callSites.get(method.name) || []).filter(s => leadsTo(s, method));
          const extras = sites.map(s => chainFrom(s.file, s.close + 1).filter(c => !/^Map[A-Z]/.test(c.name)).map(c => conventionCall(s.file, c, `${method.name}().RequireAuthorization() where the endpoints are mapped`)).find(Boolean) || null);
          if (extras.length && extras.every(Boolean)) out = out.map(g => merge(g, extras.find(x => x.anonymous) || extras.find(x => x.state === 'unknown') || extras[0]));
          else if (extras.some(x => x?.state)) out = out.map(g => merge(g, verdict('unknown', `${method.name}() is mapped with authorization in some places only`)));
        }
      }
      out = out.map(g => (g.guard?.evidence === '.RequireAuthorization() on the group' ? { ...g, guard: verdict('protected', `.RequireAuthorization() on group ${name}`) } : g));
    } finally { busy.delete(key); }
    valueMemo.set(key, out);
    return out;
  };

  const scanMinimal = (file) => {
    const skel = getSkeleton(file);
    for (const c of skel.matchAll(/\.\s*(MapGet|MapPost|MapPut|MapDelete|MapPatch|MapMethods|MapHub|Map)\s*(?:<\s*(?:\w+\.)*(\w+)[^()]*>)?\s*\(/g)) {
      const open = c.index + c[0].length - 1;
      const close = balancedRange(skel, open, skel.length)[1];
      const args = argsOf(file, [open + 1, close]);
      const at = args.named.get('pattern') || args.positional[0];
      if (!at) continue;
      const start = receiverStart(skel, c.index);
      const verbName = c[1].slice(3).toUpperCase();
      const handler = args.named.get('handler') || args.positional[verbName === 'METHODS' ? 2 : 1];
      if (verbName === 'HUB' ? !c[2] : !handler) continue;
      const handlerText = handler ? skel.slice(...handler) : '';
      if (verbName === '') {
        // app.Map("/x", branch => branch.Run(...)) is a pipeline, mapper.Map(a, b) is not about routes
        if (!/^[$@]*"/.test(getCode(file).slice(...at)) || /^\(?\s*(\w+)\s*\)?\s*=>\s*\{?\s*\1\s*\.\s*(?:Use|Run|Map)/.test(handlerText)) continue;
      }
      const text = looseText(file, ...at);
      if (text === null && !/\S/.test(skel.slice(...at))) continue;
      const verbs = verbName === 'METHODS' ? textsOf(file, ...(args.named.get('httpmethods') || args.positional[1] || [0, 0])).map((v, i, all) => (v || [...skel.slice(...(args.named.get('httpmethods') || args.positional[1])).matchAll(/\bHttpMethods?\.(\w+)/g)][all.length === 1 ? 0 : i]?.[1] || 'ANY').toUpperCase()) : verbName === 'HUB' ? ['WS'] : [verbName || 'ANY'];

      // What stands at the endpoint: chained calls, attributes of the lambda, attributes of a named handler
      let onEndpoint = { ...ROOT };
      for (const call of chainFrom(file, close + 1)) onEndpoint = merge(onEndpoint, conventionCall(file, call, '.RequireAuthorization() on endpoint'));
      const attrs = [];
      if (handler) {
        if (/[[,]\s*Authorize\b/.test(handlerText)) attrs.push(verdict('protected', '[Authorize] on the handler'));
        if (/[[,]\s*AllowAnonymous\b/.test(handlerText)) attrs.push({ anonymous: true });
        const ref = handlerText.trim().match(/^(?:(?:\w+\.)*(\w+)\.)?(\w+)$/);
        if (ref) {
          const owner = ref[1] ? typeNamed(ref[1], file) : enclosing(file, c.index)?.type;
          const target = owner ? partsOf(owner).flatMap(t => t.methods).find(m => m.name === ref[2]) : null;
          if (target) attrs.push(...target.attributes.map(a => accessOf(a, target.type.file)));
        }
      }
      if (verbName === 'HUB') { const hub = typeNamed(c[2], file); if (hub) attrs.push(...lineage(hub).flatMap(t => t.attributes.map(a => accessOf(a, t.file)))); }
      const own2 = strongest(attrs);
      if (own2.anonymous) onEndpoint.anonymous = true;
      if (own2.guard) onEndpoint = merge(onEndpoint, own2.guard);

      const global = globalGuard(file, false);
      const inside = handler && /=>\s*\{/.test(handlerText) ? checkedFirst(file, bodyOfLambda(file, handler)) : false;
      for (const group of groupsAt(file, start, c.index)) {
        const guard = onEndpoint.guard?.state === 'protected' ? onEndpoint.guard : group.guard?.state === 'protected' ? group.guard : onEndpoint.guard || group.guard;
        const anonymous = onEndpoint.anonymous || group.anonymous;
        const path = plain(group.prefix ? joinUrl(group.prefix, text ?? '{pattern}') : text || '/');
        let auth = 'unprotected';
        let evidence = 'no .RequireAuthorization()';
        if (anonymous) {
          evidence = '.AllowAnonymous()';
          if (/filter/.test(guard?.evidence || '')) { auth = 'unknown'; evidence += `, but ${guard.evidence} may still refuse`; }
        } else if (guard?.state === 'protected') { auth = 'protected'; evidence = guard.evidence; } else if (global?.state === 'protected') { auth = 'protected'; evidence = `fallback authorization policy (${global.by})`; } else if (inside) { auth = 'protected'; evidence = 'the handler refuses callers who are not signed in'; } else if (guard || global || middlewareOf(file)) { auth = guard || global ? 'unknown' : middlewareOf(file).state; evidence = (guard || global || middlewareOf(file)).evidence; }
        for (const verb of verbs) {
          const route = list(file, start, verb, path, verbName === 'HUB' ? 'SignalR' : 'ASP.NET Core Minimal API', auth, evidence);
          if (!route || auth === 'protected') continue;
          const admin = ADMIN_ROUTE_PATTERNS.some(p => p.test(path)) || /admin/i.test(path);
          if (admin) finding(route, { ruleId: 'AUTH-001', severity: 'CRITICAL' }, `ASP.NET Core Minimal API Admin Route Missing RequireAuthorization: ${verb} ${path}`, `Minimal API endpoint "${verb} ${path}" contains administrative keywords but lacks .RequireAuthorization(), allowing unauthenticated access.`, `Chain .RequireAuthorization() to the endpoint mapping: app.${c[1]}('${path}', ...).RequireAuthorization();`);
          else if (auth === 'unknown') continue;
          else if (UPLOAD.test(handlerText) || UPLOAD_CALL.test(handlerText)) finding(route, { ruleId: 'AUTH-008', severity: 'HIGH' }, `Unauthenticated File Upload Minimal API: ${verb} ${path}`, `Minimal API endpoint "${verb} ${path}" accepts file uploads without requiring authentication.`, 'Chain .RequireAuthorization() to the upload endpoint.');
          else if (['POST', 'PUT', 'DELETE'].includes(verb) && !PUBLIC.test(path)) finding(route, { ruleId: 'AUTH-002', severity: 'HIGH' }, `State-Modifying ASP.NET Core Minimal API Without Authorization: ${verb} ${path}`, `State-altering Minimal API "${verb} ${path}" lacks .RequireAuthorization(). Anonymous users can invoke mutations.`, 'Chain .RequireAuthorization() to the endpoint.');
        }
      }
    }
  };

  const seenTypes = new Set();
  for (const f of own) {
    for (const t of csTypesOf(f)) {
      if (!isController(t) || partsOf(t).some(p => seenTypes.has(p))) continue;
      seenTypes.add(t);
      scanController(t);
    }
    if (/\bMap(?:Get|Post|Put|Delete|Patch|Methods|Hub)?\s*[<(]/.test(getSkeleton(f) || '')) scanMinimal(f);
    ctx.routedFiles?.add(f);
  }
  return findings;
}
