import { getCode, getSkeleton, isTestSource, lineAt, balancedRange } from '../../utils/fileContext.js';
import { AUTH_IDENT } from '../authContext.js';
import { relOf } from './jsSource.js';
import { basesOf, methodsOf, pyArgs, pyBody, pyNames, pyText } from './pySource.js';
import { createReporter, joinUrl } from './report.js';

/**
 * Django Ninja, and the controllers of Django Ninja Extra.
 *
 * `auth=` of the operation wins over that of its router, of the routers around it, and of the API;
 * `auth=None` opens it again. An authenticator counts when it can say no: one that returns whatever token
 * it was given lets everybody in.
 */

const FIX = 'Pass auth= to the operation, its Router(...) or NinjaAPI(...), for example auth=django_auth or an HttpBearer class whose authenticate() looks the token up.';
const NINJA = /^[ \t]*(?:from|import)[ \t]+ninja(?:_extra)?\b/m;
const BUILT_IN = /^(?:django_auth\w*|SessionAuth\w*|(?:Async)?JWT\w*Auth\w*|JWTAuth|APIKeyAuth|\w*TokenAuth)$/;
const VERB = /^(?:get|post|put|patch|delete|api_operation)$/;
const OPEN = { state: 'open' };

export function scanDjangoNinja(files, ctx) {
  const all = files.filter(f => f.ext === '.py');
  if (!all.some(f => NINJA.test(getSkeleton(f) || ''))) return [];
  const own = all.filter(f => !isTestSource(f.relative));
  const names = pyNames(all);
  const extraAuth = ctx.project?.extraAuth || null;
  const { route, findings } = createReporter(ctx);
  const textAt = (file, a) => getSkeleton(file).slice(a.from, a.to);

  /** True when a class is, or is made from, one whose name matches. */
  const isA = (file, name, wanted, depth = 0) => {
    if (depth > 5) return false;
    if (wanted.test(name.split('.').pop())) {
      const hit = names.lookup(file, name);
      if (!hit || !hit.file) return true;
    }
    const hit = names.lookup(file, name);
    return hit?.kind === 'class' && basesOf(getSkeleton(hit.file), hit.at).some(b => isA(hit.file, b, wanted, depth + 1));
  };

  /** Whether a function given as an authenticator can say no. */
  const canRefuse = (file, at) => {
    const { skel } = pyBody(file, at);
    if (/\breturn[ \t]+(?:\w+[ \t]+or[ \t]+)?AnonymousUser\b/.test(skel)) return false;
    // return request.headers.get("X-User"): any value will do
    const all = [...skel.matchAll(/\breturn\b[ \t]*([^\n]*)/g)].map(m => m[1].trim());
    if (all.length && !/\bif\b|\braise\b|\bassert\b/.test(skel) && all.every(t => /^request\.(?:headers|META|GET|POST|COOKIES)\b(?:\.get\([^()]*\)|\[[^\]]*\])$/.test(t))) return false;
    // return row.user if row else "guest": everybody gets a value that counts as signed in
    const SOME = /^(?:True|[1-9]\d*|(['"]).+\1)$/;
    const no = /\b(?:raise|assert)\b|\breturn[ \t]*(?:None|False)?[ \t]*$|\belse[ \t]+(?:None|False)\b/m.test(skel) || /\b(?:decode|verify|check|validate|authenticate)\w*[ \t]*\(/.test(skel);
    const lastLine = skel.trimEnd().split('\n').pop();
    const ends = /^[ \t]*return[ \t]+(?:.*\belse[ \t]+)?([^\n]+?)[ \t]*$/.exec(lastLine);
    const base = Math.min(...skel.split('\n').slice(1).filter(l => l.trim()).map(l => l.search(/\S/)));
    if (!no && ends && SOME.test(ends[1]) && (lastLine.search(/\S/) === base || !skel.includes('\n'))) return false;
    if (/\bif\b|\braise\b|\bassert\b|\bfor\b|\btry\b/.test(skel)) return true;
    const returned = [...skel.matchAll(/\breturn\b[ \t]*([^\n]*)/g)].map(m => m[1].trim());
    if (!returned.length) return /\bpass\b|\.\.\./.test(skel) ? false : true;
    const simple = (t) => /^(?:True|1|(['"]).*\1|\w+)$/.test(t) && !/^(?:None|False)$/.test(t);
    // user = lookup(token); return user
    return !returned.every(t => simple(t) && !new RegExp(`\\b${t}[ \\t]*=[^=\\n]*\\(`).test(skel)) || /\b(?:decode|verify|check|validate|authenticate)\w*[ \t]*\(/.test(skel);
  };

  /** if len(key) == 32: return key, or except: return {"anon": True}: it can say no, but not to everybody it should */
  const verdictOf = (file, at) => (!canRefuse(file, at) ? 'open' : ctx.project?.pyDependencies?.isLoose(file, at) ? 'other' : 'checked');

  /** What `auth=` stands for: { state: 'checked' | 'open' | 'other', label }. */
  const authOf = (file, a, depth = 0) => {
    // [*API_AUTH, django_auth]
    const star = textAt(file, a).match(/^\*\s*/);
    if (star) return authOf(file, { ...a, from: a.from + star[0].length }, depth + 1);
    const text = textAt(file, a).trim();
    const label = text.replace(/\s+/g, ' ').slice(0, 60);
    if (text === 'None') return { ...OPEN, label: 'auth=None' };
    if (depth > 5 || !text) return { state: 'other', label };
    if (/^[[(]/.test(text)) {
      // One of them is enough to get in
      const list = pyArgs(getSkeleton(file), a.from + textAt(file, a).search(/[[(]/)).map(x => authOf(file, x, depth + 1));
      if (!list.length) return { ...OPEN, label };
      return { state: list.some(x => x.state === 'open') ? 'open' : list.every(x => x.state === 'checked') ? 'checked' : 'other', label };
    }
    if (/^lambda\b/.test(text)) return { state: /:\s*(?:True|1|request)\s*$/.test(text) ? 'open' : /\buser\b|\bis_\w+|==|\bin\b|token|key|session/i.test(text) ? 'checked' : 'other', label };
    const head = text.match(/^([\w.]+)\s*(\()?/);
    if (!head || (head[2] && balancedRange(getSkeleton(file), getSkeleton(file).indexOf('(', a.from), getSkeleton(file).length)[1] < a.to - 1)) return { state: 'other', label };
    if (extraAuth && extraAuth.test(text)) return { state: 'checked', label };
    const last = head[1].split('.').pop();
    const hit = names.lookup(file, head[1]);
    if (!hit || !hit.file) return { state: BUILT_IN.test(last) ? 'checked' : 'other', label };
    if (hit.kind === 'value') return { ...authOf(hit.file, hit, depth + 1), label };
    if (hit.kind === 'def') return { state: head[2] ? 'other' : verdictOf(hit.file, hit.at), label };
    // An instance of a class of the project: its authenticate(), or that of the class it is made from
    let at = hit;
    for (let i = 0; i < 5 && at?.kind === 'class'; i++) {
      const skel = getSkeleton(at.file);
      const method = methodsOf(skel, at.at);
      const def = method.get('authenticate') ?? (method.has('__call__') ? method.get('__call__') : undefined);
      if (def !== undefined) return { state: verdictOf(at.file, def), label };
      const from = at.file;
      const bases = basesOf(skel, at.at);
      if (bases.some(b => BUILT_IN.test(b.split('.').pop()) && !names.lookup(from, b)?.file)) return { state: 'checked', label };
      at = bases.map(b => names.lookup(from, b)).find(b => b?.kind === 'class');
    }
    return { state: 'other', label };
  };

  // Every NinjaAPI(...) and Router(...) that has a name: { file, name, api, auth, mounts: [{ parent, prefix, auth }] }
  const nodes = new Map();
  const keyOf = (file, name) => `${relOf(file)}#${name}`;
  for (const file of own) {
    const skel = getSkeleton(file) || '';
    if (!/\b(?:\w*NinjaAPI|\w*NinjaExtraAPI|\w*Router|\w*API\w*)\s*\(/.test(skel)) continue;
    for (const m of skel.matchAll(/^[ \t]*(\w+)[ \t]*(?::[^=\n]+)?=[ \t]*([\w.]+)[ \t]*\(/gm)) {
      const api = /API/.test(m[2]) && isA(file, m[2], /^Ninja(?:Extra)?API$/);
      const from = names.importsOf(file).get(m[2].split('.')[0])?.spec || '';
      const router = !api && /Router/.test(m[2]) && (/^ninja/.test(from) || (names.lookup(file, m[2])?.file && isA(file, m[2], /^Router$/) && !/fastapi|rest_framework/.test(from)));
      if (!api && !router) continue;
      const args = pyArgs(skel, m.index + m[0].length - 1);
      const auth = args.find(a => a.name === 'auth');
      nodes.set(keyOf(file, m[1]), { file, name: m[1], api, auth: auth ? authOf(file, auth) : null, mounts: [] });
    }
  }
  const apis = [...nodes.values()].filter(n => n.api);
  const nodeAt = (file, dotted) => {
    const key = nodes.get(keyOf(file, dotted));
    if (key) return key;
    const hit = names.lookup(file, dotted);
    return hit?.file ? nodes.get(keyOf(hit.file, hit.name)) || null : null;
  };

  // path("api/", api.urls)
  for (const file of own) {
    const skel = getSkeleton(file) || '';
    for (const m of skel.matchAll(/(?<![\w.])(?:re_)?path\s*\(/g)) {
      const args = pyArgs(skel, m.index + m[0].length - 1);
      const to = args[1] && textAt(file, args[1]).match(/^([\w.]+)\.urls$/);
      const node = to && nodeAt(file, to[1]);
      if (node?.api && node.prefix === undefined) node.prefix = (pyText(file, args[0]) || '').replace(/^\^|\$$/g, '');
    }
  }

  // parent.add_router("/orders", orders.router, auth=...)
  for (const file of own) {
    const skel = getSkeleton(file) || '';
    for (const m of skel.matchAll(/(?<![\w.])([\w.]+)\.add_router\s*\(/g)) {
      const args = pyArgs(skel, m.index + m[0].length - 1);
      const plain = args.filter(a => !a.name);
      const target = args.find(a => a.name === 'router') || plain[1];
      const prefix = pyText(file, args.find(a => a.name === 'prefix') || plain[0]);
      if (!target) continue;
      // def register(api): api.add_router(...): the only API there is
      const parent = nodeAt(file, m[1]) || (apis.length === 1 && /^\w*api\w*$/i.test(m[1]) ? apis[0] : null);
      const dotted = pyText(file, target);
      const module = dotted && names.moduleAt(dotted.replace(/\.\w+$/, ''), file);
      const child = dotted ? module && nodeAt(module, dotted.split('.').pop()) : nodeAt(file, textAt(file, target));
      if (!child) continue;
      const auth = args.find(a => a.name === 'auth');
      child.mounts.push({ parent, prefix: prefix || '', auth: auth ? authOf(file, auth) : null });
    }
  }

  /** Where a router ends up: [{ prefix, auth: verdict | null, known }]. */
  const placesOf = (node, depth = 0) => {
    if (node.api) return [{ prefix: node.prefix || '', auth: node.auth, known: true }];
    if (!node.mounts.length || depth > 6) return [{ prefix: '', auth: node.auth, known: false }];
    return node.mounts.flatMap(m => (m.parent ? placesOf(m.parent, depth + 1) : [{ prefix: '', auth: null, known: false }])
      .map(p => ({ prefix: joinUrl(p.prefix, m.prefix), auth: m.auth || node.auth || p.auth, known: p.known })));
  };

  /** The view turns the caller away by itself: a decorator, or a test of request.user / request.auth. */
  const REFUSAL = /\braise\s+(?:[\w.]*\.)?(?:HttpError|HTTPError|HTTPException|APIException)\s*\(\s*(?:status_code\s*=\s*)?(?:40[13]|HTTPStatus\.(?:UNAUTHORIZED|FORBIDDEN))\b|\braise\s+[\w.]*(?:PermissionDenied|Unauthori[sz]ed|NotAuthenticated|AuthenticationError|AuthorizationError|Forbidden)\w*|\breturn\s+(?:40[13]\b|[^\n]*\bstatus\s*=\s*40[13]\b|HttpResponseForbidden\b)/;
  const ASKS = /\bif\s+(?:not\s+(?:request\.(?:user\.(?:is_authenticated|is_staff|is_superuser|is_active|has_perms?)|user\b|auth\b)|user(?:\.is_\w+)?\b)|request\.user\.is_anonymous|request\.user\s*(?:is\s+None|==\s*None)|[^\n:]*\bor\s+not\s+request\.user\.is_authenticated)/g;
  const inView = (file, at, depth = 0) => {
    const { skel } = pyBody(file, at);
    for (const m of skel.matchAll(ASKS)) {
      const line = skel.slice(m.index).split('\n')[0];
      if (/\sand\s/.test(line)) continue;
      if (REFUSAL.test(skel.slice(m.index).split('\n').slice(0, 6).join('\n'))) return { state: 'checked' };
    }
    if (depth > 2) return null;
    // require_staff(request): a function of the project that does the same
    for (const m of skel.matchAll(/^[ \t]+(?:\w+[ \t]*=[ \t]*|return[ \t]+)?(?:await[ \t]+)?([\w.]+)[ \t]*\([ \t]*request\b/gm)) {
      const hit = names.lookup(file, m[1]);
      if (hit?.kind === 'def' && inView(hit.file, hit.at, depth + 1)?.state === 'checked') return { state: 'checked', helper: `${m[1]}()` };
      if (AUTH_IDENT.test(m[1]) && !/optional|maybe/i.test(m[1])) return { state: 'other', helper: `${m[1]}()` };
    }
    return null;
  };
  const DECORATOR = /^@(?:[\w.]*\.)?(?:login_required|permission_required|staff_member_required|user_passes_test|superuser_required)\b/;

  const emit = (file, at, method, path, place, auth, view, framework = 'Django Ninja') => {
    const line = lineAt(getCode(file), at);
    let state;
    if (view?.state === 'checked') state = { auth: 'protected', evidence: `auth check in view${view.helper ? `: ${view.helper}` : ''}` };
    else if (auth?.state === 'checked') state = { auth: 'protected', evidence: `auth=${auth.label}` };
    else if (auth?.state === 'other') state = { auth: 'unknown', evidence: `auth=${auth.label} could not be shown to turn anybody away` };
    else if (view) state = { auth: 'unknown', evidence: `${view.helper} may check the caller` };
    else if (!auth && !place.known) state = { auth: 'unknown', evidence: 'the router is added to an API in a way that could not be read' };
    else state = { auth: 'unprotected', evidence: !auth ? 'no auth= on the operation, its router or the API' : auth.label === 'auth=None' ? 'auth=None' : `auth=${auth.label} accepts everybody` };
    route({ file, line, framework, method, path: joinUrl(place.prefix, path), ...state, fix: FIX });
  };
  /** The def under a decorator, and what stands between the two. */
  const viewUnder = (skel, close) => {
    const def = /(?:^|\n)[ \t]*(?:async[ \t]+)?def[ \t]+\w+/g;
    def.lastIndex = close;
    const m = def.exec(skel);
    if (!m || m.index - close > 4000) return null;
    return { at: m.index + m[0].lastIndexOf('def'), between: skel.slice(close + 1, m.index + 1) };
  };

  for (const file of own) {
    const skel = getSkeleton(file) || '';
    if (!skel.includes('@')) continue;
    for (const m of skel.matchAll(/^([ \t]*)@([\w.]+)\.(\w+)[ \t]*\(/gm)) {
      if (!VERB.test(m[3])) continue;
      const node = nodeAt(file, m[2]);
      if (!node) continue;
      ctx.routedFiles?.add(file);
      const open = m.index + m[0].length - 1;
      const args = pyArgs(skel, open);
      const plain = args.filter(a => !a.name);
      const listed = m[3] === 'api_operation';
      const path = pyText(file, args.find(a => a.name === 'path') || plain[listed ? 1 : 0]);
      if (path === null) continue;
      const methods = listed ? [...getCode(file).slice(plain[0].from, plain[0].to).matchAll(/['"](\w+)['"]/g)].map(x => x[1].toUpperCase()) : [m[3].toUpperCase()];
      const given = args.find(a => a.name === 'auth');
      const auth = given && textAt(file, given).trim() !== 'NOT_SET' ? authOf(file, given) : null;
      const view = viewUnder(skel, balancedRange(skel, open, skel.length)[1]);
      const guard = !view ? null : view.between.split('\n').some(l => DECORATOR.test(l.trim())) ? { state: 'checked', helper: 'decorator' } : inView(file, view.at);
      for (const place of placesOf(node)) for (const method of methods) emit(file, m.index + m[1].length, method, path, place, auth || place.auth, guard);
    }

    // Django Ninja Extra: @api_controller('/orders', auth=JWTAuth(), permissions=[IsAuthenticated])
    for (const c of skel.matchAll(/^@api_controller[ \t]*(\()?/gm)) {
      const args = c[1] ? pyArgs(skel, c.index + c[0].length - 1) : [];
      const after = c[1] ? balancedRange(skel, c.index + c[0].length - 1, skel.length)[1] + 1 : c.index + c[0].length;
      const cls = skel.slice(after).match(/^\s*(?:@[^\n]*\n\s*)*class[ \t]+\w+/);
      if (!cls) continue;
      ctx.routedFiles?.add(file);
      const prefix = pyText(file, args.find(a => a.name === 'prefix_or_class' || a.name === 'prefix') || args.find(a => !a.name)) || '';
      const permitted = (list, method) => {
        const found = list.find(a => a.name === 'permissions');
        if (!found) return null;
        const text = textAt(file, found);
        if (/\bIsAuthenticated\b|\bIsAdminUser\b|\bIsStaff\w*|\bIsSuper\w*/.test(text) && !/\|/.test(text)) return { state: 'checked', label: 'permissions' };
        if (/\bIsAuthenticatedOrReadOnly\b/.test(text)) return method === 'GET' ? OPEN : { state: 'checked', label: 'permissions' };
        return /^\[\s*(?:[\w.]*AllowAny\s*,?\s*)?\]$/.test(text) ? OPEN : { state: 'other', label: text.slice(0, 60) };
      };
      const given = args.find(a => a.name === 'auth');
      const api = apis.length === 1 ? apis[0] : null;
      const place = { prefix: joinUrl(api?.prefix, prefix), known: apis.length > 0 };
      const start = after + cls[0].lastIndexOf('class');
      const stop = start + ((skel.slice(start + 1).search(/\n(?=[^\s)\]}])/) + 1 || skel.length - start));
      for (const m of skel.slice(start, stop).matchAll(/^[ \t]+@(?:http_|route\.)(get|post|put|patch|delete)[ \t]*\(/gm)) {
        const open = start + m.index + m[0].length - 1;
        const list = pyArgs(skel, open);
        const method = m[1].toUpperCase();
        const path = pyText(file, list.find(a => a.name === 'path') || list.find(a => !a.name)) || '';
        const own = list.find(a => a.name === 'auth');
        const auth = own ? authOf(file, own) : given ? authOf(file, given) : api?.auth || null;
        const allowed = permitted(list, method) || permitted(args, method);
        const view = viewUnder(skel, balancedRange(skel, open, skel.length)[1]);
        const best = auth?.state === 'checked' || !allowed || allowed.state === 'open' ? auth : allowed;
        emit(file, start + m.index, method, path, place, best, view ? inView(file, view.at) : null, 'Django Ninja');
      }
    }
  }
  return findings;
}
