import { pyFunctionBody } from './authContext.js';
import { balancedRange } from '../utils/fileContext.js';
import { statements } from './fastapiBodies.js';
import { splitAt } from './djangoUrls.js';

/**
 * What the code in front of a Django view does with somebody who has not signed in: dispatch() of a mixin,
 * middleware of the project, a decorator. The statements are followed for such a caller; a condition that
 * cannot be told is taken both ways.
 *
 *   closed  every way ends in a refusal        maybe  some ways do, or that cannot be told
 *   open    the view runs, and nothing asked who is calling
 */
const OR = /(?<=[\s)])or(?=[\s(])/y;
const AND = /(?<=[\s)])and(?=[\s(])/y;
const REFUSES = /(?:^|\.)(?:redirect\w*|HttpResponse(?:Redirect|PermanentRedirect|Forbidden|NotAllowed|NotFound|BadRequest)|handle_no_permission|permission_denied|login_required_response|HttpResponseUnauthorized)\s*\(/;
const DENIED = /\bstatus(?:_code)?\s*=\s*(?:[\w.]*_)?(?:401|403|302)\b|\bHTTP_40[13]_/;
const FLAG = /^(?:is_authenticated|is_staff|is_superuser|is_active|pk|id|is_verified\(\s*\))$/;
/** What Django's AnonymousUser has as well */
const OF_ANYBODY = /^(?:id|pk|username|is_\w+|groups|user_permissions|get_\w+|has_\w+|save|delete|set_password|check_password)\b/;
const AUTHISH = /user|auth|token|api_?key|session|login|logged|signed|perm|credential|secret|signature|password|role|staff|admin|cookie|forbidden|unauthorized|denied|40[13]\b/i;
const MAX_STEPS = 400;

const strip = (x, part) => { let y = x; while (y.skel[0] === '(' && balancedRange(y.skel, 0, y.skel.length)[1] === y.skel.length - 1 && splitAt(y.skel, /,/y, 1, y.skel.length - 1).length === 1) y = part(y, 1, y.skel.length - 1); return y; };

export function createCallers({ infoOf, resolveChain, classHierarchy, classMethodIndex, classAttr, urls, isSetValue = () => false }) {
  const { part, split, callOf, textOf, elements } = urls;

  /** The body of a function or method: { list, x } where x(s) gives the text of a statement */
  const bodyOf = (code, skel, at, info, index) => {
    const body = pyFunctionBody(skel, at);
    const start = skel.indexOf(body, at);
    if (start === -1 || !body || body.length > 20_000) return null;
    return { list: statements(skel, start + 1, start + body.length), x: (from, text) => ({ skel: text, code: code.slice(from, from + text.length), info, index: index + from, vars: null }), params: (skel.slice(at, start).match(/\(([\s\S]*)\)/)?.[1] || '').split(',').map(p => p.trim().match(/^\*{0,2}\w+/)?.[0]).filter(Boolean) };
  };
  const methodOf = (cls, name) => {
    const owner = classHierarchy(cls).find(c => classMethodIndex(c, name) !== -1);
    if (!owner) return null;
    const body = bodyOf(owner.bodyCode, owner.bodySkel, classMethodIndex(owner, name), infoOf(owner.rel), 0);
    return body && { ...body, owner };
  };
  const functionOf = (def) => { const info = infoOf(def.rel); return bodyOf(info.code, info.skeleton, info.skeleton.indexOf('def', def.index), info, 0); };

  /** st: { self, route, passes, asked, steps, depth, vars } */
  const truth = (x0, st) => {
    const x = strip(x0, part);
    const { skel } = x;
    if (++st.steps.n > MAX_STEPS) return null;
    const or = split(x, OR);
    if (or.length > 1) { const all = or.map(p => truth(p, st)); return all.includes(true) ? true : all.includes(null) ? null : false; }
    const and = split(x, AND);
    if (and.length > 1) { let out = true; for (const p of and) { const v = truth(p, st); if (v === false) return false; if (v === null) out = null; } return out; }
    if (/^not\b/.test(skel)) { const v = truth(part(x, 3, skel.length), st); return v === null ? null : !v; }
    if (/^(?:True|False|None)$/.test(skel)) return skel === 'True';
    if (/^bool\s*\(/.test(skel)) { const call = callOf(x); if (call) return truth(call.args[0], st); }
    const asks = (v) => { st.asked.yes = true; return v; };
    const user = /^((?:self\.)?request\.user|\w+)\.(.+)$/s.exec(skel);
    if (user && isUser(user[1], st)) {
      const what = user[2].replace(/\s*(?:is\s+not\s+None|is\s+True|==\s*True)$/, '');
      if (what === 'is_anonymous') return asks(true);
      if (FLAG.test(what)) return asks(false);
      if (/^(?:is_authenticated|is_staff|is_superuser|is_active)\s*(?:is|==)\s*False$/.test(what) || /^(?:pk|id)\s+is\s+None$/.test(what)) return asks(true);
      if (/^groups\.filter\s*\([\s\S]*\)\.(?:exists|count|first)\s*\(\s*\)$/.test(what)) return asks(false);
      // user.profile.is_manager: AnonymousUser has no such attribute, so the test fails with an error
      if (!OF_ANYBODY.test(what)) return st.raises ? asks(false) : asks(null);
      if (/^has_(?:perms?|module_perms)\s*\(\s*[^\s)[(]/.test(what) || /^has_perms\s*\(\s*[[(]\s*[^\s\])]/.test(what)) return asks(false);
      return asks(null);
    }
    // order.owner == request.user: nothing belongs to somebody who is not signed in
    const same = /^([\w.]+(?:\(\s*\)[\w.]*)*)\s*(==|!=)\s*([\w.]+(?:\(\s*\)[\w.]*)*)$/.exec(skel);
    if (same && isUser(same[1], st) !== isUser(same[3], st)) return asks(same[2] === '!=');
    const key = aboutKey(x, st);
    if (key !== undefined) return key === null ? asks(null) : asks(key);
    if (/^(?:self\.)?request\.auth\b/.test(skel) && /^[\w.]+$/.test(skel)) return asks(false);
    if (/^(?:self\.)?request\.auth\s+is\s+None$/.test(skel)) return asks(true);
    if (/^isinstance\s*\(\s*(?:self\.)?request\.auth\s*,/.test(skel)) return asks(false);
    if (/^isinstance\s*\(\s*(?:self\.)?request\.user\s*,\s*AnonymousUser\s*\)$/.test(skel)) return asks(true);
    if (st.route?.method && /^(?:self\.)?request\.method\s+in\s+(?:\w+\.)*SAFE_METHODS$/.test(skel)) return /^(?:GET|HEAD|OPTIONS)$/.test(st.route.method);
    const known = aboutRoute(x, st);
    if (known !== undefined) return known;
    if (/^[a-z_]\w*$/i.test(skel)) { const v = st.vars.get(skel); return v ? truth(v, st) : null; }
    const call = callOf(x);
    if (call && st.depth < 5) {
      const own = /^self\.(\w+)$/.exec(call.name);
      const body = own ? st.self && methodOf(st.self, own[1]) : (() => { const f = resolveChain(call.name.split('.'), x.info); return f.kind === 'function' ? functionOf(f.def) : null; })();
      if (body) {
        const inner = { ...st, depth: st.depth + 1, vars: passed(body, call, x, st, Boolean(own)), out: [] };
        const falls = walk(body, body.list, inner);
        const said = inner.out.map(o => (o.kind === 'raise' ? 'raise' : o.x ? truth(o.x, { ...inner, vars: o.vars }) : false));
        if (falls) said.push(false);
        const real = said.filter(s => s !== 'raise');
        if (!real.length) return null;
        return real.every(s => s === real[0]) ? real[0] : null;
      }
    }
    if (AUTHISH.test(skel)) st.asked.yes = true;
    return null;
  };
  const passed = (body, call, x, st, method) => {
    const vars = new Map();
    const names = body.params.filter(p => !(method && /^(?:self|cls)$/.test(p)));
    call.args.forEach((a, i) => { const name = /^(\w+)\s*=(?!=)/.exec(a.skel); if (name) vars.set(name[1], urls.valueOf(a)); else if (names[i] && names[i] !== a.skel) vars.set(names[i], st.vars.get(a.skel) || a); });
    return vars;
  };
  const isUser = (name, st, depth = 0) => {
    if (/^(?:self\.)?request\.user$/.test(name)) return true;
    const v = st.vars.get(name);
    return Boolean(v && depth < 4 && (/^(?:self\.)?request\.user$/.test(v.skel) || (/^\w+$/.test(v.skel) && v.skel !== name && isUser(v.skel, st, depth + 1))));
  };
  /** request.headers.get("X-Api-Key"), also under a name: what a caller without a key cannot bring */
  const isKey = (x, st, depth = 0) => {
    const named = /^\w+$/.test(x.skel) ? st.vars.get(x.skel) : null;
    if (named) return depth < 4 && isKey(strip(named, part), st, depth + 1);
    const m = /^(?:self\.)?request\.(?:headers|META)\s*(?:\.get\s*\(|\[)\s*['"]([\w-]+)['"][^()[\]]*[)\]]$/.exec(x.code.trim());
    return Boolean(m && /authorization|token|key|secret|signature/i.test(m[1]) && !/csrf|xsrf|idempotency/i.test(m[1]));
  };
  /** Does what the request brings equal the secret, or stand in the table of keys? undefined when that is not asked */
  const aboutKey = (x, st) => {
    const { skel } = x;
    const same = /^([\s\S]+?)\s*(==|!=)\s*([\s\S]+)$/.exec(skel);
    const digest = /^(?:[\w.]+\.)?(?:compare_digest|constant_time_compare)\s*\(/.test(skel) && callOf(x)?.args;
    const sides = digest ? digest.slice(0, 2) : same && [part(x, 0, same[1].length), part(x, skel.length - same[3].length, skel.length)];
    if (sides?.length === 2) {
      const [a, b] = sides.map(v => strip(v, part));
      if (isKey(a, st) === isKey(b, st)) return undefined;
      const secret = (isKey(a, st) ? b : a).skel.trim();
      const name = /^(?:(?:\w+\.)*(?:settings|conf|config)\.)?([A-Za-z]\w*)$/.exec(secret);
      // compare_digest(None, ...) is an error
      return digest || (name && isSetValue(name[1])) ? Boolean(same && same[2] === '!=') : null;
    }
    const row = /^[\w.]+\.objects\.filter\s*\(/.test(skel) && /\)\.(?:exists|first|count)\s*\(\s*\)$/.test(skel) && !/[^\w.]or\s/.test(skel);
    if (!row) return undefined;
    const open = skel.indexOf('(');
    const args = split(part(x, open + 1, balancedRange(skel, open, skel.length)[1]), /,/y);
    return args.some(a => { const eq = /^\s*\w+\s*=(?!=)\s*/.exec(a.skel); return eq && isKey(strip(part(a, eq[0].length, a.skel.length), part), st); }) ? false : undefined;
  };
  /** A condition on the path or the name of the route; undefined when it is none */
  const aboutRoute = (x, st) => {
    if (!st.route) return undefined;
    const what = (text) => {
      const v = /^\w+$/.test(text) ? st.vars.get(text)?.skel : null;
      const t = v || text;
      if (/^(?:self\.)?request\.(?:path|path_info|get_full_path\(\))$/.test(t)) return 'path';
      if (/(?:^|\.)url_name$|^resolve\([^()]*\)\.url_name$/.test(t)) return 'name';
      if (/^request\.method$/.test(t)) return 'method';
      const field = /^(\w+)\.url_name$/.exec(t);
      return field ? 'name' : null;
    };
    const starts = /^([\w.()]+?)\.startswith\s*\(/.exec(x.skel);
    if (starts && what(starts[1]) === 'path') {
      const open = x.skel.indexOf('(', starts[1].length + 11);
      if (balancedRange(x.skel, open, x.skel.length)[1] !== x.skel.length - 1) return null;
      const arg = part(x, open + 1, x.skel.length - 1);
      const all = said(arg, st);
      return all ? any(all.map(p => begins(st.route.path, p))) : null;
    }
    const m = /^([\w.()]+?)\s*(not\s+in|in|==|!=)\s*(?=\S)/.exec(x.skel);
    const kind = m && what(m[1]);
    if (!kind) return undefined;
    const value = kind === 'path' ? st.route.path : kind === 'name' ? st.route.name : st.route.method;
    const all = value ? said(part(x, m[0].length, x.skel.length), st) : null;
    if (!all) return null;
    const hit = any(all.map(p => (p === value ? (kind === 'path' && value.includes('<') ? null : true) : p.includes('<dynamic>') || (kind === 'path' && value.includes('<') && begins(p, value.split('<')[0]) !== false) ? null : false)));
    return hit === null ? null : hit === /^(?:in|==)$/.test(m[2]);
  };
  const any = (all) => (all.includes(true) ? true : all.includes(null) ? null : false);
  const begins = (path, front) => {
    const cut = front.split('<dynamic>')[0];
    const plain = path.split('<')[0];
    const least = Math.min(cut.length, plain.length);
    if (cut.slice(0, least) !== plain.slice(0, least)) return false;
    return cut === front && plain.length >= cut.length ? true : null;
  };
  /** The strings an expression holds: one, or those of a list; null when they cannot be read */
  const said = (x0, st) => {
    let x = strip(x0, part);
    if (/^get_script_prefix\s*\(\s*\)\s*\+/.test(x.skel)) x = { ...x, code: x.code.replace(/^[^+]*\+\s*/, ''), skel: x.skel.replace(/^[^+]*\+\s*/, '') };
    const own = /^(?:self|cls)\.(\w+)$/.exec(x.skel);
    if (own && st.self) {
      for (const c of classHierarchy(st.self)) { const attr = classAttr(c, own[1]); if (attr) { x = { ...attr, skel: attr.skel.trim(), code: attr.code.trim(), info: infoOf(c.rel), index: 0, vars: null }; break; } }
    }
    if (/^\w+$/.test(x.skel) && st.vars.get(x.skel)) x = st.vars.get(x.skel);
    const one = textOf(x);
    if (one !== null) return [one.replace(/^(?=control\b)/, x0.skel.startsWith('get_script_prefix') ? '/' : '')];
    const all = elements(x)?.map(e => (e.pair ? null : textOf(e)));
    return all && !all.includes(null) ? all : null;
  };

  /** Does what is given back refuse? true, false, or null when that cannot be told */
  const refuses = (x0, st) => {
    const x = strip(x0, part);
    if (REFUSES.test(x.skel.split('(')[0] + '(') || DENIED.test(x.skel)) return true;
    if (/^\w+$/.test(x.skel) && st.vars.get(x.skel)) return refuses(st.vars.get(x.skel), st);
    const call = callOf(x);
    if (!call || st.depth >= 5) return false;
    const own = /^self\.(\w+)$/.exec(call.name);
    const body = own ? st.self && methodOf(st.self, own[1]) : (() => { const f = resolveChain(call.name.split('.'), x.info); return f.kind === 'function' ? functionOf(f.def) : null; })();
    if (!body) return false;
    const inner = { ...st, depth: st.depth + 1, vars: new Map(), out: [] };
    const falls = walk(body, body.list, inner);
    if (falls) return false;
    const all = inner.out.map(o => o.kind === 'raise' || (o.x && refuses(o.x, inner)));
    return all.every(a => a === true);
  };

  /** check(request): it may raise for somebody it does not know */
  const helper = (x, from, st) => {
    const call = callOf(part(x, from, x.skel.length));
    if (!call || !call.args.some(a => /^(?:self\.)?request\b/.test(a.skel)) || /^(?:super|get\w*|messages\.\w+|log\w*\.\w+|resolve\w*|isinstance|hasattr|getattr|setattr)$/.test(call.name) || st.depth >= 5) return;
    const own = /^self\.(\w+)$/.exec(call.name);
    const f = own ? null : resolveChain(call.name.split('.'), x.info);
    const body = own ? st.self && methodOf(st.self, own[1]) : f.kind === 'function' ? functionOf(f.def) : null;
    if (!body) { if ((own || f.kind !== 'external' || !/^(?:django|rest_framework)\./.test(f.dotted)) && (/auth(?!or)|login|perm(?:it|ission)/i.test(call.name) || /(?:^|\.)_*(?:check|verify|ensure|require|assert|guard|validate|protect|enforce)/.test(call.name))) st.asked.lost = true; return; }
    const inner = { ...st, asked: { yes: false }, depth: st.depth + 1, vars: passed(body, call, x, st, Boolean(own)), out: [] };
    walk(body, body.list, inner);
    // Whether what it raises is caught, and for whom it raises, is not told apart here
    if ((inner.out.some(o => o.kind !== 'return') && inner.asked.yes) || inner.asked.lost) st.asked.lost = true;
  };

  /** Follows statements; the ways out go to st.out. True when the end can be reached. */
  const walk = (body, list, st, sure = true) => {
    let i = 0;
    for (; i < list.length; i++) {
      const s = list[i];
      if (++st.steps.n > MAX_STEPS) { st.out.push({ kind: 'lost' }); return true; }
      if (s.kw === '') {
        if (/^return\b/.test(s.text)) { const x = s.text.slice(6).trim() ? part(body.x(s.at, s.text), 6, s.text.length) : null; st.out.push({ kind: 'return', x, vars: new Map(st.vars) }); return false; }
        if (/^raise\b/.test(s.text)) { st.out.push({ kind: 'raise' }); return false; }
        if (st.runs?.test(s.text)) st.out.push({ kind: 'ran' }); // response = get_response(request): the view has done its work, whatever follows
        const set = /^(\w+)\s*(?::[^=]+)?=(?!=)\s*/.exec(s.text);
        if (!set && !/\bsuper\s*\(|\bget_response\s*\(/.test(s.text)) helper(body.x(s.at, s.text), 0, st);
        if (set) st.vars.set(set[1], sure ? part(body.x(s.at, s.text), set[0].length, s.text.length) : null);
        continue;
      }
      if (s.kw === 'def' || s.kw === 'class') continue;
      if (s.kw === 'if') {
        let falls = false;
        let settled = false;
        for (let b = s; b; b = /^el(?:if|se)$/.test(list[i + 1]?.kw || '') ? list[++i] : null) {
          if (settled) continue;
          const at = b.at + b.text.indexOf(b.head, b.kw.length);
          if (st.runs?.test(b.head)) st.out.push({ kind: 'ran' });
          const v = b.kw === 'else' ? true : truth(body.x(at, b.head), st);
          if (v === false) continue;
          if (walk(body, b.block, st, sure && v === true)) falls = true;
          if (v === true) settled = true;
        }
        if (settled && !falls) return false;
        continue;
      }
      if (s.kw === 'with') { if (!walk(body, s.block, st, sure)) return false; continue; }
      if (s.kw === 'try') {
        let falls = walk(body, s.block, st, sure);
        while (/^(?:except|else|finally)$/.test(list[i + 1]?.kw || '')) { const h = list[++i]; const f = walk(body, h.block, st, false); if (h.kw === 'except') falls = falls || f; else if (h.kw === 'finally' && !f) falls = false; }
        if (!falls) return false;
        continue;
      }
      walk(body, s.block || [], st, false); // for, while, match, except
    }
    return true;
  };

  const start = (self, route) => ({ self, route: route || null, asked: { yes: false }, steps: { n: 0 }, depth: 0, vars: new Map(), out: [] });
  const judge = (body, self, route, passes, falling, runs) => {
    if (!body) return 'maybe';
    const st = { ...start(self, route), runs };
    const falls = walk(body, body.list, st);
    // What refuses, and what lets the view run or gives something else back
    const on = st.out.filter(o => { if (o.kind === 'raise') return false; if (o.kind !== 'return') return true; const x = o.x; return !x || x.skel === 'None' ? falling : passes(x.skel, o.vars) || refuses(x, { ...st, vars: o.vars }) !== true; });
    const goes = on.length > 0 || (falls && falling) || (falls && !st.out.length);
    if (!goes) return st.asked.yes ? 'closed' : 'open';
    return st.asked.lost || (st.asked.yes && (st.out.length > on.length || on.some(o => o.kind === 'lost'))) ? 'maybe' : 'open';
  };

  const VIEW = /\bsuper\s*\([^()]*\)\s*\.\s*dispatch\s*\(/;
  /** dispatch() of `owner` for a view of the class `leaf` */
  const dispatch = (leaf, owner) => judge(bodyOf(owner.bodyCode, owner.bodySkel, classMethodIndex(owner, 'dispatch'), infoOf(owner.rel), 0), leaf, null, (t) => VIEW.test(t), false, VIEW);

  /**
   * The answer of user_passes_test(...) or test_func() for a caller who is not signed in: true, false, or null when that
   * cannot be told. test: a lambda or the name of a function, which are given the user; none for test_func() of the class.
   */
  const passesTest = (test, leaf = null) => {
    const st = { ...start(leaf, null), raises: true };
    if (!test) return truth({ skel: 'self.test_func()', code: 'self.test_func()', info: infoOf(leaf.rel), index: 0, vars: null }, st);
    const lambda = /^\s*lambda\s+(\w+)\s*:\s*/.exec(test.skel);
    if (!lambda) return /^\s*[\w.]+\s*$/.test(test.skel) ? truth({ ...test, skel: `${test.skel.trim()}(request.user)`, code: `${test.skel.trim()}(request.user)` }, st) : null;
    st.vars.set(lambda[1], { ...test, skel: 'request.user', code: 'request.user' });
    return truth(part(test, lambda[0].length, test.skel.length), st);
  };

  /** What has_permission() of a DRF permission class answers to a caller who is not signed in: like passesTest() */
  const permits = (cls, method) => {
    const call = 'self.has_permission(request, view)';
    return truth({ skel: call, code: call, info: infoOf(cls.rel), index: 0, vars: null }, { ...start(cls, { path: '<dynamic>', name: '', method }), raises: true });
  };

  /** Middleware of the project, a class or a function, for a route { path, name, method } */
  const middleware = (def, route) => {
    const VIEWS = /\bget_response\s*\(/;
    const on = (t, vars) => VIEWS.test(t) || (/^\w+$/.test(t) && VIEWS.test(vars?.get(t)?.skel || ''));
    if (def.kind === 'function') {
      const outer = functionOf(def);
      const inner = outer?.list.find(s => s.kw === 'def');
      const info = infoOf(def.rel);
      return inner ? judge(bodyOf(info.code, info.skeleton, info.skeleton.indexOf('def', inner.at), info, 0), null, route, on, false, VIEWS) : 'open';
    }
    const states = ['process_request', 'process_view', '__call__'].filter(n => classHierarchy(def).some(c => classMethodIndex(c, n) !== -1))
      .map(n => judge(methodOf(def, n), def, route, on, n !== '__call__', VIEWS));
    return states.includes('closed') ? 'closed' : states.includes('maybe') ? 'maybe' : 'open';
  };

  /** True when nothing in a function of the project has to do with who is calling, as far as its names say */
  const harmless = new Map();
  const isHarmless = (def, depth = 0) => {
    const key = `${def.rel}#${def.name}`;
    if (harmless.has(key)) return harmless.get(key);
    harmless.set(key, depth > 0);
    const info = infoOf(def.rel);
    const at = def.bodySkel.length > 8000 || depth > 3 ? null : `${def.name}${def.bodySkel}`;
    const ok = at !== null && !AUTHISH.test(at) && [...def.bodySkel.matchAll(/(?<![\w.])([A-Za-z_][\w.]*)\s*\(/g)].filter(m => !new RegExp(`\\bdef\\s+${m[1].split('.')[0]}\\b`).test(def.bodySkel)).every(m => { const f = resolveChain(m[1].split('.'), info); return f.kind === 'function' ? isHarmless(f.def, depth + 1) : f.kind !== 'class' || !AUTHISH.test(f.def.bodySkel); });
    harmless.set(key, ok);
    return ok;
  };
  return { dispatch, middleware, passesTest, permits, isHarmless };
}
