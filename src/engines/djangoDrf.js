import { balancedRange } from '../utils/fileContext.js';
import { pyFunctionBody } from './authContext.js';
import { statements } from './fastapiBodies.js';
import { splitWord } from './fastapiScopes.js';
import { regexPath } from './djangoUrls.js';

/**
 * Django REST Framework, the parts that take more than a look at an attribute:
 *
 *   router.register("orders", OrderViewSet)    which routes that makes, and which method serves each
 *   class IsOwner(BasePermission)              does has_permission() turn away who is not signed in?
 *   def get_permissions(self)                  which classes apply to this action?
 *
 * What cannot be read gives null, and the route that depends on it stays `unknown`.
 */

const ACTIONS = [
  // name, method, on one object
  ['list', 'GET', false], ['create', 'POST', false],
  ['retrieve', 'GET', true], ['update', 'PUT', true], ['partial_update', 'PATCH', true], ['destroy', 'DELETE', true]
];
const FROM_BASE = {
  ModelViewSet: ['list', 'create', 'retrieve', 'update', 'partial_update', 'destroy'],
  ReadOnlyModelViewSet: ['list', 'retrieve'],
  ListModelMixin: ['list'], CreateModelMixin: ['create'], RetrieveModelMixin: ['retrieve'],
  UpdateModelMixin: ['update', 'partial_update'], DestroyModelMixin: ['destroy']
};
const NEEDS_USER = new Set(['IsAuthenticated', 'IsAdminUser', 'DjangoModelPermissions', 'DjangoObjectPermissions']);
const READ_ONLY = new Set(['IsAuthenticatedOrReadOnly', 'DjangoModelPermissionsOrAnonReadOnly']);
const SAFE = /^(?:\w+\.)*SAFE_METHODS$/;
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const ROUTER = /(?:^|\.)(?:(?:Default|Simple|Nested(?:Default|Simple)?|Extended(?:Default|Simple)|Bulk)Router)$/;

const strings = (code) => [...code.matchAll(/(['"])((?:(?!\1)[^\\\n])*)\1/g)].map(m => m[2]);
const escape = (name) => name.replace(/\W/g, '\\$&');
const bare = (text) => {
  let t = text.trim();
  for (;;) {
    const head = t.match(/^(?:bool\s*)?\(/);
    if (!head || balancedRange(t, head[0].length - 1, t.length)[1] !== t.length - 1) return t;
    t = t.slice(head[0].length, -1).trim();
  }
};

/**
 * tools: what the Django engine knows about classes and names.
 * defaultNames(): the names in DEFAULT_PERMISSION_CLASSES, or null.
 */
export function createDrf({ pyRels, infoOf, resolveChain, classBases, classHierarchy, classAttr, classMethodIndex, splitRanges, permissionNames, defaultNames, textOf }) {
  /* ───────────── has_permission() ───────────── */

  const verdicts = new Map();

  /** The body of a method as statements, with the class it stands in: { list, code, base } or null. */
  const bodyOf = (cls, name) => {
    const at = classMethodIndex(cls, name);
    if (at === -1) return null;
    const skel = pyFunctionBody(cls.bodySkel, at);
    const start = cls.bodySkel.indexOf(skel, at);
    if (start === -1 || !skel || skel.length > 20_000) return null;
    return { list: statements(cls.bodySkel, start + 1, start + skel.length), text: (a, b) => cls.bodyCode.slice(a, b) };
  };

  /**
   * What a permission class of the project does with a caller who is not signed in:
   * 'closed' turns away, 'reads' lets only GET through, 'open' lets everyone through, null not known.
   */
  const judgePermission = (cls, depth = 0) => {
    const key = `${cls.rel}#${cls.name}`;
    if (verdicts.has(key)) return verdicts.get(key);
    verdicts.set(key, null);
    if (depth > 6) return null;
    let verdict = classMethodIndex(cls, 'has_permission') === -1 ? inheritedPermission(cls, depth) : readPermission(cls, depth);
    // DRF's model permissions let anonymous callers read when this is switched off
    const guests = cls.bodySkel.match(/\bauthenticated_users_only\s*=\s*(?!True\b)(\w+)/);
    if (guests && verdict === 'closed') verdict = 'reads';
    verdicts.set(key, verdict);
    return verdict;
  };
  const byName = (parts, info, depth) => {
    const found = resolveChain(parts, info);
    if (found.kind === 'class') return judgePermission(found.def, depth + 1);
    const dotted = found.dotted || parts.join('.');
    if (found.kind !== 'external' || (dotted.includes('.') && !dotted.startsWith('rest_framework.'))) return null;
    const last = dotted.split('.').pop();
    return NEEDS_USER.has(last) ? 'closed' : READ_ONLY.has(last) ? 'reads' : /^(?:AllowAny|BasePermission)$/.test(last) ? 'open' : null;
  };
  const inheritedPermission = (cls, depth) => {
    const [first] = classBases(cls);
    const verdict = first ? byName(first.expr.match(/^[\w.]+/)?.[0].split('.') || [''], infoOf(cls.rel), depth) : null;
    // BasePermission lets everyone in, but has_object_permission() may be what guards
    return verdict === 'open' ? (classMethodIndex(cls, 'has_object_permission') === -1 ? 'open' : null) : verdict;
  };

  const readPermission = (cls, depth) => {
    const body = bodyOf(cls, 'has_permission');
    if (!body) return null;
    const info = infoOf(cls.rel);
    const users = new Set();
    const st = { open: false, reads: false, only: true };
    const isUser = (t) => users.has(t) || /^(?:self\.)?request\.user$/.test(t);
    /** Holds for nobody who is not signed in. */
    const signedIn = (text) => {
      const t = bare(text);
      if (splitWord(t, 'or').length > 1) return splitWord(t, 'or').every(signedIn);
      if (splitWord(t, 'and').length > 1) return splitWord(t, 'and').some(signedIn);
      if (t === 'False' || t === 'None') return true;
      // request.auth is what came with a token or a session, None without one
      if (/^(?:self\.)?request\.auth(?:\s+is\s+not\s+None)?$|^isinstance\s*\(\s*(?:self\.)?request\.auth\s*,/.test(t)) return true;
      const user = t.match(/^((?:self\.)?\w+(?:\.user)?)\.(?:is_authenticated|is_staff|is_superuser|pk|id|has_perms?\s*\([\s\S]*\))$/);
      if (user) return isUser(user[1]);
      const anonymous = t.match(/^not\s+((?:self\.)?\w+(?:\.user)?)\.is_anonymous$/);
      if (anonymous) return isUser(anonymous[1]);
      if (/^super\s*\([^()]*\)\s*\.has_permission\s*\([^()]*\)$/.test(t)) return inheritedPermission(cls, depth) === 'closed';
      const other = t.match(/^([\w.]+)\s*\(\s*\)\s*\.has_permission\s*\([^()]*\)$/);
      return Boolean(other && byName(other[1].split('.'), info, depth) === 'closed');
    };
    /** Holds for everyone who is not signed in. */
    const signedOut = (text) => {
      const t = bare(text);
      if (splitWord(t, 'and').length > 1) return splitWord(t, 'and').every(signedOut);
      if (splitWord(t, 'or').length > 1) return splitWord(t, 'or').some(signedOut);
      const user = t.match(/^((?:self\.)?\w+(?:\.user)?)\.is_anonymous$/);
      if (user) return isUser(user[1]);
      return /^not\b/.test(t) && signedIn(t.slice(3)) && !/^(?:False|None)$/.test(bare(t.slice(3)));
    };
    const onlyReads = (text) => splitWord(bare(text), 'and').some(p => {
      const m = bare(p).match(/^(?:\w+\.)*method\s+in\s+([\s\S]+)$/);
      return m && SAFE.test(bare(m[1]));
    });
    const answer = (text, reading) => {
      const t = bare(text);
      if (t !== 'True') st.only = false;
      for (const part of splitWord(t, 'or')) {
        if (signedIn(part)) continue;
        if (reading || onlyReads(part)) st.reads = true;
        else st.open = true;
      }
    };
    /** True when the statements always end the method. */
    const walk = (list, reading) => {
      for (let i = 0; i < list.length; i++) {
        const s = list[i];
        if (s.kw === '') {
          if (/^return\b/.test(s.text)) { answer(s.text.slice(6) || 'None', reading); return true; }
          if (/^raise\b/.test(s.text)) { st.only = false; return true; }
          const set = s.text.match(/^(\w+)\s*=\s*([\s\S]+)$/);
          if (set) { if (isUser(bare(set[2]))) users.add(set[1]); else users.delete(set[1]); }
          continue;
        }
        if (s.kw !== 'if') { if (s.block?.length) walk(s.block, reading); continue; }
        st.only = false;
        let ended = true;
        let sure = false;
        for (let b = s; b; b = /^el(?:if|se)$/.test(list[i + 1]?.kw || '') ? list[++i] : null) {
          if (sure) continue;
          if (b.kw !== 'else' && signedIn(b.head)) continue;
          const stops = walk(b.block, reading || (b.kw !== 'else' && onlyReads(b.head)));
          ended = ended && stops;
          if (b.kw === 'else' || signedOut(b.head)) sure = true;
        }
        if (sure && ended) return true;
      }
      return false;
    };
    walk(body.list, false);
    if (st.open) return st.only ? 'open' : null;
    return st.reads ? 'reads' : 'closed';
  };

  /* ───────────── get_permissions() ───────────── */

  /**
   * The permission classes an action of a view runs with, as names, or null when that cannot be read.
   * now: { action, method, permission } where permission is what @action(permission_classes=...) sets.
   */
  const permissionsFor = (cls, now, skip = 0) => {
    const line = classHierarchy(cls);
    const attribute = () => {
      if (now.permission) return now.permission();
      for (const c of line) {
        const attr = classAttr(c, 'permission_classes');
        if (attr) return permissionNames(attr.code, attr.skel, infoOf(c.rel));
      }
      return defaultNames();
    };
    const owner = line.filter(c => classMethodIndex(c, 'get_permissions') !== -1)[skip];
    if (!owner) return attribute();
    const body = bodyOf(owner, 'get_permissions');
    if (!body) return null;
    const info = infoOf(owner.rel);
    const env = new Map();
    const STOP = Symbol('unknown');
    const holds = (text, at) => {
      const t = bare(text).replace(/\bgetattr\s*\(\s*self\s*,\s*(['"])\s*\1\s*,\s*None\s*\)/g, () => /\bgetattr\s*\(\s*self\s*,\s*['"]action['"]/.test(at.all) ? 'self.action' : 'other');
      const or = splitWord(t, 'or');
      if (or.length > 1) { const all = or.map(p => holds(p, at)); return all.includes(true) ? true : all.includes(null) ? null : false; }
      const and = splitWord(t, 'and');
      if (and.length > 1) { const all = and.map(p => holds(p, at)); return all.includes(false) ? false : all.includes(null) ? null : true; }
      if (/^not\b/.test(t)) { const v = holds(t.slice(3), at); return v === null ? null : !v; }
      const m = t.match(/^(?:self\.)?(?:request\.)?(action|method)\s*(==|!=|not\s+in|in)\s*([\s\S]+)$/);
      if (!m) return null;
      const value = m[1] === 'action' ? now.action : now.method;
      if (!value) return null;
      const right = bare(m[3]);
      let items = null;
      if (SAFE.test(right)) items = [...SAFE_METHODS];
      else if (/^['"[({]/.test(m[3].trim())) {
        const from = at.code.indexOf(at.op(m), 0);
        items = from === -1 ? null : strings(at.code.slice(from));
      }
      if (!items || !items.length) return null;
      const yes = items.some(x => m[1] === 'method' ? x.toUpperCase() === value : x === value);
      return /^(?:==|in)$/.test(m[2]) ? yes : !yes;
    };
    const conditionAt = (s) => {
      const code = body.text(s.at, s.at + s.text.length);
      // Several comparisons in one condition would be mixed up: each literal is looked up behind its own operator
      const many = (s.head.replace(/\bgetattr\s*\(\s*self\.request\b[^()]*\)/g, '').match(/\b(?:action|method|getattr)\b/g) || []).length > 1;
      return many ? { all: '', code: '', op: () => '\0' } : { all: code, code: code.replace(/\bgetattr\s*\([^()]*\)/, ''), op: (m) => m[2] };
    };
    const list = (text, code) => {
      const t = bare(text);
      if (/^super\s*\([^()]*\)\s*\.get_permissions\s*\(\s*\)$/.test(t)) {
        // self.permission_classes = [...] just before counts for what comes after it
        const set = env.get('self.permission_classes');
        return permissionsFor(cls, set ? { ...now, permission: () => (set === STOP ? null : set) } : now, skip + 1) ?? STOP;
      }
      if (env.has(t)) return env.get(t);
      if (/^self\.permission_classes$/.test(t)) return attribute() ?? STOP;
      // [permission() for permission in permission_classes]
      const each = t.match(/^\[\s*(\w+)\s*\(\s*\)\s+for\s+\1\s+in\s+([\s\S]+)\]$/);
      if (each) return list(each[2], code);
      if (!/^[[(]/.test(t)) return STOP;
      const plain = t.replace(/([\w.])\s*\(\s*\)/g, '$1');
      return permissionNames(plain, plain, info) ?? STOP;
    };
    const walk = (items) => {
      for (let i = 0; i < items.length; i++) {
        const s = items[i];
        if (s.kw === '') {
          if (/^return\b/.test(s.text)) return list(s.text.slice(6));
          if (/^raise\b/.test(s.text)) return [];
          const set = s.text.match(/^((?:self\.)?\w+)\s*(?::[^=]+)?=\s*([\s\S]+)$/);
          if (set) env.set(set[1], list(set[2]));
          else if (/^permission\w*(?:\.(?:append|extend)\s*\(|\s*\+=)/.test(s.text) && env.has(s.text.match(/^\w+/)[0])) continue; // one more that has to agree
          else if (/\b(?:permission\w*)\s*(?:\.|\+=|\[)/.test(s.text)) return STOP;
          continue;
        }
        if (s.kw !== 'if') return STOP;
        let done = false;
        for (let b = s; b; b = /^el(?:if|se)$/.test(items[i + 1]?.kw || '') ? items[++i] : null) {
          if (done) continue;
          const v = b.kw === 'else' ? true : holds(b.head, conditionAt(b));
          if (v === null) {
            // Both ways: fine when each of them has a class that turns guests away
            const [yes, no] = [walk(b.block), walk(items.slice(i + 1))];
            const shut = (o) => Array.isArray(o) && o.find(n => typeof n === 'string' && (NEEDS_USER.has(n) || n.startsWith('closed:')));
            return b.kw === 'if' && !/^el/.test(items[i + 1]?.kw || '') && shut(yes) && shut(no) ? [shut(yes)] : STOP;
          }
          if (!v) continue;
          done = true;
          const out = walk(b.block);
          if (out !== undefined) return out;
        }
      }
      return undefined;
    };
    const out = walk(body.list);
    return out === STOP || out === undefined ? null : out.includes(STOP) ? null : out;
  };

  /* ───────────── routers ───────────── */

  const routersIn = (info) => {
    if (info.routers) return info.routers;
    info.routers = new Map();
    if (!/Router\b/.test(info.skeleton)) return info.routers;
    for (const m of info.skeleton.matchAll(/^[ \t]*(\w+)[ \t]*(?::[^=\n]+)?=[ \t]*([\w.]*Router)[ \t]*\(/gm)) {
      const found = resolveChain(m[2].split('.'), info);
      const drf = found.kind === 'class'
        ? classHierarchy(found.def).some(c => classBases(c).some(b => ROUTER.test(b.last)))
        : ROUTER.test(m[2]) || (found.kind === 'external' && /^rest_framework\w*\./.test(found.dotted));
      if (!drf) continue;
      const open = m.index + m[0].length - 1;
      const [, close] = balancedRange(info.skeleton, open, info.skeleton.length);
      const code = info.code.slice(open + 1, close);
      const args = splitRanges(info.skeleton, open + 1, close).map(([a, b]) => [info.skeleton.slice(a, b).trim(), info.code.slice(a, b).trim()]);
      const nested = args.length > 1 && /^[\w.]+$/.test(args[0][0]) && /^[rR]?['"]/.test(args[1][1])
        ? { parent: args[0][0].split('.'), prefix: strings(args[1][1])[0] || '', lookup: (code.match(/\blookup\s*=\s*['"](\w+)['"]/) || [])[1] || 'nested' } : null;
      info.routers.set(m[1], { info, name: m[1], slash: !/\btrailing_slash\s*=\s*False\b/.test(info.skeleton.slice(open, close)), nested, entries: null });
    }
    return info.routers;
  };

  /** The router that `api.router` or `router` names in a file, or null. */
  const routerOf = (parts, info, depth = 0) => {
    if (!info || depth > 5 || !parts.length) return null;
    const [first, ...rest] = parts;
    if (!rest.length && routersIn(info).has(first)) return routersIn(info).get(first);
    const imp = info.imports.get(first);
    if (!imp) return null;
    if (!rest.length) return imp.orig && imp.moduleRel ? routerOf([imp.orig], infoOf(imp.moduleRel), depth + 1) : null;
    return routerOf(rest, infoOf(imp.submoduleRel || imp.moduleRel), depth + 1);
  };

  let collected = false;
  /** Every router.register(prefix, ViewSet) and router.registry.extend(other.registry) of the project. */
  const collect = () => {
    if (collected) return;
    collected = true;
    for (const rel of pyRels) {
      const info = infoOf(rel);
      if (!info || !/\.\s*(?:register|registry)\b/.test(info.skeleton)) continue;
      const kept = new Map(); // projects = router.register(...), with the routes nested below
      for (const m of info.skeleton.matchAll(/^[ \t]*(?:(\w+)[ \t]*=[ \t]*)?([\w.]+?)\.(register|registry\.extend)[ \t]*\(/gm)) {
        const above = kept.get(m[2]);
        const router = above?.router || routerOf(m[2].split('.'), info);
        if (!router) continue;
        const open = m.index + m[0].length - 1;
        const [, close] = balancedRange(info.skeleton, open, info.skeleton.length);
        const args = splitRanges(info.skeleton, open + 1, close).map(([a, b]) => ({ skel: info.skeleton.slice(a, b).trim(), code: info.code.slice(a, b).trim() }));
        const index = m.index + m[0].search(/\S/);
        router.entries = router.entries || [];
        if (m[3] !== 'register') {
          const other = args[0]?.skel.match(/^([\w.]+)\.registry$/);
          router.entries.push({ info, index, router: other ? routerOf(other[1].split('.'), info) : null });
          continue;
        }
        const named = (key, i) => (args.find(a => new RegExp(`^${key}\\s*=`).test(a.skel)) || (args[i] && !/^\w+\s*=/.test(args[i].skel) ? args[i] : null));
        const prefix = named('prefix', 0)?.code.replace(/^prefix\s*=\s*/, '');
        const view = named('viewset', 1)?.skel.replace(/^viewset\s*=\s*/, '');
        const literal = prefix?.match(/^[rR]?(['"])([^'"]*)\1$/);
        const said = literal ? literal[2] : prefix ? textOf({ skel: named('prefix', 0).skel.replace(/^prefix\s*=\s*/, ''), code: prefix, info, index, vars: null }) : null;
        const entry = { info, index, prefix: said === null ? null : `${above ? above.front : ''}${said}`, view: view || '' };
        router.entries.push(entry);
        // rest_framework_extensions: parents_query_lookups names what the parent is found by
        if (m[1] && said !== null) kept.set(m[1], { router, front: `${entry.prefix}/<${said.split('/').pop().replace(/\W+/g, '_').replace(/s$/, '') || 'parent'}_pk>/` });
      }
    }
  };

  const attrText = (cls, name) => {
    for (const c of classHierarchy(cls)) {
      const attr = classAttr(c, name);
      if (attr) return attr.code;
    }
    return null;
  };
  const lookupOf = (cls) => {
    for (const name of ['lookup_url_kwarg', 'lookup_field']) {
      const text = attrText(cls, name);
      const value = text && strings(text)[0];
      if (value) return value;
    }
    return 'pk';
  };

  /**
   * What a view set serves: [{ action, method, detail, path, permission, cls }], path only for an extra
   * action. complete is false when a base class that could not be read may add more.
   */
  const actionsOf = (cls) => {
    const line = classHierarchy(cls);
    const bases = line.flatMap(c => classBases(c));
    const inherited = new Set(bases.filter(b => b.resolved.kind !== 'class').flatMap(b => FROM_BASE[b.last] || []));
    const complete = bases.every(b => b.resolved.kind === 'class' || Object.hasOwn(FROM_BASE, b.last) || /^(?:object|ABC|Generic|GenericViewSet|ViewSet|GenericAPIView|APIView)$/.test(b.last) || /^(?:rest_framework|django|typing)\./.test(b.resolved.dotted || ''));
    const allowed = attrText(cls, 'http_method_names');
    const methods = allowed ? new Set(strings(allowed).map(s => s.toUpperCase())) : null;
    const out = [];
    for (const [action, method, detail] of ACTIONS) {
      if (inherited.has(action) || line.some(c => classMethodIndex(c, action) !== -1)) out.push({ action, method, detail });
    }
    const seen = new Set();
    for (const c of line) {
      for (const m of c.bodySkel.matchAll(/^[ \t]+@(?:\w+\.)?(action|list_route|detail_route)[ \t]*(\()?/gm)) {
        const open = m.index + m[0].length - 1;
        const close = m[2] ? balancedRange(c.bodySkel, open, c.bodySkel.length)[1] : open;
        const def = c.bodySkel.slice(close + 1).match(/^(?:[\s\S]*?\n)?[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(/);
        if (!def || seen.has(def[1])) continue;
        seen.add(def[1]);
        const skel = m[2] ? c.bodySkel.slice(open + 1, close) : '';
        const code = m[2] ? c.bodyCode.slice(open + 1, close) : '';
        const args = splitRanges(skel, 0, skel.length).map(([a, b]) => ({ skel: skel.slice(a, b).trim(), code: code.slice(a, b).trim() }));
        const arg = (key) => { const a = args.find(x => new RegExp(`^${key}\\s*=`).test(x.skel)); return a && { skel: a.skel.replace(/^\w+\s*=\s*/, ''), code: a.code.replace(/^\w+\s*=\s*/, '') }; };
        const list = arg('methods') || (args[0] && /^[[(]/.test(args[0].skel) ? args[0] : null);
        const verbs = list ? strings(list.code).map(s => s.toUpperCase()) : ['GET'];
        const permission = arg('permission_classes');
        const extra = {
          action: def[1], detail: m[1] === 'detail_route' || (m[1] === 'action' && /^True$/.test(arg('detail')?.skel || '')),
          path: arg('url_path') ? (/\(\?P</.test(arg('url_path').code) ? regexPath(arg('url_path').code.replace(/^[rR]?['"]|['"]$/g, '')) : strings(arg('url_path').code)[0] ?? null) : def[1],
          permission: permission ? () => permissionNames(permission.code, permission.skel, infoOf(c.rel)) : null
        };
        for (const method of verbs) out.push({ ...extra, method });
        // @orders.mapping.delete
        for (const more of c.bodySkel.matchAll(new RegExp(`^[ \\t]+@${escape(def[1])}\\.mapping\\.(\\w+)[ \\t]*\\n(?:[ \\t]*@[^\\n]*\\n)*[ \\t]*(?:async[ \\t]+)?def[ \\t]+(\\w+)`, 'gm'))) {
          out.push({ ...extra, action: more[2], method: more[1].toUpperCase() });
        }
      }
    }
    return { complete, actions: methods ? out.filter(a => methods.has(a.method)) : out };
  };

  /**
   * The routes of a router: [{ info, index, path, cls, actions }], each path with the actions behind its
   * methods; an entry that cannot be read has `why` instead. null when nothing is registered on it.
   */
  const routesOf = (router, depth = 0, slash = router.slash) => {
    collect();
    if (depth > 5 || !router.entries) return null;
    const out = [];
    let before = '';
    if (router.nested) {
      const { parent, prefix, lookup } = router.nested;
      const up = routerOf(parent, router.info);
      const owner = up && depth < 5 ? baseOf(up, depth + 1) : '';
      before = `${owner}${prefix}/<${lookup}_pk>/`;
    }
    const end = slash ? '/' : '';
    for (const e of router.entries) {
      if (e.router !== undefined) {
        const more = e.router && routesOf(e.router, depth + 1, slash);
        if (more) out.push(...more);
        else out.push({ info: e.info, index: e.index, path: before, why: 'the router that is taken over could not be read' });
        continue;
      }
      const found = e.view && /^[\w.]+$/.test(e.view) ? resolveChain(e.view.split('.'), e.info) : { kind: 'unknown' };
      if (e.prefix === null || found.kind !== 'class') {
        out.push({ info: e.info, index: e.index, path: e.prefix === null ? before + '<dynamic>' : before + e.prefix + end, view: e.view, why: e.prefix === null ? 'the prefix in register() is not a string literal' : `view set ${e.view || ''} could not be resolved` });
        continue;
      }
      const cls = found.def;
      const { actions, complete } = actionsOf(cls);
      const start = before + e.prefix;
      const one = `${start}${start ? '/' : ''}<${lookupOf(cls)}>`;
      const paths = new Map();
      for (const a of actions) {
        if (a.path === null) continue;
        const base = a.detail ? one : start;
        const path = (a.path === undefined ? base : `${base}${base ? '/' : ''}${a.path}`) + end;
        if (!paths.has(path)) paths.set(path, []);
        if (!paths.get(path).some(x => x.method === a.method)) paths.get(path).push(a);
      }
      for (const [path, list] of paths) out.push({ info: e.info, index: e.index, path: path === '/' ? '' : path, cls, actions: list });
      if (!paths.size || !complete) out.push({ info: e.info, index: e.index, path: start + end, view: cls.name, cls, why: `a base class of ${cls.name} could not be read; it may serve more methods` });
    }
    return out;
  };
  /** The path in front of what is nested in a router that is nested itself. */
  const baseOf = (router, depth) => {
    if (!router.nested || depth > 5) return '';
    const up = routerOf(router.nested.parent, router.info);
    return `${up ? baseOf(up, depth + 1) : ''}${router.nested.prefix}/<${router.nested.lookup}_pk>/`;
  };

  /** What @action(permission_classes=[...]) above a method says, as a function that gives the names, or null. */
  const permissionOf = (cls, action) => actionsOf(cls).actions.find(a => a.action === action && a.permission)?.permission || null;

  return { judgePermission, permissionsFor, permissionOf, routerOf, routesOf };
}

