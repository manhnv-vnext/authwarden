import path from 'path';
import { getCode, getSkeleton, balancedRange } from '../utils/fileContext.js';
import { createPyClasses, pyClasses } from './fastapiClasses.js';

/**
 * FastAPI dependencies: which names are an auth check, and what a name leads to in other files.
 */

const PY_AUTH_TOKENS = new Set(['auth', 'authn', 'authz', 'authenticated', 'authenticate', 'authorize', 'authorized', 'authorization',
  'jwt', 'oauth2', 'oauth', 'bearer', 'login', 'apikey', 'superuser', 'permission', 'permissions']);
const PY_VERBS = new Set(['require', 'requires', 'verify', 'check', 'ensure', 'validate', 'must', 'authenticate', 'authorize']);
const PY_SUBJECTS = new Set(['user', 'admin', 'token', 'role', 'roles', 'scope', 'scopes', 'key', 'session', 'staff', 'member',
  'owner', 'access', 'superuser', 'permission', 'permissions', 'login', 'auth', 'api']);

const PY_OPTIONAL_TOKENS = new Set(['optional', 'maybe', 'none', 'anonymous', 'anon', 'public', 'opt', 'nullable', 'soft']);
const PY_IDENTITY_SUBJECTS = new Set(['user', 'superuser', 'admin', 'account', 'principal', 'identity', 'member', 'staff', 'token', 'session', 'caller', 'claims']);

const nameTokens = (name) => String(name || '').split('.').pop()
  .replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/_+/).filter(Boolean);
/** True for names that say the user may be missing: get_optional_user, user_or_none. */
const readsOptional = (name) => nameTokens(name).some(t => PY_OPTIONAL_TOKENS.has(t));

/** True when a FastAPI dependency name reads as an authentication dependency. */
export function pyDependencyIsAuth(name) {
  const tokens = nameTokens(name);
  if (tokens.length === 0 || readsOptional(name)) return false;
  const joined = tokens.join('_');
  if (joined === 'security') return true; // security = HTTPBearer()
  // get_current_user / get_current_active_superuser — but not get_current_settings
  if (/^get_current_/.test(joined)) return tokens.slice(2).some(t => PY_IDENTITY_SUBJECTS.has(t)) && !['settings', 'config', 'tenant', 'locale', 'time', 'request'].includes(tokens[tokens.length - 1]);
  if (/(?:^|_)current_(?:active_)?(?:user|superuser|admin)$/.test(joined)) return true;
  if (tokens.some(t => PY_AUTH_TOKENS.has(t)) || joined.includes('api_key')) return true;
  // require_admin, verify_api_key, check_user_permissions — the name must end in what is checked
  if (PY_VERBS.has(tokens[0]) && PY_SUBJECTS.has(tokens[tokens.length - 1])) return true;
  if (tokens.includes('token') && tokens.some(t => ['header', 'verify', 'check', 'validate', 'required'].includes(t))) return true;
  return false;
}

/**
 * True when a decorator / signature / dependencies list declares an auth dependency.
 * schemes: names bound to OAuth2PasswordBearer(), HTTPBearer() and similar. Depends(oauth2_scheme) only
 * requires an Authorization header to be present; the token is not validated.
 * isOpenAlias: tells whether an alias such as TokenDep is known to accept anonymous callers.
 */
export function pyHasAuth(text, schemes = null, isOpenAlias = null) {
  for (const m of text.matchAll(/\b(Depends|Security)\(\s*([\w.]*)/g)) {
    if (schemes?.has(m[2])) continue;
    if (m[1] === 'Security' && !/optional|or_none|anonymous/i.test(m[2])) return true;
    if (pyDependencyIsAuth(m[2])) return true;
  }
  for (const typed of text.matchAll(/:\s*(?:Annotated\[[^\]]*)?(CurrentUser\w*|\w*(?:Auth|Token|Principal|SuperUser|AdminUser)\w*Dep\w*)\b/g)) {
    if (!/optional|OrNone|Anonymous/i.test(typed[1]) && !isOpenAlias?.(typed[1])) return true;
  }
  // Depends(HTTPBearer()) inline: a header-presence check only, like Depends(oauth2_scheme)
  return false;
}

/** Names bound to a FastAPI security scheme in a file (they only check that a credential is present). */
export function pySchemeNames(code) {
  const names = new Set();
  for (const m of code.matchAll(/^\s*(\w+)\s*=\s*(?:HTTPBearer|OAuth2PasswordBearer|OAuth2AuthorizationCodeBearer|HTTPBasic|HTTPDigest|APIKey(?:Header|Cookie|Query))\s*\(/gm)) names.add(m[1]);
  return names;
}

/** Relative path of the project file a dotted Python module name refers to, or null. */
function findPyModule(pyRels, dotted) {
  const p = String(dotted || '').replace(/^\.+/, '').replace(/\./g, '/');
  if (!p) return null;
  // An exact path from the project root wins over a file that merely ends the same way
  return pyRels.find(r => r === p + '.py' || r === p + '/__init__.py') ||
    pyRels.find(r => r.endsWith('/' + p + '.py') || r.endsWith('/' + p + '/__init__.py')) || null;
}

/**
 * Project file for a module named in `fromRel`'s imports. Leading dots are relative to
 * fromRel's package (`from . import users` in app/main.py is app/users.py), never a search.
 */
export function resolvePyModule(pyRels, dotted, fromRel) {
  const name = String(dotted || '');
  const dots = name.match(/^\.*/)[0].length;
  if (dots === 0) return findPyModule(pyRels, name);
  let dir = path.posix.dirname(fromRel);
  for (let i = 1; i < dots; i++) dir = path.posix.dirname(dir);
  const base = (dir === '.' ? '' : dir + '/') + name.slice(dots).replace(/\./g, '/');
  return [base + '.py', base.replace(/\/$/, '') + '/__init__.py', (base ? base + '/' : '') + '__init__.py']
    .find(c => pyRels.includes(c.replace(/^\//, ''))) || null;
}

/** Splits at commas that are not inside brackets. The input is a skeleton, so no comma sits in a string. */
function splitTopLevel(text) {
  const parts = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === ',' && depth === 0) { parts.push(text.slice(from, i)); from = i + 1; }
  }
  parts.push(text.slice(from));
  return parts.map(p => p.trim()).filter(Boolean);
}

const DOTTED_NAME = /^[A-Za-z_][\w.]*$/;
// Depends(get_user), not Depends(require_role("admin")): the parameters of a factory are not dependencies
const DEPENDS_ON = /\b(?:Depends|Security)\s*\(\s*(?:dependency\s*=\s*)?([A-Za-z_][\w.]*)\s*[,)]/g;
const SECURITY_SCHEME = /^(?:[\w.]+\.)?(?:HTTPBearer|OAuth2PasswordBearer|OAuth2AuthorizationCodeBearer|HTTPBasic|HTTPDigest|APIKey(?:Header|Cookie|Query))\s*\(/;
const DEPENDENCY_VALUE = /^(?:[\w.]+\.)?(?:Annotated\s*\[|(?:Depends|Security)\s*\()/;
const MAX_HOPS = 20;
const MAX_DEFINITIONS = 20;

/**
 * Names in the place of a dependency: `me: CurrentUser`, `me: User = signed_in`,
 * `Annotated[User, signed_in]`, `dependencies=[signed_in]`. `CurrentUser | None` is not one:
 * FastAPI does not read a dependency out of a union.
 */
function dependencyNames(text, kind) {
  const names = [];
  const take = (part) => { if (DOTTED_NAME.test(part)) names.push(part); };
  if (kind === 'value') take(text.trim());
  if (kind === 'list') splitTopLevel(text.trim().replace(/^\[|\]$/g, '')).forEach(take);
  if (kind === 'params') {
    for (const param of splitTopLevel(text.trim().replace(/^\(|\)$/g, ''))) {
      const m = param.match(/^\w+\s*(?::([^=]*))?(?:=([\s\S]*))?$/);
      if (!m) continue;
      take((m[1] || '').trim());
      take((m[2] || '').trim());
    }
  }
  for (const m of text.matchAll(/\bAnnotated\s*\[/g)) {
    const [open, close] = balancedRange(text, m.index + m[0].length - 1);
    splitTopLevel(text.slice(open + 1, close)).slice(1).forEach(take);
  }
  return names;
}

/** True when an indented line belongs to an if / try / with block of the module, not to a def or class. */
function inModuleBlock(skeleton, index) {
  let end = skeleton.lastIndexOf('\n', index - 1);
  while (end > 0) {
    const start = skeleton.lastIndexOf('\n', end - 1) + 1;
    const line = skeleton.slice(start, end);
    if (/^[^\s)\]}]/.test(line)) return /^(?:if|elif|else|try|except|finally|with)\b/.test(line);
    end = start - 1;
  }
  return false;
}

/**
 * Follows FastAPI dependencies by name, across files, to what they ask for:
 *
 *   CurrentUser = Annotated[User, Depends(get_current_user)]     an alias, also when imported
 *   async def load_order(order_id: int, me: CurrentUser): ...    a dependency with its own dependency
 *
 * FastAPI resolves these before the handler runs, so a route that uses one needs a signed-in user.
 * A name counts only when every definition found for it does: with an optional user in one branch
 * of an `if`, an import that leaves the project, or two equally close files, it does not.
 */
export function createPyDependencies(files, extraAuth = null) {
  const byRel = new Map(files.filter(f => f.ext === '.py').map(f => [f.relative.replace(/\\/g, '/'), f]));
  const rels = [...byRel.keys()];
  const relOf = (file) => file.relative.replace(/\\/g, '/');
  const schemes = new Map();
  const imports = new Map();
  const definitions = new Map();
  const graph = new Map(); // file#name -> what its definitions ask for, see nameNeedsUser

  const schemesOf = (file) => {
    const key = relOf(file);
    if (!schemes.has(key)) schemes.set(key, pySchemeNames(getCode(file)));
    return schemes.get(key);
  };

  /** Project file for a module. Of several files with the same ending, the one nearest to the importer. */
  const moduleFile = (dotted, file) => {
    const from = relOf(file);
    if (dotted.startsWith('.')) return byRel.get(resolvePyModule(rels, dotted, from)?.replace(/^\//, '')) || null;
    const tail = dotted.replace(/\./g, '/');
    const near = (r) => {
      const a = r.split('/');
      const b = from.split('/');
      let i = 0;
      while (i < a.length && a[i] === b[i]) i++;
      return i;
    };
    const hits = rels.filter(r => [tail + '.py', tail + '/__init__.py'].some(t => r === t || r.endsWith('/' + t)));
    const best = Math.max(...hits.map(near));
    const nearest = hits.filter(r => near(r) === best);
    return nearest.length === 1 ? byRel.get(nearest[0]) : null;
  };

  const importsOf = (file) => {
    if (imports.has(file)) return imports.get(file);
    const out = [];
    imports.set(file, out);
    for (const m of getSkeleton(file).matchAll(/^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+(?:\(([^)]*)\)|([^\n]*))/gm)) {
      for (const part of (m[2] ?? m[3]).split(',')) {
        const [name, alias] = part.trim().split(/\s+as\s+/);
        if (name) out.push({ module: m[1], name, local: alias || name });
      }
    }
    return out;
  };

  /**
   * What a module-level name is bound to: { file, value } for an alias, { file, params } for a
   * function, { file, cls } for a class, { file, scheme } for HTTPBearer() and its like, null for
   * anything else.
   */
  const definitionsOf = (file, name, hops = 0) => {
    const key = `${relOf(file)}#${name}`;
    if (definitions.has(key)) return definitions.get(key);
    if (hops > MAX_HOPS) return [null];
    definitions.set(key, [null]); // names that are defined by each other lead nowhere
    const found = readDefinitions(file, name, hops);
    const result = found.length > MAX_DEFINITIONS ? [null] : found;
    definitions.set(key, result);
    return result;
  };

  const readDefinitions = (file, name, hops) => {
    const dot = name.lastIndexOf('.');
    if (dot !== -1) {
      // deps.CurrentUser: `from app import deps`, `from . import deps`, `import app.deps as deps`
      const head = name.slice(0, dot);
      const imp = importsOf(file).find(i => i.local === head);
      const plain = [...getSkeleton(file).matchAll(/^[ \t]*import[ \t]+([\w.]+)(?:[ \t]+as[ \t]+(\w+))?/gm)].find(m => (m[2] || m[1]) === head);
      const dotted = imp ? (imp.module.endsWith('.') ? imp.module : imp.module + '.') + imp.name : plain?.[1];
      const target = dotted ? moduleFile(dotted, file) : null;
      return target ? definitionsOf(target, name.slice(dot + 1), hops + 1) : [null];
    }
    const skeleton = getSkeleton(file);
    const found = [];
    const atModuleLevel = (m) => !m[1] || inModuleBlock(skeleton, m.index);
    for (const m of skeleton.matchAll(new RegExp(`^([ \\t]*)(?:type[ \\t]+)?${name}[ \\t]*(?::[ \\t]*[\\w.]+[ \\t]*)?=(?!=)[ \\t]*`, 'gm'))) {
      if (!atModuleLevel(m)) continue;
      const from = m.index + m[0].length;
      const lineEnd = skeleton.indexOf('\n', from) === -1 ? skeleton.length : skeleton.indexOf('\n', from);
      const opened = skeleton.slice(from).match(DEPENDENCY_VALUE);
      if (!opened) {
        const other = skeleton.slice(from, lineEnd).trim();
        if (SECURITY_SCHEME.test(other)) { found.push({ file, scheme: true }); continue; }
        found.push(...(DOTTED_NAME.test(other) && other !== name ? definitionsOf(file, other, hops + 1) : [null]));
        continue;
      }
      const close = balancedRange(skeleton, from + opened[0].length - 1)[1];
      const rest = skeleton.slice(close + 1).match(/^[^\n]*/)[0].trim();
      found.push(rest ? null : { file, value: skeleton.slice(from, close + 1) }); // `Annotated[...] | None`
    }
    for (const m of skeleton.matchAll(new RegExp(`^([ \\t]*)(?:async[ \\t]+)?def[ \\t]+${name}[ \\t]*\\(`, 'gm'))) {
      if (!atModuleLevel(m)) continue;
      const [open, close] = balancedRange(skeleton, m.index + m[0].length - 1);
      found.push({ file, params: skeleton.slice(open, close + 1) });
    }
    if (new RegExp(`^class[ \\t]+${name}\\b`, 'm').test(skeleton)) {
      found.push(...pyClasses(skeleton).filter(c => c.name === name).map(cls => ({ file, cls })));
    }
    const imported = importsOf(file);
    for (const i of imported.filter(x => x.local === name && x.name !== '*')) {
      const target = moduleFile(i.module, file);
      found.push(...(target && target !== file ? definitionsOf(target, i.name, hops + 1) : [null]));
    }
    if (found.length === 0) {
      for (const i of imported.filter(x => x.name === '*')) {
        const target = moduleFile(i.module, file);
        const inside = target && target !== file ? definitionsOf(target, name, hops + 1) : [];
        if (inside.length) return inside;
      }
    }
    return found;
  };

  /**
   * Schemes among the names a text depends on, also when they are imported. They only look for a
   * credential (or not even that, with auto_error=False), so they say nothing about the user.
   */
  const schemesIn = (file, text) => {
    const local = schemesOf(file);
    const names = [...text.matchAll(DEPENDS_ON)].map(m => m[1]);
    return new Set([...local, ...names.filter(n => !local.has(n) && definitionsOf(file, n).some(d => d?.scheme))]);
  };

  /** True when an alias such as TokenDep is known to accept anonymous callers, whatever its name says. */
  const isOpenAlias = (file, name) => {
    const defs = definitionsOf(file, name);
    if (!defs.length || defs.some(d => !d?.value)) return false;
    return defs.some(d => {
      const open = schemesIn(d.file, d.value);
      const asked = [...d.value.matchAll(DEPENDS_ON)].map(m => m[1]);
      return asked.length > 0 && asked.every(n => open.has(n) || readsOptional(n));
    });
  };

  /** What a text asks for: { direct } when it names an auth dependency itself, and the names to follow. */
  const askedBy = (file, text, kind) => {
    const open = schemesIn(file, text);
    if (pyHasAuth(text, open, (alias) => isOpenAlias(file, alias)) || (extraAuth && extraAuth.test(text))) return { direct: true, names: [] };
    const names = new Set([...[...text.matchAll(DEPENDS_ON)].map(m => m[1]), ...dependencyNames(text, kind)]);
    // get_optional_user stays optional, even when it is built on a dependency that reads as strict
    return { direct: false, names: [...names].filter(n => !open.has(n) && !readsOptional(n)) };
  };

  /**
   * The file whose definition of `name` asks for a signed-in user, or null.
   * Every name that can be reached is read once. Then "needs a user" spreads from the names that ask
   * for one directly to the names built on them; dependencies that only need each other never get it.
   */
  const nameNeedsUser = (file, name) => {
    const root = `${relOf(file)}#${name}`;
    if (!graph.has(root)) {
      const added = [];
      const todo = [{ key: root, file, name }];
      while (todo.length) {
        const next = todo.pop();
        if (graph.has(next.key)) continue;
        const defs = definitionsOf(next.file, next.name);
        const node = { key: next.key, file: defs[0] ? relOf(defs[0].file) : null, needsUser: false, asks: [], usedBy: [] };
        graph.set(next.key, node);
        added.push(node);
        if (defs.length === 0 || defs.some(d => !d || d.scheme || d.cls)) continue; // unknown, only a scheme, or a class
        node.asks = defs.map(d => {
          const asked = askedBy(d.file, d.value ?? d.params, d.value === undefined ? 'params' : 'value');
          const keys = asked.names.map(n => `${relOf(d.file)}#${n}`);
          asked.names.forEach((n, i) => todo.push({ key: keys[i], file: d.file, name: n }));
          return { direct: asked.direct, keys };
        });
      }
      for (const node of added) for (const ask of node.asks) for (const key of ask.keys) graph.get(key).usedBy.push(node);
      const holds = (node) => node.asks.length > 0 && node.asks.every(a => a.direct || a.keys.some(k => graph.get(k).needsUser));
      const check = [...added];
      while (check.length) {
        const node = check.pop();
        if (node.needsUser || !holds(node)) continue;
        node.needsUser = true;
        check.push(...node.usedBy);
      }
    }
    const node = graph.get(root);
    return node.needsUser ? node.file : null;
  };

  /** 'direct' when the text itself names an auth dependency, { name, file } when a name leads to one, or null. */
  const needsUser = (file, text, kind) => {
    if (!text) return null;
    const asked = askedBy(file, text, kind);
    if (asked.direct) return 'direct';
    for (const name of asked.names) {
      const where = nameNeedsUser(file, name);
      if (where) return { name, file: where };
    }
    return null;
  };

  const { viewNeedsUser, routerClass } = createPyClasses({ definitionsOf, needsUser });

  return {
    /** kind: 'params' for a parameter list, 'list' for the contents of dependencies=[...]. */
    needsUser,
    viewNeedsUser,
    /**
     * The routers a file creates: APIRouter(), FastAPI(), Flask's Blueprint() and Flask(), and classes
     * built on APIRouter. [{ name, kind, index, args: [open, close], guarded }]; guarded: every route
     * on it needs a signed-in user.
     */
    routersIn(file) {
      const skeleton = getSkeleton(file);
      const out = [];
      for (const m of skeleton.matchAll(/\b(\w+)\s*=\s*(FastAPI|Blueprint|Flask|(?:[A-Z]\w*)?Router)\s*\(/g)) {
        const own = /^(?:APIRouter|FastAPI|Blueprint|Flask)$/.test(m[2]) ? { guarded: false } : routerClass(file, m[2]);
        if (!own) continue;
        const args = balancedRange(skeleton, m.index + m[0].length - 1);
        out.push({ name: m[1], kind: m[2], index: m.index, args, guarded: own.guarded || Boolean(needsUser(file, pyDependencyList(skeleton.slice(...args)), 'list')) });
      }
      return out;
    }
  };
}

/** The dependencies=[...] list in the arguments of a route decorator, APIRouter() or include_router(). */
export function pyDependencyList(argsSkeleton) {
  const m = /\bdependencies\s*=\s*\[/.exec(argsSkeleton);
  if (!m) return '';
  const [open, close] = balancedRange(argsSkeleton, m.index + m[0].length - 1);
  return argsSkeleton.slice(open, close + 1);
}
