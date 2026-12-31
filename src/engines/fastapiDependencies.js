import path from 'path';
import { getCode, getSkeleton, balancedRange, isTestPath, isTestSource } from '../utils/fileContext.js';
import { createPyClasses, pyClasses } from './fastapiClasses.js';
import { createPyScopes, laterBindings, splitTopLevel } from './fastapiScopes.js';
import { createPyBodies, OTHER_TOKENS } from './fastapiBodies.js';
import { createPyOptions } from './fastapiOptions.js';
import { pyFunctionBody, pyHookGuard } from './authContext.js';

/**
 * FastAPI dependencies: which names are an auth check, and what a name leads to in other files.
 */

const PY_AUTH_TOKENS = new Set(['auth', 'authn', 'authz', 'authenticated', 'authenticate', 'authorize', 'authorized', 'authorization',
  'jwt', 'oauth2', 'oauth', 'bearer', 'login', 'apikey', 'superuser', 'permission', 'permissions']);
const PY_VERBS = new Set(['require', 'requires', 'verify', 'check', 'ensure', 'validate', 'must', 'authenticate', 'authorize']);
const PY_SUBJECTS = new Set(['user', 'admin', 'token', 'role', 'roles', 'scope', 'scopes', 'key', 'session', 'staff', 'member',
  'owner', 'principal', 'identity', 'access', 'superuser', 'permission', 'permissions', 'login', 'auth', 'api']);

const PY_OPTIONAL_TOKENS = new Set(['optional', 'maybe', 'none', 'anonymous', 'anon', 'public', 'opt', 'nullable', 'soft']);
const PY_IDENTITY_SUBJECTS = new Set(['user', 'superuser', 'admin', 'account', 'principal', 'identity', 'member', 'staff', 'token', 'session', 'caller', 'claims']);

// get_auth_service, AuthClientDep: something to work with, not a check
const PY_TOOLS = new Set(['service', 'services', 'repository', 'repo', 'store', 'storage', 'client', 'settings', 'config', 'factory', 'uow']);

const nameTokens = (name) => String(name || '').split('.').pop()
  .replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/_+/).filter(Boolean);
/** True for names that say the user may be missing: get_optional_user, user_or_none. */
const readsOptional = (name) => nameTokens(name).some(t => PY_OPTIONAL_TOKENS.has(t));

const isTool = (tokens) => PY_TOOLS.has(tokens[tokens.length - 1]) && !PY_VERBS.has(tokens[0]);

/** True when a FastAPI dependency name reads as an authentication dependency. */
export function pyDependencyIsAuth(name) {
  const tokens = nameTokens(name);
  if (tokens.length === 0 || tokens.includes('form') || readsOptional(name) || isTool(tokens)) return false;
  if (tokens.includes('token') && tokens.some(t => OTHER_TOKENS.has(t)) && !tokens.some(t => PY_AUTH_TOKENS.has(t))) return false;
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
    if (schemes?.has(m[2]) || /^(?:[\w.]+\.)?(?:HTTPBearer|OAuth2\w+Bearer|HTTPBasic|HTTPDigest|APIKey(?:Header|Cookie|Query))$/.test(m[2])) continue;
    if (m[1] === 'Security' && !/optional|or_none|anonymous/i.test(m[2])) return true;
    if (pyDependencyIsAuth(m[2])) return true;
  }
  for (const typed of text.matchAll(/:\s*(?:Annotated\[[^\]]*)?(CurrentUser\w*|\w*(?:Auth|Token|Principal|SuperUser|AdminUser)\w*Dep\w*)\b/g)) {
    if (!/optional|OrNone|Anonymous/i.test(typed[1]) && !isTool(nameTokens(typed[1].replace(/Dep(?:s|endency)?$/, ''))) && !isOpenAlias?.(typed[1])) return true;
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
const modulesFound = new WeakMap();
function findPyModule(pyRels, dotted) {
  const p = String(dotted || '').replace(/^\.+/, '').replace(/\./g, '/');
  if (!p) return null;
  if (!modulesFound.has(pyRels)) modulesFound.set(pyRels, new Map());
  const known = modulesFound.get(pyRels);
  if (!known.has(p)) known.set(p, searchPyModule(pyRels, p));
  return known.get(p);
}
function searchPyModule(pyRels, p) {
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

/** Decorators that only let a signed-in caller through, by their names, and those that say the opposite. */
const GUARD_NAME = /(?:login_required|jwt_required|auth_required|roles?_required|roles_accepted|permissions?_required|permissions_accepted|admin_required|requires_auth)$/;
const GUARD_OFF = /(?:^|[._])(?:no|not|non|un|without|skip|exempt|optional|disable)_\w+$/;
/** What the arguments of a guard say about callers without a user: 'yes' they pass, 'maybe', or null. */
const letsThrough = (name, args) => {
  const jwt = /jwt_required$/.test(name); // jwt_required(optional=False, ...)
  let maybe = null;
  for (const a of args) {
    const value = (/^optional\s*=\s*([\s\S]+)$/.exec(a) || [])[1] ?? (jwt && !/^\*|^\w+\s*=/.test(a) ? a : null);
    if (value === 'True' || /^required\s*=\s*False$/.test(a)) return 'yes';
    if ((value !== null && value !== 'False') || /^\*\*/.test(a) || (!jwt && a === 'False')) maybe = 'maybe';
  }
  return maybe;
};
/** Code without the texts that only explain it. */
const textOnly = (code) => code.replace(/("{3}|'{3})[\s\S]*?\1/g, '""');

const DOTTED_NAME = /^[A-Za-z_][\w.]*$/;
// Depends(get_user), not Depends(require_role("admin")): the arguments of a factory are not dependencies themselves
const DEPENDS_ON = /\b(?:Depends|Security)\s*\(\s*(?:dependency\s*=\s*)?([A-Za-z_][\w.]*)\s*[,)]/g;
const DEPENDS_ON_CALL = /\b(?:Depends|Security)\s*\(\s*(?:dependency\s*=\s*)?([A-Za-z_][\w.]*)\s*\(/g;
// Handed to a router factory next to the guards: open_conn, get_db, settings
const PLUMBING = new Set(['db', 'database', 'conn', 'connection', 'engine', 'pool', 'uow', 'settings', 'config', 'repo', 'repository', 'service', 'services', 'store', 'storage', 'client', 'cache', 'logger', 'queue', 'factory']);
const SECURITY_SCHEME = /^(?:[\w.]+\.)?(?:HTTPBearer|OAuth2PasswordBearer|OAuth2AuthorizationCodeBearer|HTTPBasic|HTTPDigest|APIKey(?:Header|Cookie|Query))\s*\(/;
const DEPENDENCY_VALUE = /^(?:[\w.]+\.)?(?:Annotated\s*\[|(?:Depends|Security)\s*\()/;
// cast(Callable[..., Any], get_user) is get_user
const CAST = /\b(?:(?:typing|t)\s*\.\s*)?cast\s*\(\s*[^()]*,\s*([A-Za-z_][\w.]*)\s*\)/g;
// me: CurrentUser = Depends(): FastAPI makes a CurrentUser. OAuth2PasswordRequestForm and other classes of a library only hold a form
const BY_TYPE = /:\s*([A-Za-z_][\w.]*)\s*=\s*(?:\w+\.)*Depends\s*\(\s*\)/g;
const BY_ANNOTATION = /\bAnnotated\s*\[\s*([A-Za-z_][\w.]*)\s*,\s*(?:\w+\.)*Depends\s*\(\s*\)\s*\]/g;
// Annotated[Platform, needs_scope("read")], me=needs_scope("read"): counts when the function returns Depends(...)
const MARKER_CALL = /^([A-Za-z_][\w.]*)\s*\(/;
const DEPENDENCY_LIST = /^[[(]\s*(?:[\w.]+\.)?(?:Depends|Security)\s*\(/;
const MADE_BY_CALL = /^[A-Za-z_][\w.]*\s*\(/;
// Checker(auto_error=False), Checker({Guest, User}): an object that may let everybody in
const LETS_GUESTS_IN = /\b(?:auto_error|required|strict)\s*=\s*False\b|\boptional\s*=\s*True\b|anonymous|\bguests?\b/i;
const SET_VALUE = /^(?:(?:os\.)?environ\s*\[[^\]]*\]|(?:env(?:\.str)?|config)\(\s*(['"])\w+\1(?:\s*,\s*cast\s*=\s*str)?\s*\)|(['"])(?!\2)[^'"]+\2|(?:(?:os\.)?(?:getenv|environ\.get)|env(?:\.str)?|config)\(\s*['"]\w+['"]\s*,\s*(?:default\s*=\s*)?(['"])(?!\3)[^'"]+\3\s*\)|Field\(\s*\.\.\.[^\n]*\))$/;
const MAX_HOPS = 20;
const MAX_NODES = 5000;
const MAX_DEFINITIONS = 20;

/**
 * Names in the place of a dependency: `me: CurrentUser`, `me: User = signed_in`,
 * `Annotated[User, signed_in]`, `dependencies=[signed_in]`. `CurrentUser | None` is not one:
 * FastAPI does not read a dependency out of a union.
 */
function dependencyNames(text, kind) {
  const names = [];
  const take = (part) => {
    if (DOTTED_NAME.test(part)) names.push(part);
    const call = part.match(MARKER_CALL);
    if (call && !/^(?:[\w.]+\.)?(?:Depends|Security)$/.test(call[1]) && balancedRange(part, call[0].length - 1)[1] === part.length - 1) {
      names.push({ name: call[1], args: part.slice(call[0].length, -1) });
    }
  };
  // (Depends(skip_body), *SIGNED_IN)
  if (kind === 'value' && /^[[(]/.test(text.trim())) splitTopLevel(text.trim().slice(1, -1)).forEach(p => { if (/^\*/.test(p.trim())) take(p.trim().slice(1).trim()); });
  if (kind === 'value') take(text.trim());
  if (kind === 'list') splitTopLevel(text.trim().replace(/^[[(]|[\])]$/g, '')).forEach(p => take(p.trim().replace(/^\*\s*/, '')));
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
  const byName = new Map(); // last part of a module name -> files
  for (const r of rels) {
    const last = r.replace(/\/__init__\.py$|\.py$/, '').split('/').pop();
    if (!byName.has(last)) byName.set(last, []);
    byName.get(last).push(r);
  }
  const schemes = new Map();
  const imports = new Map();
  const modules = new Map();
  const routers = new Map();
  const definitions = new Map();
  const graph = new Map(); // what the definitions of a name ask for, see follow()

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
    const hits = (byName.get(tail.split('/').pop()) || []).filter(r => [tail + '.py', tail + '/__init__.py'].some(t => r === t || r.endsWith('/' + t)));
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

  /** import app.deps as deps, os -> deps: app.deps, os: os */
  const modulesOf = (file) => {
    if (!modules.has(file)) {
      const parts = [...getSkeleton(file).matchAll(/^[ \t]*import[ \t]+([^\n;#]+)/gm)].flatMap(m => m[1].split(',')).map(p => p.trim().split(/\s+as\s+/));
      modules.set(file, new Map(parts.map(([module, alias]) => [alias || module, module])));
    }
    return modules.get(file);
  };

  /**
   * What a module-level name is bound to: { file, value } for an alias, { file, params } for a
   * function, { file, cls } for a class, { file, scheme } for HTTPBearer() and its like,
   * { file, made } for `gate = require_role("admin")`, null for anything else.
   */
  const definitionsOf = (file, name, hops = 0) => {
    if (!DOTTED_NAME.test(name)) return [null]; // the ")" of make(a)(b)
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
      const dotted = imp ? (imp.module.endsWith('.') ? imp.module : imp.module + '.') + imp.name : modulesOf(file).get(head);
      const target = dotted ? moduleFile(dotted, file) : null;
      return target ? definitionsOf(target, name.slice(dot + 1), hops + 1) : [null];
    }
    const skeleton = getSkeleton(file);
    const found = [];
    const rebound = () => new RegExp(`^[ \\t]*global\\b[^\\n]*\\b${name}\\b`, 'm').test(skeleton);
    const atModuleLevel = (m) => !m[1] || inModuleBlock(skeleton, m.index);
    for (const m of skeleton.matchAll(new RegExp(`^([ \\t]*)(?:type[ \\t]+)?${name}[ \\t]*(?::[ \\t]*[\\w.]+[ \\t]*)?=(?!=)[ \\t]*`, 'gm'))) {
      if (!atModuleLevel(m)) continue;
      const from = m.index + m[0].length;
      const lineEnd = skeleton.indexOf('\n', from) === -1 ? skeleton.length : skeleton.indexOf('\n', from);
      const opened = skeleton.slice(from).match(DEPENDENCY_VALUE);
      if (!opened && DEPENDENCY_LIST.test(skeleton.slice(from))) {
        found.push({ file, value: skeleton.slice(from, balancedRange(skeleton, from)[1] + 1) }); // ADMIN_ONLY = [Depends(...)]
        continue;
      }
      if (!opened) {
        const other = skeleton.slice(from, lineEnd).trim();
        if (SECURITY_SCHEME.test(other)) { found.push({ file, scheme: true }); continue; }
        const call = skeleton.slice(from).match(MADE_BY_CALL);
        if (call) {
          const end = balancedRange(skeleton, from + call[0].length - 1)[1];
          const whole = !/\S/.test(skeleton.slice(end + 1).match(/^[^\n]*/)[0]);
          found.push(whole && !rebound() ? { file, made: `Depends(${skeleton.slice(from, end + 1)})` } : null);
          continue;
        }
        if (DOTTED_NAME.test(other) && pyDependencyIsAuth(other)) { found.push(rebound() ? null : { file, made: `Depends(${other})` }); continue; } // the name says it
        found.push(...(DOTTED_NAME.test(other) && other !== name ? definitionsOf(file, other, hops + 1) : [null]));
        continue;
      }
      const close = balancedRange(skeleton, from + opened[0].length - 1)[1];
      const rest = skeleton.slice(close + 1).match(/^[^\n]*/)[0].trim();
      found.push(rest ? null : { file, value: skeleton.slice(from, close + 1) }); // `Annotated[...] | None`
    }
    for (const at of laterBindings(file, name)) {
      const start = skeleton.lastIndexOf('\n', at) + 1;
      if (/\S/.test(skeleton[start]) || inModuleBlock(skeleton, start)) found.push(null);
    }
    for (const m of skeleton.matchAll(new RegExp(`^([ \\t]*)(?:async[ \\t]+)?def[ \\t]+${name}[ \\t]*\\(`, 'gm'))) {
      if (!atModuleLevel(m)) continue;
      const [open, close] = balancedRange(skeleton, m.index + m[0].length - 1);
      const index = m.index + m[1].length;
      found.push({ file, params: skeleton.slice(open, close + 1), index, at: index });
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
   * def get_current_user(token=Depends(scheme)): ... return None. Whatever its name says, it refuses nobody:
   * it gives back None, raises nothing, and depends on nothing but schemes that let everybody in.
   */
  const refusesNobody = (d) => {
    if (d?.index === undefined || !d.params) return false;
    const fn = scopes.functionAt(d.file, d.index);
    if (!fn) return false;
    const skeleton = getSkeleton(d.file);
    const from = d.index + skeleton.slice(d.index).indexOf(d.params) + d.params.length;
    const line = skeleton.lastIndexOf('\n', d.index) + 1;
    const indent = d.index - line;
    const end = skeleton.slice(from).search(new RegExp(`\\n[ \\t]{0,${indent}}[^\\s)\\]}]`));
    const body = skeleton.slice(from, end === -1 ? skeleton.length : from + end);
    // return HTTPException(401) instead of raise: FastAPI hands it on like any other value
    if (!/\breturn\s+(?:\w+\.)*(?:HTTPException|\w*Response)\s*\(|\breturn\s+None\b|\breturn[ \t]*(?:\n|$)/.test(body) || /\b(?:raise|abort|assert)\b/.test(body)) return false;
    const asked = [...d.params.matchAll(/\b(?:Depends|Security)\s*\(\s*([\w.]*)/g)].map(m => m[1]);
    if (asked.some(n => !schemesOf(d.file).has(n) && !definitionsOf(d.file, n).some(x => x?.scheme))) return false;
    // what it calls may raise
    return ![...body.matchAll(/(?<![\w.])([A-Za-z_][\w.]*)\s*\(/g)].some(m => /require|ensure|verify|check|enforce|authori[sz]e/i.test(m[1]) || definitionsOf(d.file, m[1]).some(x => x?.index !== undefined && /\braise\b/.test(getSkeleton(x.file).slice(x.index, x.index + 3000))));
  };

  /**
   * Schemes among the names a text depends on, also when they are imported. They only look for a
   * credential (or not even that, with auto_error=False), so they say nothing about the user.
   */
  const schemesIn = (file, text) => {
    const local = schemesOf(file);
    const names = [...text.matchAll(DEPENDS_ON)].map(m => m[1]);
    return new Set([...local, ...names.filter(n => !local.has(n) && definitionsOf(file, n).some(d => d?.scheme || refusesNobody(d)))]);
  };

  /** app.dependency_overrides[get_user] = lambda: None, outside of the tests */
  let replaced = null;
  const isReplaced = (name) => {
    replaced = replaced || new Set([...byRel].filter(([r]) => !isTestPath(r) && !isTestSource(r)).flatMap(([, f]) => [...(getSkeleton(f) || '').matchAll(/\bdependency_overrides\s*\[\s*([\w.]+)\s*\]\s*=(?!=)/g)].map(m => m[1].split('.').pop())));
    return replaced.has(name.split('.').pop());
  };
  /** if token is None: return None, in get_current_user() itself: its name says more than it does */
  const lets = new Map();
  const letsSomeIn = (file, name) => {
    const key = `${relOf(file)}#${name}`;
    if (!lets.has(key)) {
      const defs = definitionsOf(file, name);
      const fn = defs.length === 1 && defs[0]?.index !== undefined ? scopes.functionAt(defs[0].file, defs[0].index) : null;
      const skeleton = fn && getSkeleton(defs[0].file);
      const names = fn ? [...skeleton.slice(...fn.params).matchAll(/(\w+)\s*(?::[^,=]*(?:\[[^\]]*\])?[^,=]*)?=?\s*(?:Header|Cookie|Depends|Security)\s*\(/g)].map(m => m[1]) : [];
      lets.set(key, names.some(n => new RegExp(`\\n[ \\t]+if\\s+(?:not\\s+${n}|${n}\\s+is\\s+None)\\s*:\\s*return[ \\t]+None[ \\t]*(?:\\n|$)`).test(skeleton.slice(fn.body[0] - 1, fn.body[1]))));
    }
    return lets.get(key);
  };
  const doubtful = (file, name) => DOTTED_NAME.test(name) && (isReplaced(name) || letsSomeIn(file, name));
  /** A guard that is written in the project counts for what it does; only the name of one from elsewhere has to be believed. */
  const isWritten = (file, name) => {
    const defs = DOTTED_NAME.test(name) ? definitionsOf(file, name) : [];
    return defs.length > 0 && defs.every(d => d && (d.index !== undefined || d.cls || d.value || d.made));
  };

  /** def get_current_user(): ... (or pass): not written yet, or written out elsewhere */
  const isSketch = (file, fn) => /^\s*(?:("{3}|'{3})[\s\S]*?\1\s*)?(?:\.\.\.|pass)\s*$/.test(getSkeleton(file).slice(...fn.body));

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

  const scopes = createPyScopes(files, { definitionsOf, importsOf, modulesOf, isAuthName: (name) => pyDependencyIsAuth(name) || Boolean(extraAuth?.test(name)) });
  /** The names of all async functions: to ask who `db` is in db.get() takes long, and most calls are told apart by this */
  let asyncNames = null;
  const coroutines = () => asyncNames ||= new Set(files.filter(f => f.ext === '.py').flatMap(f => [...getSkeleton(f).matchAll(/\basync[ \t]+def[ \t]+(\w+)/g)].map(m => m[1])));
  const bodies = createPyBodies({ resolve: scopes.lookup, member: scopes.member, functionAt: scopes.functionAt, functionsOf: scopes.functionsOf, inheritedBy: scopes.inheritedBy, decide: createPyOptions(files, scopes).decide, extraAuth, setLoosely: (name) => setLoosely(name), isAuthName: pyDependencyIsAuth, isSetValue: (name) => isSetValue(name), someAsync: (name) => coroutines().has(name) });
  /** True when a setting has a value wherever the project writes it: a text, or os.environ["KEY"], which fails without one. Not os.getenv("KEY"). */
  const settings = new Map();
  const isSetValue = (name) => {
    if (!settings.has(name)) {
      const written = new RegExp(`^[ \\t]*${name}[ \\t]*(?::[ \\t]*([^=\\n#]+?))?[ \\t]*(?:=(?!=)[ \\t]*([^\\n]*?))?[ \\t]*$`, 'gm');
      const all = files.filter(f => f.ext === '.py' && getCode(f)?.includes(name) && !isTestSource(relOf(f))).flatMap(f => [...getCode(f).matchAll(written)]).filter(m => m[1] || m[2]);
      settings.set(name, all.length > 0 && all.every(m => (m[2] ? SET_VALUE.test(m[2]) : /^(?:str|SecretStr|bytes)$/.test(m[1]))));
    }
    return settings.get(name);
  };
  /** request.state.user = find(token) or ANONYMOUS: there is one for everybody */
  let states = null;
  const setLoosely = (name) => {
    states = states || new Set(files.filter(f => f.ext === '.py').flatMap(f => [...(getSkeleton(f) || '').matchAll(/\.state\.(\w+)\s*=(?!=)\s*([^\n]+)/g)].filter(m => /\bor\s+(?!None\b)|\b\w*(?:guest|anonymous)\w*\b/i.test(m[2])).map(m => m[1])));
    return states.has(name);
  };

  /**
   * What a text asks for: { direct } when it names an auth dependency itself, and what to follow:
   * [{ name }] for Depends(name), [{ name, args }] for Depends(factory(args)).
   */
  const askedBy = (file, source, kind) => {
    const text = source.replace(CAST, '$1').replace(BY_TYPE, (all, type) => isWritten(file, type) ? `: ${type} = Depends(${type})` : all).replace(BY_ANNOTATION, (all, type) => isWritten(file, type) ? `Annotated[${type}, Depends(${type})]` : all);
    const open = schemesIn(file, text);
    const less = new Set([...open, ...[...text.matchAll(DEPENDS_ON)].map(m => m[1]).filter(n => doubtful(file, n) || isWritten(file, n)), ...[...text.matchAll(DEPENDS_ON_CALL)].map(m => m[1]).filter(n => isWritten(file, n))]);
    if (pyHasAuth(text, less, (alias) => isOpenAlias(file, alias) || isWritten(file, alias)) || (extraAuth && extraAuth.test(text))) return { direct: true, follow: [] };
    const called = new Set([...text.matchAll(DEPENDS_ON)].map(m => m[1]));
    const found = dependencyNames(text, kind);
    const names = new Set([...called, ...found.filter(n => typeof n === 'string')]);
    const calls = [...text.matchAll(DEPENDS_ON_CALL)].map(m => {
      const [from, to] = balancedRange(text, m.index + m[0].length - 1);
      return { name: m[1], args: text.slice(from + 1, to) };
    });
    // get_optional_user stays optional, even when it is built on a dependency that reads as strict
    return { direct: false, follow: [...[...names].map(name => ({ name, called: called.has(name) })), ...calls.map(c => ({ ...c, called: true })), ...found.filter(n => n.name).map(n => ({ ...n, called: true, marker: true }))].filter(n => !open.has(n.name) && !readsOptional(n.name)) };
  };

  const placeOf = (file, asked, at, frame) => ({
    ...asked, file, at, frame,
    key: `${relOf(file)}#${asked.called ? '' : ':'}${asked.marker ? '=' : ''}${asked.name}${asked.args === undefined ? '' : `(${asked.args})`}@${scopes.scopeKey(file, at)}<${frame?.id || ''}`
  });

  /**
   * The node of a dependency in the graph: { file, needsUser, doubt }.
   * Every name that can be reached is read once. Then "needs a user" spreads from the names that ask
   * for one directly to the names built on them; dependencies that only need each other never get it.
   * doubt: what may or may not turn an anonymous caller away.
   */
  const follow = (root) => {
    if (!graph.has(root.key)) {
      const added = [];
      const todo = [root];
      while (todo.length) {
        const next = todo.pop();
        if (graph.has(next.key)) continue;
        if (added.length >= MAX_NODES) {
          graph.set(next.key, { key: next.key, file: null, needsUser: false, doubt: null, asks: [], usedBy: [] });
          continue;
        }
        // Depends(CurrentUser), a class: what its __init__ does
        const made = (d) => (d?.cls && next.called && d.cls.index !== undefined && scopes.methodOf(d.file, d.cls.index, '__init__', d.frame || null)) || d;
        const defs = next.args === undefined ? scopes.lookup(next.file, next.name, next.at, next.frame).map(made)
          : next.marker && !scopes.returnsDepends(next.file, next.name, next.at, next.frame) ? []
          : scopes.returnedBy(next.file, next.name, next.args, next.at, next.frame);
        const first = defs.find(d => d?.file);
        const node = { key: next.key, file: first ? relOf(first.file) : null, needsUser: false, doubt: null, asks: [], usedBy: [] };
        graph.set(next.key, node);
        added.push(node);
        const passed = defs.find(d => d?.unknown);
        if (passed && !nameTokens(next.name).some(t => PLUMBING.has(t))) node.doubt = passed.unknown;
        const asks = defs.map(d => {
          // unknown, only a scheme, a class, or an object: `page: Page = first_page` does not call it, Depends(gate) does
          if (!d || d.none || d.unknown || d.scheme || d.cls || (d.made && (!next.called || LETS_GUESTS_IN.test(d.made)))) return { direct: false, keys: [] };
          const asked = askedBy(d.file, d.made ?? d.value ?? d.params, d.params === undefined ? 'value' : 'params');
          if (d.index !== undefined && next.called === false) return { direct: false, keys: [] }; // x=guard is not Depends(guard)
          if (isReplaced(next.name)) { node.doubt = `${next.name}(), which dependency_overrides replaces`; return { direct: false, keys: [] }; }
          const optional = d.made && (/\boptional\s*=\s*([A-Za-z_][\w.]*)/.exec(d.made) || [])[1]; // current_user(optional=OPTIONAL)
          if (optional && optional !== 'False') { node.doubt = `${next.name}, which may be optional`; return { direct: false, keys: [] }; }
          if (asked.direct) return { direct: true, keys: [] };
          const places = asked.follow.map(n => placeOf(d.file, n, d.at ?? null, d.frame || null));
          todo.push(...places);
          const fn = d.index === undefined ? null : scopes.functionAt(d.file, d.index);
          const body = fn && !readsOptional(next.name) ? bodies.judge(d.file, fn, null, 0, d) : null;
          if (body && !body.checked && (body.doubt || (pyDependencyIsAuth(next.name) && !refusesNobody(d)))) node.doubt = node.doubt || `${next.name}()`;
          if (fn && pyDependencyIsAuth(next.name) && (isSketch(d.file, fn) || bodies.leavesIt(d.file, fn))) return { direct: true, keys: [] };
          return { direct: Boolean(body?.checked), keys: places.map(p => p.key) };
        });
        node.asks = asks;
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
    return graph.get(root.key);
  };

  /**
   * 'direct' when the text itself names an auth dependency, { name, file } when a name leads to one, or null.
   * at: offset of the text in the file, for names that a function around it defines or is given.
   */
  const needsUser = (file, text, kind, at = null) => {
    if (!text) return null;
    const asked = askedBy(file, text, kind);
    if (asked.direct) return 'direct';
    for (const next of asked.follow) {
      const node = follow(placeOf(file, next, at, null));
      if (node.needsUser) return { name: next.name, file: node.file || relOf(file) };
    }
    return null;
  };

  /** What may turn an anonymous caller away, without proof: text for the evidence, or null. */
  const mayNeedUser = (file, text, kind, at = null) => {
    if (!text) return null;
    const todo = askedBy(file, text, kind).follow.map(next => follow(placeOf(file, next, at, null)));
    const seen = new Set(todo);
    while (todo.length) {
      const node = todo.shift();
      if (node.doubt) return node.doubt;
      for (const ask of node.asks) for (const key of ask.keys) if (!seen.has(graph.get(key))) { seen.add(graph.get(key)); todo.push(graph.get(key)); }
    }
    return null;
  };

  /** { checked, doubt } for the body of a view itself, see judgeView(). index: where its def starts. */
  const viewGuard = (file, index, flask) => {
    const word = getSkeleton(file).slice(Math.max(0, index - 40), index).match(/\basync[ \t]+$/);
    const fn = scopes.functionAt(file, index - (word ? word[0].length : 0));
    if (!fn) return null;
    const verdict = bodies.judgeView(file, fn, flask);
    // It asks for the caller somewhere, but not everybody without a user is stopped there
    return verdict.checked || verdict.doubt || !pyHookGuard(textOnly(pyFunctionBody(getCode(file), index)), extraAuth) ? verdict : { checked: false, doubt: true };
  };

  /**
   * A before_request hook for routes whose path is not looked at: { checked, doubt, exempts }. exempts: the starts of
   * the paths that `if request.path.startswith(...): return` lets through. Any other look at the route is a doubt.
   */
  const hookGuard = (file, index) => {
    const body = pyFunctionBody(getCode(file), index);
    const exempts = [];
    const verdict = stepGuard(file, index, { view: null, requests: ['request'], prepare: (list) => list.filter(s => {
      const open = s.kw === 'if' && /^request\.(?:full_)?path\.startswith\s*\(/.test(s.head) && s.block.length === 1 && /^return(?:\s+None)?$/.test(s.block[0].text);
      const said = open && /startswith\s*\(\s*\(?((?:\s*,?\s*(['"])[^'"]*\2)+)\s*,?\s*\)?\s*\)\s*:/.exec(getCode(file).slice(s.at, s.at + 2000));
      if (!said) return true;
      exempts.push(...[...said[1].matchAll(/(['"])([^'"]*)\1/g)].map(m => m[2]));
      return false;
    }) });
    return { checked: Boolean(verdict?.checked), doubt: Boolean((verdict?.doubt && verdict.asked) || pyHookGuard(textOnly(body), extraAuth)), exempts };
  };

  /** The same for a hook or a middleware, see judgeStep(). */
  const stepGuard = (file, index, options) => {
    const word = getSkeleton(file).slice(Math.max(0, index - 40), index).match(/\basync[ \t]+$/);
    const fn = scopes.functionAt(file, index - (word ? word[0].length : 0));
    return fn ? bodies.judgeStep(file, fn, options) : null;
  };

  /**
   * What decorators promise by their name, @login_required or @jwt_required(): { checked: name }, { doubt: name } or null.
   * The word counts for a library only. What the project wrote itself is read by decoratorGuard().
   */
  const namedGuard = (file, text, depth = 0) => {
    let doubt = null;
    for (const m of text.matchAll(/^[ \t]*@([\w.]+)[ \t]*(\()?/gm)) {
      const [, name] = m;
      if (!extraAuth?.test(m[0]) && !(GUARD_NAME.test(name) && !GUARD_OFF.test(name))) continue;
      const args = m[2] ? splitTopLevel(text.slice(m.index + m[0].length, balancedRange(text, m.index + m[0].length - 1)[1])).map(a => a.trim()) : [];
      const open = letsThrough(name, args);
      if (open === 'yes') continue; // @jwt_required(optional=True)
      const own = extraAuth?.test(name) ? [] : definitionsOf(file, name).filter(d => d?.index !== undefined || d?.made);
      const other = own.length === 1 && depth < 4 && /^Depends\(([\w.]+)\)$/.exec(own[0].made || ''); // guard = auth.login_required
      if (other && other[1] !== name) { const by = namedGuard(own[0].file, `@${other[1]}`, depth + 1); if (by?.checked) return { checked: name }; }
      if (own.length || open || letsAllIn(file, name)) doubt = doubt || name; else return { checked: name };
    }
    return doubt && { doubt };
  };
  /** auth = HTTPBasicAuth() with @auth.verify_password def check(user, password): return True */
  const letsAllIn = (file, name) => {
    const object = (/^(\w+)\.login_required$/.exec(name) || [])[1];
    if (!object) return false;
    const skeleton = getSkeleton(file);
    const m = new RegExp(`^@${object}\\.verify_(?:password|token)\\b[^\\n]*\\n(?:async[ \\t]+)?def\\b`, 'm').exec(skeleton);
    return Boolean(m) && bodies.saysYes(pyFunctionBody(skeleton, m.index + m[0].length - 3));
  };

  /**
   * What the decorators of a Flask view do with a caller who is not signed in, for the ones that the
   * project wrote itself: { checked: name } when one always turns such a caller away, { doubt: name }
   * when one may, null otherwise. text: the lines between @bp.route(...) and the def.
   */
  const decoratorGuard = (file, text, django = false) => {
    let doubt = null;
    for (const m of text.matchAll(/^[ \t]*@([A-Za-z_][\w.]*)[ \t]*(\()?/gm)) {
      const defs = bodies.withBody(scopes.member(file, m[1], null) || definitionsOf(file, m[1]));
      if (!defs.length || defs.some(d => d?.index === undefined && !d?.made)) continue;
      const verdicts = defs.map(d => bodies.judgeDefinition(d, Boolean(m[2]), django));
      if (verdicts.every(v => v.checked)) return { checked: m[1] };
      if (verdicts.some(v => v.checked || v.doubt)) doubt = doubt || m[1];
    }
    return doubt && { doubt };
  };

  /**
   * The router that a call like build_router(db) returns: { file, name, scope, calls, open }, or null.
   * calls, open: every place that calls the function, see callsOf().
   */
  const madeRouter = (file, callee, at) => {
    const defs = scopes.lookup(file, callee, at);
    const fn = defs.length === 1 && defs[0]?.index !== undefined ? scopes.functionAt(defs[0].file, defs[0].index) : null;
    if (!fn) return null;
    const home = defs[0].file;
    const returned = [...getSkeleton(home).slice(...fn.body).matchAll(/\breturn\b[ \t]*([^\n]*)/g)]
      .filter(m => scopes.around(home, fn.body[0] + m.index)[0] === fn).map(m => m[1].trim());
    const router = routersIn(home).filter(r => r.name === returned[0] && r.scope[0] === fn.body[0]);
    if (router.length !== 1 || returned.some(r => r !== returned[0])) return null;
    return { file: home, name: returned[0], scope: fn.body[0], ...scopes.callsOf(home, fn) };
  };

  const { viewNeedsUser, routerClass } = createPyClasses({ definitionsOf, needsUser });

  return {
    /** kind: 'params' for a parameter list, 'list' for the contents of dependencies=[...]. */
    needsUser,
    isSetValue,
    mayNeedUser,
    decoratorGuard,
    namedGuard,
    saysYes: bodies.saysYes,
    answersAnything: bodies.answersAnything,
    /** The same for the def at a place */
    isLoose: (file, index) => { const fn = scopes.functionAt(file, index); return Boolean(fn) && bodies.isLoose(file, fn, 0); },
    /** True when a name leads to a function or class of the project. */
    /** The functions a name leads to: [{ file, index }]. */
    functionsNamed: (file, name) => definitionsOf(file, name).filter(d => d?.index !== undefined),
    isFunction: (file, name) => definitionsOf(file, name).some(d => d?.index !== undefined || d?.cls),
    viewGuard,
    hookGuard,
    stepGuard,
    madeRouter,
    viewNeedsUser,
    /**
     * The routers a file creates: APIRouter(), FastAPI(), Flask's Blueprint() and Flask(), and classes
     * built on APIRouter. [{ name, kind, index, args: [open, close], guarded }]; guarded: every route
     * on it needs a signed-in user.
     */
    routersIn,
    /** The router a name stands for at an offset: declared in the innermost function around it, and before it. */
    routerAt(file, name, at) {
      const visible = routersIn(file).filter(r => r.name === name && r.scope[0] <= at && at < r.scope[1]);
      const nearest = visible.filter(r => r.scope[0] === Math.max(...visible.map(v => v.scope[0])));
      const own = nearest.filter(r => r.index < at).pop() || nearest.pop();
      if (own) return own;
      // def add(router): the router of another function may be the one that is passed, or not
      const other = routersIn(file).filter(r => r.name === name).pop();
      return other ? { ...other, guarded: false, doubt: other.guarded ? `dependencies of ${name}` : other.doubt } : null;
    }
  };

  function routersIn(file) {
    if (!routers.has(file)) routers.set(file, readRouters(file));
    return routers.get(file);
  }
  function readRouters(file) {
    const skeleton = getSkeleton(file);
    const out = [];
    for (const m of skeleton.matchAll(/\b(\w+)[ \t]*(?::[ \t]*[\w.]+[ \t]*)?=\s*(FastAPI|Blueprint|Flask|(?:[A-Z]\w*)?Router)\s*\(/g)) {
      const own = /^(?:APIRouter|FastAPI|Blueprint|Flask)$/.test(m[2]) ? { guarded: false } : routerClass(file, m[2]);
      if (!own) continue;
      const args = balancedRange(skeleton, m.index + m[0].length - 1);
      const list = pyDependencyList(skeleton.slice(...args));
      const guarded = own.guarded || Boolean(needsUser(file, list, 'list', m.index));
      out.push({ name: m[1], kind: m[2], index: m.index, args, scope: scopes.scopeAt(file, m.index), guarded, doubt: guarded ? null : mayNeedUser(file, list, 'list', m.index) });
    }
    return out;
  }
}

/** The dependencies=[...] list in the arguments of a route decorator, APIRouter() or include_router(), or the name of one. */
export function pyDependencyList(argsSkeleton) {
  const m = /\bdependencies\s*=\s*[[(]/.exec(argsSkeleton);
  if (!m) return (/\bdependencies\s*=\s*([A-Za-z_][\w.]*)\s*(?:[,)]|$)/.exec(argsSkeleton) || [])[1] || '';
  const [open, close] = balancedRange(argsSkeleton, m.index + m[0].length - 1);
  return argsSkeleton.slice(open, close + 1);
}
