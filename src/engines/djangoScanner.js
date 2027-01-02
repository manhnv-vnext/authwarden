import path from 'path';
import { readText, getCode, getSkeleton, getLines, isTestPath, lineAt, balancedRange } from '../utils/fileContext.js';
import { pyFunctionBody } from './authContext.js';
import { createDrf } from './djangoDrf.js';
import { createCallers } from './djangoCallers.js';
import { createUrls, LIBRARY_URLS, regexPath } from './djangoUrls.js';
import { ADMIN_ROUTE_PATTERNS, MUTATING_METHODS, isPublicByDesign } from './apiAuthScanner.js';

/**
 * Django / Django REST Framework route support (first version, issue #4).
 *
 * Routes are declared away from the views they serve, so this engine runs once
 * per scan like the Connexion engine: it reads every `urlpatterns` list,
 * follows `include()` prefixes into other URL confs, resolves each view
 * reference to the function or class it names, and judges that view by the
 * guard that is shown to apply to it:
 *
 *   - function views: @login_required / @permission_required (also as a
 *     wrapper in the URL conf), a rejecting `request.user` check in the body,
 *     and DRF's @api_view with @permission_classes or the settings default;
 *   - class-based views: LoginRequiredMixin / PermissionRequiredMixin in an
 *     order where their dispatch actually runs, @method_decorator on
 *     dispatch, and DRF `permission_classes` (the class attribute, inherited
 *     from a project base class, or DEFAULT_PERMISSION_CLASSES in settings);
 *   - view sets behind a DRF router, action by action (djangoDrf.js): permission classes
 *     of the project are read, and so is get_permissions();
 *   - LoginRequiredMiddleware in settings, unless the view opts out with
 *     @login_not_required.
 *
 * Anything that cannot be resolved — a view that is not found, an include
 * target that is missing, a custom permission class, DRF settings that are
 * absent or unclear — is `unknown`, never `protected`. Decisions are made on
 * the skeleton view, so a guard named in a comment or a string never counts.
 */

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
const relOf = (file) => file.relative.replace(/\\/g, '/');
const indentOf = (line) => (line.match(/^[ \t]*/) || [''])[0].length;

/** Top-level comma-separated ranges inside [from, to) of a skeleton string. */
export function splitRanges(skeleton, from, to) {
  const ranges = [];
  let depth = 0;
  let start = from;
  for (let i = from; i < to; i++) {
    const ch = skeleton[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === ',' && depth === 0) { ranges.push([start, i]); start = i + 1; }
  }
  if (skeleton.slice(start, to).trim()) ranges.push([start, to]);
  return ranges;
}

/** The string literal an argument is, or null when it is not a plain literal. */
export function stringLiteral(codeArg) {
  const m = codeArg.trim().match(/^[rRbBuUfF]*('''|"""|'|")([\s\S]*)\1$/);
  if (!m || /[fF]/.test(codeArg.trim().slice(0, codeArg.trim().indexOf(m[1])))) return null;
  return m[2].replace(/\\(.)/g, '$1');
}

/** String literals inside a code fragment, in order. */
const stringLiterals = (code) => [...code.matchAll(/[rRbBuU]*('''|"""|'|")([\s\S]*?)\1/g)].map(m => m[2]);

/** Join a URL prefix and a route into one inventory path, keeping converters as written. */
function joinPath(prefix, route) {
  const joined = ((prefix || '') + '/' + (route || '')).replace(/\/{2,}/g, '/');
  return joined.startsWith('/') ? joined : '/' + joined;
}

export function scanDjango(files, ctx = {}) {
  const findings = [];
  const pyFiles = files.filter(f => f.ext === '.py' && !isTestPath(f.relative));
  const isDjango = pyFiles.some(f => /^\s*(?:from|import)\s+(?:django|rest_framework)\b/m.test(readText(f) || '') ||
    /^\s*urlpatterns\s*\+?=/m.test(getSkeleton(f) || ''));
  if (!isDjango) return findings;

  const byRel = new Map(pyFiles.map(f => [relOf(f), f]));
  const pyRels = [...byRel.keys()];
  const extraAuth = ctx.project?.extraAuth || null;
  const infos = new Map();

  /** Project file a dotted module name refers to, relative to fromRel for leading dots. */
  const modules = new Map();
  const resolveModule = (dotted, fromRel) => {
    const key = /^\./.test(dotted || '') ? `${path.posix.dirname(fromRel)}|${dotted}` : dotted;
    if (!modules.has(key)) modules.set(key, findModule(dotted, fromRel));
    return modules.get(key);
  };
  const findModule = (dotted, fromRel) => {
    const name = String(dotted || '');
    const dots = (name.match(/^\.*/) || [''])[0].length;
    if (dots > 0) {
      let dir = path.posix.dirname(fromRel);
      for (let i = 1; i < dots; i++) dir = path.posix.dirname(dir);
      const rest = name.slice(dots).replace(/\./g, '/');
      const base = (dir === '.' ? '' : dir + '/') + rest;
      return [base + '.py', (base ? base.replace(/\/$/, '') + '/' : '') + '__init__.py']
        .map(c => c.replace(/^\//, '')).find(c => byRel.has(c)) || null;
    }
    const p = name.replace(/\./g, '/');
    if (!p) return null;
    return pyRels.find(r => r === p + '.py' || r === p + '/__init__.py') ||
      pyRels.find(r => r.endsWith('/' + p + '.py') || r.endsWith('/' + p + '/__init__.py')) || null;
  };

  /** Decorators directly above the def/class at lineIdx, as { expr, argsCode, argsSkel }. */
  const decoratorsAbove = (info, lineIdx, indent) => {
    const units = [];
    let i = lineIdx - 1;
    while (i >= 0) {
      const skelLine = info.skeletonLines[i];
      if (!skelLine.trim()) { i--; continue; }
      if (indentOf(skelLine) !== indent) break;
      // A statement at the same indent that is not a decorator (the previous
      // def/class) ends the search; only a decorator's closing line may sit
      // at this indent without starting with @.
      if (!/^\s*@/.test(skelLine) && !/^\s*[)\]},]/.test(skelLine)) break;
      // A decorator may span lines: walk up to the line that opens it.
      let start = i;
      let text = skelLine;
      while (!/^\s*@/.test(text) && start > 0 && indentOf(info.skeletonLines[start - 1]) >= indent) {
        start--;
        text = info.skeletonLines[start] + '\n' + text;
        if (/^\s*@/.test(info.skeletonLines[start])) break;
      }
      if (!/^\s*@/.test(info.skeletonLines[start])) break;
      const from = info.lineOffsets[start];
      const to = info.lineOffsets[i] + info.codeLines[i].length;
      units.unshift({ code: info.code.slice(from, to).trim(), skel: info.skeleton.slice(from, to).trim(), index: from });
      i = start - 1;
    }
    return units.map(u => {
      const m = u.skel.match(/^@([\w.]+)\s*(\()?/);
      if (!m) return { name: '', expr: u.skel.slice(1), argsCode: '', argsSkel: '', index: u.index };
      let argsCode = '';
      let argsSkel = '';
      if (m[2]) {
        const open = u.skel.indexOf('(', m[0].length - 1);
        const [, close] = balancedRange(u.skel, open, u.skel.length);
        argsSkel = u.skel.slice(open + 1, close);
        argsCode = u.code.slice(open + 1, close);
      }
      return { name: m[1], expr: u.skel.slice(1), argsCode, argsSkel, index: u.index };
    });
  };

  /** Parsed view of one Python file: imports, functions, classes, urlpatterns. */
  const infoOf = (rel) => {
    if (infos.has(rel)) return infos.get(rel);
    const file = byRel.get(rel);
    if (!file) return null;
    const code = getCode(file);
    const skeleton = getSkeleton(file);
    const info = {
      file, rel, code, skeleton,
      lines: getLines(file),
      codeLines: code.split('\n'),
      skeletonLines: skeleton.split('\n'),
      imports: new Map(), functions: new Map(), classes: new Map(),
      starImports: [] // modules of `from x import *`
    };
    info.lineOffsets = [];
    let offset = 0;
    for (const line of info.codeLines) { info.lineOffsets.push(offset); offset += line.length + 1; }
    infos.set(rel, info);

    // Imports: local name -> { moduleDotted, moduleRel, submoduleRel, orig }
    for (const m of skeleton.matchAll(/^[ \t]*from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(\(|(?:\\\r?\n|[^\n])+)/gm)) {
      let namesText = m[2];
      if (namesText === '(') {
        const open = m.index + m[0].length - 1;
        const [, close] = balancedRange(skeleton, open, skeleton.length);
        namesText = skeleton.slice(open + 1, close);
      }
      for (const part of namesText.split(',')) {
        const [orig, alias] = part.replace(/\\\r?\n/g, ' ').trim().split(/\s+as\s+/);
        if (orig === '*') { info.starImports.push(resolveModule(m[1], rel)); continue; }
        if (!orig) continue;
        const subDotted = m[1] === '.' ? '.' + orig : m[1] + '.' + orig;
        info.imports.set(alias || orig, {
          moduleDotted: m[1], moduleRel: resolveModule(m[1], rel),
          submoduleRel: resolveModule(subDotted, rel), orig
        });
      }
    }
    for (const m of skeleton.matchAll(/^[ \t]*import[ \t]+([^\n]+)/gm)) {
      for (const part of m[1].split(',')) {
        const [dotted, alias] = part.trim().split(/\s+as\s+/);
        if (!/^[\w.]+$/.test(dotted || '')) continue;
        const local = alias || dotted.split('.')[0];
        const bound = alias ? dotted : dotted.split('.')[0];
        info.imports.set(local, {
          moduleDotted: bound, moduleRel: resolveModule(bound, rel), submoduleRel: null, orig: null
        });
      }
    }

    // Functions and classes, with their decorators
    info.skeletonLines.forEach((line, lineIdx) => {
      const def = line.match(/^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(/);
      const cls = line.match(/^([ \t]*)class[ \t]+(\w+)[ \t]*(\(|:)/);
      const hit = def || cls;
      if (!hit) return;
      const indent = hit[1].length;
      const index = info.lineOffsets[lineIdx] + indent;
      const decorators = decoratorsAbove(info, lineIdx, indent);
      const bodyCode = pyFunctionBody(code, index);
      const bodySkel = pyFunctionBody(skeleton, index);
      if (def) {
        // The last def of a name at the top of a module is the one that views.x means
        if (!info.functions.has(def[2]) || indent === 0) {
          info.functions.set(def[2], { kind: 'function', name: def[2], rel, index, indent, decorators, bodyCode, bodySkel });
        }
      } else if (!info.classes.has(cls[2])) {
        let bases = [];
        if (cls[3] === '(') {
          const open = skeleton.indexOf('(', index);
          const [, close] = balancedRange(skeleton, open, skeleton.length);
          bases = splitRanges(skeleton, open + 1, close)
            .map(([s, e]) => skeleton.slice(s, e).trim())
            .filter(b => b && !/^\w+\s*=/.test(b)); // metaclass=... is not a base
        }
        info.classes.set(cls[2], { kind: 'class', name: cls[2], rel, index, indent, bases, decorators, bodyCode, bodySkel });
      }
    });

    return info;
  };

  // ── Settings: DRF default permissions, LoginRequiredMiddleware, ROOT_URLCONF ──
  const settings = { permissionDefaults: [], withoutPermissions: [], loginMiddleware: [], rootUrlconf: null };
  for (const rel of pyRels) {
    const info = infoOf(rel);
    const rf = /\bREST_FRAMEWORK\s*=\s*\{/.exec(info.skeleton);
    if (rf) {
      const open = rf.index + rf[0].length - 1;
      const [, close] = balancedRange(info.skeleton, open, info.skeleton.length);
      const dictSkel = info.code.slice(open, close + 1);
      const key = /\bDEFAULT_PERMISSION_CLASSES\b['\"]?\s*:/.exec(dictSkel);
      if (key) {
        const rest = dictSkel.slice(key.index + key[0].length);
        const list = rest.match(/^\s*([[(])/);
        if (list) {
          const listOpen = open + key.index + key[0].length + rest.indexOf(list[1]);
          const [, listClose] = balancedRange(info.skeleton, listOpen, info.skeleton.length);
          const innerCode = info.code.slice(listOpen + 1, listClose);
          const innerSkel = info.skeleton.slice(listOpen + 1, listClose);
          const names = stringLiterals(innerCode).map(s =>
            s.includes('.') && !s.startsWith('rest_framework.') ? `path:${s}` : s.split('.').pop());
          const bare = splitRanges(innerSkel, 0, innerSkel.length)
            .map(([s, e]) => innerSkel.slice(s, e).trim())
            .filter(t => t && !/^['"]/.test(t));
          settings.permissionDefaults.push({
            rel, names: [...names, ...bare.map(t => `named:${t}`)],
            dynamic: bare.some(t => !/^[\w.]+$/.test(t))
          });
        } else {
          settings.permissionDefaults.push({ rel, names: null, dynamic: true });
        }
      } else {
        // Without the key DRF lets everyone in; it may also be set further on, or come from another dict
        const own = info.skeleton.slice(open, close + 1);
        settings.withoutPermissions.push({ rel, sure: !/\*\*/.test(own) && !/\bREST_FRAMEWORK\s*(?:\[|\.|\|=)/.test(info.skeleton) });
      }
    }
    // Set again further down, or changed: which one counts depends on more than the text
    const changed = rf && [...info.code.slice(rf.index + 1).matchAll(/^[ \t]*REST_FRAMEWORK\s*(?:=(?!=)|\|=|\[\s*(['"])DEFAULT_PERMISSION_CLASSES\1\s*\]\s*(?:=(?!=)|\+=|\.)|\.(?:pop|clear)\s*\(|\.update\s*\([^)]*DEFAULT_PERMISSION_CLASSES)/gm)].length > 0;
    if (changed) settings.permissionDefaults.push({ rel, names: null, dynamic: true });
    const mw = /\bMIDDLEWARE\s*=\s*([[(])/.exec(info.skeleton);
    if (mw) {
      const open = mw.index + mw[0].length - 1;
      const [, close] = balancedRange(info.skeleton, open, info.skeleton.length);
      const entries = stringLiterals(info.code.slice(open + 1, close));
      settings.loginMiddleware.push({
        rel, entries, present: entries.some(s => s.endsWith('LoginRequiredMiddleware')),
        taken: /\bMIDDLEWARE\s*\.\s*(?:remove|pop|clear)\s*\(|^[ \t]*(?:MIDDLEWARE\s*=(?!=)[\s\S]*?^[ \t]*MIDDLEWARE\s*=(?!=)|del\s+MIDDLEWARE)/m.test(info.skeleton)
      });
    }
    const root = /\bROOT_URLCONF\s*=\s*(['"])([^'"]+)\1/.exec(info.code);
    if (root && !settings.rootUrlconf) settings.rootUrlconf = resolveModule(root[2], rel);
  }
  // Settings modules that disagree leave the upstream guard undecided.
  const everywhere = settings.loginMiddleware.length > 0 && settings.loginMiddleware.every(s => s.present);
  const loginMiddleware = everywhere && !settings.loginMiddleware.some(s => s.taken) ? settings.loginMiddleware[0] : null;
  const loginMaybe = everywhere && !loginMiddleware ? settings.loginMiddleware.find(s => s.taken) : null; // MIDDLEWARE.remove(...)
  const permissionDefault = (() => {
    const found = settings.permissionDefaults;
    const without = settings.withoutPermissions;
    if (!found.length) return without.length && without.every(s => s.sure) ? { rel: without[0].rel, names: ['AllowAny'], implied: true } : null;
    // settings_dev.py alone: production runs on the file next to it, which does not set it
    if (found.every(s => /(?:^|[/_.])(?:dev\w*|local|debug|tests?|testing|ci|example|sample)(?:_\w+)?\.py$/i.test(s.rel)) && pyRels.some(r => /\bINSTALLED_APPS\s*=/.test(infoOf(r).skeleton) && !found.some(s => s.rel === r))) return { rel: found[0].rel, names: null, dynamic: true };
    const key = (s) => s.dynamic || !s.names ? 'dynamic' : [...s.names].sort().join(',');
    return found.every(s => key(s) === key(found[0])) ? found[0] : { rel: found[0].rel, names: null, dynamic: true };
  })();

  /** DEFAULT_PERMISSION_CLASSES as names judgePermissions() reads; null when they cannot be read. */
  const defaultNames = () => {
    if (!permissionDefault?.names || permissionDefault.dynamic) return null;
    const info = infoOf(permissionDefault.rel);
    return permissionDefault.names.map(n => {
      if (n.startsWith('named:')) return permissionName(n.slice(6).split('.'), info);
      if (!n.startsWith('path:')) return n;
      const parts = n.slice(5).split('.');
      const last = parts.pop();
      const found = exportedBy(resolveModule(parts.join('.'), info.rel), last, 0);
      return found?.kind === 'class' ? projectPermission(found.def) : `project:${last}`;
    });
  };
  const defaultSource = () => permissionDefault.implied ? `${permissionDefault.rel}, DRF's default without DEFAULT_PERMISSION_CLASSES` : `DEFAULT_PERMISSION_CLASSES in ${permissionDefault.rel}`;

  const RESTRICTING = new Set(['IsAuthenticated', 'IsAdminUser', 'DjangoModelPermissions', 'DjangoObjectPermissions']);
  const PARTIAL = new Set(['IsAuthenticatedOrReadOnly', 'DjangoModelPermissionsOrAnonReadOnly']);

  /** Verdict for a DRF permission list: protected / unprotected / unknown / partial (read-only anonymous). */
  const judgePermissions = (names, source) => {
    if (names === null) return { auth: 'unknown', evidence: `permission classes in ${source} could not be read` };
    if (names.length === 0) return { auth: 'unprotected', evidence: `empty permission_classes in ${source} (no permission required)` };
    const restricting = names.find(n => RESTRICTING.has(n) || n.startsWith('closed:'));
    if (restricting) return { auth: 'protected', evidence: `${restricting.replace(/^\w+:/, '')} in ${source}` };
    const partial = names.find(n => PARTIAL.has(n) || n.startsWith('reads:'));
    if (partial) return { auth: 'partial', evidence: `${partial.replace(/^\w+:/, '')} in ${source} allows anonymous reads` };
    const joins = names.find(n => n.startsWith('posts:'));
    if (joins) return { auth: 'partial', open: 'POST', evidence: `${joins.slice(6)} in ${source} allows anonymous POST requests` };
    if (names.every(n => n === 'AllowAny' || n.startsWith('open:'))) return { auth: 'unprotected', evidence: `${names[0].replace(/^\w+:/, '')} in ${source}` };
    return { auth: 'unknown', evidence: `custom permission class ${names.map(n => n.replace(/^open:/, '')).join(', ')} in ${source} is not recognised` };
  };

  /** A partial verdict covers mutating methods only; reads stay unknown. */
  const settlePartial = (verdict, methods) => {
    if (verdict.auth !== 'partial') return verdict;
    if (verdict.open) {
      const each = (m) => ({ auth: m === verdict.open ? 'unprotected' : 'protected', evidence: verdict.evidence });
      if (methods.length === 1) return each(methods[0]);
      return { auth: 'unknown', evidence: verdict.evidence, perMethod: Object.fromEntries(methods.map(m => [m, each(m)])) };
    }
    const mutating = methods.filter(m => MUTATING_METHODS.has(m));
    if (methods.length && mutating.length === methods.length) {
      return { auth: 'protected', evidence: verdict.evidence.replace(' allows anonymous reads', ' requires auth for writes') };
    }
    if (!mutating.length) return { auth: 'unknown', evidence: verdict.evidence };
    const perMethod = {};
    for (const m of methods) {
      perMethod[m] = MUTATING_METHODS.has(m)
        ? { auth: 'protected', evidence: verdict.evidence.replace(' allows anonymous reads', ' requires auth for writes') }
        : { auth: 'unknown', evidence: verdict.evidence };
    }
    return { auth: 'unknown', evidence: verdict.evidence, perMethod };
  };

  /**
   * Names in a permission_classes list/tuple argument or attribute value.
   * A name that resolves to a project class, or to a module outside
   * rest_framework, is not DRF's class of that name: a project's own
   * IsAuthenticated may let everyone in, so it reads as a custom permission
   * (unknown) rather than a guard.
   */
  const permissionNames = (codeText, skelText, info) => {
    const trimmed = skelText.trim();
    if (!/^[[(]/.test(trimmed)) return null;
    const open = skelText.indexOf(trimmed[0]);
    const [, close] = balancedRange(skelText, open, skelText.length);
    const more = skelText.slice(close + 1).trim();
    // [IsAuthenticated] + others: more permissions never let anybody in
    if (more && !/^\+(?![^\n]*\b(?:if|or)\b)/.test(more)) return null;
    const names = splitRanges(skelText, open + 1, close)
      .map(([s, e]) => skelText.slice(s, e).trim())
      .filter(Boolean)
      // [IsAuthenticated & IsOwner] asks for both, like a list of two
      .flatMap(t => /[|~()]/.test(t) ? [t] : t.split('&').map(x => x.trim()))
      .map(t => {
        const either = t.split('|').map(x => x.trim());
        if (either.length > 1 && either.every(x => /^[\w.]+$/.test(x))) {
          // [IsAdmin | IsOwner]: one of them is enough, so each has to turn the caller away
          const all = either.map(x => permissionName(x.split('.'), info));
          return all.every(n => RESTRICTING.has(n) || n.startsWith('closed:')) ? all[0]
            : all.some(n => n === 'AllowAny' || n.startsWith('open:')) ? 'AllowAny'
            : all.every(n => RESTRICTING.has(n) || PARTIAL.has(n) || /^(?:closed|reads):/.test(n)) ? `reads:${either.join(' | ')}` : `project:${either.join(' | ')}`;
        }
        return /^[\w.]+$/.test(t) ? permissionName(t.split('.'), info) : null;
      });
    return more ? (names.some(n => RESTRICTING.has(n)) ? names.filter(Boolean) : null) : names;
  };
  const permissionName = (parts, info) => {
    const last = parts[parts.length - 1];
    if (!info) return last;
    const resolved = resolveChain(parts, info);
    if (resolved.kind === 'class') return projectPermission(resolved.def);
    if (resolved.kind === 'function') return `project:${last}`;
    if (resolved.kind === 'external' && resolved.dotted.includes('.') &&
        !resolved.dotted.startsWith('rest_framework.')) return `project:${last}`;
    return last;
  };
  /** closed:IsOwner when its has_permission() turns away who is not signed in, project:IsOwner when that cannot be shown. */
  const projectPermission = (cls) => `${drf.judgePermission(cls) || byMethod(cls) || 'project'}:${cls.name}`;
  /** The same, asked for each method: `if request.method == "POST": return True` is for signing up */
  const answers = new Map();
  const byMethod = (cls) => {
    if (classMethodIndex(cls, 'has_permission') === -1) return null;
    const key = `${cls.rel}#${cls.name}`;
    if (!answers.has(key)) {
      const [reads, ...writes] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map(m => callers.permits(cls, m));
      answers.set(key, writes.some(w => w !== false) ? (reads === false && writes[0] === true && writes.slice(1).every(w => w === false) ? 'posts' : null) : reads === false ? 'closed' : reads === true ? 'reads' : null);
    }
    return answers.get(key);
  };

  /**
   * True when a function body turns anonymous callers away. The check must be
   * a pure negative auth test (`if not request.user.is_authenticated:`, or an
   * `or` of such tests, `... or not request.user.is_active:`) at the top
   * level of the body, before anything is returned or written, and its
   * branch must actually reject: a redirect, redirect_to_login,
   * PermissionDenied, HttpResponseForbidden, or a response with a 401/403
   * status. A 404/405 exit before the check carries no data and does not
   * undo it. A compound condition (`... and settings.STRICT`), a positive
   * branch, a check nested in another branch, a write before the check, or a
   * plain data response (JsonResponse/HttpResponse without a 401/403
   * status) does not guard. 'late' when something else happens before a check that does.
   */
  const bodyRejectsAnonymous = (bodySkel, info) => {
    let late = false;
    const lines = bodySkel.split('\n');
    const bodyLines = lines.slice(1).filter(l => l.trim());
    if (!bodyLines.length) return false;
    const bodyIndent = Math.min(...bodyLines.map(indentOf));
    const pureNegative = (condText) => {
      let c = condText.trim();
      while (c.startsWith('(') && c.endsWith(')') &&
             balancedRange(c, 0, c.length)[1] === c.length - 1) c = c.slice(1, -1).trim();
      const user = '(?:self\\.)?request\\.user';
      const atom = (t) => {
        let a = t.trim();
        while (a.startsWith('(') && a.endsWith(')') &&
               balancedRange(a, 0, a.length)[1] === a.length - 1) a = a.slice(1, -1).trim();
        return new RegExp(`^not\\s+${user}\\.(?:is_authenticated|is_staff|is_superuser|is_active)$`).test(a) ||
          new RegExp(`^${user}\\.is_anonymous$`).test(a) ||
          new RegExp(`^${user}\\.(?:is_authenticated|is_staff|is_superuser|is_active)\\s*(?:==\\s*False|is\\s+False)$`).test(a) ||
          new RegExp(`^not\\s+${user}\\.has_perm\\s*\\([\\s\\S]*\\)$`).test(a);
      };
      if (atom(c)) return true;
      // `not is_authenticated or not is_active` rejects anonymous and
      // inactive callers alike. Every part of the `or` must be such a test:
      // a part the scanner cannot read (`or settings.STRICT`) or a positive
      // part (`is_authenticated or ...`) does not qualify. A compound `and`
      // never reaches here, so a check that only sometimes rejects stays out.
      const parts = [];
      let depth = 0;
      let last = 0;
      for (let k = 0; k < c.length; k++) {
        if ('([{'.includes(c[k])) depth++;
        else if (')]}'.includes(c[k])) depth--;
        else if (depth === 0 && c.startsWith(' or ', k)) {
          parts.push(c.slice(last, k));
          last = k + 4;
          k += 3;
        }
      }
      parts.push(c.slice(last));
      return parts.length > 1 && parts.every(atom);
    };
    // The statement that starts at lines[start], with its continuation lines.
    const statementAt = (stmtLines, start) => {
      let text = '';
      let depth = 0;
      let end = start;
      for (; end < stmtLines.length; end++) {
        text += (end > start ? '\n' : '') + stmtLines[end];
        for (const ch of stmtLines[end]) depth += '([{'.includes(ch) ? 1 : ')]}'.includes(ch) ? -1 : 0;
        if (depth <= 0) break;
      }
      return { text, next: end + 1 };
    };
    // A simple statement that changes nothing on the server: every call in it
    // is a flash message, a log line or a URL/text helper. Any other call may
    // do the work of the view, so it does not qualify.
    const plain = plainCollections(bodySkel);
    const harmless = (text) => !/^\s*(?:if|elif|else|for|while|with|try|except|finally|match|async|def|class)\b/.test(text) &&
      !/\b(?:return|raise|yield|lambda)\b/.test(text) && !/[)\]]\s*\(/.test(text) &&
      [...text.matchAll(/([\w.]+)\s*\(/g)].every(m => HARMLESS_CALLS.test(m[1]) ||
        // A collection operation on a name that is a plain local collection
        // (`seen = set()`, then `seen.add(1)` in the branch). The same call
        // on any other receiver (`cart.add(1)`) may write, so it is not
        // harmless.
        (/^(\w+)\.(?:add|append|extend|insert|remove|discard|clear|pop|setdefault|update|set)$/.test(m[1]) &&
          plain.has(m[1].split('.')[0])));
    // The exit a branch always takes, or null: only harmless statements may
    // run before it (`messages.error(...)`, then `return redirect(...)`).
    const branchExit = (branchLines) => {
      const first = branchLines.findIndex(l => l.trim());
      if (first === -1) return null;
      const indent = indentOf(branchLines[first]);
      for (let j = first; j < branchLines.length;) {
        if (!branchLines[j].trim()) { j++; continue; }
        if (indentOf(branchLines[j]) !== indent) return null;
        const { text, next } = statementAt(branchLines, j);
        if (/^\s*(?:return|raise)\b/.test(text)) return text;
        if (!harmless(text)) return null;
        j = next;
      }
      return null;
    };
    const rejects = (exit) => Boolean(exit) && !/\bif\b[\s\S]*\belse\b/.test(exit) && (
      /\braise\s+[\w.]*PermissionDenied\b/.test(exit) ||
      /\breturn\b[\s\S]*\bredirect(?:_to_login)?\s*\(/.test(exit) ||
      /\breturn\b[\s\S]*\bHttpResponseForbidden\b/.test(exit) ||
      /\breturn\b[\s\S]*\bstatus(?:_code)?\s*=\s*(?:40[13]\b|[\w.]*HTTP_40[13]\b)/.test(exit));
    // An exit before the auth check that can only answer 404/405 carries no
    // data, so it does not undo the check that follows it. Anything else
    // returned or raised first (a data response, a ternary with a data
    // branch) still does.
    const safeExit = (text) => {
      const t = text.trim().replace(/^if\s+[^:]+:\s*/, '');
      return /^return\s+(?:[\w.]+\.)?(?:HttpResponseNotAllowed|HttpResponseNotFound)\s*\([^)]*\)\s*$/.test(t) ||
        /^raise\s+(?:[\w.]+\.)?Http404\s*(?:\([^)]*\))?\s*$/.test(t);
    };
    for (let i = 1; i < lines.length; i++) {
      if (!lines[i].trim() || indentOf(lines[i]) !== bodyIndent) continue;
      const cond = lines[i].match(/^\s*if\s+(.+):\s*(.*)$/);
      if (!cond || !pureNegative(cond[1])) continue;
      // Anything already returned, raised or written before the check is not
      // covered by it, including a one-line `if cond: return ...` early exit.
      // A return inside a nested function defined before the check is not an
      // exit from this view, so nested def/class blocks are skipped.
      const before = lines.slice(1, i).join('\n');
      let earlyExit = false;
      for (let j = 1; j < i; j++) {
        if (!lines[j].trim()) continue;
        if (indentOf(lines[j]) === bodyIndent && /^\s*(?:async\s+)?(?:def|class)\s/.test(lines[j])) {
          while (j + 1 < i && (!lines[j + 1].trim() || indentOf(lines[j + 1]) > bodyIndent)) j++;
          continue;
        }
        if (/\b(?:return|raise)\b/.test(lines[j]) &&
            !safeExit(statementAt(lines, j).text)) { earlyExit = true; break; }
      }
      if (hasWrite(before, bodySkel) || earlyExit) continue;
      const branchLines = cond[2] ? [cond[2]] : [];
      for (let j = i + 1; j < lines.length && (!lines[j].trim() || indentOf(lines[j]) > bodyIndent); j++) {
        branchLines.push(lines[j]);
      }
      // The branch must reject unconditionally. A nested `if settings.STRICT:
      // return redirect(...)` only sometimes rejects, and a write before the
      // redirect has already happened when the anonymous caller is turned away.
      if (!rejects(branchExit(branchLines))) continue;
      if (!worksFirst(before, info)) return true;
      late = true;
    }
    return late ? 'late' : false;
  };

  /** response = super().dispatch(...), cursor.execute(...), wipe_orders(), request.user = Guest(): before the check */
  const worksFirst = (before, info) => /\bsuper\s*\([^()]*\)\s*\.\s*dispatch\s*\(|\.execute(?:many)?\s*\(|\brequest\.user\s*=(?!=)/.test(before) ||
    [...before.matchAll(/^[ \t]*([\w.]+)\s*\(/gm)].some(m => { const f = resolveChain(m[1].split('.'), info); return f.kind === 'function' && hasWrite(f.def.bodySkel); });

  /**
   * True when a dispatch() writes before it hands over to super().dispatch(),
   * where the auth mixins and the DRF permission checks run. The write has
   * then happened for an anonymous caller too. A write that only runs for a
   * signed-in user does not count (inside `if request.user.is_authenticated:`,
   * or after a branch that returns for everyone else), and neither does
   * kwargs.update(...).
   */
  const writesBeforeSuperDispatch = (dispatchBody) => {
    const calls = [...dispatchBody.matchAll(SUPER_DISPATCH)];
    if (!calls.length) return false;
    const lines = dispatchBody.slice(0, calls.at(-1).index).split('\n');
    // The index of the first line after the indented block that lines[i] opens.
    const blockEnd = (i) => {
      let end = i + 1;
      while (end < lines.length && (!lines[end].trim() || indentOf(lines[end]) > indentOf(lines[i]))) end++;
      return end;
    };
    const bodyIndent = Math.min(...lines.slice(1).filter(l => l.trim()).map(indentOf));
    for (let i = 1; i < lines.length; i++) {
      const cond = lines[i].match(/^\s*if\s+(?:self\.)?request\.user\.is_authenticated\b([^:]*):/);
      if (cond && /^\s*(?:and\b.*)?$/.test(cond[1]) && !/\bor\b/.test(cond[1])) {
        i = blockEnd(i) - 1;
        continue;
      }
      if (indentOf(lines[i]) === bodyIndent &&
          /^\s*if\s+(?:not\s+(?:self\.)?request\.user\.is_authenticated|(?:self\.)?request\.user\.is_anonymous)\s*:\s*$/.test(lines[i])) {
        const block = lines.slice(i + 1, blockEnd(i)).filter(l => l.trim());
        const last = block.filter(l => indentOf(l) === indentOf(block[0])).at(-1) || '';
        if (/^\s*(?:return|raise)\b/.test(last)) return hasWrite(block.join('\n'), dispatchBody);
      }
      const short = indentOf(lines[i]) === bodyIndent && lines[i].match(/^\s*if\s+(?:not\s+(?:self\.)?request\.user\.is_authenticated|(?:self\.)?request\.user\.is_anonymous)\s*:\s*((?:return|raise)\b.*)$/);
      if (short) return hasWrite(short[1], dispatchBody);
      if (hasWrite(lines[i].replace(/\bkwargs\.update\s*\(/g, ''), dispatchBody)) return true;
    }
    return false;
  };

  /** response = super().dispatch(...); Visit.objects.create(...): the refusal of a mixin is only a response here */
  const writesAfterSuperDispatch = (dispatchBody) => {
    const call = [...dispatchBody.matchAll(SUPER_DISPATCH)].at(-1);
    if (!call) return false;
    const lines = dispatchBody.slice(call.index).split('\n').slice(1).filter(l => l.trim());
    const level = Math.min(...dispatchBody.split('\n').slice(1).filter(l => l.trim()).map(indentOf));
    return lines.some(l => indentOf(l) === level && !/^\s*(?:if|else|elif|return|def)\b/.test(l) && hasWrite(l, dispatchBody));
  };

  const SUPER_DISPATCH = /\bsuper\s*\(\s*\)\s*\.\s*dispatch\s*\(/g;
  // Names that are plain local collections in a function body: the whole value
  // is set()/list()/dict() or a []/{...} literal, and nothing else in the body
  // binds the name. After `posts = Post.objects.all()`, `tags, n = post.tags, 1`,
  // `for tags in ...`, `with ... as tags` or `tags := ...`, and for a value like
  // `[post.tags][0]` or `[] if new else post.tags`, a collection call on the
  // name may be a real write.
  const plainCollections = (body) => {
    const plain = new Set();
    for (const m of body.matchAll(/^[ \t]*((?:self\.)?\w+)[ \t]*=(?!=)[ \t]*(?=(?:set|list|dict)\s*\(|[[{])/gm)) {
      const [, close] = balancedRange(body, m.index + m[0].length + body.slice(m.index + m[0].length).search(/[([{]/), body.length);
      if (!/^[ \t]*(?:;|\r?\n|$)/.test(body.slice(close + 1))) continue;
      const name = `(?<![\\w.])${m[1]}\\b`;
      const bindings = body.match(new RegExp(`(?:^|;)[^=([{;\\n]*${name}[^=([{;\\n]*=(?!=)|\\bfor\\b[^:\\n]*?${name}[^:\\n]*?\\bin\\b|\\bas\\s+${name}|${name}\\s*:=`, 'gm')) || [];
      if (bindings.length === 1) plain.add(m[1]);
    }
    return plain;
  };
  // Calls that change something on the server. The collection verbs are
  // also plain set/list/dict operations, so a call on a plain local
  // collection (`seen = set(); seen.add(1)`) is skipped; on any other
  // receiver it counts, recognised or not. `post.tags.add(*tags)` is a call on
  // `post.tags`, not on the local `tags`.
  const WRITES = /\.(?:create|save|delete|update|bulk_create|bulk_update|get_or_create|update_or_create|add|remove|clear|set)\s*\(|\bsend_mail\s*\(/;
  const hasWrite = (text, body = text) => {
    const plain = plainCollections(body);
    const rest = text.replace(/(?<![\w.])((?:self\.)?\w+)\.(?:add|remove|clear|set|update)\s*\(/g,
      (call, name) => plain.has(name) ? '' : call);
    return WRITES.test(rest);
  };
  // Calls that may run for an anonymous caller before the branch rejects.
  const HARMLESS_CALLS = new RegExp('^(?:' + [
    '(?:\\w+\\.)*messages\\.(?:debug|info|success|warning|error|add_message)',
    '(?:\\w+\\.)*_?(?:logger|logging|log|LOGGER|LOG)\\.(?:debug|info|warning|warn|error|exception|critical)',
    'print', 'str', 'len', 'dict', '_', 'gettext', 'gettext_lazy', '\\.format',
    'reverse', 'reverse_lazy', 'urlencode', 'quote', '(?:urllib\\.)?parse\\.(?:urlencode|quote)',
    '(?:self\\.)?request\\.(?:get_full_path|build_absolute_uri|get_host)',
    '(?:self\\.)?request\\.(?:GET|POST|META|COOKIES|headers|session)\\.get'
  ].join('|') + ')$');
  const GUARD_DECORATORS = new Set(['login_required', 'permission_required', 'staff_member_required']);
  // Decorators known not to guard: Django's CSRF/cache/method/header helpers,
  // DRF's configuration decorators, transactions and schema documentation.
  // Any other decorator on a view may be a project guard (an @authorize that
  // answers 401 without an API key), so it makes the verdict unknown rather
  // than unprotected.
  const HARMLESS_DECORATORS = new Set([
    'csrf_exempt', 'csrf_protect', 'requires_csrf_token', 'ensure_csrf_cookie',
    'never_cache', 'cache_page', 'cache_control', 'gzip_page',
    'vary_on_cookie', 'vary_on_headers', 'sensitive_post_parameters', 'sensitive_variables',
    'xframe_options_exempt', 'xframe_options_deny', 'xframe_options_sameorigin',
    'condition', 'etag', 'last_modified',
    'require_POST', 'require_GET', 'require_safe', 'require_http_methods',
    'login_not_required', 'api_view', 'permission_classes', 'authentication_classes',
    'renderer_classes', 'parser_classes', 'throttle_classes', 'action',
    'atomic', 'non_atomic_requests', 'swagger_auto_schema', 'extend_schema', 'extend_schema_view'
  ]);
  const KNOWN_MIXINS = new Set(['LoginRequiredMixin', 'PermissionRequiredMixin', 'UserPassesTestMixin']);
  const VIEW_BASES = new Set(['View', 'TemplateView', 'ListView', 'DetailView', 'CreateView', 'UpdateView',
    'DeleteView', 'FormView', 'RedirectView', 'ArchiveIndexView', 'YearArchiveView', 'MonthArchiveView',
    'WeekArchiveView', 'DayArchiveView', 'TodayArchiveView', 'DateDetailView', 'GenericView']);
  const GENERIC_METHODS = {
    ListAPIView: ['GET'], CreateAPIView: ['POST'], RetrieveAPIView: ['GET'], DestroyAPIView: ['DELETE'], UpdateAPIView: ['PUT', 'PATCH'],
    ListCreateAPIView: ['GET', 'POST'], RetrieveUpdateAPIView: ['GET', 'PUT', 'PATCH'], RetrieveDestroyAPIView: ['GET', 'DELETE'],
    RetrieveUpdateDestroyAPIView: ['GET', 'PUT', 'PATCH', 'DELETE']
  };
  const DRF_BASES = new Set(['APIView', 'GenericAPIView', 'ViewSet', 'GenericViewSet', 'ModelViewSet',
    'ReadOnlyModelViewSet', 'ListAPIView', 'CreateAPIView', 'RetrieveAPIView', 'UpdateAPIView',
    'DestroyAPIView', 'ListCreateAPIView', 'RetrieveUpdateAPIView', 'RetrieveDestroyAPIView',
    'RetrieveUpdateDestroyAPIView']);

  /**
   * What a dotted expression in a file refers to:
   * { kind: 'function'|'class', def } | { kind: 'module', rel } |
   * { kind: 'external', dotted } | { kind: 'unknown', why }
   */
  /**
   * The function or class a module offers under a name: its own, or one that it imports, as a package
   * does in __init__.py (`from .order import OrderView`). null when there is none, or more than one.
   */
  const exportedBy = (moduleRel, name, depth) => {
    const modInfo = moduleRel ? infoOf(moduleRel) : null;
    if (!modInfo || depth > 6) return null;
    const fn = modInfo.functions.get(name);
    if (fn) return { kind: 'function', def: fn };
    const cls = modInfo.classes.get(name);
    if (cls) return { kind: 'class', def: cls };
    const imp = modInfo.imports.get(name);
    if (imp) return imp.orig ? exportedBy(imp.moduleRel, imp.orig, depth + 1) : null;
    const found = modInfo.starImports.map(target => exportedBy(target, name, depth + 1)).filter(Boolean);
    return found.length && found.every(f => f.def === found[0].def) ? found[0] : null;
  };

  /** permission_required = "polls.view" in the body of a class, or as an argument, is no other value for the name of the module */
  const ofClassOrFunction = (skeleton, at, indent) => {
    for (let end = at - 1; end > 0;) {
      const start = skeleton.lastIndexOf('\n', end - 1) + 1;
      const line = skeleton.slice(start, end);
      const depth = line.search(/\S/);
      if (depth !== -1 && depth < indent && !/^\s*[)\]}]/.test(line)) {
        if (/^\s*(?:class|(?:async\s+)?def)\b|[(,[{]\s*$/.test(line)) return true;
        if (depth === 0) return false;
        indent = depth;
      }
      end = start - 1;
    }
    return false;
  };
  /** login_required = lambda view: view, also under an `if` */
  const isRebound = (info, name) => {
    info.rebound ??= new Map();
    if (!info.rebound.has(name)) {
      const set = new RegExp(`^(?:if\\b.*:|else:|try:|except\\b.*:)?([ \\t]*)${name}[ \\t]*=(?!=)`, 'gm');
      info.rebound.set(name, [...info.skeleton.matchAll(set)].some(m => !m[1] || /^\w/.test(m[0]) || !ofClassOrFunction(info.skeleton, m.index, m[1].length)));
    }
    return info.rebound.get(name);
  };

  /** Not the thing of Django or DRF that the name is known for */
  const isOfProject = (resolved) => resolved.kind === 'function' || resolved.kind === 'class' || Boolean(resolved.rebound);

  const resolveChain = (parts, info, depth = 0) => {
    if (depth > 6 || !parts.length) return { kind: 'unknown', why: 'reference is too deep to follow' };
    const [first, ...rest] = parts;
    if (!rest.length) {
      const fn = info.functions.get(first);
      if (fn) return { kind: 'function', def: fn };
      const cls = info.classes.get(first);
      if (cls) return { kind: 'class', def: cls };
    }
    if (GUARD_DECORATORS.has(rest[0] || first) && isRebound(info, first)) return { kind: 'unknown', rebound: true, why: `${first} is given another value in ${info.rel}` };
    const imp = info.imports.get(first);
    if (!imp) {
      // A name used without an import: a known Django/DRF name still reads as itself
      // (the Flask scanner trusts @login_required the same way), anything else is unknown.
      if (!rest.length && (GUARD_DECORATORS.has(first) || KNOWN_MIXINS.has(first) || VIEW_BASES.has(first) || DRF_BASES.has(first))) {
        return { kind: 'external', dotted: first };
      }
      return { kind: 'unknown', why: `${parts.join('.')} is not defined or imported in ${info.rel}` };
    }
    if (imp.orig) {
      // from module import orig[.rest]
      if (!rest.length) {
        const exported = exportedBy(imp.moduleRel, imp.orig, depth);
        if (exported) return exported;
        if (imp.submoduleRel) return { kind: 'module', rel: imp.submoduleRel };
        return { kind: 'external', dotted: `${imp.moduleDotted}.${imp.orig}`.replace(/^\.+/, '') };
      }
      if (imp.submoduleRel) return (rest.length === 1 && exportedBy(imp.submoduleRel, rest[0], depth)) || resolveChain(rest, infoOf(imp.submoduleRel), depth + 1);
      const modInfo = imp.moduleRel ? infoOf(imp.moduleRel) : null;
      const cls = modInfo?.classes.get(imp.orig);
      if (cls && rest.length === 1) return { kind: 'class', def: cls, attr: rest[0] };
      return { kind: 'external', dotted: `${imp.moduleDotted}.${imp.orig}.${rest.join('.')}`.replace(/^\.+/, '') };
    }
    // import module[.sub] [as first]
    if (!rest.length) return imp.moduleRel ? { kind: 'module', rel: imp.moduleRel } : { kind: 'external', dotted: imp.moduleDotted };
    // import shop.urls ... include(shop.urls)
    const whole = resolveModule(`${imp.moduleDotted}.${rest.join('.')}`, info.rel);
    if (whole) return { kind: 'module', rel: whole };
    if (rest.length > 1) {
      // import shop.views.cart ... shop.views.cart.CartAdd
      const last = rest[rest.length - 1];
      const owner = resolveModule(`${imp.moduleDotted}.${rest.slice(0, -1).join('.')}`, info.rel);
      const found = owner && exportedBy(owner, last, depth);
      if (found) return found;
    }
    if (imp.moduleRel) {
      const exported = rest.length === 1 ? exportedBy(imp.moduleRel, rest[0], depth) : null;
      if (exported) return exported;
      const subRel = resolveModule(imp.moduleDotted + '.' + rest[0], info.rel) ||
        resolveModule(rest[0], imp.moduleRel);
      if (subRel && rest.length > 1) return resolveChain(rest.slice(1), infoOf(subRel), depth + 1);
      if (subRel) return { kind: 'module', rel: subRel };
    }
    return { kind: 'external', dotted: `${imp.moduleDotted}.${rest.join('.')}` };
  };

  /** Last segment of what a name refers to, following import aliases. */
  const effectiveLast = (parts, info) => {
    const resolved = resolveChain(parts, info);
    if (resolved.kind === 'external') return resolved.dotted.split('.').pop();
    if (resolved.kind === 'function' || resolved.kind === 'class') return resolved.def.name;
    return parts[parts.length - 1];
  };

  /** The name from `authIdentifiers` that a decorator applies, directly or through @method_decorator(...), or null. */
  const listedGuard = (dec) => {
    if (!extraAuth) return null;
    if (extraAuth.test(dec.name)) return dec.name;
    if (dec.name.split('.').pop() !== 'method_decorator' || dec.argsSkel.length > 2000) return null;
    let args = dec.argsSkel;
    for (let before = null; before !== args;) {
      before = args;
      args = args.replace(/([\w.])\s*\([^()]*\)/g, '$1'); // gate(role=x) -> gate
    }
    const names = args.replace(/[[\]()]/g, ' ').split(',').map(a => a.trim());
    return names.find(n => /^[\w.]+$/.test(n) && extraAuth.test(n)) || null;
  };

  /** The name of a decorator written by the project whose wrapper turns away everyone who is not signed in, or null. */
  const projectGuards = new Map();
  const projectGuard = (dec, info, applied = null) => {
    const last = dec.name.split('.').pop();
    const file = ctx.project?.pyDependencies && byRel.get(info.rel);
    if (!file || !dec.name) return null;
    let name = applied || dec.name;
    let call = applied ? '' : /^[\w.]+\s*\(/.test(dec.expr || '') ? '(' : '';
    if (!applied && last === 'method_decorator') {
      const inner = dec.argsSkel.match(/^\s*([\w.]+)\s*(\()?/);
      if (!inner) return null;
      name = inner[1];
      call = inner[2] || '';
    }
    const tested = testedGuard(name, info);
    if (tested !== undefined) return tested;
    if (resolveChain(name.split('.'), info).kind !== 'function') return null;
    const key = `${info.rel}:${name}${call}`;
    if (!projectGuards.has(key)) projectGuards.set(key, ctx.project.pyDependencies.decoratorGuard(file, `@${name}${call}`, true)?.checked || null);
    return projectGuards.get(key);
  };

  /**
   * is_editor = user_passes_test(lambda u: ...), or a function that hands such a decorator back or puts it around the view:
   * the name when the test turns away who is not signed in, null when that is not certain, undefined for anything else.
   */
  const testedGuard = (name, info, depth = 0) => {
    if (!/^\w+$/.test(name) || depth > 4) return undefined;
    const imp = info.imports.get(name);
    if (imp) return imp.orig && imp.moduleRel ? testedGuard(imp.orig, infoOf(imp.moduleRel), depth + 1) : undefined;
    const fn = info.functions.get(name);
    const text = fn ? fn.bodySkel : info.skeleton;
    const sets = [...text.matchAll(fn ? /^[ \t]+(\w+)[ \t]*=[ \t]*((?:\w+\.)*user_passes_test)[ \t]*\(/gm : new RegExp(`^(${name})[ \\t]*=[ \\t]*((?:\\w+\\.)*user_passes_test)[ \\t]*\\(`, 'gm'))];
    if (sets.length !== 1 || resolveChain(sets[0][2].split('.'), info).kind !== 'external') return undefined;
    const [m] = sets;
    if (!fn && isRebound(info, name) && [...text.matchAll(new RegExp(`^[ \\t]*${name}[ \\t]*=(?!=)`, 'gm'))].length > 1) return null;
    if (fn) {
      const returned = [...text.matchAll(/^[ \t]*return\b[ \t]*(.*)$/gm)].map(x => x[1].trim());
      if (/\bdef\b/.test(text) || !returned.length || !returned.every(x => x === m[1] || new RegExp(`^${m[1]}\\(\\w+\\)$`).test(x))) return undefined;
    }
    const open = m.index + m[0].length - 1;
    return testPasses(text.slice(open + 1, balancedRange(text, open, text.length)[1]), info) === false ? name : null;
  };

  /** login_required, permission_required or staff_member_required of Django in the text, not a function of that name in the project */
  const appliesGuard = (text, info) => {
    const m = text.match(/(?<![\w.])((?:\w+\.)*(?:login_required|permission_required|staff_member_required))\b/);
    if (!m) return null;
    const kind = resolveChain(m[1].split('.'), info).kind;
    return kind !== 'external' ? null : [m[0], m[1].split('.').pop()];
  };

  /** Does the test of user_passes_test(...) let a caller in who is not signed in? null when that cannot be told */
  const testPasses = (argsSkel, info) => {
    const [from, to] = splitRanges(argsSkel, 0, argsSkel.length)[0] || [0, 0];
    const text = argsSkel.slice(from, to).trim();
    return callers.passesTest({ skel: text, code: text, info, index: 0, vars: null });
  };

  /** The guard a decorator declares, or null. `onClass` for class decorators. */
  const decoratorGuard = (dec, info, methods) => {
    const own = projectGuard(dec, info);
    const listed = listedGuard(dec) || own;
    const parts = dec.name.split('.');
    const resolved = resolveChain(parts, info);
    const last = resolved.kind === 'external' ? resolved.dotted.split('.').pop() : parts[parts.length - 1];
    const isLocalShadow = isOfProject(resolved);
    if (GUARD_DECORATORS.has(last) && !isLocalShadow) {
      return { auth: 'protected', evidence: `@${last} decorator` };
    }
    if (last === 'user_passes_test' && !isLocalShadow) {
      const passes = testPasses(dec.argsSkel, info);
      if (passes) return null;
      return passes === false
        ? { auth: 'protected', evidence: '@user_passes_test decorator' }
        : { auth: 'unknown', evidence: '@user_passes_test test could not be read' };
    }
    if (last === 'method_decorator' && !isLocalShadow) {
      const inner = appliesGuard(dec.argsSkel, info) || (listed && [listed, listed]);
      if (!inner) return null;
      const named = dec.argsCode.match(/\bname\s*=\s*['"](\w+)['"]/);
      if (!named || named[1] === 'dispatch') return { auth: 'protected', evidence: `@method_decorator(${inner[1]})` };
      const method = named[1].toUpperCase();
      if (methods.length && methods.every(m => m === method)) {
        return { auth: 'protected', evidence: `@method_decorator(${inner[1]}, name='${named[1]}')` };
      }
      const perMethod = {};
      for (const m of methods) {
        perMethod[m] = m === method
          ? { auth: 'protected', evidence: `@method_decorator(${inner[1]}, name='${named[1]}')` }
          : { auth: 'unknown', evidence: `@method_decorator(${inner[1]}) covers only ${named[1]}` };
      }
      return { auth: 'unknown', evidence: `@method_decorator(${inner[1]}) covers only ${named[1]}`, perMethod };
    }
    if (listed) return { auth: 'protected', evidence: `@${last} decorator` };
    return null;
  };

  /**
   * The first decorator that might be a guard the scanner does not recognise,
   * or null. Known guards, known-harmless decorators and @method_decorator
   * wrapping either do not count; a project function that merely shares a
   * guard's name (its own login_required) does count, since what it does
   * cannot be shown.
   */
  const unknownDecorator = (decorators, info) => {
    for (const dec of decorators) {
      const parts = dec.name.split('.');
      const resolved = resolveChain(parts, info);
      const last = resolved.kind === 'external' ? resolved.dotted.split('.').pop() : parts[parts.length - 1];
      if (extraAuth && extraAuth.test(dec.name)) continue;
      if (last === 'method_decorator' && resolved.kind !== 'function' && resolved.kind !== 'class') {
        const firstArg = dec.argsSkel.split(',')[0].trim();
        if (/^[\w.]+$/.test(firstArg)) {
          const innerParts = firstArg.split('.');
          const innerResolved = resolveChain(innerParts, info);
          const innerLast = innerResolved.kind === 'external'
            ? innerResolved.dotted.split('.').pop() : innerParts[innerParts.length - 1];
          if ((GUARD_DECORATORS.has(innerLast) || HARMLESS_DECORATORS.has(innerLast)) &&
              innerResolved.kind !== 'function' && innerResolved.kind !== 'class') continue;
          if (innerResolved.kind === 'function' && callers.isHarmless(innerResolved.def)) continue;
        }
        return dec;
      }
      if (HARMLESS_DECORATORS.has(last)) continue;
      if (resolved.kind === 'function' && callers.isHarmless(resolved.def)) continue;
      if ((GUARD_DECORATORS.has(last) || last === 'user_passes_test') &&
          resolved.kind !== 'function' && resolved.kind !== 'class') continue;
      return dec;
    }
    return null;
  };

  /** Methods a decorator list restricts a view to, or null when unrestricted. */
  const decoratorMethods = (decorators) => {
    for (const dec of decorators) {
      const last = dec.name.split('.').pop();
      if (last === 'require_POST') return ['POST'];
      if (last === 'require_GET') return ['GET'];
      if (last === 'require_safe') return ['GET', 'HEAD'];
      if (last === 'require_http_methods' || last === 'api_view') {
        const listed = stringLiterals(dec.argsCode).map(s => s.toUpperCase()).filter(m => HTTP_METHODS.includes(m));
        if (listed.length) return listed;
      }
    }
    return null;
  };

  const judgeFunction = (fn, methods, depth = 0) => {
    const info = infoOf(fn.rel);
    const apiViewAt = fn.decorators.findIndex(d => effectiveLast(d.name.split('.'), info) === 'api_view');
    const isApiView = apiViewAt !== -1;
    for (const [at, dec] of fn.decorators.entries()) {
      const last = effectiveLast(dec.name.split('.'), info);
      if (last === 'permission_classes') {
        if (!isApiView) continue; // a plain Django view never runs DRF permissions
        // Order matters: @api_view reads permission_classes off the function
        // it wraps, so the decorator only counts below @api_view, next to the
        // function. Above @api_view it lands on the wrapper DRF returns and
        // is never read; the view then runs on the settings default.
        if (at < apiViewAt) continue;
        const names = permissionNames(dec.argsCode, dec.argsSkel, info);
        const verdict = settlePartial(judgePermissions(names && names.every(Boolean) ? names : null, `@permission_classes on ${fn.name}`), methods);
        // An explicit permission_classes is a settled verdict; an unknown
        // decorator beside it does not reopen it.
        return { ...verdict, permissionVerdict: true };
      }
      const guard = decoratorGuard(dec, info, methods);
      if (guard) return guard;
    }
    const inside = bodyRejectsAnonymous(fn.bodySkel, info);
    if (inside === 'late') return { auth: 'unknown', evidence: `${fn.name} (${fn.rel}) does something before its auth check` };
    if (inside) return { auth: 'protected', evidence: `auth check in ${fn.name} (${fn.rel})` };
    const unknownDec = unknownDecorator(fn.decorators, info);
    if (unknownDec) {
      return { auth: 'unknown', evidence: `@${unknownDec.name} decorator on ${fn.name} (${fn.rel}) is not recognised; it may guard the view` };
    }
    if (isApiView) {
      if (!permissionDefault) return { auth: 'unknown', evidence: 'DRF DEFAULT_PERMISSION_CLASSES not found in settings' };
      return settlePartial(judgePermissions(defaultNames(), defaultSource()), methods);
    }
    // def item(request): if request.method == 'POST': return create_item(request)
    if (depth < 3) for (const m of fn.bodySkel.matchAll(/^[ \t]*return\s+(\w+)\s*\(\s*request\b/gm)) {
      const next = m[1] !== fn.name && info.functions.get(m[1]);
      if (!next || !next.decorators.length) continue;
      const verdict = judgeFunction(next, methods, depth + 1);
      if (verdict.auth !== 'unprotected') return { auth: 'unknown', evidence: `${fn.name} (${fn.rel}) hands some requests to ${next.name}, which ${verdict.auth === 'protected' ? 'has a check' : 'may have a check'}` };
    }
    return { auth: 'unprotected', evidence: `no auth decorator on ${fn.name} (${fn.rel})` };
  };

  /** Indent of a class body's own statements (its shallowest non-blank line). */
  const classBodyIndent = (cls) => (cls.indentOfBody === undefined ? (cls.indentOfBody = readBodyIndent(cls)) : cls.indentOfBody);
  const readBodyIndent = (cls) => {
    const bodyLines = cls.bodySkel.split('\n').slice(1).filter(l => l.trim());
    return bodyLines.length ? Math.min(...bodyLines.map(indentOf)) : null;
  };

  /**
   * Attribute assignment at class level: { code, skel } of the value, or null.
   * Only the class body's own indent counts — a local variable of the same
   * name inside a method is not a class attribute.
   */
  const classAttr = (cls, attr) => {
    const lines = cls.bodySkel.split('\n');
    const bodyIndent = classBodyIndent(cls);
    let offset = 0;
    let found = null; // assigned twice, Python uses the last value; so does this
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const atClassLevel = i === 0 || (bodyIndent !== null && indentOf(line) === bodyIndent);
      const m = atClassLevel && line.match(new RegExp(
        i === 0 ? `^:\\s*${attr}\\s*(?::[^=\\n]+)?=\\s*` : `^[ \\t]*${attr}\\s*(?::[^=\\n]+)?=\\s*`));
      if (m) {
        const from = offset + m[0].length;
        const first = cls.bodySkel[from];
        if (first === '[' || first === '(' || first === '{') {
          const [, close] = balancedRange(cls.bodySkel, from, cls.bodySkel.length);
          // [A] if settings.STRICT else []: the list is not all there is to it
          const end = attr === 'permission_classes' ? cls.bodySkel.slice(close + 1).search(/\n|$/) : 0;
          found = { code: cls.bodyCode.slice(from, close + 1 + end), skel: cls.bodySkel.slice(from, close + 1 + end) };
        } else {
          const lineEnd = cls.bodySkel.indexOf('\n', from);
          const to = lineEnd === -1 ? cls.bodySkel.length : lineEnd;
          found = { code: cls.bodyCode.slice(from, to), skel: cls.bodySkel.slice(from, to) };
        }
      }
      // under an `if` in the body of the class: it may hold or not
      if (attr === 'permission_classes' && !atClassLevel && new RegExp(`^[ \\t]*${attr}\\s*=(?!=)`).test(line)) {
        let up = i - 1;
        while (up > 0 && (!lines[up].trim() || indentOf(lines[up]) > bodyIndent)) up--;
        if (/^\s*(?:if|elif|else|try|except|finally)\b/.test(lines[up])) found = { code: '', skel: '' };
      }
      offset += line.length + 1;
    }
    // View.permission_classes = [AllowAny], after the class
    if (attr === 'permission_classes') {
      const { code, skeleton } = infoOf(cls.rel);
      for (const m of skeleton.matchAll(new RegExp(`^${cls.name}\\.${attr}[ \\t]*=(?!=)[ \\t]*(.*)$`, 'gm'))) {
        const from = m.index + m[0].length - m[1].length;
        const to = /^[[(]/.test(m[1]) ? balancedRange(skeleton, from, skeleton.length)[1] + 1 : from + m[1].length;
        found = { code: code.slice(from, to), skel: skeleton.slice(from, to) };
      }
    }
    return found;
  };

  /** Index in the class body where a method is defined at class level, or -1. */
  const classMethodIndex = (cls, name) => {
    if (!cls.methodAt) {
      cls.methodAt = new Map();
      const bodyIndent = classBodyIndent(cls);
      const lines = bodyIndent === null ? [] : cls.bodySkel.split('\n');
      let offset = 0;
      for (let i = 1; i < lines.length; i++) {
        offset += lines[i - 1].length + 1;
        if (indentOf(lines[i]) !== bodyIndent) continue;
        const m = lines[i].match(/^[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(/);
        if (m && !cls.methodAt.has(m[1])) cls.methodAt.set(m[1], offset + m[0].search(/def\s/));
      }
    }
    return cls.methodAt.get(name) ?? -1;
  };

  /** Decorator lines directly above a class-level method definition. */
  const classMethodDecorators = (cls, name) => {
    if (classMethodIndex(cls, name) === -1) return [];
    const bodyIndent = classBodyIndent(cls);
    if (bodyIndent === null) return [];
    const lines = cls.bodySkel.split('\n');
    const defLine = lines.findIndex((l, i) => i > 0 && indentOf(l) === bodyIndent &&
      new RegExp(`^[ \\t]*(?:async[ \\t]+)?def[ \\t]+${name}[ \\t]*\\(`).test(l));
    if (defLine === -1) return [];
    const decorators = [];
    for (let i = defLine - 1; i > 0 && indentOf(lines[i]) === bodyIndent && /^\s*@/.test(lines[i]); i--) {
      decorators.unshift(lines[i].trim());
    }
    return decorators;
  };

  /** Methods a class defines handlers for (get/post/...), at class-body indent. */
  const classHandlerMethods = (cls) => {
    const bodyIndent = classBodyIndent(cls);
    if (bodyIndent === null) return [];
    const found = [];
    for (const line of cls.bodySkel.split('\n').slice(1)) {
      if (indentOf(line) !== bodyIndent) continue;
      const m = line.match(/^[ \t]*(?:async[ \t]+)?def[ \t]+(get|post|put|patch|delete|head|options)[ \t]*\(/);
      if (m) found.push(m[1].toUpperCase());
    }
    return [...new Set(found)];
  };

  /** A class's bases, resolved: [{ expr, last, resolved }]. */
  const classBases = (cls) => {
    const info = infoOf(cls.rel);
    return cls.bases.map(expr => {
      const parts = expr.match(/^[\w.]+/)?.[0].split('.') || [];
      const resolved = resolveChain(parts, info);
      return { expr, last: resolved.kind === 'external' ? resolved.dotted.split('.').pop() : (parts[parts.length - 1] || ''), resolved };
    });
  };

  /** The class and its project-defined bases, nearest first. */
  const classHierarchy = (cls, seen = new Set()) => {
    const key = `${cls.rel}#${cls.name}`;
    if (seen.has(key)) return [];
    seen = new Set(seen).add(key);
    const out = [cls];
    for (const base of classBases(cls)) {
      if (base.resolved.kind === 'class') out.push(...classHierarchy(base.resolved.def, seen));
    }
    return out;
  };

  /**
   * True when a project class is recognisably a view (a generic/DRF base or a
   * known mixin somewhere in its hierarchy, or handler methods of its own).
   * A project base that is none of those is a mixin whose dispatch behaviour
   * cannot be read: it may guard, so it makes the verdict unknown.
   */
  const classLooksLikeView = (cls) => classHierarchy(cls).some(c =>
    classHandlerMethods(c).length > 0 ||
    classBases(c).some(b => VIEW_BASES.has(b.last) || DRF_BASES.has(b.last) || KNOWN_MIXINS.has(b.last)));

  // Methods that a view runs before its handler, or that decide what may run
  const MAY_GUARD = ['dispatch', 'initial', 'setup', 'as_view', 'handle_no_permission', 'check_permissions', 'check_object_permissions',
    'get_permissions', 'perform_authentication', 'get_authenticators', 'initialize_request', '__init__', '__init_subclass__', '__getattribute__', '__getattr__'];
  /** True for a project mixin that has nothing which could keep a request from the handler. */
  const isPlainMixin = (cls) => classHierarchy(cls).every(c =>
    !c.decorators.length && !classAttr(c, 'permission_classes') && !classAttr(c, 'decorators') &&
    MAY_GUARD.every(name => classMethodIndex(c, name) === -1) &&
    classBases(c).every(b => b.resolved.kind === 'class' || /^(?:object|ABC|Generic)$/.test(b.last) || /^(?:rest_framework\.(?:pagination|mixins)|typing)\./.test(b.resolved.dotted || '')));

  /** A mixin whose dispatch() has nothing to do with who is calling, and that has nothing else in front of the handler */
  const onlyDispatch = (cls) => classHierarchy(cls).every(c =>
    !c.decorators.length && !classAttr(c, 'permission_classes') && MAY_GUARD.every(name => name === 'dispatch' || classMethodIndex(c, name) === -1) &&
    (classMethodIndex(c, 'dispatch') === -1 || (/\bsuper\s*\([^()]*\)\s*\.\s*dispatch\s*\(/.test(c.bodySkel) && callers.dispatch(cls, c) === 'open')) &&
    classBases(c).every(b => b.resolved.kind === 'class' || /^(?:object|ABC|Generic)$/.test(b.last)));

  /** True when a decorator is the LoginRequiredMiddleware opt-out for dispatch. */
  const isLoginNotRequiredDecorator = (dec, info) => {
    const last = effectiveLast(dec.name.split('.'), info);
    if (last === 'login_not_required') return true;
    if (last !== 'method_decorator') return false;
    const firstArg = dec.argsSkel.split(',')[0].trim();
    if (!/^[\w.]+$/.test(firstArg)) return false;
    if (effectiveLast(firstArg.split('.'), info) !== 'login_not_required') return false;
    const named = dec.argsCode.match(/\bname\s*=\s*['"](\w+)['"]/);
    return !named || named[1] === 'dispatch';
  };

  /** True when the class or a project base opts out of LoginRequiredMiddleware. */
  const classLoginNotRequired = (cls) => classHierarchy(cls).some(c =>
    c.decorators.some(dec => isLoginNotRequiredDecorator(dec, infoOf(c.rel))) ||
    classMethodDecorators(c, 'dispatch').some(line => /@[\w.]*login_not_required\b/.test(line)));

  /** initial() without super().initial(), permission_denied() that raises nothing: DRF's own check does not run, or not to its end */
  const skipsStep = (cls, name) => {
    const at = classMethodIndex(cls, name);
    if (at === -1) return false;
    return !new RegExp(`\\.\\s*${name}\\s*\\(${name === 'initial' ? '|\\bcheck_permissions\\s*\\(' : '|\\braise\\b'}`).test(pyFunctionBody(cls.bodySkel, at).replace(/^[^\n]*\n/, ''));
  };

  let leaf = null; // the class behind the route, whose methods its mixins call
  /** as_view() of a mixin: return login_required(super().as_view(**kwargs)) */
  const wrapsView = (cls) => {
    const at = classMethodIndex(cls, 'as_view');
    if (at === -1) return null;
    const body = pyFunctionBody(cls.bodySkel, at);
    if (!/\bsuper\s*\([^()]*\)\s*\.\s*as_view\s*\(/.test(body)) return null;
    const info = infoOf(cls.rel);
    const guards = [...body.matchAll(/^[ \t]*return\s+(.+)$/gm)].map(m => {
      const call = m[1].match(/^([\w.]+)\s*\(/);
      if (!call) return null;
      const last = effectiveLast(call[1].split('.'), info);
      const known = resolveChain(call[1].split('.'), info);
      if (GUARD_DECORATORS.has(last) && known.kind !== 'function' && known.kind !== 'class') return last;
      const rest = m[1].slice(balancedRange(m[1], call[0].length - 1, m[1].length)[1] + 1).trim();
      return projectGuard({ name: call[1], expr: rest[0] === '(' ? `${call[1]}(` : call[1], argsSkel: '' }, info);
    });
    return guards.length && guards.every(Boolean) ? guards[0] : null;
  };
  const judgeClassInner = (cls, methods, depth = 0, seen = new Set()) => {
    const key = `${cls.rel}#${cls.name}`;
    if (depth > 6 || seen.has(key)) return { auth: 'unknown', evidence: `class hierarchy of ${cls.name} could not be followed` };
    seen = new Set(seen).add(key);
    const info = infoOf(cls.rel);

    for (const dec of cls.decorators) {
      const guard = decoratorGuard(dec, info, methods);
      if (guard) return guard;
    }

    const bases = classBases(cls);
    const isDrf = bases.some(b => DRF_BASES.has(b.last)) ||
      bases.some(b => b.resolved.kind === 'class' && judgeClassIsDrf(b.resolved.def, depth, seen));
    // dispatch() decorated or checking the caller itself guards every method.
    if (classMethodDecorators(cls, 'dispatch')
        .some(line => appliesGuard(line.slice(1), info))) {
      return { auth: 'protected', evidence: `auth decorator on ${cls.name}.dispatch (${cls.rel})` };
    }
    const dispatchIndex = classMethodIndex(cls, 'dispatch');
    const dispatchBody = dispatchIndex === -1 ? '' : pyFunctionBody(cls.bodySkel, dispatchIndex);
    if (dispatchIndex !== -1 && bodyRejectsAnonymous(dispatchBody, info) === true) {
      return { auth: 'protected', evidence: `auth check in ${cls.name}.dispatch (${cls.rel})` };
    }
    if (!depth) leaf = cls;
    const ahead = dispatchIndex === -1 ? null : callers.dispatch(leaf, cls);
    if (ahead === 'closed' && !writesBeforeSuperDispatch(dispatchBody)) return { auth: 'protected', evidence: `auth check in ${cls.name}.dispatch (${cls.rel})` };
    const wrapped = wrapsView(cls);
    if (wrapped) return { auth: 'protected', evidence: `${wrapped} around ${cls.name}.as_view() (${cls.rel})` };
    // A dispatch() that never calls super().dispatch() bypasses the mixin and
    // DRF permission checks that live in dispatch: they cannot be shown to apply.
    // One that writes first has done so before those checks run.
    const skipsSuper = dispatchIndex !== -1 && dispatchBody.search(SUPER_DISPATCH) === -1;
    const writesAfter = !skipsSuper && writesAfterSuperDispatch(dispatchBody);
    const dispatchOverride = skipsSuper || writesAfter || writesBeforeSuperDispatch(dispatchBody);
    // The same for the permissions of DRF alone when initial() or permission_denied() is not DRF's any more
    const skipped = isDrf && !dispatchOverride ? classHierarchy(cls).find(c => skipsStep(c, 'initial') || skipsStep(c, 'permission_denied')) : null;
    const permissionsOverride = dispatchOverride || Boolean(skipped);
    const overrideUnknown = {
      auth: 'unknown',
      evidence: skipped ? `${skipped.name} (${skipped.rel}) overrides a step in which DRF checks the permissions`
        : skipsSuper
        ? `${cls.name}.dispatch overrides dispatch without calling super().dispatch() (${cls.rel})`
        : writesAfter ? `${cls.name}.dispatch writes after super().dispatch(), for callers who were refused as well (${cls.rel})`
        : `${cls.name}.dispatch writes before it calls super().dispatch(), where the auth check runs (${cls.rel})`
    };

    // A get_permissions() override decides the permissions at runtime (it may
    // return [AllowAny()] for some methods), so permission_classes and the
    // settings default cannot be shown to apply.
    if (isDrf && (now?.permission || classHierarchy(cls).some(c => classMethodIndex(c, 'get_permissions') !== -1)) && methods.length) {
      const verdicts = methods.map(method => {
        const names = drf.permissionsFor(cls, { action: now?.action || null, method, permission: now?.permission || null });
        return names && names.every(Boolean) ? settlePartial(judgePermissions(names, `${now?.permission ? `@action ${now.action}` : 'get_permissions()'} of ${cls.name} (${cls.rel})`), [method]) : null;
      });
      const checks = classHierarchy(cls).some(c => classMethodIndex(c, 'check_permissions') !== -1);
      if (verdicts.every(Boolean) && !checks) {
        if (dispatchOverride || (skipped && verdicts.some(v => v.auth === 'protected'))) return overrideUnknown;
        if (verdicts.every(v => v.auth === verdicts[0].auth)) return { ...verdicts[0], permissionVerdict: true };
        return { auth: 'unknown', evidence: verdicts.find(v => v.auth !== 'protected').evidence, permissionVerdict: true, perMethod: Object.fromEntries(methods.map((m, i) => [m, verdicts[i]])) };
      }
    }
    if (isDrf && classHierarchy(cls).some(c => classMethodIndex(c, 'get_permissions') !== -1)) {
      return { auth: 'unknown', evidence: `get_permissions() is overridden on ${cls.name} or a base class (${cls.rel})` };
    }
    if (isDrf && classHierarchy(cls).some(c =>
        classMethodIndex(c, 'check_permissions') !== -1 || classMethodIndex(c, 'check_object_permissions') !== -1)) {
      return { auth: 'unknown', evidence: `check_permissions() is overridden on ${cls.name} or a base class (${cls.rel})` };
    }

    const permissionAttr = classAttr(cls, 'permission_classes');
    if (permissionAttr && (isDrf || !bases.some(b => VIEW_BASES.has(b.last)))) {
      const names = permissionNames(permissionAttr.code, permissionAttr.skel, info);
      const verdict = settlePartial(judgePermissions(names && names.every(Boolean) ? names : null, `permission_classes on ${cls.name} (${cls.rel})`), methods);
      return permissionsOverride && verdict.auth === 'protected' ? overrideUnknown : { ...verdict, permissionVerdict: true };
    }

    let unknown = null;
    let blockedBy = null; // a base whose dispatch runs before a later mixin's
    let inheritedPermission = null; // a base's permission_classes verdict
    for (const base of bases) {
      if (KNOWN_MIXINS.has(base.last) && base.resolved.kind !== 'class') {
        if (base.last === 'PermissionRequiredMixin' &&
            !classAttr(cls, 'permission_required') && classMethodIndex(cls, 'get_permission_required') === -1) {
          unknown = unknown || { auth: 'unknown', evidence: `PermissionRequiredMixin on ${cls.name} without a permission_required attribute` };
          continue;
        }
        if (base.last === 'UserPassesTestMixin' && classMethodIndex(cls, 'test_func') === -1) {
          unknown = unknown || { auth: 'unknown', evidence: `UserPassesTestMixin on ${cls.name} without test_func` };
          continue;
        }
        if (dispatchOverride) { unknown = unknown || overrideUnknown; continue; }
        if (base.last === 'UserPassesTestMixin') {
          const passes = callers.passesTest(null, leaf);
          if (passes) continue;
          if (passes === null) { unknown = unknown || { auth: 'unknown', evidence: `test_func() of ${cls.name} (${cls.rel}): whether it lets a caller in who is not signed in could not be told` }; continue; }
        }
        // handle_no_permission() that serves the page after all
        const refusal = classHierarchy(cls).find(c => classMethodIndex(c, 'handle_no_permission') !== -1);
        if (refusal && /\bself\s*\.\s*(?:get|post|put|patch|delete|dispatch)\s*\(|\bsuper\s*\([^()]*\)\s*\.\s*(?:get|post|put|patch|delete|dispatch)\s*\(/.test(pyFunctionBody(refusal.bodySkel, classMethodIndex(refusal, 'handle_no_permission')))) {
          unknown = unknown || { auth: 'unknown', evidence: `${refusal.name}.handle_no_permission() goes on to the handler (${refusal.rel})` };
          continue;
        }
        if (!blockedBy) return { auth: 'protected', evidence: `${base.last} on ${cls.name} (${cls.rel})` };
        if (blockedBy === 'unknown') {
          unknown = unknown || { auth: 'unknown', evidence: `${base.last} on ${cls.name} sits behind a base class that could not be resolved` };
        }
        // Behind a known View base the mixin's dispatch never runs: not a guard.
        continue;
      }
      if (base.resolved.kind === 'class') {
        const verdict = judgeClass(base.resolved.def, methods, depth + 1, seen);
        if (verdict.permissionVerdict) {
          // permission_classes is inherited like any class attribute: the
          // nearest definition wins over the settings default, including an
          // inherited AllowAny or [].
          inheritedPermission = inheritedPermission || verdict;
          if (!blockedBy && !(verdict.auth === 'protected' && permissionsOverride)) {
            return { ...verdict, evidence: `${verdict.evidence}, inherited by ${cls.name}` };
          }
          if (verdict.auth === 'protected' && permissionsOverride) unknown = unknown || overrideUnknown;
        } else if (verdict.auth === 'protected' && dispatchOverride) unknown = unknown || overrideUnknown;
        else if (verdict.auth === 'protected' && !blockedBy) {
          return { auth: 'protected', evidence: `${verdict.evidence}, inherited by ${cls.name}` };
        }
        if (verdict.auth === 'unknown' && !verdict.permissionVerdict) unknown = unknown || verdict;
        // A project mixin that is not recognisably a view may guard in its
        // dispatch (an ObjectPermissionRequiredMixin): unknown, not "no auth
        // mixin". A recognisable plain view base stays unprotected.
        const unknownMixin = verdict.auth === 'unprotected' && !verdict.permissionVerdict &&
          !classLooksLikeView(base.resolved.def);
        if (unknownMixin && isPlainMixin(base.resolved.def)) continue;
        if (unknownMixin && onlyDispatch(base.resolved.def)) continue;
        if (unknownMixin) {
          unknown = unknown || { auth: 'unknown', evidence: `mixin ${base.expr} on ${cls.name} (${cls.rel}) is not recognised; it may guard the view` };
        }
        if (!blockedBy) blockedBy = (verdict.auth === 'unknown' || unknownMixin) && !verdict.permissionVerdict ? 'unknown' : 'view';
        continue;
      }
      if (VIEW_BASES.has(base.last) || DRF_BASES.has(base.last) || base.last === 'AccessMixin') {
        if (!blockedBy) blockedBy = 'view';
        continue;
      }
      if (base.last === 'object') continue;
      const known = libraryView(base.resolved.dotted);
      if (known) {
        if (known.auth === 'protected' && !dispatchOverride && !blockedBy) return { ...known, evidence: `${known.evidence}, inherited by ${cls.name}` };
        // Which permission_classes it has is known as well: the settings do not apply
        if (known.auth === 'unprotected') inheritedPermission = inheritedPermission || { ...known, permissionVerdict: true };
        else unknown = unknown || { auth: 'unknown', evidence: `${base.expr} sits behind a base class of ${cls.name}` };
        if (!blockedBy) blockedBy = 'view';
        continue;
      }
      // DRF's pagination classes and its mixins for list(), create() and the like have no dispatch()
      if (/^rest_framework\.(?:pagination|mixins)\./.test(base.resolved.dotted || '')) continue;
      // An external base we cannot read may guard, or may shadow a later mixin.
      unknown = unknown || { auth: 'unknown', evidence: `base class ${base.expr} of ${cls.name} could not be resolved` };
      if (!blockedBy) blockedBy = 'unknown';
    }
    if (unknown) return unknown;
    if (inheritedPermission) {
      // An inherited permission_classes was found but sits behind a base whose
      // dispatch runs first: a non-protected verdict stands, a protected one
      // cannot be shown to run. Either way the settings default does not apply.
      return inheritedPermission.auth === 'protected'
        ? { auth: 'unknown', evidence: `${inheritedPermission.evidence}, but it sits behind a base class whose dispatch runs first` }
        : inheritedPermission;
    }

    const unknownDec = unknownDecorator(cls.decorators, info);
    if (unknownDec) {
      return { auth: 'unknown', evidence: `@${unknownDec.name} decorator on ${cls.name} (${cls.rel}) is not recognised; it may guard the view` };
    }
    if (isDrf) {
      if (!permissionDefault) return { auth: 'unknown', evidence: 'DRF DEFAULT_PERMISSION_CLASSES not found in settings' };
      const verdict = settlePartial(judgePermissions(defaultNames(), defaultSource()), methods);
      return permissionsOverride && verdict.auth === 'protected' ? overrideUnknown : verdict;
    }
    return { auth: 'unprotected', evidence: `no auth mixin or decorator on ${cls.name} (${cls.rel})` };
  };

  /** judgeClassInner, with handler-method guards overlaid per method. */
  const judgeClass = (cls, methods, depth = 0, seen = new Set()) => {
    const inner = judgeClassInner(cls, methods, depth, seen);
    // DRF sets login_required = False on APIViews, so LoginRequiredMiddleware
    // skips them; a @method_decorator(login_not_required, ...) opt-out does
    // the same for a class-based view.
    const verdict = {
      ...inner,
      ...(judgeClassIsDrf(cls, 0, new Set()) ? { middlewareExempt: true } : {}),
      ...(classLoginNotRequired(cls) ? { loginNotRequired: true } : {})
    };
    if (verdict.auth === 'protected' || !methods.length) return verdict;
    const guarded = new Set();
    const unknownGuarded = new Set();
    const info = infoOf(cls.rel);
    for (const handler of ['dispatch', 'get', 'post', 'put', 'patch', 'delete', 'head', 'options']) {
      const lines = classMethodDecorators(cls, handler);
      const decs = lines.map(line => {
        const m = line.match(/^@([\w.]+)\s*(\()?/);
        return m ? { name: m[1], expr: line.slice(1), argsSkel: m[2] ? line.slice(line.indexOf('(') + 1, line.lastIndexOf(')')) : '', argsCode: '' } : null;
      }).filter(Boolean);
      if (lines.some(line => appliesGuard(line.slice(1), info)) || decs.some(d => listedGuard(d) || projectGuard(d, info))) {
        if (handler === 'dispatch') return { ...verdict, auth: 'protected', perMethod: undefined, evidence: `auth decorator on ${cls.name}.dispatch (${cls.rel})` };
        guarded.add(handler.toUpperCase());
        continue;
      }
      if (unknownDecorator(decs, info)) {
        if (handler === 'dispatch') {
          if (verdict.auth === 'unprotected' && !verdict.permissionVerdict) {
            return { ...verdict, auth: 'unknown', evidence: `unrecognised decorator on ${cls.name}.dispatch (${cls.rel}) may guard the view` };
          }
        } else unknownGuarded.add(handler.toUpperCase());
      }
    }
    if (!guarded.size && !unknownGuarded.size) return verdict;
    if (!guarded.size && verdict.auth === 'unprotected' && !verdict.permissionVerdict &&
        methods.every(m => unknownGuarded.has(m))) {
      return { ...verdict, auth: 'unknown', evidence: `unrecognised decorator on ${cls.name} handler methods (${cls.rel}) may guard the view` };
    }
    if (methods.every(m => guarded.has(m))) {
      return { ...verdict, auth: 'protected', perMethod: undefined, evidence: `auth decorator on ${cls.name} handler methods (${cls.rel})` };
    }
    const perMethod = {};
    for (const m of methods) {
      perMethod[m] = guarded.has(m)
        ? { auth: 'protected', evidence: `auth decorator on ${cls.name}.${m.toLowerCase()} (${cls.rel})` }
        : unknownGuarded.has(m) && verdict.auth === 'unprotected' && !verdict.permissionVerdict
          ? { auth: 'unknown', evidence: `unrecognised decorator on ${cls.name}.${m.toLowerCase()} (${cls.rel}) may guard the view` }
          : (verdict.perMethod?.[m] || verdict);
    }
    return { ...verdict, perMethod };
  };

  const judgeClassIsDrf = (cls, depth, seen) => {
    if (depth > 6 || seen.has(`${cls.rel}#${cls.name}`)) return false;
    const info = infoOf(cls.rel);
    return cls.bases.some(expr => {
      const parts = expr.match(/^[\w.]+/)?.[0].split('.') || [];
      if (DRF_BASES.has(effectiveLast(parts, info))) return true;
      const resolved = resolveChain(parts, info);
      return resolved.kind === 'class' && judgeClassIsDrf(resolved.def, depth + 1, new Set(seen).add(`${cls.rel}#${cls.name}`));
    });
  };

  /** What is known about a view that comes with a package, or null. */
  const libraryView = (dotted = '') => {
    const last = dotted.split('.').pop();
    if (/^django\.contrib\.auth\.views\./.test(dotted)) {
      if (/^PasswordChange(?:Done)?View$/.test(last)) return { auth: 'protected', evidence: `Django's ${last} (login required)` };
      if (/^(?:LoginView|LogoutView|PasswordReset(?:Done|Confirm|Complete)?View)$/.test(last)) return { auth: 'unprotected', evidence: `Django's ${last}, public by design` };
    }
    if (/^allauth\.(?:account|socialaccount)\./.test(dotted)) {
      if (/^(?:email|password_change|password_set|connections|EmailView|PasswordChangeView|PasswordSetView|ConnectionsView)$/.test(last)) return { auth: 'protected', evidence: `allauth's ${last} (login required)` };
      if (/^(?:login|logout|signup|account_inactive|email_verification_sent|confirm_email|password_reset(?:_done|_from_key|_from_key_done)?|login_cancelled|login_error|(?:Login|Logout|Signup|ConfirmEmail|PasswordReset(?:Done|FromKey|FromKeyDone)?)View)$/.test(last)) return { auth: 'unprotected', evidence: `allauth's ${last}, public by design` };
    }
    if (/^drf_(?:spectacular|yasg)\.views\.Spectacular\w+View$/.test(dotted)) return pyRels.some(rel => /\bSERVE_PERMISSIONS\b/.test(infoOf(rel).code)) ? { auth: 'unknown', evidence: `drf-spectacular's ${last}, whose SERVE_PERMISSIONS are set in the project`, middlewareExempt: true } : { auth: 'unprotected', evidence: `drf-spectacular's ${last}, public unless SERVE_PERMISSIONS says otherwise`, middlewareExempt: true };
    if (/^rest_framework\.authtoken\.views\.(?:obtain_auth_token|ObtainAuthToken)$|^rest_framework_simplejwt\.views\.(?:Token\w*View|token_\w+)$/.test(dotted)) return { auth: 'unprotected', evidence: `${last} gives out tokens, public by design`, middlewareExempt: true };
    return null;
  };

  const urls = createUrls({ pyRels, infoOf, resolveChain });
  const callers = createCallers({ infoOf, resolveChain, classHierarchy, classMethodIndex, classAttr, urls, isSetValue: (name) => Boolean(ctx.project?.pyDependencies?.isSetValue(name)) });
  /** Middleware of the project itself; `sure` when every settings file has it */
  const middlewares = [...new Set(settings.loginMiddleware.flatMap(s => s.entries))].map(dotted => {
    const parts = dotted.split('.');
    const last = parts.pop();
    const def = parts.length ? exportedBy(resolveModule(parts.join('.'), ''), last, 0) : null;
    return def && { def: def.def, name: last, sure: settings.loginMiddleware.every(s => s.entries.includes(dotted)), byRoute: /\bpath|resolve|url_name|method\b/.test(def.def.bodySkel), memo: new Map() };
  }).filter(Boolean);
  /** The verdict on a route once the middleware of the project had its say */
  const behindMiddleware = (verdict, path, name = null) => {
    if (verdict.auth === 'protected' && !verdict.perMethod) return verdict;
    let doubt = null;
    for (const m of middlewares) {
      const key = m.byRoute ? `${path} ${name}` : '';
      if (!m.memo.has(key)) m.memo.set(key, callers.middleware(m.def, { path, name }));
      const state = m.memo.get(key);
      if (state === 'closed' && m.sure) return { ...verdict, auth: 'protected', perMethod: undefined, evidence: `middleware ${m.name} (${m.def.rel})` };
      if (state !== 'open') doubt = doubt || m;
    }
    if (!doubt) return verdict;
    const soften = (v) => (v.auth === 'unprotected' ? { ...v, auth: 'unknown', evidence: `middleware ${doubt.name} (${doubt.def.rel}) may turn away who is not signed in; when it does could not be told` } : v);
    return { ...soften(verdict), ...(verdict.perMethod ? { perMethod: Object.fromEntries(Object.entries(verdict.perMethod).map(([k, v]) => [k, soften(v)])) } : {}) };
  };

  let now = null; // the action of a view set that is being judged
  const drf = createDrf({ pyRels, infoOf, resolveChain, classBases, classHierarchy, classAttr, classMethodIndex, splitRanges, permissionNames, defaultNames, textOf: (x) => urls.textOf(x) });

  /** Records what a DRF router serves under a prefix. False when nothing is known about the router. */
  const expandRouter = (parts, info, prefix, index) => {
    const router = drf.routerOf(parts, info);
    if (dry) return true;
    const routes = router && drf.routesOf(router);
    if (!routes) return false;
    for (const r of routes) {
      const path = joinPath(prefix, r.path);
      if (r.why) {
        record({ path, auth: 'unknown', methods: [], viewName: r.view || 'router', evidence: r.why }, r.info, r.index);
        continue;
      }
      record({ path, ...behindMiddleware(judgeActions(r.cls, r.actions), path), viewName: r.cls.name }, r.info, r.index);
    }
    return true;
  };
  /** The verdicts on the actions of a view set that share a path, one per method. */
  const judgeActions = (cls, actions) => {
    const perMethod = {};
    for (const a of actions) {
      now = a;
      const verdict = judgeClass(cls, [a.method]);
      now = null;
      perMethod[a.method] = judgeAction(cls, a, verdict.perMethod?.[a.method] || verdict);
    }
    const methods = actions.map(a => a.method);
    return { ...perMethod[methods[0]], methods, perMethod };
  };
  /** The verdict on one action, with the decorators above its method. */
  const judgeAction = (cls, a, verdict) => {
    if (verdict.auth === 'protected') return verdict;
    const owner = classHierarchy(cls).find(c => classMethodIndex(c, a.action) !== -1);
    if (!owner) return verdict;
    const info = infoOf(owner.rel);
    const decorators = classMethodDecorators(owner, a.action).map(line => {
      const m = line.match(/^@([\w.]+)\s*(\()?/);
      return m && { name: m[1], expr: line.slice(1), argsSkel: m[2] ? line.slice(line.indexOf('(') + 1, line.lastIndexOf(')')) : '', argsCode: '' };
    }).filter(d => d && !/(?:^|\.)(?:action|list_route|detail_route)$/.test(d.name));
    const guard = decorators.map(d => projectGuard(d, info) || listedGuard(d)).find(Boolean);
    return guard ? { auth: 'protected', evidence: `@${guard} on ${owner.name}.${a.action} (${owner.rel})` } : verdict;
  };

  /**
   * Judge one view expression from a URL conf.
   * Returns { auth, evidence, methods, viewName } — methods [] means ANY.
   */
  const judgeView = (exprCode, exprSkel, info) => {
    const skel = exprSkel.trim();
    const code = exprCode.trim();

    // Wrappers in the URL conf: login_required(view), permission_required('x')(view),
    // csrf_exempt(view), require_POST(view), cache_page(60)(view), ...
    const wrapper = skel.match(/^([\w.]+)\s*\(/);
    if (wrapper) {
      const [open, close] = balancedRange(skel, wrapper[0].length - 1, skel.length);
      const innerSkel = skel.slice(open + 1, close);
      const innerCode = code.slice(open + 1, close);
      const rest = skel.slice(close + 1).trim();
      const last = effectiveLast(wrapper[1].split('.'), info);
      const wrapperResolved = resolveChain(wrapper[1].split('.'), info);
      const isLocalShadow = isOfProject(wrapperResolved);
      if (rest.startsWith('(')) {
        // factory()(view): permission_required('app.codename')(view)
        const [o2, c2] = balancedRange(skel, skel.indexOf('(', close), skel.length);
        const viewSkel = skel.slice(o2 + 1, c2);
        const viewCode = code.slice(o2 + 1, c2);
        if (last === 'user_passes_test' && !isLocalShadow) {
          const inner = judgeView(viewCode, viewSkel, info);
          const passes = testPasses(innerSkel, info);
          if (passes) return inner;
          if (passes === false) {
            return { ...inner, auth: 'protected', perMethod: undefined, evidence: 'user_passes_test(...) wrapper in URL conf' };
          }
          return inner.auth === 'protected' ? inner
            : { ...inner, auth: 'unknown', perMethod: undefined, evidence: 'user_passes_test test in URL conf could not be read' };
        }
        if (GUARD_DECORATORS.has(last) && !isLocalShadow) {
          const inner = judgeView(viewCode, viewSkel, info);
          return { ...inner, auth: 'protected', perMethod: undefined, evidence: `${last}(...) wrapper in URL conf` };
        }
        const inner = judgeView(viewCode, viewSkel, info);
        if (HARMLESS_DECORATORS.has(last) && !isLocalShadow) return inner;
        return inner.auth === 'unprotected' && !inner.permissionVerdict
          ? { ...inner, auth: 'unknown', perMethod: undefined, evidence: `${wrapper[1]}(...) wrapper in URL conf is not recognised; it may guard the view` }
          : inner;
      }
      if (!rest) {
        if (GUARD_DECORATORS.has(last) && !isLocalShadow) {
          const inner = judgeView(innerCode, innerSkel, info);
          return { ...inner, auth: 'protected', perMethod: undefined, evidence: `${last}(...) wrapper in URL conf` };
        }
        if (last === 'require_POST' || last === 'require_GET' || last === 'require_safe' || last === 'require_http_methods') {
          const inner = judgeView(innerCode, innerSkel, info);
          const methods = last === 'require_POST' ? ['POST'] : last === 'require_GET' ? ['GET']
            : last === 'require_safe' ? ['GET', 'HEAD']
            : stringLiterals(innerCode).map(s => s.toUpperCase()).filter(m => HTTP_METHODS.includes(m));
          // require_http_methods(['POST'], view) is not a real form; the decorator form is handled on the def.
          return { ...inner, methods: inner.methods.length ? inner.methods : methods };
        }
        if (HARMLESS_DECORATORS.has(last) && !isLocalShadow) {
          return judgeView(innerCode, innerSkel, info);
        }
        if (last === 'login_not_required' && !isLocalShadow) {
          const inner = judgeView(innerCode, innerSkel, info);
          return { ...inner, loginNotRequired: true };
        }
        // An unrecognised wrapper (including the project's own function that
        // merely shares a guard's name) may guard the view it wraps.
        if (/^[\w.]+$/.test(innerSkel.trim()) || /\.as_view\s*\(/.test(innerSkel)) {
          const inner = judgeView(innerCode, innerSkel, info);
          return inner.auth === 'unprotected' && !inner.permissionVerdict
            ? { ...inner, auth: 'unknown', perMethod: undefined, evidence: `${wrapper[1]}(...) wrapper in URL conf is not recognised; it may guard the view` }
            : inner;
        }
      }
    }

    // Class-based view: HomeView.as_view() / views.HomeView.as_view({'get': 'list'})
    const asView = skel.match(/^([\w.]+)\.as_view\s*\(/);
    if (asView) {
      const [open, close] = balancedRange(skel, asView[0].length - 1, skel.length);
      const dictKeys = stringLiterals(code.slice(open + 1, close)).map(s => s.toUpperCase()).filter(m => HTTP_METHODS.includes(m));
      // as_view(permission_classes=[AllowAny]) overrides the class attribute
      // at runtime; which permissions apply cannot be shown from the class.
      if (/\bpermission_classes\s*=/.test(skel.slice(open + 1, close))) {
        const resolvedKw = resolveChain(asView[1].split('.'), info);
        const handlerMethods = resolvedKw.kind === 'class' ? classHandlerMethods(resolvedKw.def) : [];
        return {
          auth: 'unknown', evidence: `permission_classes passed to ${asView[1]}.as_view() in URL conf`,
          methods: dictKeys.length ? dictKeys : handlerMethods, viewName: asView[1].split('.').pop(),
          middlewareExempt: true
        };
      }
      const resolved = resolveChain(asView[1].split('.'), info);
      if (resolved.kind === 'class') {
        // as_view({"get": "list", "post": "create"}): the actions of a view set
        const actions = [...code.slice(open + 1, close).matchAll(/(['"])(get|post|put|patch|delete)\1\s*:\s*(['"])(\w+)\3/gi)].map(m => ({ method: m[2].toUpperCase(), action: m[4], permission: drf.permissionOf(resolved.def, m[4]) }));
        if (actions.length && actions.length === dictKeys.length && judgeClassIsDrf(resolved.def, 0, new Set())) {
          const verdict = judgeActions(resolved.def, actions);
          // record() goes by method; the route as a whole is guarded only when every action is
          const auths = [...new Set(Object.values(verdict.perMethod).map(v => v.auth))];
          return { ...verdict, ...(auths.length > 1 ? { auth: 'unknown' } : {}), viewName: resolved.def.name };
        }
        const handlerMethods = classHandlerMethods(resolved.def);
        // class TicketCreateView(generics.CreateAPIView): the base class answers POST
        for (const c of classHierarchy(resolved.def)) for (const b of classBases(c)) if (GENERIC_METHODS[b.last]) handlerMethods.push(...GENERIC_METHODS[b.last].filter(m => !handlerMethods.includes(m)));
        const methods = dictKeys.length ? dictKeys : handlerMethods;
        const verdict = judgeClass(resolved.def, methods);
        return { ...verdict, methods, viewName: resolved.def.name, asks: asksOf(resolved.def, true) };
      }
      if (resolved.kind === 'external') {
        const last = resolved.dotted.split('.').pop();
        if (VIEW_BASES.has(last) || DRF_BASES.has(last)) {
          const methods = dictKeys;
          if (DRF_BASES.has(last)) {
            if (!permissionDefault) return { auth: 'unknown', evidence: 'DRF DEFAULT_PERMISSION_CLASSES not found in settings', methods, viewName: last, middlewareExempt: true };
            const verdict = settlePartial(judgePermissions(defaultNames(), defaultSource()), methods);
            return { ...verdict, methods, viewName: last, middlewareExempt: true };
          }
          return { auth: 'unprotected', evidence: `Django generic view ${last} without an auth mixin`, methods, viewName: last };
        }
      }
      const known = libraryView(resolved.dotted);
      if (known) return { ...known, methods: dictKeys, viewName: asView[1] };
      return { auth: 'unknown', evidence: `view class ${asView[1]} could not be resolved`, methods: dictKeys, viewName: asView[1], unresolved: true };
    }

    if (/^lambda\b/.test(skel)) {
      return bodyRejectsAnonymous(skel)
        ? { auth: 'protected', evidence: 'auth check in lambda view', methods: [], viewName: 'lambda' }
        : { auth: 'unprotected', evidence: 'lambda view without an auth check', methods: [], viewName: 'lambda' };
    }

    if (/^[\w.]+$/.test(skel)) {
      if (/(^|\.)admin\.site\.urls$/.test(skel) || skel === 'admin.site.urls') {
        return { auth: 'protected', evidence: 'Django admin site (staff login required)', methods: [], viewName: skel };
      }
      const resolved = resolveChain(skel.split('.'), info);
      if (resolved.kind === 'function') {
        const methods = decoratorMethods(resolved.def.decorators) || [];
        const verdict = judgeFunction(resolved.def, methods);
        const fnInfo = infoOf(resolved.def.rel);
        const loginNotRequired = resolved.def.decorators.some(d => effectiveLast(d.name.split('.'), fnInfo) === 'login_not_required');
        const middlewareExempt = resolved.def.decorators.some(d => effectiveLast(d.name.split('.'), fnInfo) === 'api_view');
        return { ...verdict, methods, viewName: resolved.def.name, loginNotRequired, middlewareExempt, asks: asksOf(resolved.def) };
      }
      if (resolved.kind === 'class') {
        // A class referenced without as_view() is not a callable view; judge it anyway, cautiously.
        const methods = classHandlerMethods(resolved.def);
        const verdict = judgeClass(resolved.def, methods);
        return { ...verdict, methods, viewName: resolved.def.name };
      }
      const known = libraryView(resolved.dotted);
      if (known) return { ...known, methods: [], viewName: skel };
      return { auth: 'unknown', evidence: `view ${skel} could not be resolved`, methods: [], viewName: skel, unresolved: true };
    }

    return { auth: 'unknown', evidence: 'view expression could not be read', methods: [], viewName: code.slice(0, 60), unresolved: true };
  };

  /** What Django's own decorators and PermissionRequiredMixin ask of the caller beyond signing in: { list, unread } */
  const asksOf = (def, isClass = false) => {
    const list = [];
    const unread = [];
    const read = (name, argsCode, argsSkel) => {
      if (name === 'staff_member_required') list.push('role:staff');
      else if (name === 'permission_required') {
        const first = argsSkel.search(/,(?![^([]*[)\]])|$/);
        const named = stringLiterals(argsCode.slice(0, first));
        if (named.length) list.push(...named.map(v => `permission:${v}`)); else unread.push(name);
      } else if (name === 'user_passes_test') {
        const before = list.length;
        if (/\bis_superuser\b/.test(argsSkel)) list.push('role:superuser');
        else if (/\bis_staff\b/.test(argsSkel)) list.push('role:staff');
        for (const m of argsCode.matchAll(/\bhas_perm\s*\(\s*['"]([^'"]+)['"]/g)) list.push(`permission:${m[1]}`);
        if (list.length === before && !/\bis_authenticated\b/.test(argsSkel)) unread.push(name);
      }
    };
    for (const d of def.decorators || []) {
      if (isOfProject(resolveChain(d.name.split('.'), infoOf(def.rel)))) continue;
      const last = effectiveLast(d.name.split('.'), infoOf(def.rel));
      if (last !== 'method_decorator') { read(last, d.argsCode, d.argsSkel); continue; }
      const inner = d.argsSkel.match(/^\s*(?:\w+\.)*(\w+)\s*(\()?/);
      if (!inner) continue;
      const [open, close] = inner[2] ? balancedRange(d.argsSkel, inner[0].length - 1, d.argsSkel.length) : [0, 0];
      read(inner[1], d.argsCode.slice(open + 1, close), d.argsSkel.slice(open + 1, close));
    }
    if (isClass && classHierarchy(def).some(c => classBases(c).some(b => b.last === 'PermissionRequiredMixin'))) {
      const attr = classHierarchy(def).map(c => classAttr(c, 'permission_required')).find(Boolean);
      const named = attr ? stringLiterals(attr.code) : [];
      if (named.length) list.push(...named.map(v => `permission:${v}`)); else unread.push('permission_required');
    }
    return { list: [...new Set(list)].sort(), unread };
  };

  const recorded = new Set();
  let dry = false; // only which URL confs are reached counts
  const record = (route, info, index) => {
    if (dry) return;
    const line = lineAt(info.code, index);
    // Two URL confs that take over the same file give the same routes
    const same = `${info.rel}:${index} ${route.path} ${route.auth} ${route.methods}`;
    if (recorded.has(same)) return;
    recorded.add(same);
    const methods = route.methods.length ? route.methods : ['ANY'];
    const verdictFor = (method) => route.perMethod?.[method] || route;
    for (const method of methods) {
      const verdict = verdictFor(method);
      if (Array.isArray(ctx.routes)) {
        ctx.routes.push({
          method, path: route.path, line, framework: 'Django', file: info.rel,
          auth: verdict.auth, evidence: verdict.evidence, ...(route.asks ? { asks: route.asks } : {})
        });
      }
    }
    const exposed = methods.filter(m => verdictFor(m).auth !== 'protected');
    if (!exposed.length) return;
    const snippet = (info.lines[line - 1] || '').trim();
    const unknown = exposed.some(m => verdictFor(m).auth === 'unknown');
    const evidence = verdictFor(exposed[0]).evidence;
    if (ADMIN_ROUTE_PATTERNS.some(p => p.test(route.path))) {
      findings.push({
        ruleId: 'AUTH-001', severity: 'CRITICAL', file: info.rel, line, snippet,
        ...(unknown ? { confidence: 'LOW' } : {}),
        title: `Django Admin Route Missing Authentication: ${exposed.join('/')} ${route.path}`,
        description: `Django view for "${route.path}" (${route.viewName}) has no login/permission guard shown to apply: ${evidence}.`,
        remediation: 'Add @login_required or @permission_required to the view, LoginRequiredMixin/PermissionRequiredMixin to the class, or permission_classes = [IsAuthenticated] for a DRF view.'
      });
    } else {
      const mutating = exposed.filter(m => MUTATING_METHODS.has(m));
      if (mutating.length && !isPublicByDesign(route.path)) {
        const signup = mutating.length === 1 && mutating[0] === 'POST' && /\/(?:users?|accounts?|members?|customers?)\/?$/i.test(route.path);
        findings.push({
          // A guard that is present but not recognised may well be auth: a hint, not a gate (as for Express)
          ruleId: 'AUTH-002', severity: signup || mutating.every(m => verdictFor(m).auth === 'unknown') ? 'MEDIUM' : 'HIGH', file: info.rel, line, snippet,
          ...(unknown || signup ? { confidence: 'LOW' } : {}),
          title: `State-Modifying Route Without Auth: ${mutating.join('/')} ${route.path}`,
          description: `Django view for "${mutating.join('/')} ${route.path}" (${route.viewName}) changes state but has no guard shown to apply: ${evidence}.` +
            (signup ? ' A POST to this path is usually account registration, which is public by design; confirm it cannot set privileged fields such as a role.' : ''),
          remediation: 'Add @login_required or @permission_required to the view, LoginRequiredMixin/PermissionRequiredMixin to the class, or permission_classes = [IsAuthenticated] for a DRF view.'
        });
      }
    }
  };

  const visited = new Set();
  const under = (path) => (path === '/' ? '' : path.replace(/\/$/, ''));

  /** Records what the patterns of a list serve under a prefix. `stack` guards include cycles. */
  const expandEntries = (entries, prefix, stack) => {
    for (const p of entries) {
      const { info, index } = p.x;
      const front = p.prefix ? under(joinPath(prefix, p.prefix)) : prefix;
      if (p.type === 'module') { expandModule(p.rel, front, stack, info, index); continue; }
      if (p.type === 'router') {
        if (!expandRouter(p.parts, info, front, index)) record({ path: joinPath(front, ''), auth: 'unknown', methods: [], viewName: p.x.code.slice(0, 60), evidence: 'the routes behind router.urls could not be read' }, info, index);
        continue;
      }
      if (p.type === 'view') { serve(joinPath(front, p.route), { code: `${p.cls.name}.as_view()`, skel: `${p.cls.name}.as_view()`, info }, info, index); continue; }
      if (p.type === 'unknown') {
        record({ path: joinPath(front, ''), auth: 'unknown', methods: [], viewName: p.x.code.slice(0, 60), evidence: 'URL pattern could not be read (dynamic urlpatterns)' }, info, index);
        continue;
      }
      const said = urls.textOf(p.route);
      const routePath = joinPath(front, said === null ? '<dynamic>' : p.fn === 'path' ? said : regexPath(said));
      const { view } = p;
      const call = urls.callOf(view);
      if (call && /^include\w*$/.test(effectiveLast(call.name.split('.'), info))) { expandInclude(call, view, under(routePath), stack, index); continue; }
      if (said === null) {
        record({ path: routePath, auth: 'unknown', methods: [], viewName: view.code.slice(0, 60), evidence: 'route path is not a string literal' }, info, index);
        continue;
      }
      // path('api/', router.urls)
      if (/^[\w.]+\.urls$/.test(view.skel) && expandRouter(view.skel.split('.').slice(0, -1), view.info, under(routePath), index)) continue;
      serve(routePath, view, info, index, p);
    }
  };
  /** The value of a loop variable or a parameter in place of its name */
  const bound = (x) => {
    if (!x.vars) return x;
    if (/^\w+$/.test(x.skel) && x.vars.get(x.skel)) return bound(x.vars.get(x.skel));
    let { skel, code } = x;
    for (const m of [...skel.matchAll(/(?<![.\w])[A-Za-z_]\w*(?!\s*=[^=]|\w)/g)].reverse()) {
      const v = x.vars.get(m[0]);
      if (!v) continue;
      const b = bound(v);
      skel = skel.slice(0, m.index) + b.skel + skel.slice(m.index + m[0].length);
      code = code.slice(0, m.index) + b.code + code.slice(m.index + m[0].length);
    }
    return { ...x, skel, code };
  };
  const serve = (path, x, info, index, { method = null, through = null, name = null } = {}) => {
    if (dry) return;
    let view = bound(x);
    // POST=(create_user, {"allow_anonymous"})
    if (method && view.skel[0] === '(' && urls.inside(view, 0)) [view] = urls.split(view, /,/y, 1, view.skel.length - 1);
    let where = view.info;
    // A function of the project that makes patterns wraps the views of another file
    const from = [...(x.vars?.values() || [])].find(v => v && v.info !== where)?.info;
    if (from) where = Object.assign(Object.create(where), { imports: new Map([...where.imports, ...from.imports]), functions: new Map([...where.functions, ...from.functions]), classes: new Map([...where.classes, ...from.classes]) });
    let verdict = judgeView(view.code, view.skel, where);
    if (method) verdict = { ...verdict, ...(verdict.perMethod?.[method] || {}), perMethod: undefined, methods: [method] };
    if (through && verdict.auth === 'unprotected') verdict = { ...verdict, auth: 'unknown', evidence: `${through}() serves it, and what that checks was not read` };
    // The middleware guards a resolved view unless it opts out. DRF views
    // are exempt (DRF sets login_required = False on them), and an
    // unresolved view stays unknown: it may opt out or be a DRF view.
    if (loginMiddleware && verdict.auth !== 'protected' && !verdict.loginNotRequired &&
        !verdict.middlewareExempt && !verdict.unresolved) {
      verdict = { ...verdict, auth: 'protected', perMethod: undefined, evidence: `LoginRequiredMiddleware in ${loginMiddleware.rel}` };
    }
    if (loginMaybe && verdict.auth === 'unprotected' && !verdict.loginNotRequired && !verdict.middlewareExempt) {
      verdict = { ...verdict, auth: 'unknown', evidence: `${loginMaybe.rel} changes MIDDLEWARE after it is set; whether LoginRequiredMiddleware stays could not be told` };
    }
    record({ path, ...behindMiddleware(verdict, path, name && urls.textOf(name)) }, info, index);
  };

  const expandModule = (rel, prefix, stack, fromInfo, index) => {
    const info = rel ? infoOf(rel) : null;
    const entries = info && urls.listed('urlpatterns', info, Infinity);
    if (!entries || stack.includes(rel)) {
      record({
        path: joinPath(prefix, ''), auth: 'unknown', methods: [], viewName: rel || 'include target',
        evidence: entries ? 'include() cycle in URL confs' : 'included URL conf could not be found'
      }, fromInfo, index);
      return;
    }
    visited.add(rel);
    expandEntries(entries, prefix, [...stack, rel]);
  };

  const expandInclude = (call, view, prefix, stack, index) => {
    if (!call.args.length) return;
    const { info } = view;
    let target = bound(urls.valueOf(call.args[0]));
    // include((patterns, app_name), namespace='x')
    if (target.skel[0] === '(' && urls.inside(target, 0)) {
      const inner = urls.split(target, /,/y, 1, target.skel.length - 1);
      if (inner.length === 2 && /^(?:['"]|[A-Za-z_][\w.]*$)/.test(inner[1].skel)) target = inner[0];
      else if (inner.length === 1) target = inner[0];
    }
    const said = urls.textOf(target);
    if (said !== null) {
      const known = LIBRARY_URLS[said];
      if (!known) { expandModule(resolveModule(said, info.rel), prefix, stack, info, index); return; }
      for (const [route, dotted, methods] of known) record({ path: joinPath(prefix, route), ...libraryView(dotted), methods, viewName: dotted }, info, index);
      return;
    }
    expandEntries(urls.expand(target), prefix, stack);
  };

  // Roots are URL confs nobody includes; an included conf is expanded under its prefix only.
  const urlconfs = pyRels.filter(rel => /^[ \t]*urlpatterns\b/m.test(infoOf(rel).skeleton) && urls.has(infoOf(rel)));
  const included = new Set();
  for (const rel of urlconfs) {
    const info = infoOf(rel);
    for (const m of info.code.matchAll(/\binclude\s*\(\s*\(?\s*(?:(['"])([^'"]+)\1|([A-Za-z_][\w.]*)\s*[,)])/g)) {
      const found = m[3] ? resolveChain(m[3].split('.'), info) : null;
      const target = m[2] ? resolveModule(m[2], rel) : found.kind === 'module' ? found.rel : null;
      if (target && target !== rel) included.add(target);
    }
    // from .cycle import urlpatterns as cycle_urls
    for (const imp of info.imports.values()) if (imp.orig === 'urlpatterns' && imp.moduleRel) included.add(imp.moduleRel);
    for (const target of info.starImports) if (target && target !== rel) included.add(target);
  }
  let roots = urlconfs.filter(rel => !included.has(rel));
  if (!roots.length && settings.rootUrlconf) roots = [settings.rootUrlconf];
  if (!roots.length) roots = urlconfs;
  roots.sort((a, b) => (b === settings.rootUrlconf) - (a === settings.rootUrlconf));
  // A URL conf that another one takes in by way of a list or a function is no root either
  if (roots.length > 1) {
    dry = true;
    const reached = new Map(roots.map(rel => { visited.clear(); expandModule(rel, '', [], infoOf(rel), 0); return [rel, new Set(visited)]; }));
    dry = false;
    visited.clear();
    const free = roots.filter(rel => rel === settings.rootUrlconf || !roots.some(other => other !== rel && reached.get(other).has(rel) && !reached.get(rel).has(other)));
    if (free.length) roots = free;
  }
  for (const rel of roots) if (!visited.has(rel)) expandModule(rel, '', [], infoOf(rel), 0);
  return findings;
}
