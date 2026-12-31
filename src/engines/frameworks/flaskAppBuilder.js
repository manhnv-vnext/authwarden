import { getCode, getSkeleton, isTestSource, lineAt } from '../../utils/fileContext.js';
import { pyFunctionBody, pyHookGuard } from '../authContext.js';
import { createPyDependencies } from '../fastapiDependencies.js';
import { relOf } from './jsSource.js';
import { createPyClasses, pyDefs } from './pyClasses.js';
import { pyText } from './pySource.js';
import { createReporter } from './report.js';

/**
 * Flask-AppBuilder (Apache Superset, Apache Airflow 2): views and APIs are classes whose methods carry @expose("/path"),
 * and are protected by @protect(), @has_access or @has_access_api. A class made from ModelRestApi or ModelView also
 * serves the routes of that class, which ask for a permission themselves.
 */

const LIB = /(?:^|\.)flask_appbuilder(?:\.|$)/;
const ROOTS = /^(?:BaseView|ModelView|MasterDetailView|MultipleView|CompactCRUDMixin|BaseFormView|SimpleFormView|PublicFormView|RestCRUDView|BaseChartView|DirectByChartView|GroupByChartView|ChartView|TimeChartView|BaseModelView|BaseCRUDView|IndexView|UtilView|AuthView|Auth\w+View|User\w*ModelView|RoleModelView|RegisterUser\w*View|BaseRegisterUser|BaseApi|BaseModelApi|ModelRestApi)$/;
const REST = [['get_list', 'GET', '/'], ['post', 'POST', '/'], ['info', 'GET', '/_info'], ['get', 'GET', '/<pk>'], ['put', 'PUT', '/<pk>'], ['delete', 'DELETE', '/<pk>']];
const CRUD = [['list', 'GET', '/list/'], ['show', 'GET', '/show/<pk>'], ['add', 'GET', '/add'], ['add', 'POST', '/add'], ['edit', 'GET', '/edit/<pk>'], ['edit', 'POST', '/edit/<pk>'], ['delete', 'POST', '/delete/<pk>'], ['action_post', 'POST', '/action_post']];
const FIX = 'Add @protect() (REST API) or @has_access (view) below @expose.';
const ASKS_IN_BODY = /\b(?:raise_for_\w*access|raise_for_(?:ownership|editorship)|has_access|can_access\w*|is_anonymous|is_authenticated|verify_jwt_in_request|validate_\w*token)\b/;

export function scanFlaskAppBuilder(files, ctx) {
  const own = files.filter(f => f.ext === '.py' && !isTestSource(relOf(f)));
  if (!own.some(f => /^[ \t]*(?:from|import)[ \t]+flask_appbuilder\b/m.test(getSkeleton(f) || ''))) return [];
  const { names, lineage, methodsOf, attributeOf, classNamed } = createPyClasses(own);
  const deps = ctx.project?.pyDependencies || createPyDependencies(files, ctx.project?.extraAuth || null);
  const { route, findings } = createReporter(ctx);
  const rootsOf = (outside) => outside.filter(n => ROOTS.test(n.split('.').pop()) && (LIB.test(n) || !n.includes('.'))).map(n => n.split('.').pop());

  /* ── classes that serve something ── */
  const classes = [];
  const parents = new Set();
  for (const file of own) {
    const skel = getSkeleton(file) || '';
    if (!/\bclass\b/.test(skel)) continue;
    for (const cls of pyDefs(file).filter(d => d.kind === 'class')) {
      const line = lineage(cls);
      const roots = rootsOf(line.outside);
      if (!roots.length) continue;
      classes.push({ cls, line, roots });
      for (const up of line.classes.slice(1)) parents.add(up);
    }
  }
  const registered = new Set();
  for (const file of own) for (const m of (getSkeleton(file) || '').matchAll(/\.\s*(?:add_api|add_view|add_view_no_menu|_check_and_init)\s*\(\s*([\w.]+)/g)) { const c = classNamed(file, m[1]); if (c) registered.add(c); }

  /** The words of include_route_methods: {"get", RouteMethod.LIST} | RouteMethod.CRUD_SET */
  const wordsOf = (at, depth = 0) => {
    const out = new Set();
    if (!at || depth > 5) return out;
    for (const m of getCode(at.file).slice(at.from, at.to).matchAll(/["'](\w+)["']|\b(\w+)\.(\w+)\b|(?<![\w.])([A-Z][A-Z_]+)\b/g)) {
      if (m[1]) { out.add(m[1]); continue; }
      const home = m[2] ? classNamed(at.file, m[2]) : at.cls;
      const value = home && attributeOf(lineage(home).classes, m[3] || m[4]);
      if (value) for (const w of wordsOf({ ...value, cls: home }, depth + 1)) out.add(w);
    }
    return out;
  };
  const textOf = (at) => {
    if (!at) return null;
    const said = pyText(at.file, at);
    if (said !== null) return said;
    const hit = names.lookup(at.file, getSkeleton(at.file).slice(at.from, at.to).trim());
    return hit?.kind === 'value' ? pyText(hit.file, hit) : null;
  };

  /** @protect(), @has_access of the library */
  const fromLibrary = (file, name) => {
    if (!/(?:^|\.)(?:protect|has_access|has_access_api)$/.test(name)) return false;
    const hit = names.lookup(file, name);
    return !hit || Boolean(hit.spec);
  };
  const guardOf = (fn) => {
    const { file } = fn;
    const skel = getSkeleton(file);
    const asked = fn.decorators.find(d => fromLibrary(file, d.name));
    if (asked) return { checked: `@${asked.name}` };
    const text = fn.decorators.filter(d => !/(?:^|\.)expose$/.test(d.name)).map(d => skel.slice(d.at, d.end)).join('\n');
    if (/@[\w.]*(?:login_required|jwt_required|auth_required|permissions?_required)\b/.test(text) || ctx.project?.extraAuth?.test(text)) return { checked: 'auth decorator on the view' };
    const by = text && deps.decoratorGuard(file, text);
    if (by?.checked) return { checked: `@${by.checked}` };
    const body = pyFunctionBody(getCode(file), fn.at) || '';
    const judged = deps.viewGuard(file, fn.at, true);
    if (judged?.checked || pyHookGuard(body, ctx.project?.extraAuth || null)) return { checked: 'auth check in view' };
    const named = fn.decorators.find(d => /(?:^|[._])(?:protect\w*|_?has_access\w*|_?requires?_(?:auth|access|login|admin|permission)\w*|\w*auth\w*|admin_only)$/i.test(d.name));
    if (by?.doubt || named) return { doubt: `@${by?.doubt || named.name}` };
    return judged?.doubt || ASKS_IN_BODY.test(body) ? { doubt: 'check in the view' } : {};
  };

  for (const { cls, line, roots } of classes) {
    // A base class of the project that nobody registers only passes its routes on
    if (parents.has(cls) && !registered.has(cls)) continue;
    const api = roots.some(r => /Api$/.test(r));
    const attr = (name) => attributeOf(line.classes, name);
    const written = textOf(attr('route_base'));
    const resource = (textOf(attr('resource_name')) || cls.name).toLowerCase();
    const base = written ?? (api ? `/api/${textOf(attr('version')) || 'v1'}/${resource}` : roots.some(r => /^(?:IndexView|Auth\w*View)$/.test(r)) ? '' : roots.some(r => /^(?:RegisterUser\w*View|BaseRegisterUser)$/.test(r)) ? '/register' : `/${cls.name.toLowerCase()}`);
    const include = attr('include_route_methods');
    const only = include && !/^None\b/.test(getSkeleton(include.file).slice(include.from, include.to)) ? wordsOf({ ...include, cls }) : null;
    const except = wordsOf(attr('exclude_route_methods') && { ...attr('exclude_route_methods'), cls });
    const served = (name) => !(only?.size && !only.has(name)) && !except.has(name);
    const join = (path) => `${base}/${path}`.replace(/\/{2,}/g, '/').replace(/^(?!\/)/, '/');

    const seen = new Set();
    for (const c of line.classes) for (const fn of methodsOf(c)) {
      if (seen.has(fn.name)) continue;
      seen.add(fn.name);
      const exposed = fn.decorators.filter(d => /(?:^|\.)expose$/.test(d.name));
      if (!exposed.length || !served(fn.name)) continue;
      const guard = guardOf(fn);
      for (const d of exposed) {
        const url = d.args.find(a => a.name === 'url') || d.args.find(a => !a.name);
        const path = url ? textOf({ file: fn.file, ...url }) ?? '/{path}' : '/';
        const given = d.args.find(a => a.name === 'methods') || d.args.filter(a => !a.name)[1];
        const methods = given ? [...getCode(fn.file).slice(given.from, given.to).matchAll(/["'](\w+)["']/g)].map(m => m[1].toUpperCase()) : ['GET'];
        for (const method of methods.length ? methods : ['GET']) if (method !== 'HEAD' && method !== 'OPTIONS') route({
          file: fn.file, line: lineAt(getCode(fn.file), d.at), framework: 'Flask-AppBuilder', method, path: join(path),
          auth: guard.checked ? 'protected' : guard.doubt ? 'unknown' : 'unprotected',
          evidence: guard.checked || (guard.doubt ? `not proven to check the caller: ${guard.doubt}` : 'no @protect() or @has_access'), fix: FIX
        });
      }
    }
    const root = roots.find(r => /^(?:ModelRestApi|ModelView|MasterDetailView|MultipleView|RestCRUDView)$/.test(r));
    if (!root || root === 'MultipleView') continue;
    for (const [name, method, path] of root === 'ModelRestApi' ? REST : CRUD) {
      if (seen.has(name) || !served(name)) continue;
      route({ file: cls.file, line: lineAt(getCode(cls.file), cls.at), framework: 'Flask-AppBuilder', method, path: join(path), auth: 'protected', evidence: `${name}() of ${root} asks for a permission`, fix: FIX });
    }
  }
  return findings;
}
