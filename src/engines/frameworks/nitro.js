import { getCode, getSkeleton, isTestSource, lineAt, readText } from '../../utils/fileContext.js';
import { firstWrite } from '../helperAuth.js';
import { JS_EXTS, argsOf, closeOf, escapeRe, functionAt, propertiesOf, relOf, skipSpace, skipTypeArgs } from './jsSource.js';
import { createJsGuards } from './jsGuards.js';
import { createReporter } from './report.js';
import { contextCallers } from './fileRoutes.js';
import { stateOf } from './routerTree.js';

/**
 * Nuxt and Nitro (h3): the files of server/api and server/routes, each with one event handler, and
 * server/middleware, which runs before every one of them and lets a request on by returning nothing.
 */

const HANDLER = /(?<![\w$.])(?:default\s+)?((?:define)?\w*[eE]ventHandler\w*|define\w*Handler\w*|\w*[hH]andler)\s*(?:<[^()]*>\s*)?\(/;
const SIGNAL = /['"](?:h3|nitro(?:pack)?(?:\/[\w/-]+)?|nuxt\/server|#imports)['"]/;
const METHOD = /\.(get|post|put|patch|delete|head|options)$/i;
const FIX = 'Check the session at the start of the handler (const { user } = await requireUserSession(event)), or refuse the path in server/middleware.';

/** server/api/orders/[id].delete.ts -> { path: '/api/orders/:id', method: 'DELETE' } */
export function nitroRoute(rel, projects = null) {
  let m = rel.match(/^(.*?(?:^|\/))server\/(api|routes)\/(.+)\.[cm]?[jt]s$/);
  if (!m) return null;
  // apps/server/api/site/server/api/users.get.ts: the application is where nuxt.config.ts is
  const home = projects?.filter(p => p && rel.startsWith(p)).sort((a, b) => b.length - a.length)[0];
  if (home && !m[1].startsWith(home)) {
    const inside = rel.slice(home.length).match(/^(.*?(?:^|\/))server\/(api|routes)\/(.+)\.[cm]?[jt]s$/);
    if (inside) m = [rel, home + inside[1], inside[2], inside[3]];
  }
  let name = m[3].replace(/\.(?:dev|prod|prerender)$/, '');
  const method = name.match(METHOD);
  if (method) name = name.slice(0, -method[0].length);
  const parts = name.split('/').filter(s => !/^\(.*\)$/.test(s)).map(s => s.replace(/\[\.\.\.[\w$-]*\]/g, '*').replace(/\[\[?([\w$-]+)\]?\]/g, ':$1'));
  if (parts[parts.length - 1] === 'index') parts.pop();
  return { root: m[1], path: '/' + [...(m[2] === 'api' ? ['api'] : []), ...parts].join('/'), method: method ? method[1].toUpperCase() : 'ANY' };
}

export function scanNitro(files, ctx) {
  const projects = files.map(relOf).filter(r => /(?:^|\/)(?:nuxt|nitro)\.config\.[cm]?[jt]s$/.test(r)).map(r => r.slice(0, r.lastIndexOf('/') + 1));
  const routeOf = (rel) => nitroRoute(rel, projects);
  const served = files.filter(f => JS_EXTS.has(f.ext) && routeOf(relOf(f)) && !isTestSource(f.relative) && /\bexport\s+default\b/.test(getSkeleton(f) || '') && HANDLER.test(getSkeleton(f)));
  // Any server may keep its handlers in server/routes: something in the project has to be of Nitro or Nuxt
  const roots = new Set(served.map(f => routeOf(relOf(f)).root));
  const isNitro = new Set([...roots].filter(root => files.some(f => new RegExp(`^${escapeRe(root)}(?:nuxt|nitro)\\.config\\.[cm]?[jt]s$`).test(relOf(f))) ||
    files.some(f => relOf(f) === `${root}package.json` && /"(?:nuxt|nitropack|nitro|h3)"\s*:/.test(readText(f) || '')) ||
    served.some(f => routeOf(relOf(f)).root === root && (/[eE]ventHandler\w*\s*[<(]/.test(getSkeleton(f)) || SIGNAL.test(getCode(f))))));
  const routes = served.filter(f => isNitro.has(routeOf(relOf(f)).root));
  if (!routes.length) return [];
  const guards = createJsGuards(ctx.project || null);
  const { route, findings } = createReporter(ctx);

  /** The handler of a file: { file, from, to, before: [checks of onRequest] }. */
  const handlerOf = (file) => {
    const value = guards.names.valueOf(file, 'default') || guards.names.declaration(file, null);
    if (!value) return null;
    const skel = getSkeleton(value.file);
    const call = skel.slice(value.from).match(/^((?:define)?\w*[eE]ventHandler\w*|define\w*Handler\w*|\w*[hH]andler)\s*(?=[<(])/);
    const open = call ? skipSpace(skel, skipTypeArgs(skel, value.from + call[0].length)) : -1;
    if (skel[open] !== '(') return { ...value, before: [] };
    const args = argsOf(skel, open);
    if (!args.length) return null;
    // defineEventHandler({ onRequest: [requireUser], handler: async (event) => ... })
    if (skel[args[0][0]] === '{') {
      const props = new Map(propertiesOf(skel, getCode(value.file), args[0][0]).map(p => [p.key, p]));
      const run = props.get('handler');
      if (!run) return null;
      const before = ['onRequest', 'middleware'].flatMap(key => {
        const p = props.get(key);
        if (!p) return [];
        const list = skel[p.from] === '[' ? argsOf(skel, p.from) : [[p.from, p.to]];
        return list.map(([a, b]) => hookAt(value.file, a, b, p.method));
      });
      return { file: value.file, from: run.from, to: run.to, method: run.method, before };
    }
    // defineAuthedHandler(async (event) => ...): a function of the project's own around the handler
    const own = !/^(?:default\s+)?(?:define)?(?:Cached|Lazy)?[eE]ventHandler$|^cached(?:Event)?Handler$/.test(call[1]);
    return own ? { file: value.file, from: value.from, to: closeOf(skel, open) + 1, before: [] } : { file: value.file, from: args[0][0], to: args[0][1], before: [] };
  };

  /** A function or the name of one that runs before the handler. */
  const hookAt = (file, from, to, method = false) => {
    const label = { label: getSkeleton(file).slice(from, to).split(/[\s(]/)[0] || 'function', file, line: lineAt(getCode(file), from) };
    const name = !method && getSkeleton(file).slice(from, to).match(/^[A-Za-z_$][\w$]*$/);
    const value = name ? guards.names.valueOf(file, name[0], from) : { file, from };
    const fn = value && functionAt(getSkeleton(value.file), value.from);
    if (fn) return { ...guards.hook(value.file, fn, { more: contextCallers(getSkeleton(value.file).slice(fn.from, fn.to)) }), ...label };
    return { state: name && guards.isAuthName(name[0]) ? 'checked' : 'other', ...label };
  };

  const middleware = new Map(); // directory above server/ -> checks
  for (const file of files) {
    const m = JS_EXTS.has(file.ext) && relOf(file).match(/^(.*?(?:^|\/))server\/middleware\/(.+)\.[cm]?[jt]s$/);
    if (!m || isTestSource(file.relative)) continue;
    const at = handlerOf(file);
    const fn = at && functionAt(getSkeleton(at.file), at.from);
    if (!fn) continue;
    const more = contextCallers(getSkeleton(at.file).slice(fn.from, fn.to));
    if (!middleware.has(m[1])) middleware.set(m[1], []);
    middleware.get(m[1]).push({ ...guards.hook(at.file, fn, { more }), label: `server/middleware/${m[2]}`, file: at.file, line: lineAt(getCode(at.file), at.from) });
  }

  for (const file of routes) {
    const { root, path, method } = routeOf(relOf(file));
    const at = handlerOf(file);
    if (!at) continue;
    ctx.routedFiles?.add(file);
    const skel = getSkeleton(at.file);
    const text = skel.slice(at.from, at.to);
    const list = [...(middleware.get(root) || []), ...at.before];
    const verdict = guards.handler(at.file, at.from, at.to, { method: at.method, more: contextCallers(text) });
    const mutates = method === 'ANY' ? /\bread(?:Raw|Validated|Multipart)?(?:Body|FormData)\s*\(/.test(text) || Boolean(firstWrite(text)) : undefined;
    const code = getCode(file);
    const line = at.file === file ? lineAt(code, skipSpace(skel, at.from)) : lineAt(code, Math.max(0, (getSkeleton(file) || '').search(/\bexport\s+default\b/)));
    route({ file, line, framework: 'Nitro', method, path, ...stateOf(path, method, list, verdict, { file }), fix: FIX, ...(mutates === undefined ? {} : { mutates }) });
  }
  return findings;
}
