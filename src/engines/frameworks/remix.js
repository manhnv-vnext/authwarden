import { getCode, getSkeleton, isTestSource, lineAt } from '../../utils/fileContext.js';
import { JS_EXTS, argsOf, closeOf, literalAt, relOf } from './jsSource.js';
import { createJsGuards } from './jsGuards.js';
import { honoPackages } from './honoKoa.js';
import { createReporter, joinUrl } from './report.js';
import { contextCallers, exportsNamed } from './fileRoutes.js';
import { stateOf } from './routerTree.js';

/**
 * Remix and React Router in framework mode: the `action` (POST, PUT, PATCH, DELETE) and `loader` (GET) of a
 * route module. A loader further up the tree does not hold back an action or loader below it; the
 * `middleware` of a parent route does, and so does a server of the project's own that runs in front.
 */

const PACKAGE = /['"](?:@remix-run\/[\w-]+|@react-router\/[\w-]+|react-router)(?:\/[\w-]+)*['"]/;
const FIX = 'Check the caller at the start of the function (const userId = await requireUserId(request)), or export a `middleware` that does from the route or its parent.';

/** The parts of a file route's name, by dot: api+/orders.$id/route.tsx -> ['api', 'orders', '$id'] */
function segments(rel) {
  const name = rel.slice(rel.lastIndexOf('/routes/') + 8).replace(/\.[cm]?[jt]sx?$/, '').replace(/(?:^|\/)(?:route|index)$/, m => m === 'index' ? '_index' : '')
    .replace(/\+\//g, '.').replace(/\//g, '.');
  return name.match(/(?:\[[^\]]*\]|[^.[])+/g) || [];
}

/** app/routes/_auth.orders.$id.edit.tsx -> /orders/:id/edit */
export function remixPath(rel) {
  const parts = segments(rel).filter(s => !/^_/.test(s)).map(s => {
    const optional = /^\(.*\)$/.test(s);
    const text = (optional ? s.slice(1, -1) : s).replace(/_$/, '').replace(/\[([^\]]*)\]/g, '$1');
    return (text === '$' ? '*' : text.replace(/^\$/, ':')) + (optional ? '?' : '');
  });
  return '/' + parts.join('/');
}

/** The routes of an app/routes.ts: Map(route file without its extension -> { path, parents: [files] }). */
function configured(file) {
  const skel = getSkeleton(file);
  const code = getCode(file);
  const dir = relOf(file).replace(/[^/]*$/, '');
  const at = (text) => (dir + text.replace(/^\.\//, '')).replace(/\.[cm]?[jt]sx?$/, '');
  const calls = [];
  for (const m of skel.matchAll(/(?<![\w$.])(route|index|layout|prefix)\s*\(/g)) {
    const open = m.index + m[0].length - 1;
    const args = argsOf(skel, open).map(([a, b]) => literalAt(skel, code, a, b));
    calls.push({ kind: m[1], from: m.index, to: closeOf(skel, open), url: /^(?:route|prefix)$/.test(m[1]) ? args[0] : '', file: m[1] === 'route' ? args[1] : /^(?:index|layout)$/.test(m[1]) ? args[0] : null });
  }
  const out = new Map();
  for (const call of calls) {
    if (!call.file) continue;
    const around = calls.filter(c => c.from < call.from && call.to < c.to);
    out.set(at(call.file), { path: joinUrl(...around.map(c => c.url), call.url).replace(/\*$/, '*'), parents: around.filter(c => c.file).map(c => at(c.file)) });
  }
  return out;
}

export function scanRemix(files, ctx) {
  const own = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative));
  const config = new Map();
  for (const f of own) if (/(?:^|\/)app\/routes\.[jt]s$/.test(relOf(f)) && PACKAGE.test(getCode(f) || '')) for (const [k, v] of configured(f)) config.set(k, v);
  const bare = (f) => relOf(f).replace(/\.[cm]?[jt]sx?$/, '');
  const candidates = own.filter(f => ((/(?:^|\/)app\/routes\//.test(relOf(f)) && !/\.(?:server|client)\.[cm]?[jt]sx?$/.test(relOf(f))) || config.has(bare(f))) && /\bexport\b[^;]*\b(?:action|loader)\b/.test(getSkeleton(f) || ''));
  if (!candidates.length || !own.some(f => PACKAGE.test(getCode(f) || ''))) return [];

  const guards = createJsGuards(ctx.project || null, { packages: honoPackages });
  const { names } = guards;
  const { route, findings } = createReporter(ctx);
  const appOf = (rel) => rel.slice(0, rel.lastIndexOf('app/', rel.indexOf('/routes/') === -1 ? undefined : rel.indexOf('/routes/')));

  /** `middleware` of the route files, by file name. */
  const middleware = new Map();
  for (const f of own) {
    if (!/\b(?:unstable_)?middleware\b/.test(getSkeleton(f) || '') || !/(?:^|\/)app\//.test(relOf(f))) continue;
    const at = exportsNamed(names, f, ['middleware', 'unstable_middleware'])[0];
    if (at) middleware.set(bare(f), guards.argument(at.file, at.from, at.to));
  }
  const above = (f) => {
    const rel = relOf(f);
    const root = `${appOf(rel)}app/root`;
    const known = config.get(bare(f));
    if (known) return [root, ...known.parents, bare(f)];
    const mine = segments(rel);
    const parents = [...middleware.keys()].filter(k => {
      if (!k.startsWith(`${appOf(rel)}app/routes/`)) return false;
      const theirs = segments(k + '.ts').filter(s => s !== '_layout');
      return theirs.every((s, i) => s === mine[i]);
    });
    return [root, ...parents];
  };

  // server.use('*', protect({ publicPaths: [...] })) in the Hono or Express server that serves the app
  const servers = [];
  for (const f of own) {
    const rel = relOf(f);
    if (!/(?:^|\/)server(?:\/(?:index|app|server))?\.[cm]?[jt]s$/.test(rel) || !/react-router|remix/.test(getCode(f))) continue;
    const skel = getSkeleton(f);
    for (const m of skel.matchAll(/(?<![\w$.])(?:server|app)\s*\.\s*use\s*\(/g)) {
      const args = argsOf(skel, m.index + m[0].length - 1);
      const first = args.length ? names.textOf(f, ...args[0]) : null;
      if (first !== null && !/^\/?\*?$/.test(first)) continue;
      const dir = rel.replace(/server(?:\/(?:index|app|server))?\.[cm]?[jt]s$/, '');
      // A server passes every request through many functions (assets, logs); only a known check says something
      servers.push(...args.slice(first === null ? 0 : 1).map(([a, b]) => ({ ...guards.argument(f, a, b), dir })).filter(g => /^(?:checked|partly)$/.test(g.state)));
    }
  }

  for (const file of candidates) {
    const rel = relOf(file);
    const path = config.get(bare(file))?.path || remixPath(rel);
    const list = [...servers.filter(s => rel.startsWith(s.dir)), ...above(file).map(k => middleware.get(k)).filter(Boolean)];
    for (const at of exportsNamed(names, file, ['action', 'loader'])) {
      ctx.routedFiles?.add(file);
      const method = at.name === 'action' ? 'POST' : 'GET';
      const skel = getSkeleton(at.file);
      const verdict = list.some(g => g.state === 'checked' && !g.covers && !g.unless && !g.leaves) ? null
        : guards.handler(at.file, at.from, at.to, { method: at.method, more: contextCallers(skel.slice(at.from, at.to)) });
      const line = at.file === file ? lineAt(getCode(file), at.from) : lineAt(getCode(file), Math.max(0, getSkeleton(file).search(new RegExp(`(?<![\\w$])${at.name}(?![\\w$])`))));
      route({ file, line, framework: 'React Router', method, path, ...stateOf(path, method, list, verdict, { file }), fix: FIX });
    }
  }
  return findings;
}
