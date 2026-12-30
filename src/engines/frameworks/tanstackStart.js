import { getCode, getSkeleton, isTestSource, lineAt } from '../../utils/fileContext.js';
import { JS_EXTS, argsOf, chainFrom, closeOf, functionAt, literalAt, propertiesOf, property, relOf, skipSpace, skipTypeArgs } from './jsSource.js';
import { createJsGuards } from './jsGuards.js';
import { createReporter } from './report.js';
import { stateOf } from './routerTree.js';

/**
 * TanStack Start. Server functions are endpoints that anybody can call, whatever page uses them:
 *
 *   createServerFn({ method: 'POST' }).middleware([auth]).validator(schema).handler(fn)
 *   createFileRoute('/api/orders/$id')({ server: { middleware: [auth], handlers: { GET, POST } } })
 *   createStart(() => ({ requestMiddleware: [...], functionMiddleware: [...] }))
 *
 * `beforeLoad` and `loader` guard the page, not the server functions or the handlers.
 */

const PACKAGE = /['"]@tanstack\/(?:react-|solid-|vue-)?start(?:\/[\w-]+)?['"]/;
const FIX = 'Add a middleware that checks the session (.middleware([authMiddleware])), or check the caller at the start of the handler. A beforeLoad on the page does not cover it.';
// A function that reads may use POST only because its input is large
const READS = /^(?:get|list|fetch|search|load|find|read|count|resolve|is|has)(?=[A-Z]|$)/;
const VERB = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY|ALL)$/;

const packages = ({ spec, name }) => {
  if (!/^@tanstack\/(?:react-|solid-|vue-)?start/.test(spec)) return null;
  return name === 'createMiddleware' ? 'chain' : 'open';
};

/** '/_app/orders/$id' -> '/orders/:id' */
const urlOf = (id) => '/' + id.split('/').filter(s => s && !/^_|^\(.*\)$/.test(s)).map(s => s.replace(/_$/, '').replace(/^\$$/, '*').replace(/^\{?-?\$(\w+)\}?/, ':$1').replace(/\[([^\]]*)\]/g, '$1')).join('/');

export function scanTanstackStart(files, ctx) {
  const sources = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative) && /\bcreate(?:ServerFn|FileRoute|RootRoute\w*|ServerFileRoute|APIFileRoute|Start)\b/.test(getSkeleton(f) || ''));
  if (!sources.some(f => PACKAGE.test(getCode(f))) && !sources.some(f => /\bserver\s*:\s*\{/.test(getSkeleton(f)))) return [];

  const guards = createJsGuards(ctx.project || null, { packages });
  const { names } = guards;
  const { route, findings } = createReporter(ctx);
  const listed = (file, value) => value ? [guards.argument(file, value.from, value.to)] : [];
  const rootOf = (file) => relOf(file).replace(/(?:^|(?<=\/))(?:src|app)\/.*$/, '');

  // What runs for every request, and for every server function
  const global = [];
  for (const file of sources) {
    const skel = getSkeleton(file);
    for (const m of skel.matchAll(/(?<![\w$.])createStart\s*\(/g)) {
      const args = argsOf(skel, m.index + m[0].length - 1);
      const fn = args[0] && functionAt(skel, args[0][0]);
      const open = fn ? skel.indexOf('{', skel[fn.from] === '{' ? fn.from + Math.max(1, skel.slice(fn.from, fn.to).search(/\breturn\b/)) : fn.from) : -1;
      if (open === -1) continue;
      for (const key of ['requestMiddleware', 'functionMiddleware']) global.push(...listed(file, property(skel, getCode(file), open, key)).map(g => ({ ...g, key, root: rootOf(file) })));
    }
  }
  const everywhere = (file, fn) => global.filter(g => relOf(file).startsWith(g.root) && (fn || g.key === 'requestMiddleware'));
  const judge = (file, list, from, to) => list.some(g => g.state === 'checked' && !g.covers && !g.unless && !g.leaves) ? null : guards.handler(file, from, to);

  // Route files: { file, id, server: { from } }
  const routes = [];
  for (const file of sources) {
    const skel = getSkeleton(file);
    const code = getCode(file);
    for (const m of skel.matchAll(/(?<![\w$.])create(FileRoute|RootRoute\w*|ServerFileRoute|APIFileRoute)\s*(?=[(<])/g)) {
      const open = skipSpace(skel, skipTypeArgs(skel, m.index + m[0].length));
      if (skel[open] !== '(') continue;
      const args = argsOf(skel, open);
      const root = m[1].startsWith('Root');
      const id = root ? '' : args.length ? literalAt(skel, code, ...args[0]) : relOf(file).replace(/^.*\/routes\//, '/').replace(/\.[jt]sx?$/, '').replace(/\./g, '/').replace(/\/(?:index|route)$/, '');
      if (id === null) continue;
      if (m[1] === 'ServerFileRoute') {
        const methods = chainFrom(skel, closeOf(skel, open) + 1).calls;
        const middle = methods.filter(c => c.name === 'middleware').flatMap(c => argsOf(skel, c.open).map(([a, b]) => guards.argument(file, a, b)));
        const at = methods.find(c => c.name === 'methods');
        const arg = at && argsOf(skel, at.open)[0];
        if (arg) routes.push({ file, id, middle, handlers: { from: arg[0], to: arg[1] } });
        continue;
      }
      const next = root ? open : skipSpace(skel, skipTypeArgs(skel, closeOf(skel, open) + 1));
      const options = skel[next] === '(' && argsOf(skel, next)[0];
      if (!options || skel[options[0]] !== '{') continue;
      if (m[1] === 'APIFileRoute') { routes.push({ file, id, middle: [], handlers: { from: options[0], to: options[1] } }); continue; }
      const server = property(skel, code, options[0], 'server');
      if (!server || skel[server.from] !== '{') continue;
      routes.push({ file, id, middle: listed(file, property(skel, code, server.from, 'middleware')), handlers: property(skel, code, server.from, 'handlers') });
    }
  }

  for (const r of routes) {
    if (!r.handlers) continue;
    const { file } = r;
    const skel = getSkeleton(file);
    const code = getCode(file);
    let open = r.handlers.from;
    const make = functionAt(skel, open);
    if (make) open = skel.indexOf('{', make.from + Math.max(0, skel.slice(make.from, make.to).search(/\bcreateHandlers\s*\(/)));
    if (skel[open] !== '{') continue;
    const above = routes.filter(o => o !== r && o.middle.length && rootOf(o.file) === rootOf(file) && (o.id === '' || r.id.startsWith(o.id.replace(/\/$/, '') + '/'))).flatMap(o => o.middle);
    for (const p of propertiesOf(skel, code, open)) {
      if (!VERB.test(p.key)) continue;
      const own = skel[p.from] === '{' ? { list: listed(file, property(skel, code, p.from, 'middleware')), at: property(skel, code, p.from, 'handler') } : { list: [], at: p };
      const list = [...everywhere(file, false), ...above, ...r.middle, ...own.list];
      const path = urlOf(r.id);
      const method = p.key === 'ALL' ? 'ANY' : p.key;
      const verdict = own.at && !own.at.method ? judge(file, list, own.at.from, own.at.to) : own.at ? guards.handler(file, own.at.from, own.at.to, { method: true }) : null;
      ctx.routedFiles?.add(file);
      route({ file, line: lineAt(code, p.at), framework: 'TanStack Start', method, path, ...stateOf(path, method, list, verdict, { file }), fix: FIX });
    }
  }

  for (const file of sources) {
    const skel = getSkeleton(file);
    const code = getCode(file);
    for (const m of skel.matchAll(/(?<![\w$.])createServerFn\s*(?=[(<])/g)) {
      const open = skipSpace(skel, skipTypeArgs(skel, m.index + m[0].length));
      if (skel[open] !== '(') continue;
      const options = argsOf(skel, open)[0];
      const chosen = options && skel[options[0]] === '{' ? property(skel, code, options[0], 'method') : null;
      const method = chosen ? literalAt(skel, code, chosen.from, chosen.to) || 'POST' : 'GET';
      const { calls } = chainFrom(skel, closeOf(skel, open) + 1);
      const at = calls.find(c => c.name === 'handler');
      const handler = at && argsOf(skel, at.open)[0];
      if (!handler) continue;
      const list = [...everywhere(file, true), ...calls.filter(c => c.name === 'middleware').flatMap(c => argsOf(skel, c.open).map(([a, b]) => guards.argument(file, a, b)))];
      const name = (skel.slice(Math.max(0, m.index - 160), m.index).match(/\b(?:const|let|var)\s+([\w$]+)\s*(?::[^=;]*)?=\s*$/) || skel.slice(Math.max(0, m.index - 80), m.index).match(/([\w$]+)\s*:\s*$/) || [])[1];
      const path = name || 'serverFn';
      ctx.routedFiles?.add(file);
      route({ file, line: lineAt(code, m.index), framework: 'TanStack Start function', method, path, ...stateOf(path, method, list, judge(file, list, ...handler), { file }), mutates: method !== 'GET' && !READS.test(path), fix: FIX });
    }
  }
  return findings;
}
