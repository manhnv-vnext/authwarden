import { getCode, getSkeleton, isTestSource, lineAt, readText } from '../../utils/fileContext.js';
import { firstWrite } from '../helperAuth.js';
import { RATE_LIMIT_SIGNALS } from '../apiAuthScanner.js';
import { JS_EXTS, argsOf, escapeRe, propertiesOf, property, relOf, skipSpace, skipTypeArgs } from './jsSource.js';
import { createJsGuards } from './jsGuards.js';
import { createReporter } from './report.js';
import { contextCallers, exportsNamed } from './fileRoutes.js';
import { stateOf } from './routerTree.js';

/**
 * Frameworks whose endpoints are files that export one function per method:
 *
 *   Astro               src/pages/api/orders.ts: GET, POST, ALL;  src/actions;  src/middleware
 *   SolidStart          src/routes/api/orders.ts: GET, POST;      the file that calls createMiddleware()
 *   Cloudflare Pages    functions/api/orders.ts: onRequestPost;   functions/api/_middleware.ts
 *   Qwik City           src/routes/api/orders/index.ts: onPost, routeAction$();  layout.tsx, plugin@auth.ts
 */

const VERBS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
const NAMES = VERBS.map(v => v[0] + v.slice(1).toLowerCase());
const PAGES_EXPORTS = ['onRequest', ...NAMES.map(v => `onRequest${v}`)];
const QWIK_EXPORTS = ['onRequest', ...NAMES.map(v => `on${v}`)];
const CHECKED_PACKAGES = /^@cloudflare\/pages-plugin-cloudflare-access$/;
const packages = ({ spec, name }) => {
  if (/^astro(?::|\/)middleware$/.test(spec)) return /^(?:defineMiddleware|sequence)$/.test(name) ? 'inner' : 'open';
  if (CHECKED_PACKAGES.test(spec)) return 'checked';
  if (/^(?:astro|@astrojs|@solidjs|@builder\.io|@qwik\.dev)\b/.test(spec)) return 'open';
  return null;
};

/** api/orders/[id].json -> /api/orders/:id.json; (group) and index say nothing. */
function urlOf(parts) {
  const out = parts.filter(s => !/^\(.*\)$/.test(s)).map(s => s
    .replace(/\[\[?\.\.\.[\w$-]*\]?\]/g, '*').replace(/\[\[([\w$-]+)\]\]/g, ':$1?').replace(/\[([\w$-]+)\]/g, ':$1'));
  if (out[out.length - 1] === 'index') out.pop();
  return '/' + out.join('/');
}

export function scanFileServers(files, ctx) {
  const scripts = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative) && !/\.(?:test|spec|d)\.\w+$/.test(f.relative));
  const says = (root, re) => files.some(f => relOf(f) === `${root}package.json` && re.test(readText(f) || ''));
  const has = (root, re) => files.some(f => relOf(f).startsWith(root) && re.test(relOf(f).slice(root.length)));
  const memo = new Map();
  const ask = (key, fn) => { if (!memo.has(key)) memo.set(key, fn()); return memo.get(key); };
  const KINDS = [
    {
      framework: 'Astro', pattern: /^(.*?(?:^|\/))src\/pages\/(.+)\.[cm]?[jt]s$/, exports: [...VERBS, 'ALL'],
      is: (root) => has(root, /^astro\.config\.[cm]?[jt]s$/) || says(root, /"astro"\s*:/),
      skip: (parts) => parts.some(p => p[0] === '_')
    },
    {
      framework: 'SolidStart', pattern: /^(.*?(?:^|\/))src\/routes\/(.+)\.[cm]?[jt]sx?$/, exports: VERBS,
      is: (root) => says(root, /"@solidjs\/start"\s*:/)
    },
    {
      framework: 'Cloudflare Pages', pattern: /^(.*?(?:^|\/))functions\/(.+)\.[cm]?[jt]sx?$/, exports: PAGES_EXPORTS,
      is: (root) => !root || says(root, /\{/) || has(root, /^wrangler\.(?:toml|jsonc?)$/)
    },
    {
      framework: 'Qwik City', pattern: /^(.*?(?:^|\/))src\/routes\/(.+)\.[cm]?[jt]sx?$/, exports: QWIK_EXPORTS,
      is: (root) => says(root, /"@(?:builder\.io\/qwik-city|qwik\.dev\/router)"\s*:/)
    }
  ];
  const found = [];
  for (const file of scripts) {
    const rel = relOf(file);
    for (const kind of KINDS) {
      const m = rel.match(kind.pattern);
      if (!m || !new RegExp(`(?<![\\w$])(?:${kind.exports.join('|')}${kind.framework === 'Qwik City' ? '|(?:route|global)Action\\$' : ''})(?![\\w$])`).test(getSkeleton(file) || '') || !ask(`${kind.framework} ${m[1]}`, () => kind.is(m[1]))) continue;
      found.push({ kind, file, root: m[1], parts: m[2].split('/') });
      break;
    }
  }
  // src/actions/index.ts of Astro
  const actions = scripts.filter(f => /(?:^|\/)src\/actions(?:\/index)?\.[cm]?[jt]s$/.test(relOf(f)) && /['"]astro:actions['"]/.test(getCode(f) || ''));
  if (!found.length && !actions.length) return [];

  const guards = createJsGuards(ctx.project || null, { packages });
  const { names } = guards;
  const { route, findings } = createReporter(ctx);

  /** A function, or a list of them, that runs before the endpoint. */
  const middleware = (file, from, to, label) => {
    const g = guards.argument(file, from, to);
    return { ...g, label: label || g.label };
  };
  const inFile = (file, exported, label) => exportsNamed(names, file, [exported]).slice(0, 1).map(at => middleware(at.file, at.from, at.to, label));

  /** The middleware of an application, or of the directories above an endpoint. */
  const guardsFor = (kind, root, parts, method) => {
    if (kind.framework === 'Astro') return ask(`mw ${root}`, () => scripts.filter(f => new RegExp(`^${escapeRe(root)}src/middleware(?:/index)?\\.[cm]?[jt]s$`).test(relOf(f))).flatMap(f => inFile(f, 'onRequest', 'src/middleware')));
    if (kind.framework === 'SolidStart') {
      return ask(`mw ${root}`, () => scripts.filter(f => relOf(f).startsWith(root) && /['"]@solidjs\/start\/middleware['"]/.test(getCode(f) || '')).flatMap(f => {
        const skel = getSkeleton(f);
        const call = skel.match(/(?<![\w$.])createMiddleware\s*\(\s*(?=\{)/);
        const p = call && property(skel, getCode(f), call.index + call[0].length, 'onRequest');
        if (!p) return [];
        const list = skel[p.from] === '[' ? argsOf(skel, p.from) : [[p.from, p.to]];
        return list.map(([a, b]) => ({ ...guards.argument(f, a, b, null, { hook: true }), label: 'onRequest of the middleware' }));
      }));
    }
    const above = [];
    for (let i = 0; i < parts.length; i++) above.push(parts.slice(0, i).join('/'));
    if (kind.framework === 'Cloudflare Pages') {
      return above.flatMap(dir => ask(`mw ${root}${dir}`, () => scripts.filter(f => new RegExp(`^${escapeRe(`${root}functions/${dir ? `${dir}/` : ''}`)}_middleware\\.[cm]?[jt]sx?$`).test(relOf(f)))
        .flatMap(f => PAGES_EXPORTS.flatMap(name => inFile(f, name, relOf(f)).map(g => ({ ...g, only: name === 'onRequest' ? null : name.slice(9).toUpperCase() })))))).filter(g => !g.only || g.only === method);
    }
    // Qwik City: plugin@*.ts of the root, then the layouts above
    return above.flatMap((dir, i) => ask(`mw ${root}${dir}`, () => scripts.filter(f => new RegExp(`^${escapeRe(`${root}src/routes/${dir ? `${dir}/` : ''}`)}(?:layout${i === 0 ? '|plugin(?:@[\\w-]+)?' : ''})\\.[cm]?[jt]sx?$`).test(relOf(f)))
      .sort((a, b) => /plugin/.test(relOf(b)) - /plugin/.test(relOf(a)))
      .flatMap(f => QWIK_EXPORTS.flatMap(name => exportsNamed(names, f, [name]).map(at => ({ ...guards.argument(at.file, at.from, at.to, null, { hook: true }), label: `${name} of ${relOf(f)}`, only: name === 'onRequest' ? null : name.slice(2).toUpperCase() })))))).filter(g => !g.only || g.only === method);
  };

  /** The verdict on the endpoint itself. In Cloudflare Pages it can be a list whose last function answers. */
  const judge = (at) => {
    const skel = getSkeleton(at.file);
    const open = skipSpace(skel, at.from);
    if (skel[open] === '[') {
      const list = argsOf(skel, open);
      const before = list.slice(0, -1).map(([a, b]) => guards.argument(at.file, a, b));
      return { before, verdict: list.length ? guards.handler(at.file, ...list[list.length - 1]) : null };
    }
    return { before: [], verdict: guards.handler(at.file, at.from, at.to, { method: at.method, more: contextCallers(skel.slice(at.from, at.to)) }) };
  };
  const FIX = 'Check the caller at the start of the handler, or turn strangers away for this path in the middleware.';
  const add = ({ kind, file, root, parts }, method, path, at, line, more = []) => {
    const { before, verdict } = judge(at);
    const body = getSkeleton(at.file).slice(at.from, at.to);
    route({
      file, line, framework: kind.framework, method, path, ...stateOf(path, method === 'ANY' ? 'POST' : method, [...guardsFor(kind, root, parts, method), ...more, ...before], verdict, { file }), fix: FIX,
      ...(method === 'ANY' ? { mutates: Boolean(firstWrite(body)) || /\.\s*(?:json|formData)\s*\(\s*\)/.test(body) } : {}), limited: RATE_LIMIT_SIGNALS.some(s => s.test(getSkeleton(file)))
    });
  };

  for (const item of found) {
    const { kind, file, root, parts } = item;
    const last = parts[parts.length - 1];
    if (kind.skip?.(parts) || (kind.framework === 'Cloudflare Pages' && last === '_middleware') || (kind.framework === 'Qwik City' && !/^index(?:@[\w-]+|!)?$/.test(last))) continue;
    const skel = getSkeleton(file);
    const code = getCode(file);
    let path = urlOf([...parts.slice(0, -1), last.replace(/^index[@!].*$/, 'index')]);
    if (kind.framework === 'Cloudflare Pages') path = path.replace(/:([\w$-]+)\?/g, '*');
    const exported = exportsNamed(names, file, kind.exports);
    if (!exported.length && kind.framework !== 'Qwik City') continue;
    ctx.routedFiles?.add(file);
    const lineOf = (at) => lineAt(code, at.file === file ? at.from : Math.max(0, skel.search(new RegExp(`(?<![\\w$])${escapeRe(at.name)}(?![\\w$])`))));
    for (const at of exported) {
      const method = /^(?:ALL|onRequest)$/.test(at.name) ? 'ANY' : at.name.replace(/^on(?:Request)?/, '').toUpperCase();
      // onRequest() next to onPost() runs first and may only pass on
      if (kind.framework === 'Qwik City' && at.name === 'onRequest' && exported.length > 1) continue;
      const first = kind.framework === 'Qwik City' && exported.find(x => x.name === 'onRequest' && x !== at);
      add(item, method, path, at, lineOf(at), first ? [guards.argument(first.file, first.from, first.to, null, { hook: true })] : []);
    }
    // export const useAddOrder = routeAction$(async (data, { cookie }) => { ... }, zod$({ ... }))
    if (kind.framework !== 'Qwik City') continue;
    for (const m of skel.matchAll(/\bexport\s+const\s+([\w$]+)\s*=\s*(?:route|global)Action\$\s*(?=[<(])/g)) {
      const open = skipSpace(skel, skipTypeArgs(skel, m.index + m[0].length));
      const [run] = skel[open] === '(' ? argsOf(skel, open) : [];
      if (run) add(item, 'POST', `${path}?action=${m[1]}`, { file, from: run[0], to: run[1] }, lineAt(code, m.index));
    }
  }

  // export const server = { addOrder: defineAction({ accept: 'form', handler: async (input, context) => ... }) }
  const ASTRO = KINDS[0];
  for (const file of actions) {
    const root = relOf(file).replace(/src\/actions.*$/, '');
    const walk = (at, prefix, depth) => {
      const skel = getSkeleton(at.file);
      const from = skipSpace(skel, at.from);
      if (depth > 4) return;
      if (skel[from] === '{') {
        for (const p of propertiesOf(skel, getCode(at.file), from)) if (!p.method) walk({ file: at.file, from: p.from, to: p.to }, p.key === '...' ? prefix : [...prefix, p.key], depth + 1);
        return;
      }
      const call = skel.slice(from, at.to).match(/^defineAction\s*\(\s*(?=\{)/);
      if (!call) {
        const name = skel.slice(from, at.to).trim().match(/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?$/);
        const value = name && names.valueOf(at.file, name[0], from);
        if (value && !value.method) walk(value, prefix, depth + 1);
        return;
      }
      const run = property(skel, getCode(at.file), from + call[0].length, 'handler');
      if (!run || !prefix.length) return;
      ctx.routedFiles?.add(at.file);
      add({ kind: ASTRO, file: at.file, root, parts: [] }, 'POST', `/_actions/${prefix.join('.')}`, { file: at.file, from: run.from, to: run.to, method: run.method }, lineAt(getCode(at.file), run.at));
    };
    const server = exportsNamed(names, file, ['server'])[0];
    if (server) walk(server, [], 0);
  }
  return findings;
}
