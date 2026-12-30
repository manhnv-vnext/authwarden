import { getCode, getSkeleton, isTestSource, lineAt } from '../../utils/fileContext.js';
import { JS_EXTS, propertiesOf, relOf, skipSpace } from './jsSource.js';
import { createJsGuards } from './jsGuards.js';
import { createReporter } from './report.js';
import { contextCallers, exportsNamed } from './fileRoutes.js';
import { stateOf } from './routerTree.js';

/**
 * SvelteKit: +server files (one export per method), form actions and load functions of +page.server
 * files, and the handle hook of src/hooks.server, which runs before all of them.
 */

const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'fallback'];
const FIX = "Check locals.user at the start of the handler (if (!locals.user) error(401)), or refuse the path in the handle hook of src/hooks.server.";

/** src/routes/(app)/orders/[id=uuid]/+server.ts -> /orders/:id */
export function svelteKitPath(rel) {
  const dir = rel.slice(rel.lastIndexOf('/routes/') + 8).split('/').slice(0, -1);
  const parts = dir.filter(s => !/^\(.*\)$/.test(s)).map(s => s
    .replace(/\[\[([\w$-]+)(?:=\w+)?\]\]/g, ':$1?').replace(/\[\.\.\.([\w$-]+)(?:=\w+)?\]/g, '*').replace(/\[([\w$-]+)(?:=\w+)?\]/g, ':$1'));
  return '/' + parts.join('/');
}

export function scanSvelteKit(files, ctx) {
  const routes = files.filter(f => JS_EXTS.has(f.ext) && /(?:^|\/)routes\/(?:.*\/)?\+(?:server|page\.server|layout\.server)\.[jt]s$/.test(relOf(f)) && !isTestSource(f.relative));
  if (!routes.length) return [];
  const guards = createJsGuards(ctx.project || null);
  const { names } = guards;
  const { route, findings } = createReporter(ctx);

  // The handle hook, by the directory that holds routes/
  const hooks = new Map();
  for (const file of files) {
    const m = relOf(file).match(/^(.*?)(?:src\/)?hooks\.server(?:\/index)?\.[jt]s$/);
    if (!m) continue;
    const handle = exportsNamed(names, file, ['handle'])[0];
    if (handle && !handle.wrapped) hooks.set(m[1], { ...guards.argument(handle.file, handle.from, handle.to), label: 'handle hook' });
  }
  const hookFor = (rel) => [...hooks].filter(([dir]) => rel.startsWith(dir)).sort((a, b) => b[0].length - a[0].length).slice(0, 1).map(([, g]) => g);

  /** A load function of a layout above refuses the page, but its result does not hold back the page's own. */
  const layouts = new Map(routes.filter(f => /\+layout\.server\./.test(relOf(f))).map(f => [relOf(f).replace(/[^/]*$/, ''), f]));

  const judge = (at, more = []) => {
    const skel = getSkeleton(at.file);
    const text = skel.slice(at.from, at.to);
    const verdict = guards.handler(at.file, at.from, at.to, { method: at.method, more: [...contextCallers(text), ...more] });
    if (verdict?.checked || verdict?.doubt || verdict?.late) return verdict;
    // findOne({ _id, ...authCondition(locals) }): what it does with the caller is not known
    const given = text.match(/(?<![\w$]|(?<!\.\.)\.)([A-Za-z_$][\w$]*)\s*\(\s*(?:[\w$.]+\s*,\s*)*(?:event\s*\.\s*)?locals\s*[,)]/);
    if (given) return { checked: false, doubt: `${given[1]}() is given the caller, and what it does with it could not be read` };
    return verdict;
  };

  for (const file of routes) {
    const rel = relOf(file);
    const skel = getSkeleton(file) || '';
    const code = getCode(file) || '';
    const path = svelteKitPath(rel);
    const hook = hookFor(rel);
    ctx.routedFiles?.add(file);
    const add = (method, at, line, name, more) => {
      const url = name ? `${path}?/${name}` : path;
      const state = stateOf(path, method === 'ANY' ? 'POST' : method, hook, judge(at, more?.callers), { file });
      if (more?.layout && state.auth === 'unprotected') Object.assign(state, { auth: 'unknown', evidence: `load of ${more.layout} checks the caller, which does not hold back this one`, note: ` A layout above it (${more.layout}) checks the caller, but the load functions of a page and its layouts run side by side.` });
      route({ file, line, framework: 'SvelteKit', method, path: url, ...state, fix: FIX, ...(more?.mutates === undefined ? {} : { mutates: more.mutates }) });
    };
    if (/\+server\./.test(rel)) {
      for (const at of exportsNamed(names, file, METHODS)) {
        const line = at.file === file ? lineAt(code, at.from) : lineAt(code, Math.max(0, skel.search(new RegExp(`(?<![\\w$])${at.name}(?![\\w$])`))));
        add(at.name === 'fallback' ? 'ANY' : at.name, at, line);
      }
      continue;
    }
    if (/\+layout\./.test(rel)) continue;
    for (const at of exportsNamed(names, file, ['load', 'actions'])) {
      if (at.name === 'load') {
        const above = [...layouts].find(([dir, f]) => {
          if (!rel.startsWith(dir)) return false;
          const load = exportsNamed(names, f, ['load'])[0];
          return load && judge(load)?.checked;
        });
        add('GET', at, at.file === file ? lineAt(code, at.from) : 1, null, { layout: above && relOf(above[1]), mutates: false });
        continue;
      }
      const there = getSkeleton(at.file);
      const open = skipSpace(there, at.from);
      if (there[open] !== '{') continue;
      for (const p of propertiesOf(there, getCode(at.file), open)) {
        if (p.key === '...') continue;
        add('POST', { file: at.file, from: p.from, to: p.to, method: p.method }, at.file === file ? lineAt(code, p.at) : 1, p.key);
      }
    }
  }
  return findings;
}
