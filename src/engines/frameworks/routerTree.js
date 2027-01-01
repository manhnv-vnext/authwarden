import { joinUrl } from './report.js';
import { relOf } from './jsSource.js';
import { comesBefore, runsWith } from './jsRuns.js';

/**
 * Routers that are built in code and mounted on each other (Hono, Koa, Gin, Echo, chi, Fiber ...).
 * A framework engine describes each router as a node with its events in source order:
 *
 *   { type: 'use', at, guard, covers }             middleware; covers(path below the node) -> true | false | null
 *   { type: 'route', at, method, path, line, guards, handler() }
 *   { type: 'mount', at, prefix, child, guards }   child: another node; `whole`: it gets the whole path, not the rest
 *
 * node: { file, prefix, events, ordered, loose }
 *            below(path below the node) -> what req.path says there, for Express, which takes off the mount path
 *   ordered  middleware covers only what is registered after it (false: everything on the router)
 *   late     its routes get the middleware that is added after them as well, routers mounted on it do not
 *   loose    the router is a view of its parent: middleware added to the parent later counts as well
 * event.conditional: it sits in an `if`, so it may not happen.
 * event.pos: { file, at } where it is written, for `runs` of jsRuns.js, which says when that is reached.
 *
 * A guard is { state, label, line, file, covers?(full path), unless? }, see jsGuards.js.
 */

/** Calls visit(route, { path, guards, node }) for every route, once for each place its router is mounted. */
export function walkRouters(nodes, visit, limit = 20000, runs = null) {
  const mounted = new Set();
  for (const node of nodes) for (const e of node.events) if (e.type === 'mount' && e.child !== node) mounted.add(e.child);
  let budget = limit;

  const walk = (node, prefix, inherited, trail) => {
    if (trail.includes(node) || budget <= 0) return;
    const base = joinUrl(prefix, node.prefix);
    const own = [];
    const runOf = ({ pos }) => pos && runs ? runs(pos.file, pos.at, node.home?.file === pos.file ? node.home.at : undefined) : null;
    /** The middleware that has been added when `e` is reached: all of it (`every`), or what comes before. */
    const active = (e, every) => {
      const there = runOf(e);
      const list = [];
      for (const g of own) {
        const run = there && g.pos.file === e.pos.file ? g.run : null;
        if (!every && !((run && comesBefore(run, there)) ?? g.at < e.at)) continue;
        list.push(g.run?.only && !(run && runsWith(run, there)) ? { ...g, conditional: true } : g);
      }
      return list;
    };
    for (const e of node.events) {
      if (e.type === 'use') own.push({ ...e.guard, at: e.at, scope: base, matches: e.covers, below: e.below, conditional: e.conditional, pos: e.pos || {}, run: runOf(e) });
    }
    for (const e of node.events) {
      if (--budget <= 0) return;
      const before = trail.length && node.loose ? inherited.filter(g => !(g.owner === node.parent && g.at > e.at)) : inherited;
      if (e.type === 'route') {
        visit(e, { path: joinUrl(base, e.path), base, node, guards: [...before, ...active(e, node.late || node.ordered === false), ...(e.guards || [])] });
      } else if (e.type === 'mount') {
        const passed = active(e, e.child.loose || node.ordered === false).map(g => ({ ...g, owner: node }));
        walk(e.child, e.whole ? '' : joinUrl(base, e.prefix), [...before, ...passed, ...(e.guards || []).map(g => ({ ...g, owner: node, scope: joinUrl(base, e.prefix) }))], [...trail, node]);
      }
    }
  };
  for (const node of nodes) if (!mounted.has(node)) walk(node, '', [], []);
  // Routers that only mount each other have no root: list them where they are
  const seen = new Set();
  const reach = (node) => { if (seen.has(node)) return; seen.add(node); node.events.forEach(e => e.type === 'mount' && reach(e.child)); };
  nodes.filter(n => !mounted.has(n)).forEach(reach);
  for (const node of nodes) if (!seen.has(node)) { walk(node, '', [], []); reach(node); }
}

const listed = (names) => [...new Set(names)].slice(0, 3).join(', ');

/** A path as the router sees it that the middleware `g` was added to. */
const inRouter = (g, path) => g.scope && g.scope !== '/' && path.startsWith(g.scope) ? path.slice(g.scope.length) || '/' : path;

/** Whether the middleware `g` stands in front of a path: true, false or null. */
export function coversPath(g, path, method) {
  return g.matches ? g.matches(inRouter(g, path), method) : true;
}

/**
 * State of a route from the guards that may apply to it and the verdict on its handler:
 * { auth, evidence, note }.
 */
export function stateOf(path, method, guards, handler, { file, base = '' } = {}) {
  const doubts = [];
  const unrecognised = [];
  for (const g of guards) {
    if (g.state === 'open') continue;
    let applies = coversPath(g, path, method);
    if (applies === false) continue;
    if (g.covers) {
      const inside = g.covers(path, g.below ? g.below(inRouter(g, path)) : path);
      if (inside === false) continue;
      if (inside === null) applies = null;
    }
    if (g.leaves) {
      const left = g.leaves(method);
      if (left) continue;
      if (left === null) applies = null;
    }
    if (g.unless) {
      const { paths, starts = [], methods = [], unresolved } = g.unless;
      const local = base && path.startsWith(base) ? path.slice(base.length) || '/' : path;
      if (methods.includes(method) || paths.some(p => p.toLowerCase() === path.toLowerCase() || p.toLowerCase() === local.toLowerCase()) || starts.some(s => path.toLowerCase().startsWith(s) || local.toLowerCase().startsWith(s))) continue;
      if (unresolved) applies = null;
    }
    const where = `${g.label || 'middleware'}${g.file && file && g.file !== file ? ` (${relOf(g.file)}:${g.line})` : g.line ? ` at line ${g.line}` : ''}`;
    if (g.state === 'checked' && applies && !g.conditional) return { auth: 'protected', evidence: `auth middleware ${where}` };
    if (g.state === 'other') unrecognised.push(g.label);
    else doubts.push(g.conditional ? `${where} is added only under a condition` : applies === null ? `${where} covers only some paths, and which ones could not be read` : g.why || `${where} checks the caller, but not provably on every path`);
  }
  if (handler?.checked) return { auth: 'protected', evidence: `auth check in handler${handler.helper ? `: ${handler.helper}` : ''}` };
  if (handler?.doubt) doubts.push(handler.doubt);
  if (doubts.length) return { auth: 'unknown', evidence: doubts[0], note: ` There is an auth check, but ${doubts[0]}.` };
  if (unrecognised.length) return { auth: 'unknown', evidence: `middleware not recognised as auth: ${listed(unrecognised)}` };
  if (handler?.floating) return { auth: 'unprotected', evidence: `${handler.floating}() is not awaited: the handler goes on before it rejects`, note: ` It does call ${handler.floating}(), but without await, so the handler goes on before the call rejects.` };
  if (handler?.late) return { auth: 'unprotected', evidence: `auth check runs after the database write on line ${handler.late}`, note: ` It does contain an auth check, but the check runs after the database write on line ${handler.late}.` };
  return { auth: 'unprotected', evidence: 'no auth check found' };
}
