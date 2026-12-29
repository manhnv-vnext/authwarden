import { balancedRange, braceBlocks, enclosingBlock } from '../utils/fileContext.js';
import { guardCovers } from './authContext.js';

/**
 * Express routers that are mounted on another router of the same file:
 *
 *   app.use('/orders', requireAuth);          a guard on the parent, before the mount
 *   app.use('/orders', ordersRouter);         or in it: app.use('/orders', requireAuth, ordersRouter)
 *   ordersRouter.post('/', create);
 *
 * Returns (name, index, path) => evidence for a route that `name` registers at an offset, or null. A router
 * is guarded when every mount of it is, and when it is not handed to anything else: an exported
 * router may be mounted again elsewhere, without the guard.
 */
export function nestedRouterGuards({ code, skeleton, receivers, guards, isGuardArg }) {
  const blocks = braceBlocks(skeleton);
  const scopeOf = (index) => enclosingBlock(blocks, index, skeleton.length);
  const inside = (scope, index) => scope[0] < index && index < scope[1];
  const declared = []; // { name, index, scope }
  const mounts = []; // { parent, child, index, path, line, own }

  for (const name of receivers.keys()) {
    const word = name.replace(/\$/g, '\\$');
    for (const m of skeleton.matchAll(new RegExp(`(?<![\\w$.])${word}\\s*(?::\\s*[\\w$.<>]+\\s*)?=(?![=>])`, 'g'))) {
      declared.push({ name, index: m.index, scope: scopeOf(m.index), reused: false });
    }
  }
  if (declared.length < 2) return () => null;

  /** The declaration a name stands for at an offset, or null when there is none or more than one. */
  const declarationOf = (name, index) => {
    const seen = declared.filter(d => d.name === name && inside(d.scope, index));
    const nearest = seen.filter(d => d.scope[0] === Math.max(...seen.map(s => s.scope[0])));
    return nearest.length === 1 ? nearest[0] : null;
  };

  const names = [...receivers.keys()].map(n => n.replace(/\$/g, '\\$')).join('|');
  const mounted = new Set(); // offsets of names that are the argument of a mount
  for (const m of skeleton.matchAll(new RegExp(`(?<![\\w$.])(${names})\\.use\\s*\\(`, 'g'))) {
    const [open, close] = balancedRange(skeleton, m.index + m[0].length - 1);
    const args = topLevelArgs(skeleton, open + 1, close);
    const path = args[0] && /^['"`]/.test(args[0].text) ? code.slice(args[0].start, args[0].end).slice(1, -1) : null;
    if (path === null && args[0] && !/^[A-Za-z_$]/.test(args[0].text)) continue; // a list or a regex of paths
    for (const a of args) {
      const child = receivers.has(a.text) ? declarationOf(a.text, a.start) : null;
      const parent = child && declarationOf(m[1], m.index);
      if (!parent || parent === child) continue;
      mounted.add(a.start);
      const own = args.slice(0, args.indexOf(a)).some(b => !receivers.has(b.text) && isGuardArg(b));
      mounts.push({ parent, child, index: m.index, path: path || '/', own });
    }
  }
  if (!mounts.length) return () => null;

  for (const d of declared) {
    const word = d.name.replace(/\$/g, '\\$');
    for (const m of skeleton.matchAll(new RegExp(`(?<![\\w$.])${word}(?![\\w$])(?!\\s*(?:\\.|=(?![=>])|:\\s*[\\w$.<>]+\\s*=))`, 'g'))) {
      if (!mounted.has(m.index) && declarationOf(d.name, m.index) === d) d.reused = true;
    }
  }

  const evidence = (child, path, depth = 0) => {
    const own = mounts.filter(m => m.child === child);
    if (!own.length || child.reused || depth > 5) return null;
    let first = null;
    for (const m of own) {
      const full = `${m.path}/${path}`.replace(/\/{2,}/g, '/');
      const before = guards.find(g => g.receiver === m.parent.name && g.index < m.index && inside(g.scope, m.index) && !g.unless &&
        declarationOf(g.receiver, g.index) === m.parent && guardCovers(g, full));
      const line = (index) => code.slice(0, index).split('\n').length;
      const found = m.own ? `auth middleware where ${child.name} is mounted (line ${line(m.index)})`
        : before ? `${m.parent.name}.${before.all ? 'all' : 'use'}(auth) at line ${before.line}, before ${child.name} is mounted`
        : evidence(m.parent, full, depth + 1);
      if (!found) return null;
      first = first || found;
    }
    return first;
  };
  return (name, index, path) => {
    const router = declarationOf(name, index);
    return router && evidence(router, path);
  };
}

function topLevelArgs(skeleton, start, end) {
  const out = [];
  let depth = 0;
  let from = start;
  const push = (to) => {
    const raw = skeleton.slice(from, to);
    const text = raw.trim();
    if (text) out.push({ start: from + raw.indexOf(text), end: from + raw.indexOf(text) + text.length, text });
    from = to + 1;
  };
  for (let i = start; i < end; i++) {
    if ('([{'.includes(skeleton[i])) depth++;
    else if (')]}'.includes(skeleton[i])) depth--;
    else if (skeleton[i] === ',' && depth === 0) push(i);
  }
  push(end);
  return out;
}
