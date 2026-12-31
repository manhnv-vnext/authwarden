import { plain } from '../utils/colors.js';

/**
 * What a change does to who may call which route.
 *
 *   auth-removed     was protected, has no check now
 *   auth-unclear     was protected, and that can no longer be shown
 *   access-widened   still protected, but a role, permission, scope or policy it asked for is gone
 *   added-open       a new route without a check, or with one that could not be judged
 *   added            a new, protected route
 *   auth-added       has a check now
 *   removed          the route is gone
 */
export const CHANGES = ['auth-removed', 'access-widened', 'auth-unclear', 'added-open', 'added', 'auth-added', 'removed'];
export const DEFAULT_FAIL = ['auth-removed', 'access-widened'];

const RANK = { unprotected: 0, unknown: 1, protected: 2 };

/** /users/:id, /users/{user_id} and /users/<int:pk> are one path: renaming a parameter changes nothing. */
const shapeOf = (path) => path
  .replace(/\{[^{}]*\}|<[^<>]*>|\[[^[\]]*\]|:[A-Za-z_]\w*(?:\([^()]*\))?\??/g, '{}')
  .replace(/(.)\/+$/, '$1');

function group(routes) {
  const out = new Map();
  for (const r of routes) {
    const key = `${r.method} ${shapeOf(r.path)}`;
    if (!out.has(key)) out.set(key, []);
    out.get(key).push(r);
  }
  return out;
}

const alternatives = (requirement) => {
  const at = requirement.indexOf(':');
  return { kind: requirement.slice(0, at), any: requirement.slice(at + 1).split('|') };
};

/** What the old list asked for and the new one does not. Asking for one of fewer roles is no loss. */
export function lostRequirements(before = [], after = []) {
  const now = after.map(alternatives);
  return before.filter(text => {
    const old = alternatives(text);
    return !now.some(n => n.kind === old.kind && n.any.every(v => old.any.includes(v)));
  });
}

function compare(old, now) {
  if (RANK[now.auth] < RANK[old.auth]) {
    if (old.auth === 'protected') return { change: now.auth === 'unprotected' ? 'auth-removed' : 'auth-unclear' };
    return { change: 'auth-unclear' };
  }
  // The check in the handler is gone, and only the proxy of Next.js is left
  if (now.proxyOnly && !old.proxyOnly && old.auth === 'protected') return { change: 'auth-unclear' };
  if (RANK[now.auth] > RANK[old.auth]) return now.auth === 'protected' ? { change: 'auth-added' } : null;
  if (now.auth !== 'protected') return null;
  const lost = lostRequirements(old.requires, now.requires);
  return lost.length ? { change: 'access-widened', lost } : null;
}

/** src/pub.js and src/app.js, but not apps/shop/index.js and apps/admin/index.js, which are served apart */
const sameApp = (a, b) => {
  const top = ({ file }) => (/^(?:(?:apps|packages|services|cmd|libs|modules|plugins|examples?)\/[^/]+|[^/]+(?=\/))/.exec(file) || [''])[0];
  return a.framework === b.framework && top(a) === top(b);
};

const stemOf = (file) => file.split('/').pop().split('.')[0];
const sameAccess = (a, b) => a.auth === b.auth && String(a.requires || '') === String(b.requires || '');

/**
 * Compares two inventories: [{ change, method, path, file, line, before, after, lost }], the gravest first.
 * renamed: old path of a file -> new path, where that is known.
 */
export function diffRoutes(before, after, { renamed = new Map() } = {}) {
  const old = group(before);
  const now = group(after);
  const out = [];
  const gone = [];
  const fresh = [];
  const entry = (change, a, b, more = {}) => {
    const r = b || a;
    out.push({ change, method: r.method, path: r.path, framework: r.framework, file: r.file, line: r.line, before: a ? pick(a) : null, after: b ? pick(b) : null, ...more });
  };
  for (const [key, list] of now) {
    const was = old.get(key);
    if (!was) { fresh.push(...list); continue; }
    // The same method and path may be declared more than once: file by file first, then in order
    const rest = [...was];
    const pairs = [];
    const pairUp = (routes, fits) => routes.filter(r => {
      const i = rest.findIndex(x => fits(x, r));
      if (i !== -1) pairs.push([rest.splice(i, 1)[0], r]);
      return i === -1;
    });
    let left = pairUp(list, (x, r) => x.file === r.file);
    left = pairUp(left, (x, r) => renamed.get(x.file) === r.file);
    left = pairUp(left, (x, r) => stemOf(x.file) === stemOf(r.file) && sameAccess(x, r));
    // '/' in a router whose place is not known is the path of many routes: another file is another route
    const same = (x, r) => r.path !== '/' || stemOf(x.file) === stemOf(r.file);
    left = pairUp(left, (x, r) => same(x, r) && sameAccess(x, r));
    left = pairUp(left, same);
    for (const r of left) pairs.push([null, r]);
    for (const [a, b] of pairs) {
      if (!a) {
        // Declared once more in the same application: whoever comes first answers. '/' is often a path whose prefix is not known
        const late = list.some(x => x.file === b.file && x.line < b.line && x.auth === 'protected');
        const guarded = !late && b.path !== '/' && b.auth !== 'protected' && was.find(x => sameApp(x, b) && x.auth === 'protected');
        if (guarded) entry(compare(guarded, b).change, guarded, b); else fresh.push(b);
        continue;
      }
      const found = compare(a, b);
      if (found) entry(found.change, a, b, found.lost ? { lost: found.lost } : {});
    }
    gone.push(...rest);
  }
  for (const [key, list] of old) if (!now.has(key)) gone.push(...list);
  // router.post('/x', auth, h) that became router.all('/x', h), or the other way round, is the same route, and so is
  // '/X': most servers do not tell them apart
  const replaced = new Set();
  for (const b of fresh) {
    const a = gone.find(x => !replaced.has(x) && (x.method === b.method ? x.path !== b.path : x.method === 'ANY' || b.method === 'ANY') && shapeOf(x.path).toLowerCase() === shapeOf(b.path).toLowerCase() && x.auth === 'protected' && compare(x, b));
    if (!a) { entry(b.auth === 'protected' ? 'added' : 'added-open', null, b); continue; }
    const found = compare(a, b);
    replaced.add(a);
    entry(found.change, a, b, found.lost ? { lost: found.lost } : {});
  }
  for (const a of gone) if (!replaced.has(a)) entry('removed', a, null);
  return out.sort((a, b) => CHANGES.indexOf(a.change) - CHANGES.indexOf(b.change) || a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
}

const pick = ({ auth, evidence, requires, proxyOnly }) => ({ auth, evidence, ...(requires ? { requires } : {}), ...(proxyOnly ? { proxyOnly } : {}) });

export const TITLES = {
  'auth-removed': 'Check removed',
  'access-widened': 'Open to more callers',
  'auth-unclear': 'Check can no longer be shown',
  'added-open': 'New, without a check that could be shown',
  'added': 'New and protected',
  'auth-added': 'Check added',
  'removed': 'Removed'
};

export const describe = (d) => d.change === 'access-widened' ? `no longer asks for ${d.lost.join(', ')}`
  : d.before && d.after ? `${d.before.auth} (${d.before.evidence}) → ${d.after.auth} (${d.after.evidence})`
    : d.after ? `${d.after.auth}: ${d.after.evidence}` : `was ${d.before.auth}`;

/** Text from the scanned code in a Markdown table cell: no pipes, no line breaks, no way out of the code span. */
export const cell = (text) => '`' + plain(text).replace(/`/g, "'").replace(/\|/g, '\\|') + '`';

export function diffMarkdown(changes, base) {
  const out = ['## AuthWarden: who may call what', ''];
  if (!changes.length) return [...out, `No route changed its access since ${cell(base)}.`, ''].join('\n');
  out.push(`Compared with ${cell(base)}: ${CHANGES.map(c => [c, changes.filter(d => d.change === c).length]).filter(([, n]) => n).map(([c, n]) => `${n} ${c}`).join(', ')}.`, '');
  out.push('| Change | Route | What happened | Where |', '|---|---|---|---|');
  for (const d of changes) out.push(`| ${TITLES[d.change]} | ${cell(`${d.method} ${d.path}`)} | ${cell(describe(d))} | ${cell(`${d.file}:${d.line}`)} |`);
  return [...out, ''].join('\n');
}
