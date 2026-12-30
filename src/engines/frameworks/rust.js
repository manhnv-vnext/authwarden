import { getCode, getSkeleton, lineAt, isTestPath } from '../../utils/fileContext.js';
import { closeOf, relOf, skipSpace } from './jsSource.js';
import { createReporter, joinUrl } from './report.js';
import { createRustCaller } from './rustCaller.js';

const VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace', 'any']);
const FIX = {
  Axum: 'Put the route behind .route_layer(middleware::from_fn(require_auth)), or take an extractor that refuses callers who are not signed in.',
  'Actix Web': 'Wrap the scope in an auth middleware, or take an extractor that refuses callers who are not signed in.',
  Rocket: 'Take a request guard that refuses callers who are not signed in.'
};

/** Axum, Actix Web and Rocket. Guards are layers, wrapped middleware, and the types a handler takes. */
export function scanRust(files, ctx) {
  const own = files.filter(f => f.ext === '.rs' && !isTestPath(relOf(f)) && !/(?:^|\/)(?:target|benches)\//.test(relOf(f)));
  const uses = (re) => own.some(f => re.test(getSkeleton(f)));
  const axum = uses(/\baxum\b/);
  const actix = uses(/\bactix_web\b/);
  const rocket = uses(/\brocket\b/);
  if (!axum && !actix && !rocket) return [];
  const project = rustProject(own);
  project.valueOf = (file, name, before) => valueOf(project, file, name, before);
  const { route, findings } = createReporter(ctx);
  const caller = createRustCaller(project, ctx.project?.extraAuth || null);
  const emit = (r) => {
    const guards = r.guards.map(g => caller.layer(g.file, g.range));
    const fn = r.fn || null;
    let answer = guards.find(g => g?.auth === 'protected') || (fn ? caller.handler(fn) : null);
    if (answer?.auth !== 'protected') answer = guards.find(Boolean) || answer;
    if (!answer && !fn && !r.closure) answer = { auth: 'unknown', evidence: `its handler${r.name ? ` ${r.name}` : ''} was not found` };
    ctx.routedFiles.add(r.file);
    route({ file: r.file, line: lineAt(getCode(r.file), r.at), framework: r.framework, method: r.method, path: r.path, auth: answer?.auth || 'unprotected', evidence: answer?.evidence || 'no auth check found', fix: FIX[r.framework] });
  };
  const trees = [];
  if (axum) trees.push(...axumTrees(project));
  if (actix) trees.push(...actixTrees(project));
  // A router that another one takes in is listed there, with the prefix and the layers it gets
  const roots = trees.filter(t => !trees.some(o => o !== t && o.head !== t.head && o.seen.has(t.head) && !(t.seen.has(o.head) && t.head < o.head)));
  for (const t of roots) for (const r of t.routes) emit(r);
  if (rocket) for (const r of rocketRoutes(project)) emit(r);
  return findings;
}

/** Functions and types of the project by name. */
function rustProject(files) {
  const functions = new Map();
  const add = (map, key, v) => { if (!map.has(key)) map.set(key, []); map.get(key).push(v); };
  const tests = new Map(); // file -> where its test module starts
  for (const file of files) {
    const skel = getSkeleton(file);
    const test = skel.search(/#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub\s+)?mod\s+\w+\s*\{/);
    tests.set(file, test === -1 ? skel.length : test);
    for (const m of skel.matchAll(/\bfn\s+(\w+)\s*(?=[<(])/g)) {
      if (m.index > tests.get(file)) break;
      const open = skipGenerics(skel, m.index + m[0].length);
      if (skel[open] !== '(') continue;
      const close = closeOf(skel, open);
      let end = close + 1;
      for (let depth = 0; end < skel.length; end++) { const c = skel[end]; if ('(['.includes(c)) depth++; else if (')]'.includes(c)) depth--; else if (depth === 0 && (c === '{' || c === ';')) break; }
      add(functions, m[1], { file, name: m[1], at: m.index, params: [open, close], result: skel.slice(close + 1, end), body: skel[end] === '{' ? [end, closeOf(skel, end)] : null });
    }
  }
  /** handlers::users::list as it is written in a file: the function it means, or null */
  const resolve = (file, name) => {
    const parts = name.replace(/\s+/g, '').replace(/::<.*$/, '').split('::').filter(Boolean);
    const last = parts.pop();
    const all = functions.get(last) || [];
    if (all.length < 2) return all[0] || null;
    let where = parts.filter(p => !/^(?:crate|self|super)$/.test(p));
    if (!where.length && !parts.length) {
      const here = all.filter(f => f.file === file);
      if (here.length) return here.length === 1 ? here[0] : null;
    }
    // use crate::handlers::{users::{list, create}, orders}
    where = [...importOf(getSkeleton(file), where[0] || last), ...where.slice(where.length ? 1 : 0)];
    const score = (f) => {
      const path = [...relOf(f.file).replace(/\.rs$/, '').replace(/\/mod$/, '').split('/'), f.name];
      const want = [...where.filter(p => !/^(?:crate|self|super)$/.test(p))];
      if (want[want.length - 1] !== f.name) want.push(f.name);
      let n = 0;
      while (n < want.length && n < path.length && want[want.length - 1 - n] === path[path.length - 1 - n]) n++;
      return n;
    };
    const ranked = all.map(f => [score(f), f]).sort((a, b) => b[0] - a[0]);
    return ranked[0][0] > ranked[1][0] ? ranked[0][1] : null;
  };
  return { files, functions, resolve, tests };
}

/** The path a name was imported with: [crate, handlers, users, list] */
function importOf(skel, name) {
  for (const m of skel.matchAll(/^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]+);/gm)) {
    if (!new RegExp(`\\b${name}\\b`).test(m[1])) continue;
    const walk = (text, front) => {
      const open = text.indexOf('{');
      if (open === -1) { const parts = text.trim().split(/\s+as\s+/); const path = [...front, ...parts[0].split('::').map(x => x.trim()).filter(Boolean)]; return path[path.length - 1] === name || parts[1] === name ? path : null; }
      const base = [...front, ...text.slice(0, open).split('::').map(x => x.trim()).filter(Boolean)];
      let depth = 0;
      let from = open + 1;
      for (let i = open; i < text.length; i++) {
        if (text[i] === '{') depth++;
        else if (text[i] === '}') depth--;
        if ((text[i] === ',' && depth === 1) || depth === 0) { const found = walk(text.slice(from, i), base); if (found) return found; from = i + 1; if (depth === 0) break; }
      }
      return null;
    };
    const found = walk(m[1], []);
    if (found) return found;
  }
  return [name];
}

export function skipGenerics(skel, at) {
  if (skel[at] !== '<') return at;
  let depth = 0;
  for (let i = at; i < skel.length; i++) {
    if (skel[i] === '<') depth++;
    else if (skel[i] === '>' && skel[i - 1] !== '-' && skel[i - 1] !== '=') { if (--depth === 0) return i + 1; }
    else if (skel[i] === ';') return at;
  }
  return at;
}

/** The parts between commas: [[from, to], ...] */
export function split(skel, from, to) {
  const out = [];
  let depth = 0;
  let start = from;
  for (let i = from; i < to; i++) {
    const c = skel[i];
    if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth--;
    else if (c === '<' && /[\w:]/.test(skel[i - 1] || '')) { const end = skipGenerics(skel, i); if (end > i && end <= to) i = end - 1; }
    else if (c === ',' && depth === 0) { out.push([start, i]); start = i + 1; }
  }
  if (skel.slice(start, to).trim()) out.push([start, to]);
  return out.map(([a, b]) => { while (a < b && /\s/.test(skel[a])) a++; while (b > a && /\s/.test(skel[b - 1])) b--; return [a, b]; });
}

/** a::b::<T>(x).c(y).d(z) -> { head, args, calls: [{ name, args, at }], at, end } */
export function chainAt(skel, at) {
  at = skipSpace(skel, at);
  while (skel[at] === '&' || /^mut\s/.test(skel.slice(at, at + 4))) at = skipSpace(skel, at + (skel[at] === '&' ? 1 : 3));
  let i = at;
  let head = '';
  for (;;) {
    const m = /^(?:::\s*)?([A-Za-z_]\w*)/.exec(skel.slice(i, i + 120));
    if (!m) break;
    head += (head ? '::' : '') + m[1];
    i += m[0].length;
    if (skel.startsWith('::<', i)) i = skipGenerics(skel, i + 2);
    else if (skel[i] === '<') i = skipGenerics(skel, i);
    if (!skel.startsWith('::', i)) break;
  }
  if (!head) return null;
  let args = null;
  const bang = skel[i] === '!';
  if (bang) i++;
  let j = bang ? skipSpace(skel, i) : i;
  if (skel[j] === '(' || (bang && '[{'.includes(skel[j]))) { const close = closeOf(skel, j); args = split(skel, j + 1, close); i = close + 1; }
  const calls = [];
  for (;;) {
    j = skipSpace(skel, i);
    if (skel[j] === '?') { i = j + 1; continue; }
    const m = /^\.\s*(\w+)\s*/.exec(skel.slice(j, j + 80));
    if (!m) break;
    let k = j + m[0].length;
    if (skel.startsWith('::<', k)) k = skipGenerics(skel, k + 2);
    if (skel[k] !== '(') { i = k; calls.push({ name: m[1], args: null, at: j }); continue; }
    const close = closeOf(skel, k);
    calls.push({ name: m[1], args: split(skel, k + 1, close), at: j });
    i = close + 1;
  }
  return { head, bang, args, calls, at, end: i };
}

const lastOf = (head) => head.split('::').pop();
/** The text of a string argument, or null */
const text = (file, range) => { const code = getCode(file).slice(range[0], range[1]).trim(); const m = /^&?(?:r#*)?"([^"]*)"#*(?:\s*\.\s*(?:to_string|into|to_owned)\(\))?$/.exec(code); return m ? m[1] : null; };
const textOrName = (project, file, range) => {
  const own = text(file, range);
  if (own !== null) return own;
  const name = getSkeleton(file).slice(range[0], range[1]).trim().split('::').pop();
  if (/^[A-Z][A-Z0-9_]*$/.test(name)) for (const f of project.files) { const m = new RegExp(`\\b(?:const|static)\\s+${name}\\s*:[^=;]*=\\s*"([^"]*)"`).exec(getCode(f)); if (m) return m[1]; }
  return null;
};

/** The function a position stands in */
const functionAround = (project, file, at) => {
  let best = null;
  for (const list of project.functions.values()) for (const f of list) if (f.file === file && f.body && f.body[0] < at && at < f.body[1] && (!best || f.body[0] > best.body[0])) best = f;
  return best;
};

/** Where the value a function gives back starts */
function tailOf(skel, [open, close]) {
  let from = open + 1;
  let depth = 0;
  for (let i = open + 1; i < close; i++) {
    if ('([{'.includes(skel[i])) depth++;
    else if (')]}'.includes(skel[i])) { depth--; }
    else if (depth === 0 && skel[i] === ';') from = i + 1;
  }
  // if CONFIG.x { ... } before it
  for (;;) {
    from = skipSpace(skel, from);
    if (from >= close) break;
    if (!/^(?:(?:if|for|while|match|loop|unsafe)\b|#\[)/.test(skel.slice(from, from + 8))) return from;
    const brace = skel.indexOf('{', from);
    if (brace === -1 || brace >= close) return from;
    from = closeOf(skel, brace) + 1;
    while (/^\s*else\b/.test(skel.slice(from, from + 40))) from = closeOf(skel, skel.indexOf('{', from)) + 1;
  }
  const back = skel.slice(open, close).lastIndexOf('return ');
  return back === -1 ? null : open + back + 7;
}

/** let app = ...; before a position: the last value the name was given */
function valueOf(project, file, name, before) {
  const fn = functionAround(project, file, before);
  if (!fn) return null;
  const skel = getSkeleton(file);
  let found = null;
  for (const m of skel.slice(fn.body[0], before).matchAll(new RegExp(`(?:\\blet\\s+(?:mut\\s+)?|(?<![\\w.]))${name}\\s*(?::[^=;]*)?=(?!=)\\s*`, 'g'))) found = { at: fn.body[0] + m.index, value: fn.body[0] + m.index + m[0].length };
  return found;
}

// ── Axum ──
function axumTrees(project) {
  const evaluate = (file, at, seen, depth = 0) => {
    if (depth > 12) return [];
    const skel = getSkeleton(file);
    const chain = chainAt(skel, at);
    if (!chain) return [];
    let routes = [];
    const last = lastOf(chain.head);
    if (/(?:^|::)(?:Open)?(?:Api)?Router(?:::\w+)*$/.test(chain.head) && /^(?:new|default|with_openapi)$/.test(last)) seen.add(`${relOf(file)}:${chain.at}`);
    else if (/^(?:Ok|Some|Box)$/.test(chain.head) && chain.args?.length) routes = evaluate(file, chain.args[0][0], seen, depth + 1);
    else if (chain.args && !chain.bang) {
      const fn = project.resolve(file, chain.head);
      const tail = fn?.body && /Router|IntoMakeService/.test(fn.result) ? tailOf(getSkeleton(fn.file), fn.body) : null;
      if (tail !== null && tail !== undefined) routes = evaluate(fn.file, tail, seen, depth + 1);
    } else {
      const v = valueOf(project, file, chain.head, chain.at);
      if (v) routes = evaluate(file, v.value, seen, depth + 1);
    }
    routes = routes.map(r => ({ ...r, guards: [...r.guards] }));
    for (const c of chain.calls) {
      if (!c.args) continue;
      if (c.name === 'route' && c.args.length === 2) {
        const path = textOrName(project, file, c.args[0]);
        if (path !== null) routes.push(...methods(file, c.args[1], path, c.at));
      } else if (/^(?:nest|merge)$/.test(c.name) && c.args.length) {
        const inner = evaluate(file, c.args[c.args.length - 1][0], seen, depth + 1);
        const front = c.name === 'nest' ? textOrName(project, file, c.args[0]) : '';
        for (const r of inner) routes.push({ ...r, path: joinUrl(front || '', r.path) });
      } else if (/^(?:layer|route_layer)$/.test(c.name) && c.args.length === 1) {
        // covers what was added before it
        for (const r of routes) r.guards.push({ file, range: c.args[0] });
      }
    }
    return routes;
  };
  const methods = (file, range, path, at) => {
    const skel = getSkeleton(file);
    let chain = chainAt(skel, range[0]);
    if (chain && !chain.args) { const v = valueOf(project, file, chain.head, range[0]); if (v) chain = chainAt(skel, v.value); }
    if (!chain?.args) return [];
    const out = [];
    for (const c of [{ name: lastOf(chain.head), args: chain.args }, ...chain.calls]) {
      if (!c.args?.length) continue;
      if (/^(?:layer|route_layer)$/.test(c.name)) { for (const r of out) r.guards.push({ file, range: c.args[0] }); continue; }
      if (!VERBS.has(c.name)) continue;
      out.push({ framework: 'Axum', file, at, method: c.name.toUpperCase(), path: joinUrl(path), guards: [], ...handlerAt(project, file, c.args[0]) });
    }
    return out;
  };
  const trees = [];
  for (const file of project.files) {
    const skel = getSkeleton(file);
    if (!/\baxum\b|\bRouter\b/.test(skel)) continue;
    const done = new Set();
    for (const m of skel.matchAll(/\b(?:axum::)?(?:Open)?(?:Api)?Router(?:::<[^;()]*>)?::(?:new|default)\s*\(\s*\)/g)) {
      if (m.index > project.tests.get(file)) break;
      const fn = functionAround(project, file, m.index);
      const seen = new Set();
      let start = m.index;
      if (fn && /Router|IntoMakeService/.test(fn.result)) start = tailOf(skel, fn.body) ?? m.index;
      else {
        // let app = Router::new()...: what becomes of it until the end of the function
        const name = /\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=;]*)?=\s*$/.exec(skel.slice(Math.max(0, m.index - 200), m.index))?.[1];
        const v = name && fn ? valueOf(project, file, name, fn.body[1]) : null;
        if (v) start = v.value;
      }
      if (done.has(start) && start !== m.index) continue;
      done.add(start);
      let routes = evaluate(file, start, seen);
      const head = `${relOf(file)}:${m.index}`;
      if (!seen.has(head)) { seen.clear(); routes = evaluate(file, m.index, seen); }
      trees.push({ head, seen, routes });
    }
    // let app = web::router().layer(...), fn app() -> Router { api::router().layer(...) }
    const starts = [...skel.matchAll(/\blet\s+(?:mut\s+)?\w+\s*(?::[^=;]*)?=\s*(?=(?:\w+::)*\w+\s*\()/g)].map(m => m.index + m[0].length);
    for (const fn of [...project.functions.values()].flat()) if (fn.file === file && fn.body && /Router/.test(fn.result)) { const tail = tailOf(skel, fn.body); if (tail !== null && tail !== undefined) starts.push(tail); }
    for (const start of starts) {
      if (start > project.tests.get(file) || done.has(start)) continue;
      const chain = chainAt(skel, start);
      const made = chain?.args && !chain.bang ? project.resolve(file, chain.head) : null;
      if (!made?.body || !/Router/.test(made.result) || !chain.calls.length) continue;
      done.add(start);
      const seen = new Set();
      const routes = evaluate(file, start, seen);
      if (routes.length) trees.push({ head: `${relOf(file)}:${start}`, seen, routes });
    }
  }
  return trees;
}

function handlerAt(project, file, range) {
  const skel = getSkeleton(file);
  const src = skel.slice(range[0], range[1]);
  if (/^(?:async\s+)?(?:move\s*)?\|/.test(src)) return { closure: true };
  let chain = chainAt(skel, range[0]);
  // meilisearch: SeqHandler(handler)
  if (chain?.args?.length === 1 && !project.resolve(file, chain.head)?.body) chain = chainAt(skel, chain.args[0][0]);
  if (!chain) return { closure: false };
  return { fn: project.resolve(file, chain.head), name: chain.head };
}

// ── Actix Web ──
function actixTrees(project) {
  const attribute = (fn) => attributesOf(fn).flatMap(a => (VERBS.has(a.name) || a.name === 'route') && a.path !== null ? [a] : []);
  const service = (file, range, seen, depth) => {
    const skel = getSkeleton(file);
    if (depth > 14) return [];
    if (skel[range[0]] === '(') return split(skel, range[0] + 1, closeOf(skel, range[0])).flatMap(r => service(file, r, seen, depth + 1));
    const chain = chainAt(skel, range[0]);
    if (!chain) return [];
    const last = lastOf(chain.head);
    if (chain.bang && last === 'services') return chain.args.flatMap(r => service(file, r, seen, depth + 1));
    if (chain.args && /^(?:scope|resource)$/.test(last) && /^(?:web::|actix_web::web::)?\w+$/.test(chain.head)) {
      const path = textOrName(project, file, chain.args[0]) ?? '';
      seen.add(`${relOf(file)}:${chain.at}`);
      return within(file, chain.calls, seen, depth).map(r => ({ ...r, path: joinUrl(path, r.path) }));
    }
    const fn = project.resolve(file, chain.head);
    if (fn && !chain.args) {
      seen.add(`${relOf(fn.file)}:${fn.at}`);
      return attribute(fn).flatMap(a => a.verbs.map(method => ({ framework: 'Actix Web', file: fn.file, at: a.at, method, path: joinUrl(a.path), guards: a.wraps.map(range => ({ file: fn.file, range })), fn })));
    }
    if (fn?.body && chain.args) { const tail = tailOf(getSkeleton(fn.file), fn.body); if (tail) return service(fn.file, [tail, fn.body[1]], seen, depth + 1); }
    if (!chain.args) { const v = valueOf(project, file, chain.head, chain.at); if (v) return service(file, [v.value, v.value], seen, depth + 1); }
    return [];
  };
  /** .route(...).service(...).wrap(...): a middleware covers the whole scope, wherever it stands */
  const within = (file, calls, seen, depth) => {
    const routes = [];
    const guards = [];
    for (const c of calls) {
      if (!c.args?.length) continue;
      if (c.name === 'wrap') guards.push({ file, range: c.args[0] });
      else if (c.name === 'service') routes.push(...service(file, c.args[0], seen, depth + 1));
      else if (c.name === 'configure') routes.push(...configure(file, c.args[0], seen, depth + 1));
      else if (c.name === 'route') {
        const path = c.args.length === 2 ? textOrName(project, file, c.args[0]) : '';
        const chain = chainAt(getSkeleton(file), c.args[c.args.length - 1][0]);
        const to = chain?.calls.find(x => x.name === 'to')?.args?.[0];
        if (path === null || !to) continue;
        const verb = lastOf(chain.head);
        const inner = chain.calls.filter(x => x.name === 'wrap' && x.args?.length).map(x => ({ file, range: x.args[0] }));
        routes.push({ framework: 'Actix Web', file, at: c.at, method: VERBS.has(verb) ? verb.toUpperCase() : 'ANY', path: joinUrl(path), guards: inner, ...handlerAt(project, file, to) });
      } else if (c.name === 'to') routes.push({ framework: 'Actix Web', file, at: c.at, method: 'ANY', path: '/', guards: [], ...handlerAt(project, file, c.args[0]) });
    }
    for (const r of routes) r.guards = [...r.guards, ...guards];
    return routes;
  };
  const configure = (file, range, seen, depth) => {
    const skel = getSkeleton(file);
    const closure = /^(?:move\s*)?\|\s*(\w+)[^|]*\|/.exec(skel.slice(range[0], range[1]));
    if (closure) return onConfig(file, range[0], range[1], closure[1], seen, depth);
    const chain = chainAt(skel, range[0]);
    const fn = chain && project.resolve(file, chain.head);
    if (!fn?.body) return [];
    seen.add(`${relOf(fn.file)}:${fn.at}`);
    const inner = getSkeleton(fn.file);
    const name = /(\w+)\s*:\s*&\s*mut\s+[\w:]*ServiceConfig/.exec(inner.slice(...fn.params))?.[1] || /\|\s*(\w+)\s*:[^|]*ServiceConfig\s*\|/.exec(inner.slice(...fn.body))?.[1];
    return name ? onConfig(fn.file, fn.body[0], fn.body[1], name, seen, depth) : [];
  };
  const onConfig = (file, from, to, name, seen, depth) => {
    if (depth > 14) return [];
    const skel = getSkeleton(file);
    const out = [];
    for (const m of skel.slice(from, to).matchAll(new RegExp(`(?<![\\w.])${name}\\s*\\.`, 'g'))) out.push(...within(file, chainAt(skel, from + m.index)?.calls || [], seen, depth));
    return out;
  };
  const trees = [];
  const add = (head, work) => { const seen = new Set([head]); trees.push({ head, seen, routes: work(seen) }); };
  for (const file of project.files) {
    const skel = getSkeleton(file);
    const end = project.tests.get(file);
    for (const m of skel.matchAll(/\bApp::new\s*\(\s*\)/g)) if (m.index < end) add(`${relOf(file)}:${m.index}`, seen => within(file, chainAt(skel, m.index).calls, seen, 0));
  }
  for (const list of project.functions.values()) for (const fn of list) {
    const skel = getSkeleton(fn.file);
    if (!fn.body || !/\bactix_web\b|\bweb::/.test(skel)) continue;
    const head = `${relOf(fn.file)}:${fn.at}`;
    const name = /(\w+)\s*:\s*&\s*mut\s+[\w:]*ServiceConfig/.exec(skel.slice(...fn.params))?.[1];
    if (name) add(head, seen => onConfig(fn.file, fn.body[0], fn.body[1], name, seen, 0));
    else if (/\bScope\b/.test(fn.result)) { const tail = tailOf(skel, fn.body); if (tail) { const seen = new Set(); const routes = service(fn.file, [tail, fn.body[1]], seen, 0); trees.push({ head: `${relOf(fn.file)}:${chainAt(skel, tail)?.at}`, seen, routes }); } }
    else if (attribute(fn).length) add(head, seen => service(fn.file, [skel.indexOf(fn.name, fn.at + 2), 0], seen, 0));
  }
  return trees;
}

/** #[get("/x")], #[post("/x", data = "<form>")], #[actix_web::route("/x", method = "GET")] in front of a function */
function attributesOf(fn) {
  const skel = getSkeleton(fn.file);
  const code = getCode(fn.file);
  const out = [];
  let end = fn.at;
  // pub(crate) async fn
  end -= /(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?$/.exec(skel.slice(Math.max(0, end - 60), end))[0].length;
  for (;;) {
    while (end > 0 && /\s/.test(skel[end - 1])) end--;
    if (skel[end - 1] !== ']') break;
    let depth = 0;
    let i = end - 1;
    for (; i >= 0; i--) { if (skel[i] === ']') depth++; else if (skel[i] === '[' && --depth === 0) break; }
    if (skel[i - 1] !== '#') break;
    const m = /^\[\s*(?:\w+::)*(\w+)\s*\(/.exec(skel.slice(i, end));
    if (m) {
      const args = split(skel, i + m[0].length, closeOf(skel, i + m[0].length - 1));
      const value = args[0] ? text(fn.file, args[0]) : null;
      const inner = code.slice(i, end);
      const verbs = m[1] === 'route' ? [...inner.matchAll(/\bmethod\s*=\s*"(\w+)"/g)].map(x => x[1].toUpperCase()) : [m[1].toUpperCase()];
      const wraps = args.filter(a => /^wrap\s*=/.test(skel.slice(...a))).map(a => { const at = skel.indexOf('=', a[0]) + 1; const q = /^\s*"/.exec(code.slice(at, a[1])); return [at + (q ? q[0].length : 0), a[1] - (q ? 1 : 0)]; });
      out.push({ name: m[1], path: value, verbs: verbs.length ? verbs : ['ANY'], at: i - 1, wraps });
    }
    end = i - 1;
  }
  return out;
}

// ── Rocket ──
function rocketRoutes(project) {
  const mounts = new Map(); // function -> prefixes
  const listed = (file, from, to, prefix, depth, seen) => {
    const skel = getSkeleton(file);
    const part = skel.slice(from, to);
    for (const m of part.matchAll(/\broutes!\s*[[(]/g)) {
      const open = from + m.index + m[0].length - 1;
      for (const [a, b] of split(skel, open + 1, closeOf(skel, open))) {
        const fn = project.resolve(file, skel.slice(a, b));
        if (fn) { if (!mounts.has(fn)) mounts.set(fn, new Set()); mounts.get(fn).add(prefix); }
      }
    }
    if (depth > 6) return;
    for (const m of part.matchAll(/(?<![\w.!])((?:\w+::)*\w+)\s*\(\s*\)/g)) {
      // pub use identity::routes as identity_routes
      const last = m[1].split('::').pop();
      let fn = project.resolve(file, m[1]);
      if (!fn) for (const f of project.files) { const from2 = new RegExp(`\\b((?:\\w+::)*\\w+)\\s+as\\s+${last}\\b`).exec(getSkeleton(f)); if (from2) { const inside = /\buse\s+([\w:]*?)(?:::)?\{?[^;{}]*$/.exec(getSkeleton(f).slice(0, from2.index))?.[1]; fn = byModule(project, f, [inside, from2[1]].filter(Boolean).join('::')); if (fn) break; } }
      if (fn?.body && /Route\b/.test(fn.result) && !seen.has(fn)) { seen.add(fn); listed(fn.file, fn.body[0], fn.body[1], prefix, depth + 1, seen); }
    }
  };
  for (const file of project.files) {
    const skel = getSkeleton(file);
    for (const m of skel.matchAll(/\.\s*mount\s*\(/g)) {
      const args = split(skel, m.index + m[0].length, closeOf(skel, m.index + m[0].length - 1));
      if (args.length !== 2) continue;
      const prefix = [...getCode(file).slice(...args[0]).matchAll(/"([^"]*)"/g)].map(x => x[1]).join('');
      listed(file, args[1][0], args[1][1], prefix, 0, new Set());
    }
  }
  const out = [];
  for (const list of project.functions.values()) for (const fn of list) {
    if (!fn.body || !/\brocket\b|\bRoute\b/.test(getSkeleton(fn.file))) continue;
    for (const a of attributesOf(fn)) {
      if (!VERBS.has(a.name) || a.path === null) continue;
      const path = a.path.split('?')[0];
      for (const front of mounts.get(fn) || ['']) out.push({ framework: 'Rocket', file: fn.file, at: a.at, method: a.verbs[0], path: joinUrl(front, path), guards: [], fn });
    }
  }
  return out;
}

/** identity::routes, seen from a file: the function `routes` in identity.rs */
function byModule(project, file, path) {
  const parts = path.split('::').filter(p => !/^(?:crate|self|super)$/.test(p));
  const name = parts.pop();
  const all = project.functions.get(name) || [];
  return all.find(f => { const p = relOf(f.file).replace(/\.rs$/, '').replace(/\/mod$/, ''); return parts.length && p.endsWith('/' + parts.join('/')); }) || null;
}

