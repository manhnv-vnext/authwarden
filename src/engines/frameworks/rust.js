import { getCode, getSkeleton, lineAt, isTestPath } from '../../utils/fileContext.js';
import { closeOf, relOf, skipSpace } from './jsSource.js';
import { createReporter, joinUrl } from './report.js';
import { createRustCaller } from './rustCaller.js';
import { otherRoutes, OTHER_CRATES } from './rustRouters.js';

export const VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace', 'any']);
const FIX = {
  Axum: 'Put the route behind .route_layer(middleware::from_fn(require_auth)), or take an extractor that refuses callers who are not signed in.',
  'Actix Web': 'Wrap the scope in an auth middleware, or take an extractor that refuses callers who are not signed in.',
  Rocket: 'Take a request guard that refuses callers who are not signed in.',
  Poem: 'Put a middleware that refuses callers who are not signed in on the route (.with(...)), or take a security scheme with a checker.',
  Salvo: 'Put a hoop that refuses callers who are not signed in on the router, such as JwtAuth.',
  Warp: 'Add a filter that rejects callers who are not signed in: .and(with_auth()).',
  Tide: 'Add a middleware that refuses callers who are not signed in: app.with(...).',
  Loco: 'Take auth::JWT or auth::ApiToken in the handler.',
  Leptos: 'Check who is calling at the start of the server function: anybody can send it a request.',
  Dioxus: 'Check who is calling at the start of the server function: anybody can send it a request.'
};

/** Axum, Actix Web and Rocket. Guards are layers, wrapped middleware, and the types a handler takes. */
export function scanRust(files, ctx) {
  const own = files.filter(f => f.ext === '.rs' && !isTestPath(relOf(f)) && !/(?:^|\/)(?:target|benches)\//.test(relOf(f)));
  const uses = (re) => own.some(f => re.test(getSkeleton(f)));
  const axum = uses(/\b(?:utoipa_)?axum\b/);
  const actix = uses(/\b(?:actix_web|ntex)\b/);
  const rocket = uses(/\brocket\b/);
  const others = OTHER_CRATES.filter(c => uses(c.uses));
  if (!axum && !actix && !rocket && !others.length) return [];
  const project = rustProject(own);
  project.valueOf = (file, name, before) => valueOf(project, file, name, before);
  const { route, findings } = createReporter(ctx);
  const caller = createRustCaller(project, ctx.project?.extraAuth || null);
  const emit = (r) => {
    const guards = r.guards.map(g => (g.answer !== undefined ? g.answer : g.body ? caller.filter(g.file, g.range, g.body) : caller.layer(g.file, g.range, g.implicit)));
    const fn = r.fn || null;
    let answer = guards.find(g => g?.auth === 'protected') || (fn ? caller.handler(fn) : null);
    if (answer?.auth !== 'protected') answer = guards.find(Boolean) || answer;
    if (!answer && !fn && !r.closure) answer = { auth: 'unknown', evidence: `its handler${r.name ? ` ${r.name}` : ''} was not found` };
    if (r.loose && answer?.auth !== 'protected') answer ||= { auth: 'unknown', evidence: 'it was not found where this is added to the application, or behind what' };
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
  for (const c of others) for (const r of otherRoutes(project, c)) emit(r);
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
    let parts = name.replace(/\s+/g, '').replace(/::<.*$/, '').split('::').filter(Boolean);
    // use users::admin_routes as admin
    if (!functions.has(parts[parts.length - 1])) { const path = importOf(file, parts[0]); if (path[path.length - 1] !== parts[0]) parts = [...path, ...parts.slice(1)]; }
    const last = parts.pop();
    const all = functions.get(last) || [];
    if (all.length < 2) return all[0] || null;
    let where = parts.filter(p => !/^(?:crate|self|super)$/.test(p));
    if (!where.length && !parts.length) {
      const here = all.filter(f => f.file === file);
      if (here.length) return here.length === 1 ? here[0] : null;
    }
    // use crate::handlers::{users::{list, create}, orders}
    where = [...importOf(file, where[0] || last), ...where.slice(where.length ? 1 : 0)];
    const score = (f) => {
      const path = [...modulePath(f.file), f.name];
      const want = [...where.filter(p => !/^(?:crate|self|super)$/.test(p))];
      if (want[want.length - 1] !== f.name) want.push(f.name);
      let n = 0;
      while (n < want.length && n < path.length && want[want.length - 1 - n] === path[path.length - 1 - n]) n++;
      return n;
    };
    const ranked = all.map(f => [score(f), f]).sort((a, b) => b[0] - a[0]);
    if (ranked[0][0] > ranked[1][0]) return ranked[0][1];
    // two services with a file of the same name each: the one of this crate
    const near = ranked.filter(r => r[0] === ranked[0][0] && crateOf(r[1].file) === crateOf(file));
    return near.length === 1 && ranked[0][0] > 1 ? near[0][1] : null;
  };
  return { files, functions, resolve, tests };
}

const crateOf = (file) => relOf(file).split(/(?:^|\/)src\//)[0];
/** crates/web-api/src/users/mod.rs -> crates, web_api, users */
const modulePath = (file) => relOf(file).replace(/\.rs$/, '').replace(/\/(?:mod|lib|main)$/, '').replace(/(^|\/)src(?=\/|$)/, '').replace(/-/g, '_').split('/').filter(Boolean);

const imports = new WeakMap();
/** The path a name was imported with: [crate, handlers, users, list] */
function importOf(file, name) {
  if (!imports.has(file)) {
    const paths = new Map();
    const add = (as, path) => { if (as && !paths.has(as)) paths.set(as, path); };
    const walk = (text, front) => {
      const open = text.indexOf('{');
      if (open === -1) {
        const parts = text.trim().split(/\s+as\s+/);
        const path = [...front, ...parts[0].split('::').map(x => x.trim()).filter(Boolean)];
        add(path[path.length - 1], path);
        add(parts[1], path);
        return;
      }
      const base = [...front, ...text.slice(0, open).split('::').map(x => x.trim()).filter(Boolean)];
      let depth = 0;
      let from = open + 1;
      for (let i = open; i < text.length; i++) {
        if (text[i] === '{') depth++;
        else if (text[i] === '}') depth--;
        if ((text[i] === ',' && depth === 1) || depth === 0) { walk(text.slice(from, i), base); from = i + 1; if (depth === 0) break; }
      }
    };
    for (const m of getSkeleton(file).matchAll(/^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]+);/gm)) walk(m[1], []);
    imports.set(file, paths);
  }
  return imports.get(file).get(name) || [name];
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

export const lastOf = (head) => head.split('::').pop();
/** The text of a string argument, or null */
export const text = (file, range) => {
  const code = getCode(file).slice(range[0], range[1]).trim();
  const m = /^&?(r#*)?"([\s\S]*?)"#*(?:\s*\.\s*(?:to_string|into|to_owned)\(\))?$/.exec(code);
  if (!m || (!m[1] && /[^\\]"/.test(m[2]))) return null;
  return m[1] ? m[2] : m[2].replace(/\\(?:x([0-9a-fA-F]{2})|u\{([0-9a-fA-F_]+)\}|(.))/g, (all, x, u, c) => (x || u ? String.fromCodePoint(parseInt((x || u).replace(/_/g, ''), 16) || 63) : c === 'n' ? '\n' : c));
};
/** "/x", PREFIX, consts::PREFIX, concat!("/a", "/b"), format!("{}/x", PREFIX): null when it is something else */
export const textOrName = (project, file, range, depth = 0) => {
  const own = text(file, range);
  if (own !== null || depth > 6) return own;
  const skel = getSkeleton(file);
  const src = skel.slice(range[0], range[1]).trim().replace(/^&\s*/, '');
  const made = /^(?:\w+::)*(concat|format|const_format::concatcp|concatcp|formatcp)!\s*\(/.exec(src);
  if (made) {
    const open = skel.indexOf('(', range[0]);
    const args = split(skel, open + 1, closeOf(skel, open));
    if (/concat/.test(made[1])) { const all = args.map(r => textOrName(project, file, r, depth + 1)); return all.includes(null) ? null : all.join(''); }
    const shape = args[0] && text(file, args[0]);
    if (shape === null || shape === undefined) return null;
    let i = 1;
    return shape.replace(/\{\{|\}\}|\{(\w*)[^{}]*\}/g, (all, name) => {
      if (all === '{{' || all === '}}') return all[0];
      const at = name && !/^\d+$/.test(name) ? null : args[i++];
      const value = at ? textOrName(project, file, at, depth + 1) : constant(project, file, name, range[0], depth);
      return value ?? `{${name || 'value'}}`;
    });
  }
  return /^(?:\w+::)*[A-Za-z_]\w*$/.test(src) ? constant(project, file, src, range[0], depth) : null;
};
/** The value of a constant, or of a variable, as a name in a file means it */
const constant = (project, file, name, before, depth) => {
  let parts = name.split('::');
  if (parts.length === 1) {
    const v = valueOf(project, file, name, before);
    if (v) return textOrName(project, file, [v.value, endOf(getSkeleton(file), v.value)], depth + 1);
  }
  const path = importOf(file, parts[0]);
  parts = [...path, ...parts.slice(1)];
  const last = parts.pop();
  if (!/^[A-Z][A-Z0-9_]*$/.test(last)) return null;
  const where = parts.filter(p => !/^(?:crate|self|super)$/.test(p));
  const all = [];
  for (const f of project.files) {
    for (const m of getSkeleton(f).matchAll(new RegExp(`\\b(?:const|static)\\s+${last}\\s*:[^=;]*=\\s*`, 'g'))) {
      const mine = modulePath(f);
      const at = m.index + m[0].length;
      const fn = functionAround(project, f, m.index);
      if (fn && !(f === file && fn.body[0] < before && before < fn.body[1])) continue;
      const owner = where.length && /^[A-Z]/.test(where[where.length - 1]) ? where[where.length - 1] : null;
      if (owner && !new RegExp(`\\b(?:impl|struct|enum)\\b[^{;]*\\b${owner}\\b`).test(getSkeleton(f))) continue;
      const mods = owner ? where.slice(0, -1) : where;
      let n = 0;
      while (n < mods.length && mods[mods.length - 1 - n] === mine[mine.length - 1 - n]) n++;
      all.push({ f, at, score: (fn ? 100 : 0) + n * 10 + (f === file && !parts.length ? 50 : 0) + (crateOf(f) === crateOf(file) ? 1 : 0), late: m.index });
    }
  }
  all.sort((a, b) => b.score - a.score || b.late - a.late);
  // The same name in two unrelated files, and nothing says which one
  if (!all.length || (all[1] && all[1].score === all[0].score && all[1].f !== all[0].f)) return null;
  const { f, at } = all[0];
  return textOrName(project, f, [at, endOf(getSkeleton(f), at)], depth + 1);
};
export const endOf = (skel, at) => { let depth = 0; let i = at; for (; i < skel.length; i++) { if ('([{'.includes(skel[i])) depth++; else if (')]}'.includes(skel[i])) { if (depth-- === 0) break; } else if (skel[i] === ';' && depth === 0) break; } return i; };
/** The paths of web::resource("/x") and web::resource(["/x", "/y"]) */
const pathsAt = (project, file, range) => {
  const skel = getSkeleton(file);
  const from = skel.slice(...range).search(/\S/) + range[0];
  const list = /^&?(?:vec!\s*)?\[/.exec(skel.slice(from, range[1]));
  if (!list) return [textOrName(project, file, range)];
  const open = from + list[0].length - 1;
  return split(skel, open + 1, closeOf(skel, open)).map(r => textOrName(project, file, r));
};

/** The function a position stands in */
export const functionAround = (project, file, at) => {
  let best = null;
  for (const list of project.functions.values()) for (const f of list) if (f.file === file && f.body && f.body[0] < at && at < f.body[1] && (!best || f.body[0] > best.body[0])) best = f;
  return best;
};

/** Where the value a function gives back starts */
export function tailOf(skel, [open, close]) {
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

/** Every value a name is given in a function; a long chain asks for the same few names at each of its links */
const given = new WeakMap();
function valuesIn(file, [from, to], name) {
  if (!given.has(file)) given.set(file, new Map());
  const memo = given.get(file);
  const key = `${from}:${name}`;
  if (!memo.has(key)) {
    const skel = getSkeleton(file);
    const list = [];
    for (const m of skel.slice(from, to).matchAll(new RegExp(`(?:\\blet\\s+(?:mut\\s+)?|(?<![\\w.]))${name}\\s*(?::[^=;]*)?=(?!=)\\s*`, 'g'))) {
      const at = from + m.index;
      const value = at + m[0].length;
      if (!/#\[cfg\(test\)\]\s*$/.test(skel.slice(Math.max(0, at - 60), at))) list.push({ at, value, end: endOf(skel, value) });
    }
    memo.set(key, list);
  }
  return memo.get(key);
}

/** let app = ...; before a position: the last value the name was given */
export function valueOf(project, file, name, before) {
  const fn = functionAround(project, file, before);
  return fn && valuesIn(file, fn.body, name).findLast(v => v.end <= before) || null;
}

// ── Axum ──
function axumTrees(project) {
  const evaluate = (file, at, seen, depth = 0) => {
    if (depth > 12) return [];
    const skel = getSkeleton(file);
    at = skipSpace(skel, at);
    if (skel[at] === '{') { const tail = tailOf(skel, [at, closeOf(skel, at)]); return tail ? evaluate(file, tail, seen, depth + 1) : []; }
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
      if (c.name === 'routes' && c.args.length === 1) {
        // utoipa: .routes(routes!(users::list, users::create))
        const list = chainAt(skel, c.args[0][0]);
        for (const r of list?.bang && lastOf(list.head) === 'routes' ? list.args : []) {
          const fn = project.resolve(file, skel.slice(...r));
          const doc = fn && attributesOf(fn).find(a => a.name === 'path');
          for (const method of doc?.verbs || []) routes.push({ framework: 'Axum', file: fn.file, at: fn.at, method, path: joinUrl(doc.path || ''), guards: [], fn });
        }
      } else if (/^(?:route|api_route|api_route_with|typed_route)$/.test(c.name) && c.args.length >= 2) {
        const path = textOrName(project, file, c.args[0]);
        if (path !== null) routes.push(...methods(file, c.args[1], path, c.at));
      } else if (/^(?:nest|merge|nest_service|nest_api_service)$/.test(c.name) && c.args.length) {
        const inner = evaluate(file, c.args[c.args.length - 1][0], seen, depth + 1);
        const front = c.name !== 'merge' ? textOrName(project, file, c.args[0]) : '';
        for (const r of inner) routes.push({ ...r, path: joinUrl(front || '', r.path) });
      } else if (/^(?:layer|route_layer)$/.test(c.name) && c.args.length === 1) {
        // covers what was added before it
        for (const r of routes) r.guards.push({ file, range: c.args[0] });
      }
    }
    return routes;
  };
  const methods = (file, range, path, at, depth = 0) => {
    const skel = getSkeleton(file);
    let chain = chainAt(skel, range[0]);
    for (let i = 0; i < 8 && chain && !chain.args; i++) { const v = valueOf(project, file, chain.head, chain.at); if (!v) break; chain = chainAt(skel, v.value); }
    if (!chain?.args) return [];
    let out = [];
    // fn login_routes() -> MethodRouter { post(login) }
    const made = !VERBS.has(lastOf(chain.head)) ? project.resolve(file, chain.head) : null;
    if (made?.body && /MethodRouter/.test(made.result) && depth < 6) { const inner = getSkeleton(made.file); const tail = tailOf(inner, made.body); if (tail) out = methods(made.file, [tail, made.body[1]], path, null, depth + 1).map(r => ({ ...r, ...(at === null ? {} : { file, at }) })); }
    for (const c of [{ name: lastOf(chain.head), args: chain.args }, ...chain.calls]) {
      if (!c.args?.length) continue;
      if (c.name === 'on' && c.args.length === 2) {
        for (const m of skel.slice(...c.args[0]).matchAll(/\bMethodFilter::([A-Z]+)/g)) out.push({ framework: 'Axum', file, at, method: m[1], path: joinUrl(path), guards: [], ...handlerAt(project, file, c.args[1]) });
        continue;
      }
      c.name = c.name.replace(/^(\w+)_with$/, '$1');
      if (/^(?:layer|route_layer)$/.test(c.name)) { for (const r of out) r.guards.push({ file, range: c.args[0] }); continue; }
      if (!VERBS.has(c.name)) continue;
      out.push({ framework: 'Axum', file, at, method: c.name.toUpperCase(), path: joinUrl(path), guards: [], ...handlerAt(project, file, c.args[0]) });
    }
    return out;
  };
  const trees = [];
  for (const file of project.files) {
    const skel = getSkeleton(file);
    if (!/\baxum\b|\b(?:Open)?(?:Api)?Router\b/.test(skel)) continue;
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

export function handlerAt(project, file, range) {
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
  const service = (file, range, seen, depth, whole = null) => {
    const skel = getSkeleton(file);
    if (depth > 14) return [];
    if (skel[range[0]] === '(') return split(skel, range[0] + 1, closeOf(skel, range[0])).flatMap(r => service(file, r, seen, depth + 1));
    const chain = chainAt(skel, range[0]);
    if (!chain) return [];
    const last = lastOf(chain.head);
    if (chain.bang && last === 'services') return chain.args.flatMap(r => service(file, r, seen, depth + 1));
    if (chain.args && /^(?:scope|resource)$/.test(last) && /^(?:web::|actix_web::web::)?\w+$/.test(chain.head)) {
      const paths = pathsAt(project, file, chain.args[0]);
      seen.add(`${relOf(file)}:${chain.at}`);
      const inner = within(file, chain.calls, seen, depth, last === 'resource');
      return paths.flatMap(path => inner.map(r => ({ ...r, path: joinUrl(path ?? '', r.path) })));
    }
    const fn = whole || project.resolve(file, chain.head);
    if (fn && (whole || !chain.args)) {
      seen.add(`${relOf(fn.file)}:${fn.at}`);
      return attribute(fn).flatMap(a => a.verbs.map(method => ({ framework: 'Actix Web', file: fn.file, at: a.at, method, path: joinUrl(a.path), guards: a.wraps.map(range => ({ file: fn.file, range })), fn })));
    }
    if (fn?.body && chain.args) { const tail = tailOf(getSkeleton(fn.file), fn.body); if (tail) return service(fn.file, [tail, fn.body[1]], seen, depth + 1); }
    if (!chain.args) { const v = valueOf(project, file, chain.head, chain.at); if (v) return service(file, [v.value, v.value], seen, depth + 1); }
    return [];
  };
  /** .route(...).service(...).wrap(...): a middleware covers the whole scope, wherever it stands */
  const within = (file, calls, seen, depth, one = false) => {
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
        const to = chain?.calls.find(x => x.name === 'to')?.args?.[0] || (lastOf(chain?.head || '') === 'to' ? chain.args?.[0] : null);
        if (path === null || !to) continue;
        const said = /\bMethod::([A-Z]+)\b/.exec(getSkeleton(file).slice(...c.args[c.args.length - 1]))?.[1];
        const verb = said && /(?:^|::)(?:method|Route::new|route)$/.test(chain.head) ? said.toLowerCase() : lastOf(chain.head);
        const inner = chain.calls.filter(x => x.name === 'wrap' && x.args?.length).map(x => ({ file, range: x.args[0] }));
        routes.push({ framework: 'Actix Web', file, at: c.at, method: VERBS.has(verb) ? verb.toUpperCase() : 'ANY', path: joinUrl(path), guards: inner, ...handlerAt(project, file, to) });
      } else if (one && VERBS.has(c.name)) routes.push({ framework: 'Actix Web', file, at: c.at, method: c.name.toUpperCase(), path: '/', guards: [], ...handlerAt(project, file, c.args[0]) });
      else if (c.name === 'to') routes.push({ framework: 'Actix Web', file, at: c.at, method: 'ANY', path: '/', guards: [], ...handlerAt(project, file, c.args[0]) });
    }
    for (const r of routes) r.guards = [...r.guards, ...guards];
    return routes;
  };
  const configure = (file, range, seen, depth) => {
    const skel = getSkeleton(file);
    const closure = /^(?:move\s*)?\|\s*(\w+)[^|]*\|/.exec(skel.slice(range[0], range[1]));
    if (closure) return onConfig(file, range[0], range[1], closure[1], seen, depth);
    const type = /^<\s*([\w:]+)\s+as\b/.exec(skel.slice(...range));
    if (type) return tableOf(file, type[1], depth);
    const chain = chainAt(skel, range[0]);
    const fn = chain && project.resolve(file, chain.head);
    if (!fn?.body) return chain ? tableOf(file, chain.head.replace(/::\w+$/, ''), depth) : [];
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
    // |cfg| users::configure(cfg)
    for (const m of skel.slice(from, to).matchAll(new RegExp(`(?<![\\w.!:])((?:\\w+::)*[a-z_]\\w*)\\s*\\(\\s*(?:&\\s*mut\\s+)?${name}\\s*[,)]`, 'g'))) if (project.resolve(file, m[1])?.body) out.push(...configure(file, [from + m.index, from + m.index + m[1].length], seen, depth + 1));
    return out;
  };
  /** #[routes::routes(routes("/x" => get(list), "/y" => sub(users::Api)))] struct Api; */
  const tableOf = (file, name, depth) => {
    if (depth > 14) return [];
    const parts = name.split('::');
    const last = parts.pop();
    const wanted = [...importOf(file, parts[0] || last), ...parts.slice(1)].filter(p => !/^(?:crate|self|super)$/.test(p) && p !== last);
    const found = project.files.flatMap(f => {
      const m = new RegExp(`#\\[\\s*(?:\\w+\\s*::\\s*)?routes\\s*\\((?:[^\\]]|\\](?!\\s*(?:pub|struct|#)))*\\]\\s*(?:#\\[[^\\]]*\\]\\s*)*(?:pub(?:\\([^)]*\\))?\\s+)?struct\\s+${last}\\b`).exec(getSkeleton(f));
      if (!m) return [];
      const path = modulePath(f);
      return [{ f, at: m.index, end: m.index + m[0].length, score: (f === file && !parts.length ? 5 : 0) + (wanted.length && wanted[wanted.length - 1] === path[path.length - 1] ? 3 : 0) }];
    }).sort((a, b) => b.score - a.score);
    if (!found.length || found[1]?.score === found[0].score) return [];
    const { f, at, end } = found[0];
    const skel = getSkeleton(f);
    const head = skel.slice(at, end).search(/\broutes\s*\(\s*(?:"|\$)/);
    if (head === -1) return [];
    const open = skel.indexOf('(', at + head);
    const out = [];
    for (const [a, b] of split(skel, open + 1, closeOf(skel, open))) {
      const arrow = skel.slice(a, b).indexOf('=>');
      const path = arrow === -1 ? null : text(f, [a, a + arrow]);
      if (path === null) continue;
      let from = skipSpace(skel, a + arrow + 2);
      const items = skel[from] === '[' ? split(skel, from + 1, closeOf(skel, from)) : [[from, b]];
      for (const r of items) {
        const c = chainAt(skel, r[0]);
        if (!c?.args?.length) continue;
        if (c.head === 'sub') out.push(...tableOf(f, skel.slice(...c.args[0]).replace(/\s+/g, ''), depth + 1).map(x => ({ ...x, path: joinUrl(path, x.path) })));
        else if (VERBS.has(c.head)) out.push({ framework: 'Actix Web', file: f, at: r[0], method: c.head.toUpperCase(), path: joinUrl(path), guards: [], ...handlerAt(project, f, c.args[0]) });
      }
    }
    return out;
  };
  const apps = project.files.some(f => getSkeleton(f).slice(0, project.tests.get(f)).search(/\bApp::new\s*\(/) !== -1);
  const trees = [];
  const add = (head, work) => { const seen = new Set([head]); trees.push({ head, seen, routes: work(seen) }); };
  for (const file of project.files) {
    const skel = getSkeleton(file);
    const end = project.tests.get(file);
    for (const m of skel.matchAll(/\bApp::new\s*\(\s*\)/g)) if (m.index < end) add(`${relOf(file)}:${m.index}`, seen => within(file, chainAt(skel, m.index).calls, seen, 0));
  }
  for (const list of project.functions.values()) for (const fn of list) {
    const skel = getSkeleton(fn.file);
    if (!fn.body || fn.at > project.tests.get(fn.file) || !/\b(?:actix_web|ntex)\b|\bweb::/.test(skel)) continue;
    const head = `${relOf(fn.file)}:${fn.at}`;
    const name = /(\w+)\s*:\s*&\s*mut\s+[\w:]*ServiceConfig/.exec(skel.slice(...fn.params))?.[1];
    if (name) add(head, seen => onConfig(fn.file, fn.body[0], fn.body[1], name, seen, 0));
    else if (/\bScope\b/.test(fn.result)) { const tail = tailOf(skel, fn.body); if (tail) { const seen = new Set(); const routes = service(fn.file, [tail, fn.body[1]], seen, 0); trees.push({ head: `${relOf(fn.file)}:${chainAt(skel, tail)?.at}`, seen, routes }); } }
    else if (attribute(fn).length) add(head, seen => service(fn.file, [skel.indexOf(fn.name, fn.at + 2), 0], seen, 0, fn).map(r => ({ ...r, loose: apps })));
  }
  return trees;
}

/** #[get("/x")], #[post("/x", data = "<form>")], #[actix_web::route("/x", method = "GET")] in front of a function */
export function attributesOf(fn) {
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
    if (!m && /^\[\s*(?:\w+::)*server\s*\]$/.test(skel.slice(i, end))) out.push({ name: 'server', crate: null, path: null, verbs: [], at: i - 1, wraps: [], inner: [i + 1, i + 1] });
    const crate = /^\[\s*(\w+)::/.exec(skel.slice(i, end))?.[1] || null;
    if (m) {
      const args = split(skel, i + m[0].length, closeOf(skel, i + m[0].length - 1));
      const label = args.find(a => /^(?:path|uri)\s*=/.test(skel.slice(...a)));
      const value = label ? text(fn.file, [skel.indexOf('=', label[0]) + 1, label[1]]) : args.map(a => text(fn.file, a)).find(x => x !== null) ?? null;
      const inner = code.slice(i, end);
      const verbs = m[1] === 'route' ? [...args.filter(a => /^method\s*=/.test(skel.slice(...a))).map(a => text(fn.file, [skel.indexOf('=', a[0]) + 1, a[1]])), ...args.map(a => /^(?:"|)([A-Z]+)$/.exec(skel.slice(...a))?.[1])].filter(Boolean).map(x => x.toUpperCase()) : m[1] === 'path' ? [...skel.slice(i, end).replace(/\bresponses\s*[\s\S]*$/, '').matchAll(/[(,]\s*(get|post|put|patch|delete|head|options)\s*(?=[,)])/g)].map(x => x[1].toUpperCase()) : [m[1].toUpperCase()];
      const wraps = args.filter(a => /^wrap\s*=/.test(skel.slice(...a))).map(a => { const at = skel.indexOf('=', a[0]) + 1; const q = /^\s*"/.exec(code.slice(at, a[1])); return [at + (q ? q[0].length : 0), a[1] - (q ? 1 : 0)]; });
      out.push({ name: m[1], inner: [i + m[0].length, closeOf(skel, i + m[0].length - 1)], crate, path: value, verbs: verbs.length ? verbs : ['ANY'], at: i - 1, wraps });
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
    for (const m of part.matchAll(/\b(?:openapi_get_)?routes!\s*[[(]/g)) {
      const open = from + m.index + m[0].length - 1;
      for (const [a, b] of split(skel, open + 1, closeOf(skel, open))) {
        const fn = project.resolve(file, skel.slice(a, b));
        if (fn) { if (!mounts.has(fn)) mounts.set(fn, new Set()); mounts.get(fn).add(prefix); }
      }
    }
    if (depth > 6) return;
    // let api = routes![list]; ... .mount("/v1", api)
    if (/^\s*[a-z_]\w*\s*$/.test(part)) { const v = valueOf(project, file, part.trim(), from); if (v) listed(file, v.value, endOf(skel, v.value), prefix, depth + 1, seen); return; }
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
      const prefix = [...getCode(file).slice(...args[0]).matchAll(/"([^"]*)"/g)].map(x => x[1]).join('') || textOrName(project, file, args[0]) || '';
      listed(file, args[1][0], args[1][1], prefix, 0, new Set());
    }
  }
  const out = [];
  for (const list of project.functions.values()) for (const fn of list) {
    if (!fn.body || fn.at > project.tests.get(fn.file) || /\b(?:actix_web|ntex|axum)\b/.test(getSkeleton(fn.file))) continue;
    for (const a of attributesOf(fn)) {
      if (!(VERBS.has(a.name) || a.name === 'route') || a.path === null || (a.crate && a.crate !== 'rocket')) continue;
      const path = a.path.split('?')[0];
      for (const front of mounts.get(fn) || ['']) out.push({ framework: 'Rocket', file: fn.file, at: a.at, method: a.verbs[0], path: joinUrl(front, path), guards: [], fn, loose: mounts.size > 0 && !mounts.has(fn) });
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

