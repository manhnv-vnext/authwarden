import { getCode, getSkeleton } from '../../utils/fileContext.js';
import { closeOf, relOf, skipSpace } from './jsSource.js';
import { joinUrl } from './report.js';
import { attributesOf, chainAt, endOf, functionAround, handlerAt, lastOf, split, tailOf, text, textOrName, valueOf, VERBS } from './rust.js';

/**
 * Poem, Salvo, Warp, Tide, Loco, and the server functions of Leptos and Dioxus. A router is an expression here:
 * it is evaluated through variables and functions to the list of its routes, each with what stands in front of it.
 */
export const OTHER_CRATES = [
  { name: 'Poem', uses: /\bpoem(?:_openapi)?\b/, made: /\bRoute::new\s*\(/g, type: /\bRoute\b|Endpoint/, routes: poem },
  { name: 'Salvo', uses: /\bsalvo\b/, made: /\bRouter::(?:new|with_\w+)\s*\(/g, type: /\bRouter\b/, routes: salvo },
  { name: 'Warp', uses: /\bwarp\b/, made: /\bwarp::\w+/g, type: /\bFilter\b|\bBoxedFilter\b/, routes: warp },
  { name: 'Loco', uses: /\bloco_rs\b/, made: /\b(?:App)?Routes::\w+\s*\(/g, type: /\b(?:App)?Routes\b/, routes: loco },
  { name: 'Tide', uses: /\btide\b/, routes: null },
  { name: 'Leptos', uses: /\bleptos\b/, routes: null },
  { name: 'Dioxus', uses: /\bdioxus\b/, routes: null }
];

export function otherRoutes(project, crate) {
  if (crate.name === 'Tide') return tide(project);
  if (crate.name === 'Leptos' || crate.name === 'Dioxus') return serverFunctions(project, crate);
  const files = project.files.filter(f => crate.uses.test(getSkeleton(f)) || (crate.name !== 'Warp' && getSkeleton(f).search(crate.made) !== -1));
  if (crate.name === 'Salvo' && project.files.some(f => /\baxum\b/.test(getSkeleton(f)))) files.splice(0, files.length, ...files.filter(f => /\bsalvo\b/.test(getSkeleton(f))));
  const out = [];
  const found = [];
  for (const file of files) {
    const skel = getSkeleton(file);
    const end = project.tests.get(file);
    const starts = new Set();
    for (const list of project.functions.values()) for (const fn of list) if (fn.file === file && fn.body && crate.type.test(fn.result)) { const tail = tailOf(skel, fn.body); if (tail) starts.add(tail); }
    for (const m of skel.matchAll(/\blet\s+(?:mut\s+)?\w+\s*(?::[^=;]*)?=\s*/g)) starts.add(m.index + m[0].length);
    for (const m of skel.matchAll(/(?<![\w.])\w+\s*=(?!=)\s*(?=\w+\s*\.)/g)) starts.add(m.index + m[0].length);
    // .run(app), serve(router), Service::new(router)
    for (const m of skel.matchAll(/\b(?:run|serve|run_with_graceful_shutdown|service|Service::new|serve_with_graceful_shutdown)\s*\(\s*/g)) starts.add(m.index + m[0].length);
    for (const m of skel.matchAll(crate.made)) starts.add(m.index);
    for (const at of starts) {
      if (at >= end) continue;
      if (/#\[cfg\(test\)\]\s*(?:let\s+(?:mut\s+)?\w+\s*(?::[^=;]*)?=\s*)?$/.test(skel.slice(Math.max(0, at - 200), at))) continue;
      const seen = new Set();
      const routes = crate.routes({ project, seen, made: crate.made }, file, at, 0).filter(r => r.method || r.handled);
      if (seen.size && routes.length) found.push({ seen, routes, weight: routes.reduce((n, r) => n + r.guards.length * 100 + r.path.length, 0) });
    }
  }
  // What a larger expression takes in is listed there
  found.sort((a, b) => b.seen.size - a.seen.size || b.weight - a.weight);
  const kept = [];
  for (const f of found) { if (kept.some(k => [...f.seen].every(x => k.seen.has(x)))) continue; kept.push(f); out.push(...f.routes); }
  if (crate.name === 'Poem') {
    // An API that was not seen to be added to the application
    const taken = new Set(kept.flatMap(k => [...k.seen]));
    for (const f of files) for (const m of getSkeleton(f).matchAll(/#\[(?:poem_openapi::)?OpenApi\b(?:\s*\([^\]]*\))?\s*\]\s*impl\b[^{;]*\{/g)) {
      const open = m.index + m[0].length - 1;
      if (open < project.tests.get(f) && !taken.has(here(f, open))) out.push(...apiOf({ project, seen: new Set() }, { f, open, front: /\bprefix_path\s*=\s*"([^"]*)"/.exec(getCode(f).slice(m.index, open))?.[1] || '' }).map(r => ({ ...r, loose: kept.length > 0 })));
    }
  }
  return out.map(r => ({ ...r, framework: crate.name, method: r.method || 'ANY', path: joinUrl(r.path) }));
}

const here = (file, at) => `${relOf(file)}:${at}`;
/** Where an expression leads to: through brackets, blocks, Ok(...), variables and functions of the project */
function follow(cx, file, at, evaluate, depth) {
  const skel = getSkeleton(file);
  at = skipSpace(skel, at);
  if (skel[at] === '{') { const tail = tailOf(skel, [at, closeOf(skel, at)]); return tail ? { routes: evaluate(cx, file, tail, depth + 1), calls: [] } : null; }
  if (skel[at] === '(' || skel[at] === '[') {
    const close = closeOf(skel, at);
    const chain = chainAt(`${' '.repeat(close)}x${skel.slice(close + 1, close + 4000)}`, close);
    return { routes: split(skel, at + 1, close).flatMap(r => evaluate(cx, file, r[0], depth + 1)), calls: chain?.calls || [], list: true };
  }
  const chain = chainAt(skel, at);
  if (!chain) return null;
  if (/^(?:Ok|Some|Box::new|Arc::new)$/.test(chain.head) && chain.args?.length) return { routes: evaluate(cx, file, chain.args[0][0], depth + 1), calls: chain.calls };
  if (chain.bang && lastOf(chain.head) === 'vec') return { routes: chain.args.flatMap(r => evaluate(cx, file, r[0], depth + 1)), calls: chain.calls, list: true };
  if (!chain.args && !chain.head.includes('::')) { const v = valueOf(cx.project, file, chain.head, chain.at); return v ? { routes: evaluate(cx, file, v.value, depth + 1), calls: chain.calls, chain } : { routes: [], calls: chain.calls, chain }; }
  if (chain.args && !chain.bang) {
    const fn = cx.project.resolve(file, chain.head);
    const tail = fn?.body && fn.at < cx.project.tests.get(fn.file) ? tailOf(getSkeleton(fn.file), fn.body) : null;
    if (tail) return { routes: evaluate(cx, fn.file, tail, depth + 1), calls: chain.calls, chain, fn };
  }
  return { routes: [], calls: chain.calls, chain };
}
const copy = (routes) => routes.map(r => ({ ...r, guards: [...r.guards] }));

// ── Poem ──
function poem(cx, file, at, depth) {
  if (depth > 14) return [];
  const skel = getSkeleton(file);
  const x = follow(cx, file, at, poem, depth);
  if (!x) return [];
  let routes = copy(x.routes);
  const { chain } = x;
  if (chain && /(?:^|::)Route::new$/.test(chain.head)) cx.seen.add(here(file, chain.at + chain.head.search(/Route::new$/)));
  if (chain && /(?:^|::)OpenApiService::new$/.test(chain.head) && chain.args?.length) routes = openApi(cx, file, chain.args[0]);
  for (const c of x.calls) {
    if (/^(?:swagger_ui|redoc|rapidoc|scalar|openapi_explorer|spec|spec_endpoint|spec_endpoint_yaml)$/.test(c.name)) return [];
    if (!c.args?.length) continue;
    if (c.name === 'at' && c.args.length === 2) routes.push(...endpoint(cx, file, c.args[1], textOrName(cx.project, file, c.args[0]) ?? '{path}', c.at));
    else if (/^nest(?:_no_strip)?$/.test(c.name) && c.args.length === 2) {
      const front = textOrName(cx.project, file, c.args[0]) ?? '{path}';
      routes.push(...poem(cx, file, c.args[1][0], depth + 1).map(r => ({ ...r, path: joinUrl(front, r.path) })));
    } else if (/^(?:with|around|before)$/.test(c.name)) for (const r of routes) r.guards.push(guardOf(file, c));
  }
  return routes;
}
/** .with(Auth), .around(|ep, req| async move { ... }) */
const guardOf = (file, c) => ({ file, range: c.args[0], around: c.name !== 'with' });
function endpoint(cx, file, range, path, at) {
  const skel = getSkeleton(file);
  let chain = chainAt(skel, range[0]);
  for (let i = 0; i < 6 && chain && !chain.args && !chain.head.includes('::'); i++) { const v = valueOf(cx.project, file, chain.head, chain.at); if (!v) break; chain = chainAt(skel, v.value); }
  if (!chain) return [];
  let out = [];
  const add = (method, r) => out.push({ file, at, method, path, guards: [], handled: true, ...handlerAt(cx.project, file, r) });
  const steps = [{ name: lastOf(chain.head), args: chain.args }, ...chain.calls];
  if (!VERBS.has(steps[0].name) && !/^(?:RouteMethod|connect|trace)/.test(chain.head)) {
    if (/(?:^|::)(?:StaticFilesEndpoint|EmbeddedFile\w*|StaticFileEndpoint)\b/.test(chain.head)) return [];
    add('ANY', [range[0], range[1]]);
  }
  for (const c of steps) {
    if (!c.args?.length) continue;
    if (VERBS.has(c.name)) add(c.name.toUpperCase(), c.args[0]);
    else if (/^(?:with|around|before)$/.test(c.name)) for (const r of out) r.guards.push(guardOf(file, c));
  }
  return out;
}
/** OpenApiService::new((UsersApi, OrdersApi::default()), "Shop", "1.0") */
function openApi(cx, file, range) {
  const skel = getSkeleton(file);
  const items = skel[range[0]] === '(' ? split(skel, range[0] + 1, closeOf(skel, range[0])) : [range];
  return items.flatMap(r => {
    let chain = chainAt(skel, r[0]);
    if (chain && !chain.args && /^[a-z]/.test(chain.head)) { const v = valueOf(cx.project, file, chain.head, chain.at); if (v) chain = chainAt(skel, v.value); }
    const name = chain?.head.split('::').filter(p => /^[A-Z]/.test(p)).pop();
    if (!name) return [];
    const blocks = cx.project.files.flatMap(f => {
      const s = getSkeleton(f);
      return [...s.matchAll(new RegExp(`#\\[(?:poem_openapi::)?OpenApi\\b(?:\\s*\\(([^\\]]*)\\))?\\s*\\]\\s*impl(?:<[^{]*?>)?\\s+(?:\\w+::)*${name}\\b[^{;]*\\{`, 'g'))].map(m => ({ f, open: m.index + m[0].length - 1, front: /\bprefix_path\s*=\s*"([^"]*)"/.exec(getCode(f).slice(m.index, m.index + m[0].length))?.[1] || '' }));
    });
    const near = blocks.length > 1 ? blocks.filter(b => b.f === file) : blocks;
    return (near.length ? near : blocks.slice(0, 1)).flatMap(b => apiOf(cx, b));
  });
}
/** The operations of one #[OpenApi] impl Api { } */
function apiOf(cx, b) {
  const end = closeOf(getSkeleton(b.f), b.open);
  cx.seen.add(here(b.f, b.open));
  const inside = [...cx.project.functions.values()].flat().filter(fn => fn.file === b.f && b.open < fn.at && fn.at < end);
  return inside.flatMap(fn => attributesOf(fn).filter(a => a.name === 'oai').flatMap(a => {
    const said = getCode(b.f).slice(...a.inner);
    const path = /\bpath\s*=\s*(?:r#*)?"([^"]*)"/.exec(said)?.[1];
    return path === undefined ? [] : [...said.matchAll(/\bmethod\s*=\s*(?:r#*)?"(\w+)"/g)].map(m => ({ file: b.f, at: a.at, method: m[1].toUpperCase(), path: joinUrl(b.front, path), guards: [], handled: true, fn }));
  }));
}

// ── Salvo ──
function salvo(cx, file, at, depth) {
  if (depth > 14) return [];
  const x = follow(cx, file, at, salvo, depth);
  if (!x) return [];
  let routes = copy(x.routes);
  if (x.list) return routes;
  const { chain } = x;
  let path = '';
  const hoops = [];
  const hoop = (r) => hoops.push({ file, range: r, implicit: true });
  const made = chain && /(?:^|::)Router::(new|with_\w+)$/.exec(chain.head);
  if (made) {
    cx.seen.add(here(file, chain.at + chain.head.search(/Router::\w+$/)));
    if (made[1] === 'with_path' && chain.args?.[0]) path = textOrName(cx.project, file, chain.args[0]) ?? added(cx, file, chain.args[0]);
    if (made[1] === 'with_hoop' && chain.args?.[0]) hoop(chain.args[0]);
  } else if (!routes.length && !x.calls.some(c => c.name === 'push')) return [];
  for (const c of x.calls) {
    if (!c.args?.length) continue;
    if (c.name === 'path') { const p = textOrName(cx.project, file, c.args[0]) ?? added(cx, file, c.args[0]); path = joinUrl(path, p); } else if (c.name === 'hoop') hoop(c.args[0]);
    else if (c.name === 'push' || c.name === 'unshift') routes.push(...salvo(cx, file, c.args[0][0], depth + 1));
    else if (c.name === 'append' || c.name === 'extend') routes.push(...salvo(cx, file, c.args[0][0] + (/^&\s*mut\s+/.exec(getSkeleton(file).slice(...c.args[0]))?.[0].length || 0), depth + 1));
    else if ((VERBS.has(c.name) || c.name === 'goal') && !/^(?:\w+::)*(?:Static\w+|serve_static\b|static_embed\b)/.test(getSkeleton(file).slice(...c.args[0]))) routes.push({ file, at: c.at, method: c.name === 'goal' ? 'ANY' : c.name.toUpperCase(), path: '', guards: [], handled: true, ...handlerAt(cx.project, file, c.args[0]) });
  }
  for (const r of routes) { r.path = joinUrl(path, r.path); r.guards.push(...hoops); }
  return routes.filter(r => !/\*\*/.test(r.path) || r.fn);
}
/** PREFIX.to_owned() + "panel" */
const added = (cx, file, range) => {
  const skel = getSkeleton(file);
  const parts = [];
  let from = range[0];
  for (let i = range[0], depth = 0; i <= range[1]; i++) { if ('(['.includes(skel[i])) depth++; else if (')]'.includes(skel[i])) depth--; if (i === range[1] || (skel[i] === '+' && depth === 0)) { parts.push([from, i]); from = i + 1; } }
  return parts.map(([a, b]) => { const cut = /\.\s*(?:to_owned|to_string|into|clone)\s*\(\s*\)\s*$/.exec(skel.slice(a, b)); return textOrName(cx.project, file, [skipSpace(skel, a), cut ? a + cut.index : b]) ?? '{path}'; }).join('');
};

// ── Loco ──
function loco(cx, file, at, depth) {
  if (depth > 14) return [];
  const x = follow(cx, file, at, loco, depth);
  if (!x) return [];
  let routes = copy(x.routes);
  const { chain } = x;
  const kind = chain && /(?:^|::)((?:App)?Routes)::(\w+)$/.exec(chain.head);
  let front = '';
  if (kind) { cx.seen.add(here(file, chain.at + chain.head.search(/(?:App)?Routes::\w+$/))); if (kind[2] === 'at' && chain.args?.[0]) front = textOrName(cx.project, file, chain.args[0]) ?? ''; }
  for (const c of x.calls) {
    if (!c.args?.length) continue;
    if (c.name === 'prefix') front = textOrName(cx.project, file, c.args[0]) ?? '{path}';
    else if (c.name === 'add' && c.args.length === 2) routes.push(...endpoint(cx, file, c.args[1], textOrName(cx.project, file, c.args[0]) ?? '{path}', c.at).map(r => ({ ...r, mine: true })));
    else if (c.name === 'add_route') routes.push(...loco(cx, file, c.args[0][0], depth + 1).map(r => ({ ...r, path: joinUrl(front, r.path) })));
    else if (c.name === 'add_routes') routes.push(...loco(cx, file, c.args[0][0], depth + 1).map(r => ({ ...r, path: joinUrl(front, r.path) })));
    else if (c.name === 'layer') for (const r of routes) r.guards.push({ file, range: c.args[0] });
  }
  return routes.map(({ mine, ...r }) => (mine ? { ...r, path: joinUrl(front, r.path) } : r));
}

// ── Warp ──
const NONE = { path: '', method: null, guards: [], handled: false };
function warp(cx, file, at, depth) {
  if (depth > 20) return [];
  const skel = getSkeleton(file);
  const x = follow(cx, file, at, warp, depth);
  if (!x) return [];
  let routes = copy(x.routes);
  const { chain } = x;
  if (chain && /^warp(?:::|$)/.test(chain.head)) {
    cx.seen.add(here(file, chain.at));
    const what = chain.head.replace(/^warp::(?:filters::)?/, '');
    const one = { ...NONE, file, at: chain.at, guards: [] };
    if (chain.bang && what === 'path') {
      const open = skel.indexOf(chain.args?.length ? skel[skel.indexOf('!', chain.at) + 1] : '(', chain.at);
      const src = getCode(file).slice(open + 1, closeOf(skel, open));
      one.path = src.split(/\/(?=(?:[^"]*"[^"]*")*[^"]*$)/).map(p => p.trim()).filter(p => p && p !== '..').map(p => (/^r?#*"/.test(p) ? p.replace(/^r?#*"|"#*$/g, '') : `{${p.replace(/\W+/g, '_').toLowerCase()}}`)).join('/');
    } else if (what === 'path' || what === 'path::path') one.path = chain.args?.[0] ? textOrName(cx.project, file, chain.args[0]) ?? '{path}' : '';
    else if (what === 'path::param') one.path = '{param}';
    else if (/^path::(?:tail|peek|full)$/.test(what)) one.path = what === 'path::tail' ? '{tail}' : '';
    else if (/^(?:method::)?(?:get|post|put|patch|delete|head|options)$/.test(what)) one.method = lastOf(what).toUpperCase();
    else if (/^(?:fs::(?:dir|file))$/.test(what)) return [];
    else if (/^header::exact/.test(what) && /"authorization"/i.test(getCode(file).slice(...(chain.args?.[0] || [0, 0])))) one.guards.push({ file, range: [chain.at, chain.end], answer: { auth: 'protected', evidence: 'warp::header::exact("authorization")' } });
    else if (what === 'serve') return chain.args?.[0] ? warp(cx, file, chain.args[0][0], depth + 1) : [];
    routes = [one];
  } else if (!routes.length) {
    if (!chain || (!x.fn && chain.head.includes('::'))) return [];
    // a filter that was not found: nothing is known of it but that it is there
    routes = [{ ...NONE, file, at: chain.at, guards: [], vague: true }];
  }
  for (const c of x.calls) {
    if (!c.args?.length) continue;
    if (c.name === 'and') {
      const next = warp(cx, file, c.args[0][0], depth + 1);
      if (!next.length) continue;
      routes = routes.flatMap(a => next.map(b => join(cx, a, b))).slice(0, 2000);
    } else if (c.name === 'or') routes.push(...warp(cx, file, c.args[0][0], depth + 1));
    else if (/^(?:map|then|and_then)$/.test(c.name)) {
      for (const r of routes) {
        // Only the last step is the handler; an earlier one that may reject the request is a filter
        if (r.handled) r.steps = [...(r.steps || []), r.step];
        r.handled = true;
        r.step = { file, whole: [chain ? chain.at : at, c.args[0][1]], range: c.args[0], may: c.name === 'and_then', ...handlerAt(cx.project, file, c.args[0]) };
        r.fn = r.step.fn;
        r.closure = r.step.closure;
        r.name = r.step.name;
      }
    }
  }
  return routes;
}
function join(cx, a, b) {
  const guards = [...a.guards, ...b.guards];
  // warp::header("authorization").and_then(check), joined with what stands before or after it
  for (const f of [a, b]) for (const s of [...(f.steps || []), f.step]) if (s?.may && (f === a || !f.path)) guards.push({ file: s.file, range: s.whole, body: s.fn?.body ? { file: s.fn.file, range: s.fn.body } : { file: s.file, range: s.range } });
  const last = b.path || b.method ? b : a;
  const mine = b.path || (b.method && b.handled) ? b : { handled: false };
  return { file: last.file, at: last.at, path: joinUrl(a.path, b.path).replace(/^\/$/, ''), method: b.method || a.method, guards, handled: Boolean(mine.handled), step: mine.step, steps: mine.steps, fn: mine.fn, closure: mine.closure, name: mine.name };
}

// ── Tide ──
function tide(project) {
  const servers = new Map(); // where it was made -> { routes, nested: [{ front, server }], guards }
  const serverAt = (key) => { if (!servers.has(key)) servers.set(key, { routes: [], nested: [], guards: [], used: false }); return servers.get(key); };
  /** What a variable stands for: { server, front, guards } */
  const place = (file, name, before, depth = 0) => {
    if (depth > 8) return null;
    const fn = functionAround(project, file, before);
    const v = valueOf(project, file, name, before);
    const skel = getSkeleton(file);
    if (v && !/#\[cfg\(test\)\]\s*$/.test(skel.slice(Math.max(0, v.at - 60), v.at))) return expression(file, v.value, depth + 1);
    if (v) return place(file, name, v.at, depth + 1);
    if (!fn) return null;
    const index = split(skel, fn.params[0] + 1, fn.params[1]).findIndex(r => new RegExp(`^(?:mut\\s+)?${name}\\s*:[\\s\\S]*\\bServer\\b`).test(skel.slice(...r)));
    if (index === -1) return null;
    // fn configure(app: &mut tide::Server<()>): the server its caller gives
    for (const f of project.files) {
      const s = getSkeleton(f);
      for (const m of s.matchAll(new RegExp(`(?<!fn\\s+)(?<![\\w.])(?:\\w+::)*${fn.name}\\s*\\(`, 'g'))) {
        const args = split(s, m.index + m[0].length, closeOf(s, m.index + m[0].length - 1));
        const given = args[index] && /^(?:&\s*mut\s+|&\s*)?(\w+)$/.exec(s.slice(...args[index]))?.[1];
        const p = given && place(f, given, m.index, depth + 1);
        if (p) return p;
      }
    }
    return { server: serverAt(here(file, fn.params[0])), front: '', guards: [] };
  };
  const expression = (file, at, depth) => {
    const skel = getSkeleton(file);
    const chain = chainAt(skel, at);
    if (!chain) return null;
    let p = null;
    if (/^tide::(?:new|with_state)$|(?:^|::)Server::(?:new|with_state)$/.test(chain.head)) p = { server: serverAt(here(file, chain.at)), front: '', guards: [] };
    else if (!chain.args && !chain.head.includes('::')) p = place(file, chain.head, chain.at, depth);
    else if (chain.args) { const fn = project.resolve(file, chain.head); const tail = fn?.body && /\bServer\b/.test(fn.result) ? tailOf(getSkeleton(fn.file), fn.body) : null; if (tail) p = expression(fn.file, tail, depth + 1); }
    if (!p) return null;
    p = { ...p, guards: [...p.guards] };
    for (const c of chain.calls) { if (c.name === 'at' && c.args?.[0]) p.front = joinUrl(p.front, textOrName(project, file, c.args[0]) ?? '{path}'); else if (c.name === 'with' && c.args?.[0] && p.front) p.guards.push({ file, range: c.args[0] }); }
    return p;
  };
  for (const file of project.files) {
    const skel = getSkeleton(file);
    if (!/\btide\b/.test(skel)) continue;
    for (const m of skel.matchAll(/(?<![\w.:])([a-z_]\w*)\s*(?=\.\s*(?:at|with|nest|get|post|put|patch|delete|head|options|all)\s*\()/g)) {
      if (m.index >= project.tests.get(file) || /#\[cfg\(test\)\]\s*(?:let\s+(?:mut\s+)?\w+\s*=\s*)?$/.test(skel.slice(Math.max(0, m.index - 80), m.index))) continue;
      const p = place(file, m[1], m.index);
      if (!p) continue;
      let front = p.front;
      const guards = [...p.guards];
      for (const c of chainAt(skel, m.index)?.calls || []) {
        if (!c.args) continue;
        if (c.name === 'at' && c.args[0]) front = joinUrl(front, textOrName(project, file, c.args[0]) ?? '{path}');
        else if (c.name === 'with' && c.args[0]) (front ? guards : p.server.guards).push({ file, range: c.args[0] });
        else if (c.name === 'nest' && c.args[0]) {
          const open = c.args[0][0];
          const inner = expression(file, skel[open] === '{' ? tailOf(skel, [open, closeOf(skel, open)]) ?? open : open, 0);
          if (inner && inner.server !== p.server) { p.server.nested.push({ front, guards: [...guards], server: inner.server }); inner.server.used = true; }
        } else if ((VERBS.has(c.name) || c.name === 'all') && c.args[0]) p.server.routes.push({ framework: 'Tide', file, at: c.at, method: c.name === 'all' ? 'ANY' : c.name.toUpperCase(), path: joinUrl(front), guards: [...guards], ...handlerAt(project, file, c.args[0]) });
      }
    }
  }
  const list = (server, stack) => (stack.includes(server) ? [] : [...server.routes, ...server.nested.flatMap(n => list(n.server, [...stack, server]).map(r => ({ ...r, path: joinUrl(n.front, r.path), guards: [...r.guards, ...n.guards] })))].map(r => ({ ...r, guards: [...r.guards, ...server.guards] })));
  return [...servers.values()].filter(s => !s.used).flatMap(s => list(s, []));
}

// ── Leptos, Dioxus ──
function serverFunctions(project, crate) {
  const out = [];
  for (const list of project.functions.values()) for (const fn of list) {
    const skel = getSkeleton(fn.file);
    if (!fn.body || fn.at > project.tests.get(fn.file) || !(crate.name === 'Leptos' ? /\bleptos\b|\bserver_fn\b/ : /\bdioxus\b/).test(skel)) continue;
    for (const a of attributesOf(fn)) {
      const push = (method, path) => out.push({ framework: crate.name, file: fn.file, at: a.at, method, path: joinUrl(path), guards: [], fn });
      if (a.name === 'server') {
        const args = split(skel, ...a.inner).map(r => [r, skel.slice(...r)]);
        const value = (key) => { const x = args.find(([, t]) => new RegExp(`^${key}\\s*=`).test(t)); return x ? [skel.indexOf('=', x[0][0]) + 1, x[0][1]] : null; };
        const plain = args.filter(([, t]) => !/^\w+\s*[=:]/.test(t)).map(([r]) => text(fn.file, r));
        const prefix = value('prefix') ? text(fn.file, value('prefix')) : plain[1] ?? null;
        const end = value('endpoint') ? text(fn.file, value('endpoint')) : plain[3] ?? null;
        const codec = value('input') ? skel.slice(...value('input')) : plain[2] || '';
        const method = /^\s*get/i.test(codec) || value('protocol') ? 'GET' : /^\s*(patch|put|delete)/i.exec(codec)?.[1].toUpperCase() || 'POST';
        push(method, joinUrl(prefix || '/api', end || fn.name));
      } else if (crate.name === 'Dioxus' && VERBS.has(a.name) && a.path !== null) push(a.name.toUpperCase(), a.path.split('?')[0]);
    }
  }
  return out;
}
