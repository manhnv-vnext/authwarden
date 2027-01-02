import { getCode, getSkeleton, balancedRange } from '../../utils/fileContext.js';
import { joinUrl } from './report.js';
import { isKotlin, splitArgs, typesOf } from './jvmSource.js';

/**
 * Spring's functional routers: route().GET("/x", h), nest(path("/x"), inner), router { "/x".nest { GET("/y", h) } }.
 * A router that stands in a method or a variable of its own is followed to every place that uses it, so its routes get
 * the prefixes put around it there, and its parameters the values given to them.
 */

const VERBS = 'GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS';
const LIST = /^\s*(?:(?:List|Set|Stream|Arrays|Flux)\s*\.\s*(?:of|asList|just)\s*\(|(?:listOf|setOf|arrayOf|sequenceOf)\s*\(|(?:new\s+\w+\s*\[\s*\]\s*)?\{)/;
const CHANGED = 'set|add|addAll|remove|removeIf|clear|replaceAll|put';

export function scanSpringRouters({ own, names, filled, record }) {
  const { textOf, typeNamed } = names;
  const routers = own.filter(f => { const s = getSkeleton(f); return /\bRouterFunctions?\b|\bcoRouter\b|\brouter\s*\{/.test(s) && /org\.springframework|\bcoRouter\b|\brouter\s*\{/.test(s); });
  const closing = (skel, open) => balancedRange(skel, open, skel.length)[1];
  const memo = new Map();
  const of = (file) => { if (!memo.has(file)) memo.set(file, readFile(file)); return memo.get(file); };

  /** { groups: [{ from, to, path: range | null }], holders: [{ name, from, to, params, method, type }], loops } of a file */
  function readFile(file) {
    const skel = getSkeleton(file);
    // nest(path("/x"), inner), path("/x", b -> ...), path("/x") { ... }, "/x".nest { ... }
    const groups = [];
    for (const m of skel.matchAll(/(?<![\w])(nest|andNest|path)\s*\(/g)) {
      const o = m.index + m[0].length - 1;
      const c = closing(skel, o);
      const args = splitArgs(skel, o + 1, c);
      const block = skel.slice(c + 1, c + 80).match(/^\s*(?:\.\s*nest\s*)?\{/);
      let [from, to] = args[1] || [];
      if (args.length === 1 && block) { from = c + block[0].length; to = closing(skel, from); } else if (args.length !== 2) continue;
      if (m[1] === 'path') { groups.push({ from, to, path: args[0] }); continue; }
      const inner = skel.slice(...args[0]).match(/\bpath(?:Prefix)?\s*\(/);
      const at = inner && args[0][0] + inner.index + inner[0].length - 1;
      groups.push({ from, to, path: inner ? splitArgs(skel, at + 1, closing(skel, at))[0] : null });
    }
    for (const m of skel.matchAll(/("[^"\n]*"|\b[A-Za-z_][\w.]*)\s*\.\s*nest\s*\{/g)) {
      const from = m.index + m[0].length - 1;
      groups.push({ from, to: closing(skel, from), path: [m.index, m.index + m[1].length] });
    }
    // The methods, and the variables that hold a router
    const holders = [];
    for (const type of typesOf(file)) {
      const starts = type.methods.map(m => m.start).concat(type.close);
      for (const m of type.methods) {
        const end = m.body ? m.body[1] : isKotlin(file) && /^\s*(?::[^={]*)?=/.test(skel.slice(m.params[1] + 1)) ? Math.min(...starts.filter(s => s > m.at)) : -1;
        if (end !== -1) holders.push({ name: m.name, from: m.params[1], to: end, params: splitArgs(skel, ...m.params).map(r => skel.slice(...r).match(isKotlin(file) ? /(\w+)\s*:/ : /(\w+)\s*(?:\[\s*\]\s*)?$/)?.[1]), method: m, type });
      }
    }
    for (const m of skel.matchAll(/(?<![\w.])(?:va[lr]|RouterFunction\s*<[^=;()]*>)\s+(\w+)\s*(?::[^=\n]+)?=(?!=)\s*/g)) {
      const from = m.index + m[0].length;
      let to = from;
      for (let depth = 0; to < skel.length; to++) {
        const ch = skel[to];
        if ('([{'.includes(ch)) depth++;
        else if (')]}'.includes(ch)) { if (!depth--) break; } else if (!depth && (ch === ';' || (ch === '\n' && isKotlin(file) && !/^\s*(?:\?|\.)/.test(skel.slice(to, to + 200))))) break;
      }
      holders.push({ name: m[1], from, to, declared: m.index });
    }
    // for (String p : LIST), for (p in LIST), LIST.forEach(p -> ...), LIST.forEach { p -> ... }
    const loops = [];
    for (const m of skel.matchAll(/\bfor\s*\(/g)) {
      const o = m.index + m[0].length - 1;
      const c = closing(skel, o);
      const head = skel.slice(o + 1, c).match(/^\s*(?:final\s+)?(?:[\w.<>[\]]+\s+)?(\w+)\s*(?::(?!:)|\bin\b)\s*/);
      if (!head) continue;
      const next = c + 1 + skel.slice(c + 1).search(/\S/);
      const semi = skel.indexOf(';', next);
      loops.push({ name: head[1], list: [o + 1 + head[0].length, c], from: next, to: skel[next] === '{' ? closing(skel, next) : semi === -1 ? skel.length : semi });
    }
    for (const m of skel.matchAll(/\.\s*forEach\s*([({])\s*\(?\s*(\w+)\s*\)?\s*->/g)) {
      const from = m.index + m[0].indexOf(m[1]);
      const before = skel.slice(0, m.index).match(/(?:\b\w+|\))\s*$/);
      if (!before) continue;
      let start = before.index;
      if (before[0][0] === ')') { let depth = 0; for (; start >= 0; start--) { if (skel[start] === ')') depth++; else if (skel[start] === '(' && !--depth) break; } start -= (skel.slice(0, start).match(/[\w.\s]*$/)[0].trimStart().length); }
      loops.push({ name: m[2], list: [start, m.index], from, to: closing(skel, from) });
    }
    return { groups, holders, loops };
  }

  /** What a path expression says where the names in `env` have the values given to them: { path, known }. */
  function read(file, range, env) {
    const skel = getSkeleton(file);
    const parts = [];
    let from = range[0];
    for (let i = range[0], depth = 0, quoted = false; i <= range[1]; i++) {
      const ch = skel[i];
      if (ch === '"') quoted = !quoted;
      if (!quoted && '([{'.includes(ch)) depth++; else if (!quoted && ')]}'.includes(ch)) depth--;
      if (i === range[1] || (ch === '+' && !depth && !quoted)) { parts.push([from, i]); from = i + 1; }
    }
    const read = parts.map(([a, b]) => {
      const text = skel.slice(a, b).trim();
      const name = text.replace(/\(\s*\)$/, '');
      if (env.has(name)) return env.get(name);
      const template = isKotlin(file) && /^"/.test(text) && getCode(file).slice(a, b).trim().slice(1, -1);
      const used = template ? [...template.matchAll(/\$\{?(\w+(?:\.\w+)?)\}?/g)] : [];
      if (used.length && used.every(m => env.has(m[1]))) return { path: template.replace(/\$\{?(\w+(?:\.\w+)?)\}?/g, (all, n) => env.get(n).path), known: used.every(m => env.get(m[1]).known) };
      const said = textOf(file, a, b);
      return said === null ? { path: `{${text.match(/\w*(?=\W*$)/)?.[0] || 'path'}}`, known: false } : filled(said, file);
    });
    return { path: read.map(r => r.path).join(''), known: read.every(r => r.known) };
  }

  /** The members of a list that is written out here or in a variable of the method or the class; null when it is not. */
  function members(file, range, holder, env) {
    const skel = getSkeleton(file);
    const text = skel.slice(...range);
    const made = text.match(LIST);
    if (made) {
      const open = range[0] + made[0].length - 1;
      return skel.slice(closing(skel, open) + 1, range[1]).trim() ? null : splitArgs(skel, open + 1, closing(skel, open));
    }
    const name = text.trim();
    if (!/^\w+$/.test(name) || env.has(name)) return null;
    const type = typesOf(file).filter(t => t.open !== -1 && t.open < range[0] && range[0] < t.close).pop();
    for (const [a, b] of [holder && [holder.from, holder.to], type && [type.open, type.close]].filter(Boolean)) {
      const m = skel.slice(a, b).match(new RegExp(`(?<![\\w.])${name}\\s*(?:\\[\\s*\\]\\s*)?(?::[^=\\n]+)?=(?!=)\\s*`));
      if (!m) continue;
      if (new RegExp(`\\b${name}\\s*(?:\\.\\s*(?:${CHANGED})\\s*\\(|\\[[^\\]]*\\]\\s*=)`).test(skel.slice(a, b))) return null;
      const at = a + m.index + m[0].length;
      const list = skel.slice(at, b).match(LIST);
      return list ? splitArgs(skel, at + list[0].length, closing(skel, at + list[0].length - 1)) : null;
    }
    return null;
  }

  /** The names a loop gives in one round: p, or p.base() of `new Section("books", "/books")` */
  function round(file, name, range, env) {
    const out = new Map(env);
    const skel = getSkeleton(file);
    const made = skel.slice(...range).match(/^\s*(?:new\s+)?([A-Z]\w*)\s*\(/);
    if (!made) return out.set(name, read(file, range, env));
    const type = typeNamed(made[1], file);
    const own = type && getSkeleton(type.file);
    const open = type ? own.indexOf('(', type.header[0]) : -1;
    if (open === -1 || open > type.header[1]) return out;
    const parts = splitArgs(own, open + 1, closing(own, open)).map(r => own.slice(...r).match(isKotlin(type.file) ? /(\w+)\s*:/ : /(\w+)\s*$/)?.[1]);
    const at = range[0] + made[0].length;
    splitArgs(skel, at, closing(skel, at - 1)).forEach((r, i) => {
      if (parts[i]) out.set(`${name}.${parts[i]}`, type.methods.some(m => m.name === parts[i]) ? { path: `{${parts[i]}}`, known: false } : read(file, r, env));
    });
    return out;
  }

  /** Halo: a CustomEndpoint is served under /apis/<group>/<version> */
  function groupOf(type, file) {
    if (!type?.supers.some(s => s.name === 'CustomEndpoint')) return { path: '', known: true };
    // The class says it, or the interface has a default
    for (const t of [type, typeNamed('CustomEndpoint', file)]) {
      const own = t?.methods.find(m => m.name === 'groupVersion' && m.body);
      if (!own) continue;
      const skel = getSkeleton(t.file);
      const call = skel.slice(...own.body).match(/\b(parseAPIVersion|new\s+GroupVersion)\s*\(/);
      if (!call) break;
      const at = own.body[0] + call.index + call[0].length;
      const texts = splitArgs(skel, at, closing(skel, at - 1)).map(r => textOf(t.file, ...r));
      if (texts.every(x => x !== null)) return { path: `/apis/${texts.join('/')}`, known: true };
      break;
    }
    return { path: '/apis/{group}', known: false };
  }

  /** The places that use the router of a method or a variable: [{ file, at, args }] */
  function usesOf(holder, file) {
    const skel = getSkeleton(file);
    const outside = (x) => !(holder.from <= x && x <= holder.to);
    const argsAt = (s, x) => { const o = s.slice(x).match(/^[\w.:\s]*?\w+\s*\(/); return o ? splitArgs(s, x + o[0].length, closing(s, x + o[0].length - 1)) : []; };
    if (!holder.method) {
      const around = of(file).holders.filter(h => h.method && h.from < holder.from && holder.to <= h.to).pop();
      const type = typesOf(file).filter(t => t.open !== -1 && t.open < holder.from && holder.from < t.close).pop();
      const [a, b] = around ? [around.from, around.to] : type ? [type.open, type.close] : [0, skel.length];
      return [...skel.slice(a, b).matchAll(new RegExp(`(?<![\\w.])(?:this\\s*\\.\\s*)?${holder.name}\\b(?!\\s*(?:=|:|->|\\())`, 'g'))].map(m => a + m.index).filter(x => outside(x) && x > holder.declared + 1 && !(x < holder.from)).map(at => ({ file, at, args: [] }));
    }
    const { type, method } = holder;
    const inside = [...skel.slice(type.open, type.close).matchAll(new RegExp(`(?<![\\w.:])(?:this\\s*(?:\\.|::)\\s*${method.name}\\b|(?:::\\s*)?${method.name}(?=\\s*\\())`, 'g'))]
      .map(m => type.open + m.index).filter(x => x !== method.at && outside(x) && !/\bfun\s+$/.test(skel.slice(Math.max(0, x - 8), x)) && of(file).holders.some(h => h.from < x && x < h.to));
    if (inside.length || method.isPrivate || type.supers.some(s => s.name === 'CustomEndpoint')) return inside.map(at => ({ file, at, args: argsAt(skel, at) }));
    // Groups.people(h), or handler.routes() with a field `PersonRoutes handler`
    const out = [];
    for (const f of routers) {
      const s = getSkeleton(f);
      if (f === file || !new RegExp(`\\b${type.name}\\b`).test(s) || !new RegExp(`\\b${method.name}\\b`).test(s)) continue;
      const vars = [...s.matchAll(new RegExp(`\\b(\\w+)\\s*:\\s*${type.name}\\b|\\b${type.name}\\s+(\\w+)`, 'g'))].map(m => m[1] || m[2]);
      for (const m of s.matchAll(new RegExp(`(?<![\\w.])(?:this\\s*\\.\\s*)?(?:new\\s+)?(?:${[type.name, ...new Set(vars)].join('|')})\\s*(?:\\(\\s*\\)\\s*)?(?:\\.|::)\\s*${method.name}\\b`, 'g'))) out.push({ file: f, at: m.index, args: argsAt(s, m.index + m[0].length - method.name.length) });
    }
    return out;
  }

  /** The prefixes at a place, one entry for each way it is reached: [{ prefix: [{ path, known }], env, bodies }] */
  function placesOf(file, at, seen = []) {
    const { groups, holders, loops } = of(file);
    const holder = holders.filter(h => h.from <= at && at < h.to).sort((a, b) => (a.to - a.from) - (b.to - b.from))[0];
    const [a, b] = holder ? [holder.from, holder.to] : [0, Infinity];
    const root = { prefix: [holder?.type ? groupOf(holder.type, file) : { path: '', known: true }], env: new Map(), bodies: [] };
    let from = [];
    if (holder && seen.length < 6 && !seen.includes(holder)) {
      for (const use of usesOf(holder, file)) for (const place of placesOf(use.file, use.at, [...seen, holder])) {
        const env = holder.method ? new Map() : new Map(place.env);
        (holder.params || []).forEach((p, i) => { if (p && use.args[i]) env.set(p, read(use.file, use.args[i], place.env)); });
        from.push({ ...place, env });
      }
    }
    if (!from.length || holder?.method?.annotations.some(x => x.name === 'Bean')) from.push(root);
    from = from.slice(0, 40).map(place => {
      // A parameter hides the constant that has its name
      const env = new Map(place.env);
      for (const p of holder?.params || []) if (p && !env.has(p)) env.set(p, { path: `{${p}}`, known: false });
      return { ...place, env, bodies: [...place.bodies, holder ? getSkeleton(file).slice(a, b) : ''] };
    });
    for (const loop of loops.filter(l => l.from <= at && at < l.to && a <= l.from && l.to <= b).sort((x, y) => x.from - y.from)) {
      from = from.flatMap(place => {
        const list = members(file, loop.list, holder, place.env);
        return list?.length ? list.slice(0, 30).map(r => ({ ...place, env: round(file, loop.name, r, place.env) })) : [{ ...place, env: new Map(place.env).set(loop.name, { path: `{${loop.name}}`, known: false }) }];
      });
    }
    const inside = groups.filter(g => g.from <= at && at < g.to && a <= g.from && g.to <= b).sort((x, y) => x.from - y.from);
    return from.map(place => ({ ...place, prefix: [...place.prefix, ...inside.map(g => (g.path ? read(file, g.path, place.env) : { path: '', known: true }))] }));
  }

  for (const file of routers) {
    const skel = getSkeleton(file);
    const found = [];
    for (const m of skel.matchAll(new RegExp(`(?<![\\w])(${VERBS})\\s*\\(`, 'g'))) {
      if (/\bHttpMethod\s*\.\s*$|\bfun\s+$/.test(skel.slice(Math.max(0, m.index - 20), m.index))) continue;
      const o = m.index + m[0].length - 1;
      const args = splitArgs(skel, o + 1, closing(skel, o));
      const first = args[0] && skel.slice(...args[0]).trim();
      // GET(path("/setup").and(accept(TEXT_HTML)), handler)
      const wrapped = first && skel.slice(...args[0]).match(/^\s*(?:RequestPredicates\s*\.\s*)?(?:path|pathPrefix)\s*\(/);
      if (wrapped) { const at = args[0][0] + wrapped[0].length; found.push({ at: m.index, verb: m[1], path: splitArgs(skel, at, closing(skel, at - 1))[0] }); continue; }
      // GET(accept(JSON), handler), POST(req -> ...), GET(this::list): the path of the group around it
      const bare = !first || /^(?:RequestPredicates\s*\.\s*)?(?:accept|contentType|headers?|queryParam|all|param)\s*\(/.test(first) || /^(?:\(?\s*\w*\s*\)?\s*->|\{|[\w.]*::)/.test(first)
        || (args.length === 1 && /\.\s*$/.test(skel.slice(0, m.index)) && !/\bRequestPredicates\s*\.\s*$/.test(skel.slice(Math.max(0, m.index - 30), m.index)) && /^\w+\s*\(/.test(first));
      if (!bare && !/^[\w."$+\s()]+$/.test(first)) continue;
      found.push({ at: m.index, verb: m[1], path: bare ? null : args[0] });
    }
    // route(method(HttpMethod.GET).and(path("/x")), handler)
    for (const m of skel.matchAll(new RegExp(`\\bmethod\\s*\\(\\s*(?:HttpMethod\\s*\\.\\s*)?(${VERBS})\\s*\\)\\s*\\.\\s*and\\s*\\(\\s*(?:RequestPredicates\\s*\\.\\s*)?path\\s*\\(`, 'g'))) {
      const at = m.index + m[0].length;
      found.push({ at: m.index, verb: m[1], path: splitArgs(skel, at, closing(skel, at - 1))[0] });
    }
    for (const { at, verb, path } of found.filter(f => f.path !== undefined).sort((x, y) => x.at - y.at)) {
      const listed = new Set();
      for (const { prefix, env, bodies } of placesOf(file, at)) {
        const all = path ? [...prefix, read(file, path, env)] : prefix;
        // Without any path it answers to every one
        const whole = !path && all.every(p => !p.path) ? '/**' : joinUrl(...all.map(p => p.path));
        if (listed.has(whole)) continue;
        listed.add(whole);
        record({ file, at, method: verb, path: whole, known: all.every(p => p.known), doubt: bodies.some(guarded) ? 'the router has a filter that may check the caller' : null });
      }
    }
  }
}

/** Whether a router has a filter, or a `before` that can refuse */
const guarded = (body) => /\bfilter\s*[({]/.test(body) || /\bbefore\s*[({][^;]{0,400}?(?:\bthrow\b|[Uu]nauthorized|UNAUTHORIZED|FORBIDDEN|[Aa]uth|[Tt]oken)/.test(body);
