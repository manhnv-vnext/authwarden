import { balancedRange, getCode, getSkeleton, isTestSource, readText } from '../../utils/fileContext.js';
import { chainOf, split, trim } from './goSource.js';
import { relOf } from './jsSource.js';
import { createLibraries, labelOf, libraryKind, libraryOfParam, SETS_UP_LIBRARY, USES_LIBRARY } from './pyLibraries.js';

/**
 * Works out where the routes of a Flask, Quart, FastAPI or Starlette application end up. The code that sets the
 * application up is run through step by step: modules when they are imported, functions such as create_app() when
 * they are called, loops over lists that are written out, and classes. What comes out is every registration with
 * the routers in front of it. Whether a route is guarded is not decided here.
 *
 *   readPyApps(files) -> [{ file, at, methods, path, view, router }] and placesOf(entry)
 *
 * Values: { k: 'str', v } | list | tuple | dict | func | class | obj | mod | lib (from outside the project)
 *   | router | view (a class made into a view) | deco (a decorator that registers) | null for what is not known
 */

const APP = /^(?:flask\.Flask|quart\.Quart|fastapi\.(?:applications\.)?FastAPI|starlette\.applications\.Starlette|apiflask\.APIFlask|flask_openapi3\.OpenAPI|quart_trio\.QuartTrio)$/;
const FLASK_ROUTER = /(?:^|\.)(?:\w*Blueprint)$/;
const FASTAPI_ROUTER = /(?:^|\.)(?:\w*Router)$/;
const REST_API = /^(?:flask_restful|flask_restx|flask_restplus|flask_rest_jsonapi)\.(?:\w+\.)*Api$/;
const PASSES_ON = /^flask_smorest\.(?:\w+\.)*Api$/;
const REST_SPACE = /^(?:flask_restx|flask_restplus)\.(?:\w+\.)*Namespace$/;
/** Files that have anything to do with routes; others are only read for the constants in them. */
const USES = /\b(?:flask|quart|fastapi|starlette|apiflask|flask_\w+)\b|\b(?:APIRouter|Blueprint)\b|\.(?:include_router|register_blueprint|add_url_rule|add_api_route|add_resource|add_namespace)\s*\(|@\w[\w.]*\.(?:route|get|post|put|patch|delete|api_route)\s*\(/;
const SETS_UP = /\.(?:include_router|register_blueprint|add_url_rule|add_api_route|add_api_websocket_route|add_route|add_resource|add_namespace|init_app|mount)\s*\(|@\w[\w.]*\.(?:route|get|post|put|patch|delete|api_route)\s*\(|\b(?:\w*Router|\w*Blueprint|FastAPI|Flask|Quart|Starlette|Mount|Route|Namespace)\s*\(/;
const VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace', 'query']);
const LIBRARY = /^(?:flask|quart|fastapi|starlette|apiflask|flask_\w+|aiohttp|sanic|litestar|starlite|tornado|falcon|bottle|robyn|os|functools|importlib|typing)$/;
const setsUp = (text) => SETS_UP.test(text) || SETS_UP_LIBRARY.test(text);
const MAX_RUNS = 400; // of one function
const MAX_STEPS = 1500000;

/* ── statements ── */

const treeMemo = new WeakMap();
/** The statements of a file: [{ type, at, end, indent, head: range after the keyword, body: [...] }]. */
export function pyTree(file) {
  if (treeMemo.has(file)) return treeMemo.get(file);
  const skel = getSkeleton(file) || '';
  const lines = [];
  let i = 0;
  while (i < skel.length) {
    const start = i;
    while (i < skel.length && skel[i] !== '\n') {
      const ch = skel[i];
      if ('([{'.includes(ch)) i = Math.max(i, balancedRange(skel, i, skel.length)[1]);
      else if (ch === '"' || ch === "'") {
        const mark = skel.startsWith(ch.repeat(3), i) ? ch.repeat(3) : ch;
        const close = skel.indexOf(mark, i + mark.length);
        i = close === -1 ? i : close + mark.length - 1;
      } else if (ch === '\\' && skel[i + 1] === '\n') i++;
      i++;
    }
    const [from, to] = trim(skel, start, i);
    if (to > from) lines.push({ at: from, end: to, indent: from - (skel.lastIndexOf('\n', from - 1) + 1) });
    i++;
  }
  let n = 0;
  const block = (indent) => {
    const out = [];
    while (n < lines.length && lines[n].indent >= indent) {
      const line = lines[n++];
      const text = skel.slice(line.at, line.end);
      const word = /^(?:async\s+)?(def|class|if|elif|else|for|while|with|try|except|finally|return|import|from|match|case)\b/.exec(text);
      const s = { type: word ? word[1] : text[0] === '@' ? '@' : 'expr', at: line.at, end: line.end, indent: line.indent, body: [] };
      if (word && /^(?:def|class|if|elif|else|for|while|with|try|except|finally|match|case)$/.test(word[1])) {
        const colon = colonAfter(skel, line.at + word[0].length, line.end);
        if (colon === -1) { s.type = 'expr'; out.push(s); continue; }
        s.word = line.at + word[0].length;
        s.def = line.at + word[0].length - word[1].length;
        s.head = trim(skel, s.word, colon);
        const [a, b] = trim(skel, colon + 1, line.end);
        if (b > a) s.body = [{ type: /^return\b/.test(skel.slice(a, b)) ? 'return' : 'expr', at: a, end: b, indent: line.indent + 1, body: [] }];
        else if (n < lines.length && lines[n].indent > line.indent) s.body = block(lines[n].indent);
      }
      out.push(s);
    }
    return out;
  };
  const tree = lines.length ? block(0) : [];
  treeMemo.set(file, tree);
  return tree;
}

function colonAfter(skel, from, to) {
  let lambda = 0;
  for (let i = from; i < to; i++) {
    if ('([{'.includes(skel[i])) { i = balancedRange(skel, i, to)[1]; continue; }
    if (skel.startsWith('lambda', i) && !/\w/.test(skel[i - 1])) lambda++;
    if (skel[i] === ':' && skel[i + 1] !== '=') { if (lambda) lambda--; else return i; }
  }
  return -1;
}

/** The place of an operator that stands on its own in a range, or -1. */
function topLevel(skel, from, to, find) {
  for (let i = from; i < to; i++) {
    if ('([{'.includes(skel[i])) { i = balancedRange(skel, i, to)[1]; continue; }
    if (find.sticky) { find.lastIndex = i; if (find.test(skel) && !(i && /\w/.test(skel[i - 1]) && /\w/.test(skel[i]))) return i; }
  }
  return -1;
}
const ASSIGNS = /(?<![=!<>:+\-*/|&%^@])=(?!=)/y;

/* ── running ── */

export function readPyApps(files) {
  const own = files.filter(f => f.ext === '.py' && !isTestSource(relOf(f)));
  const byRel = new Map(own.map(f => [relOf(f), f]));
  const relevant = new Set(own.filter(f => { const text = readText(f) || ''; return USES.test(text) || USES_LIBRARY.test(text); }));
  const entries = [];
  const modules = new Map(); // file -> env
  const ran = new Set(); // functions that somebody called: `${rel}:${at}`
  let steps = 0;
  let nested = 0; // calls that are being run
  let order = 0;

  const byName = new Map(); // last part of a module name -> [{ file, parts }]
  for (const [rel, file] of byRel) {
    const parts = rel.replace(/\.py$/, '').replace(/\/__init__$/, '').split('/');
    const last = parts[parts.length - 1];
    if (!byName.has(last)) byName.set(last, []);
    byName.get(last).push({ file, parts });
  }
  const moduleMemo = new Map();
  /** The file of a module. Of several with the same name, the one whose top folder is nearest above the importer. */
  const moduleFile = (dotted, from) => {
    const rel = relOf(from);
    const key = `${dotted}|${rel.replace(/[^/]*$/, '')}`;
    if (!moduleMemo.has(key)) moduleMemo.set(key, findModule(dotted, rel));
    return moduleMemo.get(key);
  };
  const findModule = (dotted, rel) => {
    const dots = dotted.match(/^\.*/)[0].length;
    const wanted = dotted.slice(dots).split('.').filter(Boolean);
    const here = rel.split('/').slice(0, -1);
    if (dots) {
      const at = [...here.slice(0, here.length - (dots - 1)), ...wanted].join('/');
      return byRel.get(`${at}.py`) || byRel.get(`${at ? `${at}/` : ''}__init__.py`) || null;
    }
    const hits = (byName.get(wanted[wanted.length - 1]) || []).filter(({ parts }) => wanted.every((w, n) => parts[parts.length - wanted.length + n] === w));
    const above = hits.map(h => ({ ...h, top: h.parts.slice(0, h.parts.length - wanted.length) }));
    const near = above.filter(h => h.top.every((p, n) => here[n] === p)).sort((a, b) => b.top.length - a.top.length);
    if (near.length) return near[0].file;
    // src/app for `import app` from tests/, but never a folder of its own called flask
    return hits.length === 1 && (wanted.length > 1 || above[0].top.length <= 1) && !LIBRARY.test(wanted[0]) ? hits[0].file : null;
  };
  const str = (v) => ({ k: 'str', v });
  const newRouter = (kind, more = {}) => ({ k: 'router', kind, app: false, prefix: '', decl: null, mounts: [], hooks: [], attrs: new Map(), order: order++, ...more });
  const isBelow = (r, top, depth = 0) => depth < 20 && (r === top || r.mounts.some(m => isBelow(m.parent, top, depth + 1)));

  const moduleEnv = (file) => {
    if (modules.has(file)) return modules.get(file);
    // import app.api: app/__init__.py runs first
    const parent = relOf(file).replace(/\/?[^/]+$/, '');
    const up = byRel.get(`${/__init__\.py$/.test(relOf(file)) ? parent.replace(/\/?[^/]+$/, '') : parent}/__init__.py`.replace(/^\//, ''));
    if (up && up !== file) moduleEnv(up);
    if (modules.has(file)) return modules.get(file); // it was imported there
    const env = new Map();
    modules.set(file, env);
    run(pyTree(file), { file, env, globals: env, depth: 0, out: [], plain: !relevant.has(file) });
    return env;
  };

  /** A name in the scope: what the function around it holds, then the module. */
  const nameOf = (scope, name) => {
    for (let s = scope; s; s = s.outer) if (s.env.has(name)) return s.env.get(name);
    if (scope.globals.has(name)) return scope.globals.get(name);
    return undefined;
  };

  /* expressions */
  const evaluate = (scope, from, to, depth = 0) => {
    if (++steps > MAX_STEPS || depth > 25 || nested > 24) return null;
    const skel = getSkeleton(scope.file);
    [from, to] = trim(skel, from, to);
    if (from >= to) return null;
    const text = skel.slice(from, to);
    if (/^(?:await|yield)\s/.test(text)) return evaluate(scope, from + text.indexOf(' '), to, depth + 1);
    if (/^lambda\b/.test(text)) { const colon = colonAfter(skel, from + 6, to); return colon === -1 ? null : { k: 'func', file: scope.file, lambda: [colon + 1, to], params: paramsIn(skel, from + 6, colon), scope }; }
    if (/^(?:None|True|False)$/.test(text)) return { k: 'const', v: text };
    if (/^[\d_]+$/.test(text)) return { k: 'const', v: text };
    // a if b else c
    const iff = topLevel(skel, from, to, /if\b/y);
    if (iff > from) { const other = topLevel(skel, iff, to, /else\b/y); const a = evaluate(scope, from, iff, depth + 1); if (a?.k === 'list' && other !== -1) return { ...a, items: [...a.items], either: true }; return a && !(a.k === 'const' && a.v === 'None') || other === -1 ? a : evaluate(scope, other + 4, to, depth + 1); }
    const or = topLevel(skel, from, to, /or\b/y);
    if (or > from) return evaluate(scope, from, or, depth + 1) || evaluate(scope, or + 2, to, depth + 1);
    const plus = split(skel, from, to, '+');
    if (plus.length > 1) {
      const parts = plus.map(r => evaluate(scope, ...r, depth + 1));
      if (parts.some(p => p?.k === 'list')) return { k: 'list', items: parts.flatMap(p => p?.items || []), whole: parts.every(p => p?.k === 'list' && p.whole !== false) };
      return parts.some(p => p?.k === 'str') ? str(parts.map((p, n) => p?.k === 'str' ? p.v : placeholder(scope, plus[n])).join('')) : null;
    }
    // "/%s/items" % name
    const percent = split(skel, from, to, '%');
    if (percent.length === 2 && /^[rRbBuUfF]*['"]/.test(skel.slice(...percent[0]))) {
      const base = evaluate(scope, ...percent[0], depth + 1);
      const given = /^\(/.test(skel.slice(...percent[1])) ? split(skel, percent[1][0] + 1, percent[1][1] - 1, ',') : [percent[1]];
      let n = 0;
      return base?.k === 'str' ? str(base.v.replace(/%[sdr]/g, () => { const r = given[n++]; const v = r && evaluate(scope, ...r, depth + 1); return v?.k === 'str' || v?.k === 'const' ? v.v : r ? placeholder(scope, r) : ''; })) : null;
    }
    if (/^[rRbBuUfF]{0,2}['"]/.test(text)) return textAt(scope, from, to, depth);
    if (text[0] === '[' || (text[0] === '(' && balancedRange(skel, from, to)[1] === to - 1) || text[0] === '{') return collection(scope, from, to, depth);
    const chain = chainOf(skel, from, to);
    return chain && chain.end >= to ? follow(scope, chain, from, depth) : null;
  };

  /** What stands for a part of a path that is not known: {name} */
  const placeholder = (scope, [a, b]) => { const m = getCode(scope.file).slice(a, b).match(/(\w+)\W*$/); return `{${m ? m[1] : 'part'}}`; };

  /** One or more string literals side by side. */
  const textAt = (scope, from, to, depth) => {
    const skel = getSkeleton(scope.file);
    const code = getCode(scope.file);
    let out = '';
    let i = from;
    while (i < to) {
      const m = /^([rRbBuUfF]{0,2})('''|"""|'|")/.exec(skel.slice(i, i + 5));
      if (!m) {
        // "/{}".format(name), "/x".strip("/")
        const call = /^\.(format|strip|rstrip|lstrip|lower|upper|join)\(/.exec(skel.slice(i, i + 12));
        if (!call) return null;
        const close = balancedRange(skel, i + call[0].length - 1, to)[1];
        const args = split(skel, i + call[0].length, close, ',').map(([a, b]) => { const n = /^(\w+)\s*=(?!=)\s*/.exec(skel.slice(a, b)); return { name: n?.[1], r: [a + (n ? n[0].length : 0), b] }; });
        if (call[1] === 'format') {
          let n = 0;
          out = out.replace(/\{(\w*)[^{}]*\}/g, (all, key) => { const arg = key && !/^\d+$/.test(key) ? args.find(x => x.name === key) : args[key ? +key : n++]; const v = arg && evaluate(scope, ...arg.r, depth + 1); return v?.k === 'str' || v?.k === 'const' ? v.v : arg ? placeholder(scope, arg.r) : all; });
        } else out = textMethod(out, call[1], args[0] && evaluate(scope, ...args[0].r, depth + 1)) ?? out;
        i = close + 1;
        continue;
      }
      const open = i + m[0].length;
      const close = skel.indexOf(m[2], open);
      if (close === -1 || close > to) return null;
      const raw = code.slice(open, close);
      out += /f/i.test(m[1]) ? raw.replace(/\{\{/g, '\u0001').replace(/\}\}/g, '\u0002').replace(/\{([^{}]*)\}/g, (all, inside) => inserted(scope, inside, depth)).replace(/\u0001/g, '{').replace(/\u0002/g, '}') : /r/i.test(m[1]) ? raw : raw.replace(/\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|(.))/g, (all, x, u, c) => (x || u ? String.fromCharCode(parseInt(x || u, 16)) : c));
      i = trim(skel, close + m[2].length, to)[0];
    }
    return str(out);
  };
  const textMethod = (text, name, arg) => {
    const chars = arg?.k === 'str' ? arg.v.replace(/[\\\]^-]/g, '\\$&') : '\\s';
    return name === 'strip' ? text.replace(new RegExp(`^[${chars}]+|[${chars}]+$`, 'g'), '') : name === 'rstrip' ? text.replace(new RegExp(`[${chars}]+$`), '') : name === 'lstrip' ? text.replace(new RegExp(`^[${chars}]+`), '') : name === 'lower' ? text.toLowerCase() : name === 'upper' ? text.toUpperCase() : null;
  };
  /** The {settings.PREFIX} of an f-string: a dotted name is looked up. */
  const inserted = (scope, inside, depth) => {
    const name = inside.replace(/(?:![rsa])?(?::[^:]*)?$/, '').trim();
    let v = null;
    if (/^\w+(?:\.\w+)*$/.test(name)) {
      const [first, ...rest] = name.split('.');
      v = nameOf(scope, first);
      for (const part of rest) v = v ? attribute(v, part, depth + 1) : null;
    }
    return v?.k === 'str' || v?.k === 'const' ? v.v : `{${(name.match(/(\w+)\W*$/) || [])[1] || 'part'}}`;
  };

  const collection = (scope, from, to, depth) => {
    const skel = getSkeleton(scope.file);
    const close = balancedRange(skel, from, to)[1];
    if (close !== to - 1) {
      // [..][0], (a or b).x
      return null;
    }
    const parts = split(skel, from + 1, close, ',');
    if (skel[from] === '{') {
      if (parts.length && parts.every(([a, b]) => skel[a] !== '*' && colonAfter(skel, a, b) === -1)) return { k: 'list', items: parts.map(p => evaluate(scope, ...p, depth + 1)) }; // a set
      const items = new Map();
      for (const [a, b] of parts) {
        const colon = colonAfter(skel, a, b);
        if (colon === -1) continue;
        const key = evaluate(scope, a, colon, depth + 1);
        items.set(key?.k === 'str' || key?.k === 'const' ? key.v : key || `#${a}`, evaluate(scope, colon + 1, b, depth + 1));
      }
      return { k: 'dict', items };
    }
    if (skel[from] === '(' && parts.length === 1 && !/,\s*$/.test(skel.slice(from + 1, close))) return evaluate(scope, ...parts[0], depth + 1);
    // [f(x) for x in items]
    const loop = parts.length ? topLevel(skel, parts[0][0], close, /for\b/y) : -1;
    if (loop !== -1) {
      const items = [];
      const inAt = topLevel(skel, loop, close, /in\b/y);
      if (inAt === -1) return null;
      const cond = topLevel(skel, inAt, close, /if\b/y);
      for (const env of itemsOf(scope, [loop + 3, inAt], [inAt + 2, cond === -1 ? close : cond], depth) || []) items.push(evaluate({ ...scope, env, outer: scope }, from + 1, loop, depth + 1));
      return { k: 'list', items };
    }
    let whole = true;
    const items = parts.flatMap(([a, b]) => {
      if (skel[a] !== '*') return [evaluate(scope, a, b, depth + 1)];
      const more = evaluate(scope, a + 1, b, depth + 1);
      if (more?.k !== 'list') whole = false;
      return more?.k === 'list' ? more.items : [];
    });
    return { k: 'list', items, whole };
  };

  /** What `for <names> in <list>` goes through, as one env for each turn; null when the list is not known. */
  const itemsOf = (scope, names, over, depth = 0) => {
    const skel = getSkeleton(scope.file);
    const list = evaluate(scope, ...over, depth + 1);
    const items = list?.k === 'list' ? list.items : list?.k === 'dict' ? [...list.items.keys()].map(k => (typeof k === 'string' ? str(k) : k)) : null;
    if (!items || items.length > 400) return null;
    const bind = (env, [a, b], value) => {
      [a, b] = trim(skel, a, b);
      if (skel[a] === '(' || skel[a] === '[') { a++; b--; }
      const parts = split(skel, a, b, ',');
      if (parts.length > 1) parts.forEach((p, n) => bind(env, p, value?.k === 'list' ? value.items[n] ?? null : null));
      else if (parts.length) env.set(skel.slice(...parts[0]).trim(), value);
    };
    return items.map(item => { const env = new Map(); bind(env, names, item); return env; });
  };

  /** a.b(c)[d] */
  const follow = (scope, chain, from, depth) => {
    const skel = getSkeleton(scope.file);
    let v = nameOf(scope, chain.base);
    if (v === undefined) v = /^(?:list|tuple|set|sorted|reversed|enumerate|zip|str|dict|getattr|super|importlib|partial)$/.test(chain.base) ? { k: 'builtin', name: chain.base } : null;
    for (let n = 0; n < chain.segs.length; n++) {
      const s = chain.segs[n];
      if (s.kind === 'field') {
        const next = chain.segs[n + 1];
        if (next?.kind === 'call') { v = method(scope, v, s.name, next, from, depth); n++; } else v = attribute(v, s.name, depth) || (next ? null : constant(s.name)); // settings.API_PREFIX
      } else if (s.kind === 'call') v = callValue(scope, v, s, from, depth);
      else if (s.kind === 'index') {
        const key = evaluate(scope, ...s.at, depth + 1);
        v = v?.k === 'class' || v?.k === 'lib' ? v : v?.k === 'config' ? configured(v, key?.v) : v?.k === 'dict' ? v.items.get(key?.v) ?? null : v?.k === 'list' && /^-?\d+$/.test(skel.slice(...s.at).trim()) ? v.items.at(+skel.slice(...s.at)) ?? null : null;
      } else return null;
      if (!v) {
        // what the arguments of the rest do still counts
        for (const rest of chain.segs.slice(n + 1)) if (rest.kind === 'call') for (const a of rest.args) evaluate(scope, ...a, depth + 1);
        return null;
      }
    }
    return v;
  };

  const attribute = (v, name, depth = 0) => {
    if (!v || depth > 25) return null;
    if (v.k === 'mod') {
      const env = moduleEnv(v.file);
      if (env.has(name)) return env.get(name);
      const sub = /__init__\.py$/.test(relOf(v.file)) ? byRel.get(relOf(v.file).replace(/__init__\.py$/, `${name}.py`)) || byRel.get(relOf(v.file).replace(/__init__\.py$/, `${name}/__init__.py`)) : null;
      return sub ? (moduleEnv(sub), { k: 'mod', file: sub }) : null;
    }
    if (v.k === 'package') { const file = moduleFile(`${v.name}.${name}`, v.from); return file ? (moduleEnv(file), { k: 'mod', file }) : { ...v, name: `${v.name}.${name}` }; }
    if (v.k === 'lib') return { k: 'lib', name: `${v.name}.${name}` };
    if (v.k === 'class') return memberOf(v, name);
    if (v.k === 'obj') { if (v.attrs.has(name)) return v.attrs.get(name); const m = memberOf(v.cls, name); return m?.k === 'func' ? (isProperty(m) ? callFunction(m, [], v, depth + 1) : { ...m, self: v }) : m; }
    if (v.k === 'router') {
      if (v.attrs.has(name)) return v.attrs.get(name);
      if (v.lib) { const own = more.attribute(v, name); if (own !== undefined) return own; }
      if (name === 'config' && (v.kind === 'flask' || v.lib === 'sanic')) return configOf(v);
      if (name === 'router' && v.app) return v; // app.router
      if ((name === 'prefix' || name === 'url_prefix') && !v.app) return v.prefix === null ? null : str(v.prefix);
      const m = v.cls ? memberOf(v.cls, name) : null;
      if (!m && /^before_(?:app_)?request$/.test(name)) return hookOn(v, name); // @bp.before_request
      if (!m && v.lib) return { k: 'bound', router: v, name }; // add_route = app.router.add_route
      return m?.k === 'func' ? { ...m, self: v } : m;
    }
    if (v.k === 'made') return { ...v, member: name };
    return null;
  };
  /** app.config["PREFIX"]: what it was set to, or a constant of that name */
  const configOf = (r) => { if (!r.attrs.has('config')) r.attrs.set('config', { k: 'config', items: new Map(), from: [] }); return r.attrs.get('config'); };
  const configured = (v, key) => {
    if (typeof key !== 'string') return null;
    if (v.items.has(key)) return v.items.get(key);
    for (const c of [...v.from].reverse()) { const x = attribute(c, key); if (x) return x; }
    return constant(key);
  };
  let constants = null;
  /** The value that every PREFIX = "/api" of the project agrees on. */
  const constant = (name) => {
    if (!/^[A-Z][A-Z0-9_]{2,}$/.test(name)) return null;
    if (!constants) {
      constants = new Map();
      for (const file of own) for (const m of getCode(file).matchAll(/^\s*([A-Z][A-Z0-9_]{2,})\s*(?::\s*[\w[\], |.]+)?\s*=\s*['"](\/[^'"\n]*)['"]\s*$/gm)) constants.set(m[1], constants.has(m[1]) && constants.get(m[1]) !== m[2] ? null : m[2]);
    }
    const v = constants.get(name);
    return v ? str(v) : null;
  };
  const isProperty = (fn) => (fn.decorators || []).some(d => /^(?:\w+\.)?(?:cached_)?property$/.test(getSkeleton(fn.file).slice(d.at + 1, d.end)));

  /** A class attribute or method, also of the classes that it is made from. */
  const memberOf = (cls, name, depth = 0) => {
    if (!cls || cls.k !== 'class' || depth > 8) return null;
    if (cls.env.has(name)) return cls.env.get(name);
    for (const b of cls.bases) { const v = memberOf(b, name, depth + 1); if (v) return v; }
    return null;
  };
  /** What a class is built on outside of the project: 'flask.Blueprint' */
  const libBase = (cls, depth = 0) => {
    if (cls?.k === 'lib') return cls.name;
    if (cls?.k !== 'class' || depth > 8) return null;
    for (const b of cls.bases) { const n = libBase(b, depth + 1); if (n && kindFor(n)) return n; }
    return cls.bases.map(b => libBase(b, depth + 1)).find(Boolean) || null;
  };
  const kindFor = (name) => libraryKind(name) || (APP.test(name) ? { app: true, kind: /flask|quart/i.test(name) ? 'flask' : 'fastapi', label: /quart/.test(name) ? 'Quart' : /starlette/.test(name) ? 'Starlette' : /flask|apiflask/i.test(name) ? 'Flask' : 'FastAPI' }
    : PASSES_ON.test(name) ? { kind: 'flask', label: 'Flask', wraps: true }
    : REST_API.test(name) ? { kind: 'rest', label: 'Flask' } : REST_SPACE.test(name) ? { kind: 'rest', label: 'Flask', space: true }
      : FLASK_ROUTER.test(name) ? { kind: 'flask', label: /^quart/.test(name) ? 'Quart' : 'Flask' }
        : (FASTAPI_ROUTER.test(name) && /^(?:fastapi|starlette)/.test(name)) || /\bfastapi\w*\.(?:\w+\.)*\w*Router$|\.\w*APIRouter$/i.test(name) ? { kind: 'fastapi', label: /^starlette/.test(name) ? 'Starlette' : 'FastAPI' } : null);

  /** The arguments of a call: { list: [{ name, r, value() }], at } */
  const argumentsOf = (scope, seg, depth) => {
    const skel = getSkeleton(scope.file);
    return seg.args.flatMap(([a, b]) => {
      const named = /^(\w+)\s*=(?!=)\s*/.exec(skel.slice(a, b));
      const stars = named ? null : /^\*{1,2}/.exec(skel.slice(a, b));
      const r = [a + (named || stars || [''])[0].length, b];
      let value;
      if (stars) {
        // f(*urls, **options): one argument for each, when they are known
        const v = evaluate(scope, ...r, depth + 1);
        if (stars[0].length === 1 && v?.k === 'list') return v.items.map(x => ({ name: null, stars: 0, r, scope, value: () => x }));
        if (stars[0].length === 2 && v?.k === 'dict') return [...v.items].map(([name, x]) => ({ name: String(name), stars: 0, r, scope, value: () => x }));
      }
      return { name: named ? named[1] : null, stars: stars ? stars[0].length : 0, r, scope, value: () => (value === undefined ? (value = evaluate(scope, ...r, depth + 1)) : value) };
    });
  };
  const given = (args, name, place = -1) => args.find(a => a.name === name) || (place >= 0 ? args.filter(a => !a.name && !a.stars)[place] : undefined);
  const textOf = (arg) => { if (!arg) return null; const v = arg.value(); return v?.k === 'str' ? v.v : v?.k === 'const' ? (v.v === 'None' ? '' : v.v) : placeholder(arg.scope, arg.r); };

  const makeRouter = (name, args, scope, from, cls = null) => {
    const kind = kindFor(name);
    if (!kind) return null;
    if (kind.lib) return more.make(kind, name, args, scope, from, cls);
    const seg = args.seg;
    const prefix = kind.space ? given(args, 'path') || null : given(args, kind.kind === 'flask' ? 'url_prefix' : 'prefix');
    const r = newRouter(kind.kind, { app: Boolean(kind.app), space: kind.space, label: kind.label, cls, madeIn: scope.fn?.node, decl: { file: scope.file, at: from, args: seg ? [seg.open, balancedRange(getSkeleton(scope.file), seg.open)[1]] : null } });
    r.prefix = kind.app ? '' : prefix ? textOf(prefix) : kind.space ? `/${textOf(given(args, 'name', 0)) || ''}` : '';
    if ((kind.kind === 'rest' && !kind.space) || kind.wraps) { const app = given(args, 'app', 0)?.value(); if (app?.k === 'router') mount(app, r, '', scope, null, from); }
    if (kind.kind === 'fastapi') {
      const routes = given(args, 'routes', name === 'starlette.applications.Starlette' ? 1 : name === 'starlette.routing.Router' ? 0 : -1)?.value();
      r.attrs.set('routes', routes?.k === 'list' ? routes : { k: 'list', items: [] }); // may grow until the application runs
      withRoutes.push(r);
      // Starlette(middleware=[Middleware(AuthMiddleware, key=KEY)]): the first one runs first
      const listed = given(args, 'middleware', name === 'starlette.applications.Starlette' ? 2 : -1);
      const skel = listed && getSkeleton(listed.scope.file);
      const inside = listed && /^[[(]/.test(skel.slice(...listed.r)) ? split(skel, listed.r[0] + 1, balancedRange(skel, listed.r[0])[1], ',') : [];
      for (const range of inside.reverse()) {
        const seg = /^(?:\w+\.)*Middleware\s*\(/.test(skel.slice(...range)) ? chainOf(skel, ...range)?.segs?.find(x => x.args) : null;
        if (seg) addMiddleware(r, listed.scope, argumentsOf(listed.scope, seg, 0), range[0], 0);
        else r.hooks.push({ cls: null, made: null, name: skel.slice(...range), middleware: true, order: order++ });
      }
      if (listed && !inside.length && !/^[[(]\s*[\])]$/.test(skel.slice(...listed.r))) r.hooks.push({ cls: null, made: null, name: skel.slice(...listed.r), middleware: true, order: order++ });
    }
    return r;
  };
  const withRoutes = [];
  const addMiddleware = (r, scope, args, from, depth) => {
    const v = args[0]?.value();
    r.hooks.push({ cls: v?.k === 'class' ? v : null, made: v?.k === 'class' ? instance(scope, v, args.filter(a => a.name), from, depth) : null, name: args[0] ? getSkeleton(scope.file).slice(...args[0].r) : '', middleware: true, order: order++ });
  };
  /** Starlette: [Route("/x", endpoint), Mount("/y", routes=[...])] */
  const addRoutes = (r, list, depth = 0) => {
    if (depth > 8) return;
    for (const item of list.items) {
      if (item?.k !== 'starlette') continue;
      const { name, args } = item;
      const path = textOf(given(args, 'path', 0)) || '';
      if (name === 'Route') register(r, { scope: item.scope, at: item.at, args }, path, listed(given(args, 'methods')), given(args, 'endpoint', 1)?.value(), { fallback: ['GET'] });
      else if (name === 'WebSocketRoute') register(r, { scope: item.scope, at: item.at, args }, path, ['WS'], given(args, 'endpoint', 1)?.value());
      else if (name === 'Mount') {
        const inside = given(args, 'routes')?.value();
        let app = given(args, 'app', 1)?.value();
        if (inside?.k === 'list') { app = newRouter('fastapi', { label: 'Starlette' }); addRoutes(app, inside, depth + 1); }
        if (app?.k === 'router') mount(r, app, path, item.scope, args, item.at, { through: true });
      }
    }
  };
  const listed = (arg) => { const v = arg?.value(); return v?.k === 'list' ? v.items.map(x => x?.k === 'str' ? x.v.toUpperCase() : null).filter(Boolean) : null; };

  const mount = (parent, child, prefix, scope, args, at, more = {}) => {
    if (!child || child.k !== 'router' || isBelow(parent, child)) return;
    const again = child.mounts.find(m => m.parent === parent && m.prefix === prefix && m.at === at && m.file === scope.file);
    if (!again) child.mounts.push({ parent, prefix, file: scope.file, at, range: args?.seg ? [args.seg.open, balancedRange(getSkeleton(scope.file), args.seg.open)[1]] : null, order: order++, ...more });
  };

  /** def register_view(bp, routes, view_func): bp.add_url_rule(route, view_func=view_func) */
  const isHanded = (scope, seg) => {
    const params = paramsOf(scope.fn);
    const skel = getSkeleton(scope.file);
    return seg.args.some(([a, b]) => { const m = /^(?:(?:view_func|endpoint|resource)\s*=\s*)?(\w+)$/.exec(skel.slice(a, b)); return Boolean(m) && params.some(p => p.name === m[1] && p.name !== 'path' && p.name !== 'rule') && /^(?:func|class)$|^view$/.test(nameOf(scope, m[1])?.k || ''); });
  };
  /** view: a function, a class with one method for each verb, or null when it is not known */
  const register = (router, site, path, methods, view, { fallback = ['GET'], decorator = null, ...rest } = {}) => {
    const cls = view?.k === 'view' ? view.cls : view?.k === 'class' ? view : view?.k === 'obj' && router.lib ? view.cls : null;
    if (path === null || path === undefined) return;
    const seg = site.args?.seg;
    entries.push({
      router, file: site.scope.file, at: site.at, path, methods, fallback, decorator, order: order++,
      handed: Boolean(site.scope.fn && seg && isHanded(site.scope, seg)),
      range: seg ? [seg.open, balancedRange(getSkeleton(site.scope.file), seg.open)[1]] : null,
      ...(router.lib ? { more: rest, given: view, args: site.args } : {}),
      view: cls ? { cls } : view?.k === 'func' && !view.lambda ? { fn: view } : view?.k === 'partial' ? { fn: view.fn } : null
    });
  };

  const hookOn = (r, name) => ({ k: 'deco', use: (fn) => { if (fn?.k === 'func') r.hooks.push({ fn, app: name === 'before_app_request', order: order++ }); } });

  /** router.get("/x"), app.register_blueprint(bp): null for what a router does not do itself */
  const routerCall = (scope, r, name, seg, from, depth) => {
    const args = Object.assign(argumentsOf(scope, seg, depth), { seg });
    const site = { scope, at: from, args };
    const deco = (use) => ({ k: 'deco', use });
    if (r.lib) return more.call(scope, r, name, args, from);
    if (r.kind === 'rest') {
      if (name === 'add_resource' || name === 'route') {
        const urls = (name === 'route' ? args : args.slice(1)).filter(a => !a.name && !a.stars).map(textOf);
        const add = (view, decorator) => { for (const u of urls) register(r, site, u, null, view, { decorator }); };
        if (name === 'route') return deco((view, at) => add(view, at));
        add(given(args, 'resource', 0)?.value());
        return { k: 'const', v: 'None' };
      }
      if (name === 'namespace') { const ns = makeRouter('flask_restx.Namespace', args, scope, from); mount(r, ns, null, scope, args, from); return ns; }
      if (name === 'add_namespace') { const path = given(args, 'path', 1); mount(r, given(args, 'ns', 0)?.value(), path ? textOf(path) : null, scope, args, from); return r; }
      if (name === 'init_app') { const app = given(args, 'app', 0)?.value(); if (app?.k === 'router') mount(app, r, '', scope, null, from); return r; }
      return undefined;
    }
    if (name === 'before_request' || name === 'before_app_request' || name === 'before_request_funcs') {
      const hook = hookOn(r, name);
      if (!args.length) return hook;
      hook.use(args[0].value());
      return args[0].value();
    }
    if (r.kind === 'fastapi' && name === 'middleware') return deco((fn) => { if (fn?.k === 'func') r.hooks.push({ fn, middleware: true, order: order++ }); });
    if (r.kind === 'fastapi' && name === 'add_middleware') { addMiddleware(r, scope, args, from, depth); return r; }
    if (VERBS.has(name) || name === 'route' || name === 'api_route' || name === 'websocket' || name === 'websocket_route') {
      const paths = [given(args, r.kind === 'flask' ? 'rule' : 'path', 0)].filter(Boolean);
      const methods = /^websocket/.test(name) ? ['WS'] : VERBS.has(name) ? [name.toUpperCase()] : listed(given(args, 'methods', r.kind === 'flask' ? -1 : -1));
      if (!paths.length) return undefined;
      return deco((view, at) => { for (const p of paths) register(r, site, textOf(p), methods, view, { decorator: at }); });
    }
    if (name === 'init_app') { const app = given(args, 'app', 0)?.value(); if (app?.k === 'router') mount(app, r, '', scope, null, from); return r; }
    if (name === 'add_url_rule') {
      const view = given(args, 'view_func', 2)?.value();
      register(r, site, textOf(given(args, 'rule', 0)), listed(given(args, 'methods')), view);
      return { k: 'const', v: 'None' };
    }
    if (name === 'add_api_route' || (name === 'add_route' && r.kind === 'fastapi')) {
      register(r, site, textOf(given(args, 'path', 0)), listed(given(args, 'methods', name === 'add_route' ? 2 : -1)), given(args, name === 'add_route' ? 'route' : 'endpoint', 1)?.value());
      return { k: 'const', v: 'None' };
    }
    if (name === 'add_api_websocket_route' || name === 'add_websocket_route') { register(r, site, textOf(given(args, 'path', 0)), ['WS'], given(args, name === 'add_websocket_route' ? 'route' : 'endpoint', 1)?.value()); return { k: 'const', v: 'None' }; }
    if (name === 'register_blueprint' || name === 'register_api') {
      const child = given(args, name === 'register_api' ? 'api' : 'blueprint', 0)?.value();
      const prefix = given(args, 'url_prefix');
      mount(r, child, prefix && !(prefix.value()?.k === 'const') ? textOf(prefix) : null, scope, args, from, { replaces: true });
      return child || { k: 'const', v: 'None' };
    }
    if (name === 'include_router') { const prefix = given(args, 'prefix'); mount(r, given(args, 'router', 0)?.value(), prefix ? textOf(prefix) : '', scope, args, from); return r; }
    if (name === 'mount' && r.kind === 'fastapi') { mount(r, given(args, 'app', 1)?.value(), textOf(given(args, 'path', 0)) || '', scope, args, from, { through: true }); return r; }
    return undefined;
  };

  /** v.name(...) */
  const method = (scope, v, name, seg, from, depth) => {
    if (v?.k === 'router') {
      const project = v.cls ? memberOf(v.cls, name) : null;
      if (project?.k === 'func') return callFunction(project, argumentsOf(scope, seg, depth), v, depth);
      const kept = v.attrs.get(name);
      if (kept) return callValue(scope, kept, seg, from, depth);
      const done = routerCall(scope, v, name, seg, from, depth);
      if (done !== undefined) return done;
      handedOver(argumentsOf(scope, seg, depth));
      return null;
    }
    if (v?.k === 'str') { const args = argumentsOf(scope, seg, depth); const t = textMethod(v.v, name, args[0]?.value()); return t === null ? null : str(t); }
    if (v?.k === 'list' && /^(?:append|extend|insert|add|update|clear|remove|pop|discard)$/.test(name)) { if (name === 'clear') { v.items.length = 0; v.either = false; return { k: 'const', v: 'None' }; } if (/^(?:remove|pop|discard)$/.test(name)) { v.either = true; return null; } const x = evaluate(scope, ...(seg.args[seg.args.length - 1] || [0, 0]), depth + 1); if (/^(?:extend|update)$/.test(name)) v.items.push(...(x?.items || [])); else v.items.push(x); return { k: 'const', v: 'None' }; }
    if (v?.k === 'dict') {
      if (name === 'items') return { k: 'list', items: [...v.items].map(([a, b]) => ({ k: 'list', items: [typeof a === 'string' ? str(a) : a, b] })) };
      if (name === 'values') return { k: 'list', items: [...v.items.values()] };
      if (name === 'keys') return { k: 'list', items: [...v.items.keys()].map(a => (typeof a === 'string' ? str(a) : a)) };
      if (name === 'get') { const args = argumentsOf(scope, seg, depth); return v.items.get(args[0]?.value()?.v) ?? args[1]?.value() ?? null; }
      return null;
    }
    if (v?.k === 'config') {
      const args = argumentsOf(scope, seg, depth);
      const first = args[0]?.value();
      if (name === 'get') return configured(v, first?.v) || args[1]?.value() || null;
      if (name === 'from_object') { const at = first?.k === 'str' ? first.v.split(/[.:]/) : null; const file = at && (moduleFile(first.v, scope.file) || moduleFile(at.slice(0, -1).join('.'), scope.file)); const mod = file ? (moduleEnv(file), { k: 'mod', file }) : first; const inside = at && mod ? attribute(mod, at[at.length - 1]) : null; if (inside || mod) v.from.push(inside || mod); }
      if (name === 'update' || name === 'from_mapping') for (const a of args) if (a.name) v.items.set(a.name, a.value()); else if (a.value()?.k === 'dict') for (const [k, x] of a.value().items) v.items.set(k, x);
      return { k: 'const', v: 'None' };
    }
    if (v?.k === 'class' && name === 'as_view') return { k: 'view', cls: v };
    if (v?.k === 'resource') return more.onResource(scope, v, name, Object.assign(argumentsOf(scope, seg, depth), { seg }), from);
    if (v?.k === 'super') {
      const args = Object.assign(argumentsOf(scope, seg, depth), { seg });
      for (const b of v.cls.bases) {
        const m = memberOf(b, name);
        if (m?.k === 'func') return callFunction(m, args, v.self, depth);
        const lib = libBase(b);
        if (name === '__init__' && lib && v.self?.k === 'router' && kindFor(lib)) {
          const made = makeRouter(lib, args, scope, from);
          if (made.prefix) v.self.prefix = made.prefix;
          v.self.built = made.decl; // super().__init__(dependencies=[...])
          return null;
        }
      }
      return v.self?.k === 'router' ? routerCall(scope, v.self, name, seg, from, depth) ?? null : null;
    }
    return callValue(scope, attribute(v, name, depth), seg, from, depth);
  };

  const callValue = (scope, v, seg, from, depth) => {
    const args = Object.assign(argumentsOf(scope, seg, depth), { seg });
    if (!v) { handedOver(args); return null; }
    if (v.k === 'bound') return routerCall(scope, v.router, v.name, seg, from, depth) ?? null;
    if (v.k === 'deco') { const view = args[0]?.value(); v.use(view, null); return view || null; }
    if (v.k === 'func') return callFunction(v, args, v.self || null, depth);
    if (v.k === 'class') return instance(scope, v, args, from, depth);
    if (v.k === 'lib') {
      const known = more.libCall(v.name, args, scope, from);
      if (known !== undefined) return known;
      const router = makeRouter(v.name, args, scope, from);
      if (router) return router;
      const last = v.name.split('.').pop();
      if (/^starlette\.routing\.(?:Route|Mount|WebSocketRoute)$|^fastapi\.routing\.Mount$/.test(v.name)) for (const a of args) a.value();
      if (/^starlette\.routing\.(?:Route|Mount|WebSocketRoute)$|^fastapi\.routing\.Mount$/.test(v.name)) return { k: 'starlette', name: last, args, scope, at: from };
      if (/^os\.(?:getenv|environ\.get)$|\bconfig$/.test(v.name)) return args.length > 1 ? (given(args, 'default', 1)?.value() ?? null) : null;
      if (/^functools\.(?:partial|partialmethod)$/.test(v.name)) { const fn = args[0]?.value(); return fn?.k === 'func' ? { k: 'partial', fn } : fn; }
      if (/^importlib\.import_module$/.test(v.name)) { const name = args[0]?.value(); const file = name?.k === 'str' ? moduleFile(name.v, scope.file) : null; return file ? (moduleEnv(file), { k: 'mod', file }) : null; }
      if (v.name === 'flask.current_app') return null;
      if (last === 'WSGIMiddleware' || /Middleware$/.test(last)) { const app = args.map(a => a.value()).find(x => x?.k === 'router'); return app || null; }
      // login_required(view), cors(app): still the same thing
      const inner = args.map(a => a.value());
      return inner.find(x => x?.k === 'router' || x?.k === 'view') || null;
    }
    if (v.k === 'builtin') {
      const [a, b] = args.map(x => x.value());
      if (v.name === 'super') { const cls = scope.cls || scope.outer?.cls; const self = nameOf(scope, 'self') || (scope.fn?.params?.[0] && nameOf(scope, scope.fn.params[0].name)); return cls ? { k: 'super', cls, self } : null; }
      if (/^(?:list|tuple|set|sorted)$/.test(v.name)) return a?.k === 'list' ? { ...a, items: [...a.items] } : a?.k === 'dict' ? { k: 'list', items: [...a.items.keys()].map(x => (typeof x === 'string' ? str(x) : x)) } : null;
      if (v.name === 'reversed') return a?.k === 'list' ? { ...a, items: [...a.items].reverse() } : null;
      if (v.name === 'enumerate') return a?.k === 'list' ? { k: 'list', items: a.items.map((x, n) => ({ k: 'list', items: [{ k: 'const', v: String(n) }, x] })) } : null;
      if (v.name === 'zip') return a?.k === 'list' && b?.k === 'list' ? { k: 'list', items: a.items.slice(0, b.items.length).map((x, n) => ({ k: 'list', items: [x, b.items[n]] })) } : null;
      if (v.name === 'str') return a?.k === 'str' || a?.k === 'const' ? str(a.v) : null;
      if (v.name === 'dict') return { k: 'dict', items: new Map(args.filter(x => x.name).map(x => [x.name, x.value()])) };
      if (v.name === 'getattr') return b?.k === 'str' ? attribute(a, b.v, depth) : null;
    }
    handedOver(args);
    return null;
  };
  /** plugins.register(build_router): who else calls it is not known */
  const handedOver = (args) => { for (const a of args) { const v = a.value(); if (v?.k === 'func' && v.node) v.node.away = true; } };

  const paramsIn = (skel, from, to) => split(skel, from, to, ',').map(([a, b]) => {
    const m = /^(\*{0,2})(\w+)\s*(?::\s*)?/.exec(skel.slice(a, b));
    if (!m) return null;
    const eq = topLevel(skel, a, b, ASSIGNS);
    return { name: m[2], stars: m[1].length, type: skel.slice(a + m[0].length, eq === -1 ? b : eq).trim(), standard: eq === -1 ? null : [eq + 1, b] };
  }).filter(Boolean);
  const paramsOf = (fn) => {
    if (!fn.params) { const skel = getSkeleton(fn.file); const open = skel.indexOf('(', fn.node.word); fn.params = open === -1 ? [] : paramsIn(skel, open + 1, balancedRange(skel, open)[1]); }
    return fn.params;
  };

  const kindOfParam = (p) => /\b(?:FastAPI|Starlette)\b/.test(p.type) ? ['fastapi', true, 'FastAPI'] : /\bAPIRouter\b/.test(p.type) ? ['fastapi', false, 'FastAPI'] : /\b(?:Flask|Quart)\b/.test(p.type) ? ['flask', true, 'Flask'] : /\bBlueprint\b/.test(p.type) ? ['flask', false, 'Flask'] : null;
  const isWorth = (fn) => {
    if (fn.worth === undefined) { const text = getSkeleton(fn.file).slice(fn.node.at, endOf(fn.node)); fn.worth = setsUp(text) ? 2 : text.length < 1500 ? 1 : 0; }
    return fn.worth;
  };
  const endOf = (node) => (node.body.length ? endOf(node.body[node.body.length - 1]) : node.end);

  const callFunction = (fn, args, self, depth) => {
    if (fn.lambda) { const env = new Map(); fn.params.forEach((p, n) => env.set(p.name, args[n]?.value() ?? null)); return evaluate({ ...fn.scope, env, outer: fn.scope }, ...fn.lambda, depth + 1); }
    const values = args.map(a => a.value());
    const carries = self?.k === 'router' || self?.k === 'obj' || values.some(v => v && /^(?:router|obj|mod)$/.test(v.k));
    if (nested > 24 || steps > MAX_STEPS || (!carries && !isWorth(fn)) || fn.node.running || fn.node.runs > MAX_RUNS) return null;
    const params = paramsOf(fn);
    const env = new Map();
    let place = 0;
    const isStatic = (fn.decorators || []).some(d => /^@staticmethod/.test(getSkeleton(fn.file).slice(d.at, d.end)));
    if (self && !isStatic && params.length) { env.set(params[0].name, self); place = 1; }
    const positional = args.flatMap((a, n) => (a.name ? [] : a.stars === 1 ? values[n]?.items || [] : a.stars ? [] : [values[n]]));
    const named = new Map([...args.flatMap((a, n) => (a.stars === 2 && values[n]?.k === 'dict' ? [...values[n].items] : [])), ...args.map((a, n) => [a.name, values[n]]).filter(([n]) => n)]);
    const home = { file: fn.file, env: fn.scope.env, outer: fn.scope.outer, globals: fn.scope.globals, depth: 0, out: [] };
    for (const p of params.slice(place)) {
      if (p.stars === 1) { env.set(p.name, { k: 'list', items: positional.splice(0) }); continue; }
      if (p.stars === 2) { env.set(p.name, { k: 'dict', items: new Map([...named].filter(([n]) => !params.some(q => q.name === n))) }); continue; }
      let value = named.has(p.name) ? named.get(p.name) : positional.length ? positional.shift() : p.standard ? evaluate(home, ...p.standard, depth + 1) : undefined;
      if (value === undefined && kindOfParam(p)) { const [kind, app, label] = kindOfParam(p); value = newRouter(kind, { app: true, outside: true, isApp: app, label }); }
      if (value === undefined && !kindOfParam(p) && /^(?:\w*app\w*|server|\w*router|\w*bp|\w*blueprint|target)$/.test(p.name)) {
        const lib = libraryOfParam(fn.file, p.name, p.type, getSkeleton(fn.file).slice(fn.node.at, endOf(fn.node)));
        if (lib) value = newRouter('more', { app: true, outside: true, lib, label: labelOf(lib), steps: [], options: new Map() });
      }
      if (value === undefined && !p.type && /^(?:\w*app|application|server|\w*router|\w*bp|\w*blueprint)$/.test(p.name)) {
        // def register(app): nobody in the project calls it
        const text = getSkeleton(fn.file).slice(fn.node.at, endOf(fn.node));
        const use = new RegExp(`(?<![\\w.])${p.name}\\s*\\.\\s*(?:(include_router|add_api_route|api_route|mount)|(register_blueprint|add_url_rule|route|before_request))\\s*\\(`).exec(text);
        if (use) value = newRouter(use[1] ? 'fastapi' : 'flask', { app: true, outside: true, label: use[1] ? 'FastAPI' : 'Flask' });
      }
      env.set(p.name, value ?? null);
    }
    ran.add(`${relOf(fn.file)}:${fn.node.at}`);
    const scope = { file: fn.file, env, outer: fn.scope.env === fn.scope.globals ? null : fn.scope, globals: fn.scope.globals, cls: fn.cls, fn, depth: depth + 1, out: [] };
    fn.node.running = true;
    fn.node.runs = (fn.node.runs || 0) + 1;
    nested++;
    try { run(fn.node.body, scope); } finally { fn.node.running = false; nested--; }
    const real = scope.out.filter(v => v && !(v.k === 'const' && v.v === 'None'));
    return real.find(v => v.k === 'router') || real[0] || scope.out[0] || null;
  };

  const instance = (scope, cls, args, from, depth) => {
    const lib = libBase(cls);
    const kind = lib && kindFor(lib);
    if (kind) {
      const r = makeRouter(lib, args, scope, from, cls);
      const init = memberOf(cls, '__init__');
      const standard = memberOf(cls, kind.kind === 'flask' ? 'url_prefix' : 'prefix');
      if (!r.prefix && standard?.k === 'str') r.prefix = standard.v;
      if (init?.k === 'func') callFunction(init, args, r, depth);
      return r;
    }
    const obj = { k: 'obj', cls, attrs: new Map() };
    const init = memberOf(cls, '__init__');
    if (init?.k === 'func') callFunction(init, args, obj, depth);
    else for (const a of args) if (a.name) obj.attrs.set(a.name, a.value()); // a dataclass, or settings
    return obj;
  };

  /* statements */
  const run = (list, scope) => {
    let decorators = [];
    for (let n = 0; n < list.length; n++) {
      const s = list[n];
      if (++steps > MAX_STEPS) return;
      if (s.type === '@') { decorators.push(s); continue; }
      step(s, scope, decorators, list, n);
      decorators = [];
      if (s.type === 'return') return;
    }
  };

  const bindImport = (scope, name, value) => scope.env.set(name, value);
  const step = (s, scope, decorators, list, n) => {
    const { file } = scope;
    const skel = getSkeleton(file);
    const text = skel.slice(s.at, s.end);
    switch (s.type) {
      case 'def': {
        const name = /^\s*(\w+)/.exec(skel.slice(s.word, s.end))?.[1];
        if (!name) return;
        const fn = { k: 'func', file, node: s, scope, name, decorators };
        if (scope.classBody) fn.cls = scope.classBody;
        scope.env.set(name, scope.plain || scope.classBody ? fn : decorated(scope, fn, decorators));
        return;
      }
      case 'class': {
        const name = /^\s*(\w+)/.exec(skel.slice(s.word, s.end))?.[1];
        if (!name) return;
        const open = skel.indexOf('(', s.word);
        const bases = open !== -1 && open < s.head[1] ? split(skel, open + 1, balancedRange(skel, open)[1], ',').filter(([a, b]) => !/^\w+\s*=/.test(skel.slice(a, b))).map(r => evaluate(scope, ...r, 1)).filter(Boolean) : [];
        const cls = { k: 'class', file, node: s, name, bases, env: new Map(), decorators, scope };
        run(s.body, { ...scope, env: cls.env, outer: scope, classBody: cls, out: [] });
        scope.env.set(name, scope.plain ? cls : decorated(scope, cls, decorators));
        return;
      }
      case 'if': case 'elif': case 'else': {
        const cond = s.type === 'else' ? '' : skel.slice(...s.head);
        if (/\bTYPE_CHECKING\b/.test(cond) && !/\bnot\b/.test(cond)) return;
        const inner = scope;
        // if router is None: router = APIRouter()
        const missing = /^(?:not\s+([\w.]+)|([\w.]+)\s+is\s+None)$/.exec(cond);
        if (missing && s.type === 'if') { const v = evaluate(scope, ...trim(skel, s.head[0] + (missing[1] ? 3 : 0), s.head[0] + (missing[1] ? s.head[1] - s.head[0] : missing[2].length)), 1); if (v && !(v.k === 'const' && v.v !== 'True')) return; }
        // MULTI = False / if MULTI: return "/<org>" + rule
        const never = s.type === 'if' && /^\w+$/.test(cond) && nameOf(scope, cond)?.v === 'False' && nameOf(scope, cond).k === 'const';
        run(s.body, never ? { ...inner, out: [] } : inner);
        return;
      }
      case 'for': {
        const inAt = topLevel(skel, s.head[0], s.head[1], /in\b/y);
        const items = inAt === -1 ? null : itemsOf(scope, [s.head[0], inAt], [inAt + 2, s.head[1]]);
        const stops = s.body.some(x => x.type === 'expr' && /^break$/.test(skel.slice(x.at, x.end)));
        if (items) { for (const env of stops ? items.slice(0, 1) : items) { for (const [k, v] of env) scope.env.set(k, v); run(s.body, { ...scope, out: scope.out }); } return; }
        const names = inAt === -1 ? '' : skel.slice(s.head[0], inAt);
        for (const m of names.matchAll(/\w+/g)) scope.env.set(m[0], null);
        run(s.body, scope);
        return;
      }
      case 'except': {
        // try: from a import b / except ImportError: b = None
        const before = new Map(scope.env);
        run(s.body, scope);
        for (const [k, v] of before) scope.env.set(k, v);
        return;
      }
      case 'with': case 'try': case 'finally': case 'while': case 'match': case 'case':
        if (s.type === 'with') for (const [a, b] of split(skel, ...s.head, ',')) { const as = topLevel(skel, a, b, /as\b/y); const v = evaluate(scope, a, as === -1 ? b : as, 1); if (as !== -1 && /^\w+$/.test(skel.slice(as + 2, b).trim())) scope.env.set(skel.slice(as + 2, b).trim(), v); }
        run(s.body, scope);
        return;
      case 'return': scope.out.push(evaluate(scope, s.at + 6, s.end)); return;
      case 'import':
        for (const part of text.slice(6).split(',')) {
          const [dotted, alias] = part.trim().split(/\s+as\s+/);
          if (!dotted) continue;
          const target = moduleFile(dotted, file);
          if (alias || !dotted.includes('.')) { if (target) moduleEnv(target); bindImport(scope, alias || dotted, target ? { k: 'mod', file: target } : { k: 'lib', name: dotted }); } else {
            if (target) moduleEnv(target);
            const first = dotted.split('.')[0];
            const top = moduleFile(first, file);
            bindImport(scope, first, top ? { k: 'mod', file: top } : target ? { k: 'package', name: first, from: file } : { k: 'lib', name: first });
          }
        }
        return;
      case 'from': {
        const m = /^from\s+(\.*[\w.]*)\s+import\s+([\s\S]+)$/.exec(text);
        if (!m) return;
        const target = moduleFile(m[1], file);
        const env = target ? moduleEnv(target) : null;
        for (const part of m[2].replace(/[()\\]/g, ' ').split(',')) {
          const [name, alias] = part.trim().split(/\s+as\s+/);
          if (!name) continue;
          if (name === '*') { if (env) for (const [k, v] of env) if (k[0] !== '_') bindImport(scope, k, v); continue; }
          if (env?.has(name)) { bindImport(scope, alias || name, env.get(name)); continue; }
          const sub = moduleFile(m[1].endsWith('.') ? m[1] + name : `${m[1]}.${name}`, file);
          if (sub && sub !== target) { moduleEnv(sub); bindImport(scope, alias || name, { k: 'mod', file: sub }); } else bindImport(scope, alias || name, target || m[1].startsWith('.') ? null : { k: 'lib', name: `${m[1]}.${name}` });
        }
        return;
      }
      default: {
        const more = topLevel(skel, s.at, s.end, /[+|]=/y);
        if (more !== -1) {
          const name = skel.slice(s.at, more).trim();
          const [old, add] = [nameOf(scope, name), evaluate(scope, more + 2, s.end)];
          if (old?.k === 'list' && add?.k === 'list') old.items.push(...add.items);
          else if (old?.k === 'str') scope.env.set(name, add?.k === 'str' ? str(old.v + add.v) : null);
          return;
        }
        const eq = topLevel(skel, s.at, s.end, ASSIGNS);
        if (eq === -1) { if (!/^(?:pass|break|continue|raise|global|nonlocal|del|assert)\b/.test(text)) evaluate(scope, s.at, s.end); return; }
        // a = b = value
        let targets = [[s.at, eq]];
        let from = eq + 1;
        for (let next; (next = topLevel(skel, from, s.end, ASSIGNS)) !== -1; from = next + 1) targets.push([from, next]);
        const value = evaluate(scope, from, s.end);
        for (const [a, b] of targets) assign(scope, a, b, value);
      }
    }
  };
  const assign = (scope, a, b, value) => {
    const skel = getSkeleton(scope.file);
    const names = split(skel, a, b, ',');
    if (names.length > 1) { names.forEach((r, n) => assign(scope, ...r, value?.k === 'list' ? value.items[n] ?? null : null)); return; }
    const target = skel.slice(a, b).trim().replace(/\s*:[\s\S]*$/, '');
    if (/^\w+$/.test(target)) { scope.env.set(target, value); return; }
    const m = /^([\w.]+)\.(\w+)$/.exec(target);
    if (!m) {
      // table["/x"] = bp, app.config["PREFIX"] = "/v1"
      const open = skel.lastIndexOf('[', b);
      if (open <= a || balancedRange(skel, open)[1] !== trim(skel, a, b)[1] - 1) return;
      const holder = evaluate(scope, a, open);
      const key = evaluate(scope, open + 1, balancedRange(skel, open)[1]);
      if ((holder?.k === 'dict' || holder?.k === 'config') && typeof key?.v === 'string') holder.items.set(key.v, value);
      return;
    }
    let on = nameOf(scope, m[1].split('.')[0]);
    for (const part of m[1].split('.').slice(1)) on = attribute(on, part);
    if (on?.k === 'router' && (m[2] === 'prefix' || m[2] === 'url_prefix') && value?.k === 'str') on.prefix = value.v;
    else if (on?.attrs) on.attrs.set(m[2], value);
    else if (on?.k === 'class') on.env.set(m[2], value);
  };

  /** Decorators from the inside out. One that registers a route leaves the function as it is. */
  const decorated = (scope, thing, decorators) => {
    let out = thing;
    for (const d of [...decorators].reverse()) {
      const [a, b] = trim(getSkeleton(scope.file), d.at + 1, d.end);
      const v = evaluate(scope, a, b);
      if (v?.k === 'deco') v.use(out, d.at);
      else if (v?.k === 'bound') more.call(scope, v.router, v.name, [{ name: null, stars: 0, r: [a, b], scope, value: () => out }], a); // @app.on_request
      else if (v?.k === 'func' && thing.k === 'func' && isWorth(v) === 2) {
        // A decorator of the project that registers what it is given
        const made = callFunction(v, [{ name: null, stars: 0, r: [a, b], scope, value: () => out }], v.self || null, 1);
        if (made?.k === 'func' && made.file === scope.file) out = made;
      }
    }
    return out;
  };

  const more = createLibraries({ newRouter, given, textOf, register, mount, memberOf, libBase, evaluate, moduleEnv, moduleOf: (dotted, file) => { const target = moduleFile(dotted, file); return target ? moduleEnv(target) : null; } });

  // Everything that is imported, then what only somebody outside calls: create_app(), register(app)
  for (const f of own) if (relevant.has(f)) moduleEnv(f);
  const waiting = [];
  const seenClass = new Set();
  for (const f of relevant) {
    const add = (env, self) => {
      for (const v of new Set(env.values())) {
        if (v?.k === 'func' && v.file === f && !v.lambda && setsUp(getSkeleton(f).slice(v.node.at, endOf(v.node)))) waiting.push({ fn: v, self });
        if (v?.k === 'class' && v.file === f && !seenClass.has(v)) { seenClass.add(v); add(v.env, v); }
      }
    };
    add(modules.get(f), null);
  }
  const nameUses = (name) => waiting.some(w => w.fn.name !== name && new RegExp(`\\b${name}\\s*\\(`).test(getSkeleton(w.fn.file).slice(w.fn.node.at, endOf(w.fn.node))));
  const rank = ({ fn }) => (/^(?:create|make|build|get|init|setup)_?(?:\w*_)?(?:app|application|server|api)$|^main$/.test(fn.name) ? 0 : nameUses(fn.name) ? 2 : 1);
  for (const w of waiting.map(x => ({ ...x, rank: rank(x) })).sort((a, b) => a.rank - b.rank)) {
    if (ran.has(`${relOf(w.fn.file)}:${w.fn.node.at}`)) continue;
    let self = null;
    if (w.self) {
      if (w.fn.name !== '__init__') self = instance({ file: w.fn.file, env: w.fn.scope.globals, globals: w.fn.scope.globals, depth: 0, out: [] }, w.self, [], w.self.node.at, 1);
      else self = { k: 'obj', cls: w.self, attrs: new Map() };
      if (ran.has(`${relOf(w.fn.file)}:${w.fn.node.at}`)) continue;
    }
    callFunction(w.fn, [], self, 0);
  }

  for (let n = 0; n < withRoutes.length; n++) if (withRoutes[n].attrs.get('routes')?.k === 'list') addRoutes(withRoutes[n], withRoutes[n].attrs.get('routes'));

  more.finish(modules);

  /** Every place a route is served at: [{ path, chain: [{ router, mount }], rooted }] */
  const placesOf = (entry) => {
    const out = [];
    const up = (r, path, chain, depth, through = false, version = null) => {
      if (depth > 12 || out.length > 60) return;
      version ??= r.version ?? null; // Sanic: /v2 in front of everything
      const join = (a, b) => (r.lib === 'litestar' && a ? `${a}/${b}` : a + b);
      const full = (r.mounts.length || !version ? '' : `/v${version}`) + join(r.prefix ?? '', path);
      const next = [...chain, { router: r, through }];
      if (r.app && !r.mounts.length) { out.push({ path: full, chain: next, rooted: true }); return; }
      if (!r.mounts.length) { out.push({ path: full, chain: next, rooted: false }); return; }
      for (const m of r.mounts) {
        // Flask and restx: the prefix given here takes the place of the router's own
        const inside = (r.kind === 'flask' || r.space || (r.lib === 'sanic' && !m.grouped)) ? (m.prefix ?? r.prefix ?? '') + path : join(m.prefix || '', join(r.prefix ?? '', path));
        up(m.parent, inside, [...chain, { router: r, through }, { mount: m }], depth + 1, through || Boolean(m.through), version ?? m.version ?? null);
      }
    };
    up(entry.router, entry.path, [], 0, false, entry.more?.version ?? null);
    if (!out.length || entry.router.madeIn?.away) out.push({ path: (entry.router.prefix || '') + entry.path, chain: [{ router: entry.router }], rooted: false, lost: true }); // included in too many places to follow, or in others as well
    return out;
  };
  return { entries, placesOf, memberOf, libBase, evaluate, instance, moduleEnv, relevant, exhausted: steps > MAX_STEPS };
}
