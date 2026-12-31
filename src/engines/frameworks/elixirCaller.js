import { getCode, getSkeleton } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';

/** The parts between commas at the outer level: [[from, to], ...] */
export function partsOf(skel, from, to) {
  const out = [];
  let depth = 0;
  let start = from;
  for (let i = from; i < to; i++) {
    const c = skel[i];
    if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth--;
    else if (c === ',' && depth === 0) { out.push([start, i]); start = i + 1; }
  }
  out.push([start, to]);
  return out.map(([a, b]) => { while (a < b && /\s/.test(skel[a])) a++; while (b > a && /\s/.test(skel[b - 1])) b--; return [a, b]; }).filter(([a, b]) => b > a);
}

/** Modules, functions and do ... end blocks of the Elixir files of a project. */
export function elixirProject(files) {
  const cache = new Map();
  /** [{ kind: 'do' | 'fn', open, close, head }] in the order they open; head is where their statement starts */
  const blocksOf = (file) => {
    if (cache.has(file)) return cache.get(file);
    const skel = getSkeleton(file);
    const out = [];
    const stack = [];
    for (const m of skel.matchAll(/(?<![\w.:@])(do|fn|end)\b(?![:?!])/g)) {
      if (m[1] === 'end') { const b = stack.pop(); if (b) b.close = m.index; continue; }
      const b = { kind: m[1], open: m.index, close: skel.length, head: m.index };
      if (m[1] === 'do') b.head = statementStart(skel, m.index);
      stack.push(b);
      out.push(b);
    }
    cache.set(file, out);
    return out;
  };
  /** The statements between two positions: [[from, to], ...], each with the blocks that belong to it */
  const statements = (file, from, to) => {
    const skel = getSkeleton(file);
    const blocks = blocksOf(file);
    const out = [];
    let i = from;
    while (i < to) {
      while (i < to && /[\s;]/.test(skel[i])) i++;
      if (i >= to) break;
      const start = i;
      let depth = 0;
      for (; i < to; i++) {
        const c = skel[i];
        if ('([{'.includes(c)) depth++;
        else if (')]}'.includes(c)) depth--;
        else if (/[df]/.test(c) && !/[\w.:@]/.test(skel[i - 1] || '')) { const b = blocks.find(x => x.open === i); if (b) { i = b.close + 2; continue; } }
        if (depth === 0 && (c === '\n' || c === ';')) {
          if (c === ';') break;
          const next = skel.slice(i, i + 400).match(/^\s*(\S{1,3})/)?.[1] || '';
          // goes on: a trailing operator or comma, or a leading |>
          if (/(?:,|\|>|<-|->|=|\+\+|<>|\|\||&&|\band|\bor|\\\\|\|)\s*$/.test(skel.slice(start, i)) || /^(?:\|>|\+\+|<>|\|\||&&|and|or\b|\||else)/.test(next)) continue;
          break;
        }
      }
      out.push([start, Math.min(i, to)]);
    }
    return out;
  };
  /** get "/x", Ctrl, :show / scope "/x" do ... end -> { name, args, block } */
  const callAt = (file, [from, to]) => {
    const skel = getSkeleton(file);
    const m = /^([a-z_]\w*[?!]?)(\s*\(|\s+|$)/.exec(skel.slice(from, to));
    if (!m) return null;
    const block = blocksOf(file).find(b => b.kind === 'do' && b.open >= from && b.open < to && depthOf(skel, from, b.open) === 0) || null;
    let a = from + m[0].length;
    let b = block ? block.open : to;
    if (m[2].includes('(')) { let depth = 1; let i = a; for (; i < to && depth; i++) { if ('([{'.includes(skel[i])) depth++; else if (')]}'.includes(skel[i])) depth--; } b = i - 1; }
    return { name: m[1], args: a < b ? partsOf(skel, a, b) : [], block };
  };

  const modules = [];
  for (const file of files) {
    const skel = getSkeleton(file);
    for (const b of blocksOf(file)) {
      const m = /^\s*defmodule\s+([\w.]+)/.exec(skel.slice(b.head, b.open));
      if (!m) continue;
      const outer = [...modules].reverse().find(x => x.file === file && x.open < b.open && b.close < x.close);
      modules.push({ file, name: outer && !m[1].includes('.') ? `${outer.name}.${m[1]}` : m[1], open: b.open, close: b.close, functions: null, aliases: null });
    }
  }
  const byName = new Map(modules.map(m => [m.name, m]));
  /** def and defp of a module: name -> [{ args, guard, body: [from, to] }] in order */
  const functionsOf = (mod) => {
    if (mod.functions) return mod.functions;
    const { file } = mod;
    const skel = getSkeleton(file);
    mod.functions = new Map();
    for (const m of skel.slice(mod.open, mod.close).matchAll(/(?:^|\n)[ \t]*defp?[ \t]+([a-z_]\w*[?!]?)/g)) {
      const at = mod.open + m.index + m[0].length;
      let i = at;
      let args = [];
      let to = at;
      while (/[ \t]/.test(skel[i])) i++;
      if (skel[i] === '(') { let depth = 0; let j = i; for (; j < mod.close; j++) { if ('([{'.includes(skel[j])) depth++; else if (')]}'.includes(skel[j]) && --depth === 0) break; } args = partsOf(skel, i + 1, j); to = j + 1; }
      // def f(x) when ..., do: expr   |   def f(x) do ... end
      const start = mod.open + m.index;
      const block = blocksOf(file).find(b => b.kind === 'do' && b.open >= to && b.head <= to && b.head >= start);
      const short = /^[^\n]*?(?:\n[^\n]*?)?,\s*do:\s*/.exec(skel.slice(to, to + 600));
      let body = null;
      if (block && !(short && to + short[0].length < block.open)) body = [block.open + 2, block.close];
      else if (short) { const from = to + short[0].length; const st = statements(file, from, mod.close)[0]; body = st || null; }
      if (!mod.functions.has(m[1])) mod.functions.set(m[1], []);
      mod.functions.get(m[1]).push({ name: m[1], file, mod, args, guard: getCode(file).slice(to, body ? body[0] : to), body });
    }
    return mod.functions;
  };
  /** The full name a name has inside a module */
  const nameIn = (mod, name) => {
    if (!mod.aliases) {
      mod.aliases = new Map();
      mod.imports = [];
      const skel = getSkeleton(mod.file);
      const text = skel.slice(mod.open, mod.close);
      for (const m of text.matchAll(/(?:^|\n)[ \t]*alias[ \t]+([\w.]+?)(?:\.\{([^}]*)\})?(?:,[ \t]*as:[ \t]*(\w+))?[ \t]*(?=\n|$)/g)) {
        if (m[2]) for (const p of m[2].split(',')) { const n = p.trim(); if (n) mod.aliases.set(n.split('.').pop(), `${m[1]}.${n}`); } else mod.aliases.set(m[3] || m[1].split('.').pop(), m[1]);
      }
      for (const m of text.matchAll(/(?:^|\n)[ \t]*import[ \t]+([\w.]+)/g)) mod.imports.push(m[1]);
    }
    const [first, ...rest] = name.split('.');
    if (first === '__MODULE__') return [mod.name, ...rest].join('.');
    return mod.aliases.has(first) ? [mod.aliases.get(first), ...rest].join('.') : name;
  };
  const moduleNamed = (full) => {
    if (byName.has(full)) return byName.get(full);
    const all = modules.filter(m => m.name.endsWith(`.${full}`));
    return all.length === 1 ? all[0] : null;
  };
  /** The clauses of a function called in a module: its own, or of a module it imports */
  const functionIn = (mod, name) => {
    const dot = name.lastIndexOf('.');
    if (dot !== -1) { const other = moduleNamed(nameIn(mod, name.slice(0, dot))); return other ? functionsOf(other).get(name.slice(dot + 1)) || null : null; }
    const own = functionsOf(mod).get(name);
    if (own) return own;
    nameIn(mod, 'X');
    for (const i of mod.imports) { const other = moduleNamed(nameIn(mod, i)); const f = other && functionsOf(other).get(name); if (f) return f; }
    // use MyAppWeb, :router brings imports of its own
    const all = modules.map(m => functionsOf(m).get(name)).filter(Boolean);
    return all.length === 1 ? all[0] : null;
  };
  return { files, modules, blocksOf, statements, callAt, functionsOf, functionIn, moduleNamed, nameIn };
}

const depthOf = (skel, from, to) => { let d = 0; for (let i = from; i < to; i++) { if ('([{'.includes(skel[i])) d++; else if (')]}'.includes(skel[i])) d--; } return d; };

function statementStart(skel, at) {
  let i = at;
  let depth = 0;
  for (; i > 0; i--) {
    const c = skel[i - 1];
    if (')]}'.includes(c)) depth++;
    else if ('([{'.includes(c)) { if (--depth < 0) break; }
    else if (c === '\n' && depth === 0 && !/(?:,|\|>|<-|=|\|\||&&|\band|\bor|\bwhen)\s*$/.test(skel.slice(Math.max(0, i - 200), i - 1)) && !/^\s*(?:\|>|when\b|and\b|or\b|&&|\|\|)/.test(skel.slice(i, i + 40))) break;
  }
  return i;
}

const ABOUT = /current_(?:user|account|scope|member|admin|subject|resource|api_key|token)|\buser(?:_id|_token|_session)?\b|authenticat|authori[sz]|logged_?in|signed_?in|\bsession\b|get_session|token|api_?key|secret|password|credential|\bclaims\b|\badmin\b|is_admin|super_?admin|signature|bearer|permission|\brole\b/i;
const NEGATED = /\bis_nil\s*\(|\bnot\b|(?<![\w=])!(?!=)|==\s*nil\b|==\s*false\b|==\s*\[\]|==\s*""|\bnil\s*==|\bunauth|\banonymous|\bguest|\blogged_out/i;
const SETTING = /\bApplication\.(?:get|fetch|compile)_env|\bSystem\.get_env|\bConfig\.|:disabled\b|\b\w*enabled\?|\bconfig\(|\bMix\.env\b|\bPlausible\.\w*(?:self_?host|ce\?)/i;
const PLAIN_PLUG = /^:(?:accepts|fetch_\w+|put_\w+|protect_from_forgery|assign\w*|allow_\w+|set_\w+)$|^(?:Plug|Phoenix|OpenApiSpex|CORSPlug|Corsica|Sentry|Absinthe|Inertia|Hammer|RemoteIp)\b(?!\.BasicAuth)/;
const KNOWN = /^(?::basic_auth|Plug\.BasicAuth|Guardian\.Plug\.EnsureAuthenticated|Pow\.Plug\.RequireAuthenticated|PowPersistentSession\.Plug\.RequireAuthenticated)$/;

const found = (auth, evidence) => ({ auth, evidence });

/**
 * What becomes of a request of somebody who is not signed in. `stop`: it is halted. `pass`: it goes on.
 * `doubt`: it could not be told, or depends on something else.
 */
export function createElixirCaller(ex, extraAuth) {
  // basic_auth(conn, username: ..., password: ...) of Plug.BasicAuth halts by itself
  const HALT = /\bhalt\b(?!ed)|(?<![\w:])basic_auth\s*\(/;
  const outcomeOf = (range, file, mod, ctx) => {
    const list = ex.statements(file, range[0], range[1]);
    if (!list.length) return 'pass';
    return statement(list[list.length - 1], file, mod, { ...ctx, before: list.slice(0, -1) });
  };
  const merge = (list) => { const set = new Set(list); return set.size === 1 ? list[0] : 'doubt'; };

  /** Is a condition true for nobody? true, false or null */
  const holds = (text, mod, depth) => {
    text = text.trim();
    if (/^true$/.test(text)) return true;
    const and = top(text, /\s(?:and|&&)\s/g);
    if (and.length > 1) { const all = and.map(t => holds(t, mod, depth)); return all.includes(false) ? false : all.every(x => x === true) ? true : null; }
    const or = top(text, /\s(?:or|\|\|)\s/g);
    if (or.length > 1) { const all = or.map(t => holds(t, mod, depth)); return all.includes(true) ? true : all.every(x => x === false) ? false : null; }
    if (SETTING.test(text) || !ABOUT.test(text)) return null;
    // authenticated?(conn): what it does counts, when it can be read
    const call = /^(?:not\s+|!\s*)?((?:[A-Z]\w*\.)*[a-z_]\w*\?)\s*\(/.exec(text);
    if (call) {
      const f = ex.functionIn(mod, call[1]);
      if (f) {
        const body = deep(f);
        if (SETTING.test(body) || !(ABOUT.test(body) || depth > 0) || /^\s*true\s*$/m.test(body)) return null;
      }
    }
    if (/!=\s*nil\b|\bnot\s+is_nil\s*\(|!\s*is_nil\s*\(/.test(text)) return false;
    // expired tokens, blocked users: says nothing about nobody
    if (/expired|blocked|banned|locked|confirmed|suspended|\bparams\b/i.test(text) && !/\bis_nil/.test(text)) return null;
    return NEGATED.test(text);
  };

  /** The text of a function, with that of the functions it calls */
  const deep = (list, depth = 0, seen = new Set()) => list.map(c => {
    if (!c.body || seen.has(c)) return '';
    seen.add(c);
    const text = getCode(c.file).slice(...c.body);
    if (depth > 2) return text;
    return [text, ...callsIn(c.file, c.body, c.mod).map(f => deep(f, depth + 1, seen))].join('\n');
  }).join('\n');
  const callsIn = (file, range, mod) => [...getSkeleton(file).slice(...range).matchAll(/(?<![\w.:@])((?:[A-Z]\w*\.)*[a-z_]\w*[?!]?)\s*\(/g)].map(m => ex.functionIn(mod, m[1])).filter(Boolean);

  const statement = ([from, to], file, mod, ctx) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    let text = skel.slice(from, to);
    // conn = if ... / {:ok, x} = ...
    const assigned = /^(?:[\w%{}:, ]+?)\s=\s(?!=)/.exec(text);
    if (assigned && /^\s*(?:if|unless|case|cond|with)\b/.test(text.slice(assigned[0].length))) { from += assigned[0].length; text = skel.slice(from, to); }
    const word = /^(if|unless|case|cond|with)\b/.exec(text)?.[1];
    if (word) {
      const block = ex.blocksOf(file).find(b => b.kind === 'do' && b.open >= from && b.open < to && depthOf(skel, from, b.open) === 0);
      if (!block) {
        // if x, do: a, else: b
        const parts = partsOf(skel, from + word.length, to);
        const one = (key) => { const p = parts.find(r => skel.slice(...r).startsWith(`${key}:`)); return p ? [p[0] + key.length + 1, p[1]] : null; };
        const [yes, no] = [one('do'), one('else')];
        if (!yes || (word !== 'if' && word !== 'unless')) return 'doubt';
        return choose(word, code.slice(...parts[0]), yes, no, file, mod, ctx);
      }
      const inner = [block.open + 2, block.close];
      const cut = elseAt(file, inner);
      const yes = [inner[0], cut === -1 ? inner[1] : cut];
      const no = cut === -1 ? null : [cut + 4, inner[1]];
      const head = code.slice(from + word.length, block.open);
      if (word === 'if' || word === 'unless') return choose(word, head, yes, no, file, mod, ctx);
      if (word === 'with') {
        if (!no) return ABOUT.test(head) ? 'doubt' : outcomeOf(yes, file, mod, ctx);
        const arms = armsOf(file, no).map(a => outcomeOf(a.body, file, mod, ctx));
        return ABOUT.test(head) ? merge(arms.length ? arms : ['doubt']) : merge([...arms, outcomeOf(yes, file, mod, ctx)]);
      }
      const arms = armsOf(file, inner);
      if (!arms.length) return 'doubt';
      if (word === 'cond') {
        const all = [];
        for (const a of arms) {
          const h = holds(a.pattern, mod, ctx.depth);
          if (h === false) continue;
          all.push(outcomeOf(a.body, file, mod, ctx));
          if (h === true) break;
        }
        return merge(all.length ? all : ['doubt']);
      }
      const about = ABOUT.test(head) || subjectAsks(head, mod);
      const results = arms.map(a => ({ ...a, out: outcomeOf(a.body, file, mod, ctx) }));
      if (!about || SETTING.test(head)) return merge(results.map(r => r.out));
      const none = results.filter(r => /^\s*(?:nil|\[\]|false|:error|_\w*|\{:error\b[^}]*\}|\{nil\b[^}]*\}|:unauthorized|[a-z]\w*)\s*(?:when\b.*)?$/s.test(r.pattern));
      // [] is all there is without a header; [token] is somebody
      return none.length ? merge(none.map(r => r.out)) : merge([...results.map(r => r.out), 'doubt']);
    }
    // conn |> redirect(...) |> halt(), redirect_to_login(conn)
    const own = (t) => (ex.functionIn(mod, 'basic_auth') ? t.replace(/(?<![\w.:])basic_auth(?=\s*\()/g, '_') : t);
    const inside = ctx.halt.test(own(text));
    if (inside && ctx.halt.test(own(plainly(file, from, to)))) return 'stop';
    // conn |> require_user() |> require_two_factor(): one that halts is enough
    if (ctx.depth < 6) {
      const outs = [];
      for (const part of top(text, /\|>/g)) {
        const name = /^\s*((?:[A-Z]\w*\.)*[a-z_]\w*[?!]?)\s*(?:\(|$)/.exec(part)?.[1];
        const f = name && ex.functionIn(mod, name);
        if (f && !ctx.seen.has(f) && mayHalt(f, ctx.halt)) outs.push(clauses(f, { ...ctx, depth: ctx.depth + 1, seen: new Set([...ctx.seen, f]) }));
      }
      if (outs.length) return outs.includes('stop') ? 'stop' : inside ? 'doubt' : merge([...outs, ...(outs.includes('pass') ? [] : ['doubt'])]);
    }
    return inside ? 'doubt' : ctx.last ? ctx.last(text) : 'pass';
  };
  /** Without what may not run, or runs later: register_before_send(conn, fn conn -> halt(conn) end), try do ... rescue ... end */
  const plainly = (file, from, to) => {
    let text = getSkeleton(file).slice(from, to);
    const clear = (a, b) => { text = text.slice(0, a) + ' '.repeat(b - a) + text.slice(b); };
    for (const b of ex.blocksOf(file)) if (b.open >= from && b.open < to && !/\bthen\(\s*$/.test(text.slice(0, b.open - from))) clear(b.open - from, Math.min(b.close, to) - from);
    return text.replace(/(?<!\bthen\(\s*)&\w+\/\d/g, ' ');
  };
  const subjectAsks = (head, mod) => { const m = /^\s*((?:[A-Z]\w*\.)*[a-z_]\w*[?!]?)\s*\(/.exec(head); const f = m && ex.functionIn(mod, m[1]); return Boolean(f?.some(c => c.body && ABOUT.test(getCode(c.file).slice(...c.body)))); };

  const choose = (word, head, yes, no, file, mod, ctx) => {
    let h = holds(head, mod, ctx.depth);
    if (word === 'unless' && h !== null) h = !h;
    const a = () => outcomeOf(yes, file, mod, ctx);
    const b = () => no ? outcomeOf(no, file, mod, ctx) : 'pass';
    return h === true ? a() : h === false ? b() : merge([a(), b()]);
  };

  /** Several clauses of one function: those that take a signed-in user are not for nobody */
  const clauses = (list, ctx) => {
    const all = [];
    const without = new Set(); // current_user: nil was taken by an earlier clause
    for (const c of list) {
      if (!c.body) continue;
      if (ctx.first && c.args[0] && !ctx.first(getCode(c.file).slice(...c.args[0]))) continue;
      const head = c.args.map(r => getCode(c.file).slice(...r)).join(', ');
      const [, key, as] = /\b(current_\w+):\s*(%|[a-z]\w*)/.exec(head) || [];
      if (key && as !== 'nil') {
        ctx.asked.v = true;
        // %{current_user: user} fits nil as well, unless the guard says otherwise
        const some = new RegExp(`\\b(?:not\\s+|!\\s*)is_nil\\(\\s*${as}\\s*\\)|\\bnot\\(\\s*is_nil\\(\\s*${as}\\b|\\b${as}\\s*!==?\\s*nil\\b|\\bis_(?!nil|atom)\\w+\\(\\s*${as}\\b`);
        if (as === '%' || new RegExp(`\\b${key}:\\s*${as}\\s*=\\s*%|\\b${as}\\.\\w`).test(head) || without.has(key) || some.test(c.guard)) continue;
      }
      if (/\bcurrent_\w+:\s*nil|\bnil\b/.test(head)) ctx.asked.v = true;
      if (as === 'nil' && !/\bwhen\b/.test(c.guard)) without.add(key);
      const text = getCode(c.file).slice(...c.body);
      if (ABOUT.test(text) || /\bbasic_auth\s*\(/.test(text)) ctx.asked.v = true;
      all.push(outcomeOf(c.body, c.file, c.mod, ctx));
      // a clause for any conn: the later ones are not reached
      if (c.args.every(r => /^_?\w*$|^%(?:Plug\.)?Conn\{\}\s*=\s*\w+$/.test(getCode(c.file).slice(...r).trim())) && !/\bwhen\b/.test(c.guard)) break;
    }
    return all.length ? merge(all) : ctx.asked.v ? 'stop' : 'doubt';
  };

  const run = (list, halt, first = null, last = null) => {
    const asked = { v: false };
    const out = clauses(list, { halt, first, last, depth: 0, seen: new Set([list]), asked });
    return { out, asked: asked.v, may: mayHalt(list, halt), unverified: unverified(deep(list)) };
  };
  /** It takes a credential out of the request, and any would do */
  const unverified = (text) => {
    if (/\bpeek_(?:payload|claims|protected)\b/.test(text)) return 'reads a token without verifying it';
    if (!/\bget_req_header\b|\breq_headers\b|\breq_cookies\b|\bconn\.params\b/.test(text) || /\bbasic_auth\b/.test(text)) return null;
    const rest = text.replace(/\b(?:get_req_header|get_session|get_resp_header|fetch_\w*(?:cookies|session|params))\b/g, '');
    return /\w*(?:verif|valid|decode|decrypt|compare|authenticate|authori[sz]e|lookup|find|fetch|load|check|exchange|introspect|_by_?)\w*[?!]?\s*\(|\bget\w*\s*\(|\bRepo\.|==/.test(rest.replace(/\b(?:Map|Keyword|Application|System|Base|Jason|Poison|JSON|URI)\.\w+[?!]?\s*\(/g, '')) ? null
      : /\b(?:Base|Jason|Poison|JSON)\.\w*decode/.test(rest) ? 'reads a token without verifying it' : /\bcurrent_\w+/.test(text) ? null : 'only looks whether there is a credential';
  };
  /** Is there a halt anywhere in it, or in what it calls? */
  const reach = new Map();
  const mayHalt = (list, halt) => {
    const key = halt.source;
    if (!reach.has(key)) reach.set(key, new Map());
    const known = reach.get(key);
    if (!known.has(list)) known.set(list, false), known.set(list, haltIn(list, halt, new Set()));
    return known.get(list);
  };
  const haltIn = (list, halt, seen) => !seen.has(list) && Boolean(seen.add(list)) && list.some(c => {
    if (!c.body) return false;
    const text = getSkeleton(c.file).slice(...c.body);
    if (halt.test(text)) return true;
    return [...text.matchAll(/(?<![\w.:])((?:[A-Z]\w*\.)*[a-z_]\w*[?!]?)\s*(?:\(|$|\n)/g)].some(m => { const f = ex.functionIn(c.mod, m[1]); return f && haltIn(f, halt, seen); });
  });

  const answer = (r, label, where) => {
    if (!r.may) return null;
    if (r.out === 'stop' && r.asked) return r.unverified ? found('unknown', `${label} ${r.unverified}`) : found('protected', `${label} (${where})`);
    if (r.out === 'pass' || !r.asked) return null;
    return found('unknown', `${label} halts some requests, and could not be shown to halt those of callers who are not signed in`);
  };

  const memo = new Map();
  const cached = (key, work) => { if (!memo.has(key)) memo.set(key, work()); return memo.get(key); };

  /** plug :require_user, plug MyAppWeb.AuthPlug, opts */
  const plug = (spec, mod, args = []) => {
    const name = spec.replace(/^:/, '');
    if (extraAuth?.test?.(name.split('.').pop())) return found('protected', `plug ${spec}`);
    if (KNOWN.test(spec) && !(spec[0] === ':' && ex.functionIn(mod, name))) return found('protected', `plug ${spec}`);
    return cached(`${mod.name}|${spec}`, () => {
      const isModule = /^[A-Z_]/.test(spec);
      const target = isModule ? ex.moduleNamed(ex.nameIn(mod, spec)) : null;
      const list = isModule ? target && ex.functionsOf(target).get('call') : ex.functionIn(mod, name);
      if (isModule && KNOWN.test(ex.nameIn(mod, spec))) return found('protected', `plug ${spec}`);
      if (!list) {
        if (PLAIN_PLUG.test(spec)) return null;
        // use Guardian.Plug.Pipeline: plugs of its own
        if (target) {
          const inner = [...getCode(target.file).slice(target.open, target.close).matchAll(/\n\s*plug[ (]+([\w.:]+)/g)].map(m => plug(m[1], target)).filter(Boolean);
          return inner.find(x => x.auth === 'protected') || inner[0] || null;
        }
        return /auth|require|ensure|login|user|token|admin|permission|guard/i.test(name) && !/fetch_|csrf|forgery/i.test(name) ? found('unknown', `plug ${spec} was not found in the project`) : null;
      }
      return answer(run(list, HALT), `plug ${spec}`, relOf(list[0].file));
    });
  };

  /** on_mount: {MyAppWeb.UserAuth, :ensure_authenticated} */
  const hook = (spec, mod) => {
    const m = /^\{?\s*([\w.]+)\s*(?:,\s*:(\w+)\s*\})?/.exec(spec);
    if (!m) return null;
    return cached(`hook|${mod.name}|${spec}`, () => {
      const target = ex.moduleNamed(ex.nameIn(mod, m[1]));
      const list = target && ex.functionsOf(target).get('on_mount');
      if (!list) return /auth|user|admin/i.test(spec) ? found('unknown', `on_mount ${m[1]} was not found in the project`) : null;
      const first = (text) => m[2] ? !/^:/.test(text) || text === `:${m[2]}` : !/^:/.test(text) || text === ':default';
      return answer(run(list, /\{\s*:halt\b/, first), `on_mount ${m[1]}${m[2] ? ` :${m[2]}` : ''}`, relOf(target.file));
    });
  };

  const liveView = (mod) => {
    const out = [];
    for (const m of getCode(mod.file).slice(mod.open, mod.close).matchAll(/\n\s*on_mount[ (]+(\{[^}]*\}|[\w.]+)/g)) { const a = hook(m[1], mod); if (a) out.push(a); }
    return out;
  };

  /** The plugs of a controller for one action, and the action itself */
  const controller = (mod, action) => {
    const out = [];
    const code = getCode(mod.file);
    for (const s of ex.statements(mod.file, mod.open + 2, mod.close)) {
      const text = code.slice(...s);
      if (!/^plug\b/.test(text)) continue;
      const m = /^plug[\s(]+(:?[\w.]+)([\s\S]*)$/.exec(text);
      if (!m) continue;
      const when = /\bwhen\s+(?:var!\()?action\)?\s+(not\s+in|in|==|!=)\s+(\[[^\]]*\]|~w\([^)]*\)a?|:\w+)/.exec(m[2]);
      if (when) {
        const names = when[2][0] === '~' ? when[2].slice(3).match(/\w+/g) : [...when[2].matchAll(/:(\w+)/g)].map(x => x[1]);
        if (names.includes(action) !== /^(?:in|==)$/.test(when[1])) continue;
      } else if (/\bwhen\b/.test(m[2])) { const a = plug(m[1], mod); if (a) out.push(found('unknown', `plug ${m[1]} covers only some actions`)); continue; }
      const a = plug(m[1], mod);
      if (a) out.push({ ...a, evidence: `${a.evidence} in ${mod.name.split('.').pop()}` });
    }
    const list = action ? ex.functionsOf(mod).get(action) : null;
    if (list && list.some(c => c.body && /%(?:\w+\.)*User\{[^}]*\}\s*(?:=\s*\w+\s*)?<-/.test(code.slice(...c.body)))) out.push(found('unknown', `${action}() asks for a user, and what it does without one was not judged`));
    else if (list) {
      const text = deep(list);
      const REFUSE = /:unauthorized|:forbidden|\b40[13]\b|\bhalt\b/;
      if (REFUSE.test(text) && ABOUT.test(text)) {
        const r = run(list, /:unauthorized|:forbidden|\b40[13]\b|\bhalt\b(?!ed)/);
        const writes = /\bRepo\.(?:insert|update|delete)|\b(?:create|update|delete)_\w+\(/.test(text);
        out.push(r.out === 'stop' && r.asked && !writes && list.length === 1 ? found('unknown', `${action}() refuses callers, as far as could be read`) : found('unknown', `${action}() has a refusal in it that was not judged`));
      }
    }
    return out;
  };
  /** nil -> ...   the arms of case, cond and else */
  const armsOf = (file, [from, to]) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const blocks = ex.blocksOf(file);
    const arrows = [];
    let depth = 0;
    for (let i = from; i < to; i++) {
      const c = skel[i];
      if ('([{'.includes(c)) depth++;
      else if (')]}'.includes(c)) depth--;
      else if (/[df]/.test(c) && !/[\w.:@]/.test(skel[i - 1] || '')) { const b = blocks.find(x => x.open === i); if (b) i = b.close + 2; }
      else if (c === '-' && skel[i + 1] === '>' && depth === 0) arrows.push(i);
    }
    const starts = arrows.map((at, n) => {
      const floor = n ? arrows[n - 1] + 2 : from;
      let i = at;
      for (; i > floor; i--) if (skel[i - 1] === '\n' && depthOf(skel, i, at) === 0 && !/^\s*(?:when\b|and\b|or\b|&&|\|\|)/.test(skel.slice(i, at)) && !/(?:\b(?:and|or|when|not|in)|&&|\|\||[=<>|,])\s*$/.test(skel.slice(floor, i)) && skel.slice(i, at).trim()) break;
      return i;
    });
    return arrows.map((at, n) => ({ pattern: code.slice(starts[n], at).trim(), body: [at + 2, n + 1 < arrows.length ? starts[n + 1] : to] }));
  };
  const elseAt = (file, [from, to]) => {
    const skel = getSkeleton(file);
    const blocks = ex.blocksOf(file);
    for (let i = from; i < to; i++) {
      if (/[df]/.test(skel[i]) && !/[\w.:@]/.test(skel[i - 1] || '')) { const b = blocks.find(x => x.open === i); if (b) { i = b.close + 2; continue; } }
      if (skel.startsWith('else', i) && !/[\w.:]/.test(skel[i - 1] || '') && !/[\w:]/.test(skel[i + 4] || '')) return i;
    }
    return -1;
  };
  return { plug, hook, liveView, controller };
}

function top(text, re) {
  const out = [];
  let from = 0;
  for (const m of text.matchAll(re)) if (depthOf(text, 0, m.index) === 0) { out.push(text.slice(from, m.index)); from = m.index + m[0].length; }
  out.push(text.slice(from));
  return out;
}
