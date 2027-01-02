import { balancedRange } from '../utils/fileContext.js';

/**
 * The URL lists of Django as they are put together: names, sums, conditions, loops and comprehensions,
 * i18n_patterns(), lists of other modules, and functions of the project that return patterns.
 *
 * An expression is { skel, code, info, index, vars }: the text with and without the contents of its strings
 * (equally long), the file it is in, where it starts there, and what loop variables and parameters stand for.
 */
const UNREAD = '<dynamic>';
const QUOTED = /^([rRbBuUfF]*)('''|"""|'|")/;
const GETTEXT = /^(?:_|(?:u?gettext|pgettext)(?:_lazy|_noop)?)$/;
const WITHOUT_ROUTES = /^(?:static|staticfiles_urlpatterns|debug_toolbar_urls|media)$/;
const FOLDS = /^(?:sum|list|tuple|format_suffix_patterns|chain|from_iterable|sorted|reversed|decorate_patterns|decorator_include)$/;

/** Ranges of [from, to) between the places where `sep` matches outside brackets. */
export function splitAt(skel, sep, from = 0, to = skel.length) {
  const out = [];
  let depth = 0;
  let start = from;
  for (let i = from; i < to; i++) {
    const ch = skel[i];
    if (ch === '"' || ch === "'") { const q = skel.startsWith(ch.repeat(3), i) ? ch.repeat(3) : ch; const end = skel.indexOf(q, i + q.length); if (end !== -1) i = end + q.length - 1; continue; }
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) depth--;
    else if (!depth) { sep.lastIndex = i; const m = sep.exec(skel); if (m) { out.push([start, i]); i += m[0].length - 1; start = i + 1; } }
  }
  if (skel.slice(start, to).trim()) out.push([start, to]);
  return out;
}
const COMMA = /,/y;
const PLUS = /\+(?!=)/y;
const IF = /(?<=\s)if(?=[\s(])/y;
const ELSE = /(?<=[\s)\]}"'])else(?=[\s(["'])/y;
const FOR = /(?<=[\s)\]}"'])for(?=\s)/y;
const IN = /(?<=[\s)])in(?=[\s([{"'])/y;

const part = (x, a, b) => { const lead = x.skel.slice(a, b).search(/\S/); const s = lead < 0 ? b : a + lead; return { ...x, skel: x.skel.slice(s, b).trimEnd(), code: x.code.slice(s, s + x.skel.slice(s, b).trimEnd().length), index: x.index + s }; };
const split = (x, sep, a, b) => splitAt(x.skel, sep, a, b).map(([s, e]) => part(x, s, e));
/** The inside of the brackets an expression opens with, when they close at its end; else null */
const inside = (x, open) => (x.skel[open] && balancedRange(x.skel, open, x.skel.length)[1] === x.skel.length - 1 ? [open + 1, x.skel.length - 1] : null);
const callOf = (x) => { const m = /^([\w.]+)\s*\(/.exec(x.skel); const r = m && inside(x, m[0].length - 1); return r ? { name: m[1], last: m[1].split('.').pop(), args: split(x, COMMA, r[0], r[1]) } : null; };
const keyed = (a) => /^(\w+)\s*=(?!=)/.exec(a.skel);
const valueOf = (a) => { const k = keyed(a); return k ? part(a, k[0].length, a.skel.length) : a; };

export function createUrls({ pyRels, infoOf, resolveChain }) {
  /* ───────────── what names stand for ───────────── */

  /** name -> [{ at, indent, op, from, to, loop }], in the order they are written, outside functions */
  const assigns = (info) => {
    if (info.assigns) return info.assigns;
    const all = info.assigns = new Map();
    const { skeleton } = info;
    const add = (name, at, op, from, to, indent) => {
      let loop = null;
      if (indent) {
        let line = skeleton.slice(0, at).split('\n').length - 1;
        for (let left = indent; line > 0 && left > 0;) {
          const text = info.skeletonLines[--line];
          const lead = text.search(/\S/);
          if (lead < 0 || lead >= left || /^\s*[)\]}]/.test(text)) continue;
          left = lead;
          if (/^\s*(?:async\s+)?(?:def|class)\b/.test(text)) return;
          const m = /^\s*for\s+(.+?)\s+in\s+(.+):\s*$/.exec(text);
          if (m && !loop) { const start = info.lineOffsets[line] + text.lastIndexOf(m[2]); loop = { names: m[1], from: start, to: start + m[2].length }; }
        }
      }
      if (!all.has(name)) all.set(name, []);
      all.get(name).push({ at, indent, op, from, to, loop });
    };
    for (const m of skeleton.matchAll(/^([ \t]*)(\w+)[ \t]*(?::[^=\n]+)?(\+?=)(?!=)/gm)) {
      const from = m.index + m[0].length;
      let to = from;
      for (let depth = 0; to < skeleton.length; to++) {
        const ch = skeleton[to];
        if ('([{'.includes(ch)) depth++; else if (')]}'.includes(ch)) depth--; else if (ch === '\n' && depth <= 0 && skeleton[to - 1] !== '\\') break;
      }
      add(m[2], m.index, m[3], from, to, m[1].length);
    }
    for (const m of skeleton.matchAll(/^([ \t]*)(\w+)\.(append|extend|insert)[ \t]*\(/gm)) {
      const open = m.index + m[0].length - 1;
      const close = balancedRange(skeleton, open, skeleton.length)[1];
      const args = splitAt(skeleton, COMMA, open + 1, close);
      const arg = args[m[3] === 'insert' ? 1 : 0];
      if (arg) add(m[2], m.index, '+=', arg[0], arg[1], m[1].length);
    }
    for (const list of all.values()) list.sort((a, b) => a.at - b.at);
    return all;
  };
  const range = (info, from, to, vars = null) => part({ skel: info.skeleton, code: info.code, info, index: 0, vars }, from, to);
  /** The one value a name of a module has, or null */
  const constant = (name, info, depth = 0) => {
    if (depth > 5 || !info) return null;
    const own = assigns(info).get(name);
    if (own) return own[0].op === '=' && !own[0].loop && (own.length === 1 || (!own[0].indent && own.slice(1).every(o => o.indent && o.op === '='))) && !new RegExp(`^[ \\t]*(?:for[ \\t][^\\n]*\\b${name}\\b[^\\n]*\\bin\\b|${name}\\s*\\[[^\\n]*\\]\\s*=(?!=)|${name}\\.(?:update|pop|setdefault|remove|clear)\\b)`, 'm').test(info.skeleton) ? range(info, own[0].from, own[0].to) : null;
    const imp = info.imports.get(name);
    return imp?.orig && imp.moduleRel ? constant(imp.orig, infoOf(imp.moduleRel), depth + 1) : null;
  };
  /** The project module a dotted name refers to */
  const moduleOf = (parts, info) => { const r = parts.length ? resolveChain(parts, info) : null; return r?.kind === 'module' ? infoOf(r.rel) : null; };

  /** settings.NAME, when every settings file that sets it says the same */
  const settingMemo = new Map();
  const setting = (name) => {
    if (settingMemo.has(name)) return settingMemo.get(name);
    settingMemo.set(name, null);
    const said = new Set();
    for (const rel of pyRels) {
      if (!/(?:^|\/)\w*(?:settings|config)\w*(?:\/\w+)?\.py$/i.test(rel)) continue;
      const info = infoOf(rel);
      for (const op of assigns(info).get(name) || []) said.add(op.op === '=' && !op.loop ? textOf(range(info, op.from, op.to)) ?? UNREAD : UNREAD);
    }
    settingMemo.set(name, said.size === 1 ? [...said][0] : null);
    return settingMemo.get(name);
  };

  /* ───────────── text ───────────── */

  /** What a string expression says, with <dynamic> for what cannot be told; null when nothing can. */
  const textOf = (x, depth = 0) => {
    if (depth > 12) return null;
    const { skel, code, info } = x;
    const again = (y) => textOf(y, depth + 1);
    const quote = QUOTED.exec(skel);
    if (quote) {
      // 'a' 'b' is one string
      const end = skel.indexOf(quote[2], quote[0].length);
      if (end === -1) return null;
      const stop = end + quote[2].length;
      let text = code.slice(quote[0].length, end);
      if (!/r/i.test(quote[1])) text = text.replace(/\\\n/g, '').replace(/\\([\\'"])/g, '$1');
      if (/f/i.test(quote[1])) text = text.replace(/\{\{|\}\}|\{([^{}]*)\}/g, (m, e) => (e === undefined ? m[0] : again({ ...x, skel: e.replace(/![rsa]$/, '').trim(), code: e.replace(/![rsa]$/, '').trim() }) ?? UNREAD));
      const rest = part(x, stop, skel.length);
      if (!rest.skel) return text;
      if (QUOTED.test(rest.skel)) return text + (again(rest) ?? UNREAD);
      const format = /^\.format\s*\(/.exec(rest.skel);
      const values = /^%/.test(rest.skel) ? operands(part(rest, 1, rest.skel.length)) : format && inside(rest, format[0].length - 1) ? split(rest, COMMA, format[0].length, rest.skel.length - 1) : null;
      if (values) {
        let n = 0;
        const named = (key) => { const v = values.find(a => keyed(a)?.[1] === key); return v && valueOf(v); };
        const say = (v) => (v ? again(v) : null) ?? UNREAD;
        return format ? text.replace(/\{(\w*)[^{}]*\}/g, (m, key) => say(/^\d+$/.test(key) ? values[+key] : key ? named(key) : values[n++])) : text.replace(/%(?:\(\w+\))?[sdr]/g, () => say(values[n++]));
      }
      const strip = /^\.(l?strip|rstrip)\s*\(\s*['"][^()]*\)$/.exec(rest.skel);
      if (strip) return stripped(text, strip[1], rest.code);
      if (!/^\+/.test(rest.skel)) return null;
    }
    const sum = split(x, PLUS);
    if (sum.length > 1) { const said = sum.map(again); return said.every(s => s === null) ? null : said.map(s => s ?? UNREAD).join(''); }
    if (skel[0] === '(' && inside(x, 0)) return again(part(x, 1, skel.length - 1));
    const choice = ternary(x);
    if (choice) { const said = choice.map(again); return said[0] === said[1] ? said[0] : null; }
    const strip = /^([\s\S]+)\.(l?strip|rstrip)\s*\(\s*['"][^()]*\)$/.exec(skel);
    if (strip) { const inner = again(part(x, 0, strip[1].length)); return inner === null ? null : stripped(inner, strip[2], code.slice(strip[1].length)); }
    const call = callOf(x);
    if (call) {
      if (GETTEXT.test(call.last)) return call.args.length ? again(call.args[call.args.length - 1]) : null;
      if (call.last === 'str' && call.args.length === 1) return again(call.args[0]);
      if (call.last === 'getattr' && /(?:^|\.)settings$/.test(call.args[0]?.skel || '')) { const key = again(call.args[1]); return (key && setting(key)) ?? (call.args[2] ? again(call.args[2]) : null); }
      if (call.last === 'getattr' && call.args[2] && QUOTED.test(call.args[2].skel)) return again(call.args[2]);
      const own = depth < 8 ? resolveChain(call.name.split('.'), info) : {};
      const back = own.kind === 'function' ? returned(own.def, call, x) : null;
      if (back?.length === 1) return again(back[0]);
      return null;
    }
    if (!/^[A-Za-z_][\w.]*$/.test(skel)) return /^\d+$/.test(skel) ? skel : null;
    const parts = skel.split('.');
    if (parts.length === 1 && x.vars?.has(skel)) { const v = x.vars.get(skel); return v ? again(v) : null; }
    if (parts.length > 1 && /^(?:settings|conf)$/.test(parts[parts.length - 2])) return setting(parts[parts.length - 1]);
    const where = parts.length > 1 ? moduleOf(parts.slice(0, -1), info) : info;
    const value = where && constant(parts[parts.length - 1], where);
    return value ? again(value) : null;
  };
  const stripped = (text, how, code) => { const chars = /\(\s*['"]([^'"]*)['"]/.exec(code)?.[1] || ''; const set = `[${chars.replace(/[\]\\^-]/g, '\\$&')}]+`; let t = text; if (chars && how !== 'rstrip') t = t.replace(new RegExp(`^${set}`), ''); if (chars && how !== 'lstrip') t = t.replace(new RegExp(`${set}$`), ''); return t; };
  const operands = (x) => (x.skel[0] === '(' && inside(x, 0) ? split(x, COMMA, 1, x.skel.length - 1) : [x]);
  /** a if c else b -> [a, b] */
  const ternary = (x) => {
    const other = splitAt(x.skel, ELSE);
    if (other.length !== 2) return null;
    const test = splitAt(x.skel, IF, 0, other[0][1]);
    return test.length === 2 ? [part(x, ...test[0]), part(x, ...other[1])] : null;
  };

  /* ───────────── loops ───────────── */

  /** The elements a loop goes through, or null */
  const elements = (x, depth = 0) => {
    if (depth > 6) return null;
    const { skel, info } = x;
    if (/^[[({]/.test(skel) && inside(x, 0)) {
      if (splitAt(skel, FOR, 1, skel.length - 1).length > 1) return null;
      const all = split(x, COMMA, 1, skel.length - 1);
      if (skel[0] === '{' && all.some(a => splitAt(a.skel, /:/y).length === 2)) return all.map(a => { const [k, v] = split(a, /:/y); return { pair: [k, v] }; });
      return all.some(a => a.skel[0] === '*') ? null : all;
    }
    const of = /^([\w.]+)\.(items|keys|values)\s*\(\s*\)$/.exec(skel);
    if (of) { const all = elements(part(x, 0, of[1].length), depth + 1); return all && all.every(e => e.pair) ? all.map(e => (of[2] === 'items' ? e : e.pair[of[2] === 'keys' ? 0 : 1])) : null; }
    const call = callOf(x);
    if (call && /^(?:list|tuple|set|sorted|reversed|iter)$/.test(call.name) && call.args.length) return elements(call.args[0], depth + 1);
    if (call?.name === 'enumerate' && call.args.length === 1) return elements(call.args[0], depth + 1)?.map((e, n) => ({ pair: [{ ...x, skel: String(n), code: String(n) }, e.pair ? e.pair[0] : e] })) || null;
    if (!/^[A-Za-z_][\w.]*$/.test(skel)) return null;
    if (x.vars?.has(skel)) return x.vars.get(skel) ? elements(x.vars.get(skel), depth + 1) : null;
    const parts = skel.split('.');
    const where = parts.length > 1 ? moduleOf(parts.slice(0, -1), info) : info;
    const value = where && constant(parts[parts.length - 1], where);
    return value ? elements(value, depth + 1) : null;
  };
  const bindNames = (names, item, vars) => {
    const out = new Map(vars || []);
    const list = names.replace(/^\s*\(|\)\s*$/g, '').split(',').map(n => n.trim()).filter(Boolean);
    if (list.length === 1) out.set(list[0], item && !item.pair ? item : item ? item.pair[0] : null);
    else { const parts = !item ? [] : item.pair || (/^[[(]/.test(item.skel) && inside(item, 0) ? split(item, COMMA, 1, item.skel.length - 1) : []); list.forEach((n, i) => out.set(n, parts[i] || null)); }
    return out;
  };
  /** false when a condition of a comprehension is known not to hold */
  const holds = (x) => {
    const m = /^([\s\S]+?)\s+(not\s+in|in)\s+([\s\S]+)$/.exec(x.skel) || /^([\s\S]+?)\s*(==|!=)\s*([\s\S]+)$/.exec(x.skel);
    if (!m) return true;
    const left = textOf(part(x, 0, m[1].length));
    const at = part(x, x.skel.length - m[3].length, x.skel.length);
    if (left === null) return true;
    if (/=/.test(m[2])) { const right = textOf(at); return right === null || (left === right) === (m[2] === '=='); }
    const said = textOf(at);
    const all = said === null ? elements(at)?.map(e => textOf(e.pair ? e.pair[0] : e)) : null;
    if (said === null && (!all || all.includes(null))) return true;
    return (said !== null ? said.includes(left) : all.includes(left)) === (m[2] === 'in');
  };
  /** [expr for a, b in items if cond] -> its expression once for every element, or null when it is none */
  const comprehension = (x, a, b) => {
    const fors = splitAt(x.skel, FOR, a, b);
    if (fors.length < 2) return null;
    let rounds = [x.vars];
    for (const [from, to] of fors.slice(1)) {
      const clause = part(x, from, to);
      const cut = splitAt(clause.skel, IN);
      if (cut.length < 2) return null;
      const names = clause.skel.slice(...cut[0]);
      const [source, ...tests] = splitAt(clause.skel, IF, cut[1][0]);
      rounds = rounds.flatMap(vars => (elements(part({ ...clause, vars }, ...source)) || [null]).map(item => bindNames(names, item, vars)).filter(v => tests.every(t => holds(part({ ...clause, vars: v }, ...t)))));
    }
    return rounds.map(vars => ({ ...part(x, ...fors[0]), vars }));
  };

  /* ───────────── patterns ───────────── */

  const isPath = (name, info) => {
    const parts = name.split('.');
    const last = parts[parts.length - 1];
    if (parts.length > 1) return /^(?:path|re_path|url)$/.test(last) && !moduleOf(parts.slice(0, -1), info) ? last : null;
    const imp = info.imports.get(name);
    if (!imp) return /^(?:path|re_path|url)$/.test(name) && !info.functions.has(name) ? name : null;
    if (/^(?:path|re_path|url)$/.test(imp.orig || '') && !imp.moduleRel) return imp.orig;
    return /^distill_(?:re_)?path$/.test(imp.orig || '') && !imp.moduleRel ? imp.orig.replace('distill_', '') : null;
  };
  /** What a function returns, with its parameters bound to the arguments: [expression], or null */
  const returned = (def, call, x) => {
    const own = infoOf(def.rel);
    const open = own.skeleton.indexOf('(', def.index);
    const [, close] = balancedRange(own.skeleton, open, own.skeleton.length);
    const params = splitAt(own.skeleton, COMMA, open + 1, close).map(r => range(own, ...r));
    const text = own.skeleton.slice(close, close + 200).indexOf(def.bodySkel.slice(0, 40));
    if (text === -1) return null;
    const start = close + text;
    const returns = [...def.bodySkel.matchAll(/^[ \t]*return\b/gm)];
    const vars = new Map();
    params.forEach((p, i) => {
      const name = /^\w+/.exec(p.skel)?.[0];
      if (!name) return;
      const given = call.args.find(a => keyed(a)?.[1] === name) || (call.args[i] && !keyed(call.args[i]) && !/^\*/.test(call.args[i].skel) ? call.args[i] : null);
      const preset = splitAt(p.skel, /=/y);
      vars.set(name, given ? valueOf(given) : preset.length === 2 ? part(p, ...preset[1]) : null);
    });
    const out = [];
    for (const m of returns) {
      const from = start + m.index + m[0].length;
      let to = from;
      for (let depth = 0; to < start + def.bodySkel.length; to++) { const ch = own.skeleton[to]; if ('([{'.includes(ch)) depth++; else if (')]}'.includes(ch)) depth--; else if (ch === '\n' && depth <= 0) break; }
      const e = range(own, from, to, vars);
      // a variable of the function: patterns = [...]; return patterns
      const local = /^\w+$/.test(e.skel) && !vars.has(e.skel) ? [...def.bodySkel.matchAll(new RegExp(`^[ \\t]*${e.skel}[ \\t]*(\\+?=)(?!=)`, 'gm'))] : null;
      if (!local) { if (e.skel) out.push(e); continue; }
      if (!local.length || new RegExp(`\\b${e.skel}\\.(?:append|extend|insert)\\b`).test(def.bodySkel)) return null;
      for (const l of local) { const s = start + l.index + l[0].length; let end = s; for (let depth = 0; end < start + def.bodySkel.length; end++) { const ch = own.skeleton[end]; if ('([{'.includes(ch)) depth++; else if (')]}'.includes(ch)) depth--; else if (ch === '\n' && depth <= 0) break; } out.push(range(own, s, end, vars)); }
    }
    return out.length ? out : null;
  };

  /**
   * The patterns an expression holds: [{ type, x, prefix, ... }]
   *   path    fn, route, view, more: a call of path(), re_path() or url()
   *   router  parts: the urls of a DRF router          module  rel: a module that has urlpatterns
   *   view    view: a class behind a path, from a registry      unknown
   */
  const expand = (x, depth = 0, seen = new Set()) => {
    const { skel, info } = x;
    if (!skel || skel === 'None') return [];
    const unknown = () => [{ type: 'unknown', x, prefix: '' }];
    if (depth > 25) return unknown();
    const again = (y) => expand(y, depth + 1, seen);
    if (skel[0] === '*') return again(part(x, 1, skel.length));
    if (QUOTED.test(skel)) return [];
    if (/^[[(]/.test(skel) && inside(x, 0)) {
      const each = comprehension(x, 1, skel.length - 1);
      return (each || split(x, COMMA, 1, skel.length - 1)).flatMap(again);
    }
    const sum = split(x, PLUS);
    if (sum.length > 1) return sum.flatMap(again);
    const choice = ternary(x);
    if (choice) return choice.flatMap(again);
    const either = split(x, /(?<=\s)or(?=\s)/y);
    if (either.length > 1) return again(either[0]);
    const call = callOf(x);
    if (call) {
      const fn = isPath(call.name, info);
      if (fn) {
        const plain = call.args.filter(a => !keyed(a));
        const named = (...names) => { const a = call.args.find(c => names.includes(keyed(c)?.[1])); return a && valueOf(a); };
        const route = plain[0] || named('route', 'regex');
        const view = plain[route === plain[0] ? 1 : 0] || named('view');
        return route && view ? [{ type: 'path', fn, x, route, view, prefix: '', name: named('name') || null }] : [];
      }
      if (WITHOUT_ROUTES.test(call.last)) return [];
      if (call.last === 'i18n_patterns') { const bare = call.args.some(a => /^prefix_default_language\s*=\s*False$/.test(a.skel)); return call.args.filter(a => !keyed(a)).flatMap(again).map(p => ({ ...p, prefix: `${bare ? '' : '<language>/'}${p.prefix}` })); }
      if (FOLDS.test(call.last)) return call.args.filter(a => !keyed(a) && !/^(?:\w+\.)*(?:login_required|\w*decorator\w*)$/.test(a.skel)).slice(0, call.last === 'chain' ? undefined : 1).flatMap(again);
      if (call.last === 'reduce' && call.args.length > 1) return again(call.args[1]);
      if (/\.copy$/.test(call.name)) return again(part(x, 0, call.name.length - 5));
      if (call.last === 'get_model_urls') { const found = registered(call, x); if (found) return found; }
      const def = resolveChain(call.name.split('.'), info);
      if (def.kind === 'function' && !seen.has(def.def)) {
        // rest_path('users', GET=list_users, POST=(create_user, {...}))
        const verbs = call.args.filter(a => /^(?:GET|POST|PUT|PATCH|DELETE)$/.test(keyed(a)?.[1] || ''));
        if (verbs.length && !keyed(call.args[0])) return verbs.map(a => ({ type: 'path', fn: 'path', x, route: call.args[0], view: valueOf(a), method: keyed(a)[1], through: call.last, prefix: '' }));
        const out = returned(def.def, call, x);
        if (out) { seen.add(def.def); const all = out.flatMap(again); seen.delete(def.def); return all; }
      }
      return unknown();
    }
    if (!/^[A-Za-z_][\w.]*$/.test(skel)) return unknown();
    if (x.vars?.has(skel)) return x.vars.get(skel) ? again(x.vars.get(skel)) : unknown();
    const parts = skel.split('.');
    const last = parts[parts.length - 1];
    if (parts.length === 1) {
      const own = listed(last, info, x.index, seen, depth);
      if (own) return own;
      const imp = info.imports.get(last);
      const from = imp?.orig && imp.moduleRel ? infoOf(imp.moduleRel) : null;
      if (from && imp.orig === 'urlpatterns') return [{ type: 'module', rel: imp.moduleRel, x, prefix: '' }];
      const there = from && listed(imp.orig, from, Infinity, seen, depth);
      if (there) return there;
    } else {
      const from = moduleOf(parts.slice(0, -1), info);
      if (from && last === 'urlpatterns') return [{ type: 'module', rel: from.rel, x, prefix: '' }];
      const there = from && listed(last, from, Infinity, seen, depth);
      if (there) return there;
    }
    const module = resolveChain(parts, info);
    if (module.kind === 'module') return [{ type: 'module', rel: module.rel, x, prefix: '' }];
    return last === 'urls' ? [{ type: 'router', parts: parts.slice(0, -1), x, prefix: '' }] : unknown();
  };
  /** What a name of a module holds at a place in it, from all that is assigned and added to it; null when it is not set there */
  const listed = (name, info, at, seen = new Set(), depth = 0) => {
    const ops = (assigns(info).get(name) || []).filter(o => o.at < at && !(at >= o.from && at < o.to && o.op === '='));
    if (!ops.length && !(name === 'urlpatterns' && info.starImports.length)) return null;
    let all = [];
    if (name === 'urlpatterns' && ops[0]?.op !== '=') for (const rel of info.starImports) if (rel && infoOf(rel) && assigns(infoOf(rel)).has(name)) all.push({ type: 'module', rel, x: ops[0] ? range(info, ops[0].from, ops[0].to) : range(info, 0, 0), prefix: '' });
    for (const o of ops) {
      const key = `${info.rel}#${name}#${o.at}`;
      if (seen.has(key)) continue;
      seen.add(key);
      if (o.op === '=' && !o.indent) all = [];
      const x = range(info, o.from, o.to);
      const rounds = o.loop ? (elements(range(info, o.loop.from, o.loop.to)) || [null]).map(item => bindNames(o.loop.names, item, null)) : [null];
      for (const vars of rounds) all.push(...expand({ ...x, vars }, depth + 1, seen));
      seen.delete(key);
    }
    return all;
  };

  /** NetBox and its plugins: @register_model_view(Site, 'edit', path='edit', detail=True) */
  let registry = null;
  const registered = (call, x) => {
    const [app, model] = call.args.filter(a => !keyed(a)).map(a => textOf(a));
    if (!app || !model) return null;
    if (!registry) {
      registry = [];
      for (const rel of pyRels) {
        const info = infoOf(rel);
        if (!info?.skeleton.includes('@register_model_view')) continue;
        for (const cls of info.classes.values()) for (const d of cls.decorators || []) {
          if (d.name.split('.').pop() !== 'register_model_view') continue;
          const at = range(info, d.index, d.index + 2000);
          const open = at.skel.indexOf('(');
          const args = split(at, COMMA, open + 1, balancedRange(at.skel, open, at.skel.length)[1]);
          const get = (key, n) => args.find(a => keyed(a)?.[1] === key) || (args[n] && !keyed(args[n]) ? args[n] : null);
          const say = (a) => (a ? textOf(valueOf(a)) : null);
          const name = say(get('name', 1)) || '';
          registry.push({ model: args[0]?.skel.split('.').pop().toLowerCase(), app: rel.split('/').slice(0, -1), path: get('path', 2) ? say(get('path', 2)) ?? UNREAD : name, detail: !/^False$/.test(valueOf(get('detail', 3) || { skel: 'True' }).skel), cls, info, index: d.index });
        }
      }
    }
    const detail = !call.args.some(a => /^detail\s*=\s*False$/.test(a.skel));
    const all = registry.filter(r => r.model === model.toLowerCase() && r.app.includes(app) && r.detail === detail);
    return all.length ? all.map(r => ({ type: 'view', route: r.path ? `${r.path}/` : '', cls: r.cls, x: { ...x, info: r.info, index: r.index }, prefix: '' })) : null;
  };

  return { expand, listed, textOf, elements, part, split, inside, callOf, valueOf, keyed, range, has: (info) => assigns(info).has('urlpatterns') };
}

/** A re_path() pattern as an inventory path: anchors dropped, groups as <name>. */
export function regexPath(pattern) {
  let out = '';
  const read = (from, to) => {
    let text = '';
    for (let i = from; i < to; i++) {
      const ch = pattern[i];
      if (ch === '\\') { const next = pattern[++i]; text += /[dwsDWS]/.test(next) ? '\u0000' : /[AZbB]/.test(next) ? '' : next; continue; }
      if (ch === '^' || ch === '$') continue;
      if (ch === '[') { let j = i + 1; if (pattern[j] === '^') j++; if (pattern[j] === ']') j++; while (j < to && pattern[j] !== ']') j += pattern[j] === '\\' ? 2 : 1; text += '\u0000'; i = j; continue; }
      if (ch === '<' && pattern.startsWith('<dynamic>', i)) { text += '<dynamic>'; i += 8; continue; }
      if (ch === '(') {
        let depth = 0;
        let j = i;
        for (; j < to; j++) { if (pattern[j] === '\\') { j++; continue; } if (pattern[j] === '[') { j++; if (pattern[j] === '^') j++; if (pattern[j] === ']') j++; while (j < to && pattern[j] !== ']') j += pattern[j] === '\\' ? 2 : 1; continue; } if (pattern[j] === '(') depth++; else if (pattern[j] === ')' && --depth === 0) break; }
        const name = /^\(\?P<(\w+)>/.exec(pattern.slice(i));
        if (name) text += `<${name[1]}>`;
        else if (/^\(\?[=!<i]/.test(pattern.slice(i))) text += '';
        else { const plain = pattern.startsWith('(?:', i); const inner = read(i + (plain ? 3 : 1), j); text += /\|/.test(pattern.slice(i, j)) ? (/^[\w|-]+$/.test(pattern.slice(i + (plain ? 3 : 1), j)) ? `<${pattern.slice(i + (plain ? 3 : 1), j)}>` : '\u0000') : plain || /</.test(inner) ? inner : '\u0000'; }
        i = j;
        continue;
      }
      if (ch === '.') { text += /[*+?]/.test(pattern[i + 1] || '') ? '\u0000' : '.'; continue; }
      if (ch === '?' || ch === '*' || ch === '+') continue;
      if (ch === '{') { const end = pattern.indexOf('}', i); if (end !== -1 && /^\{[\d,]+\}$/.test(pattern.slice(i, end + 1))) { i = end; continue; } }
      text += ch;
    }
    return text;
  };
  out = read(0, pattern.length);
  return out.replace(/\u0000+/g, '<value>');
}

const AUTH_VIEWS = 'django.contrib.auth.views.';
const ALLAUTH = 'allauth.account.views.';
/** URL confs that come with packages: path, view, methods */
export const LIBRARY_URLS = {
  'django.contrib.auth.urls': [
    ['login/', `${AUTH_VIEWS}LoginView`, ['GET', 'POST']], ['logout/', `${AUTH_VIEWS}LogoutView`, ['POST']],
    ['password_change/', `${AUTH_VIEWS}PasswordChangeView`, ['GET', 'POST']], ['password_change/done/', `${AUTH_VIEWS}PasswordChangeDoneView`, ['GET']],
    ['password_reset/', `${AUTH_VIEWS}PasswordResetView`, ['GET', 'POST']], ['password_reset/done/', `${AUTH_VIEWS}PasswordResetDoneView`, ['GET']],
    ['reset/<uidb64>/<token>/', `${AUTH_VIEWS}PasswordResetConfirmView`, ['GET', 'POST']], ['reset/done/', `${AUTH_VIEWS}PasswordResetCompleteView`, ['GET']]
  ],
  'rest_framework.urls': [['login/', `${AUTH_VIEWS}LoginView`, ['GET', 'POST']], ['logout/', `${AUTH_VIEWS}LogoutView`, ['POST']]],
  'allauth.account.urls': [
    ['login/', `${ALLAUTH}LoginView`, ['GET', 'POST']], ['logout/', `${ALLAUTH}LogoutView`, ['GET', 'POST']], ['signup/', `${ALLAUTH}SignupView`, ['GET', 'POST']],
    ['email/', `${ALLAUTH}EmailView`, ['GET', 'POST']], ['confirm-email/<key>/', `${ALLAUTH}ConfirmEmailView`, ['GET', 'POST']],
    ['password/change/', `${ALLAUTH}PasswordChangeView`, ['GET', 'POST']], ['password/set/', `${ALLAUTH}PasswordSetView`, ['GET', 'POST']],
    ['password/reset/', `${ALLAUTH}PasswordResetView`, ['GET', 'POST']], ['password/reset/key/<uidb36>-<key>/', `${ALLAUTH}PasswordResetFromKeyView`, ['GET', 'POST']]
  ]
};
LIBRARY_URLS['allauth.urls'] = LIBRARY_URLS['allauth.account.urls'];
