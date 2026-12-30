import { getCode } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';
import { classNameIn } from './phpSource.js';

/**
 * What PHP expressions stand for where routes are registered: variables, constants, properties and
 * short methods are followed to what they were set to. A scope is { file, cls, vars }; vars holds
 * { e, scope } for every variable whose value was seen. A part that cannot be told reads '{…}'.
 */
const GAP = '{…}';

export function createPhpValues(php) {
  // ── constants: define('X', 'a' . Y), const X = 'a'; ──
  let constants = null;
  const constant = (name, file, depth = 0) => {
    if (!constants) {
      constants = new Map();
      for (const f of php.files) {
        const code = getCode(f) || '';
        if (!/\bdefine\s*\(|^const\s/m.test(code)) continue;
        for (const m of code.matchAll(/\bdefine\s*\(\s*['"]([\w\\]+)['"]\s*,\s*([^;]{1,300}?)\)\s*;|^const\s+(\w+)\s*=\s*([^;]{1,300});/gm)) {
          const key = m[1] || m[3];
          if (!constants.has(key)) constants.set(key, []);
          constants.get(key).push({ file: f, said: (m[2] || m[4]).trim() });
        }
      }
    }
    const all = constants.get(name.split('\\').pop()) || [];
    const own = all.find(c => c.file === file) || (new Set(all.map(c => c.said)).size === 1 ? all[0] : null);
    if (!own || depth > 5) return null;
    const parts = own.said.match(/'[^']*'|"[^"$]*"|\b[A-Za-z_]\w*\b|\.|\S/g) || [];
    let out = '';
    for (const [i, p] of parts.entries()) {
      if (i % 2) { if (p !== '.') return null; continue; }
      const part = /^['"]/.test(p) ? p.slice(1, -1) : /^[A-Za-z_]\w*$/.test(p) ? constant(p, own.file, depth + 1) : null;
      if (part === null) return null;
      out += part;
    }
    return parts.length ? out : null;
  };

  // ── properties set in the constructor ──
  const madeOf = (cls, depth = 0) => {
    if (!cls || depth > 6) return new Map();
    if (cls.set) return cls.set;
    cls.set = new Map();
    const made = cls.methods.get('__construct');
    const from = cls.parent ? madeOf(php.classOf(cls.parent, cls.file), depth + 1) : new Map();
    if (!made || /parent::__construct/.test(php.open(cls.file).text)) for (const [k, v] of from) cls.set.set(k, v);
    const vars = new Map();
    for (const { e } of made ? php.bodyOf(cls.file, made) : []) {
      if (e?.k !== 'assign') continue;
      const value = { e: e.r, scope: { file: cls.file, cls, vars: new Map(vars) } };
      if (e.l.k === 'var') vars.set(e.l.name, value);
      else if (e.l.k === 'prop' && e.l.obj.name === 'this') cls.set.set(e.l.name, value);
    }
    return cls.set;
  };
  /** The properties an object has after new X(...args): Map of name -> { e, scope } */
  const made = (cls, args, scope) => {
    const found = php.methodOf(cls, '__construct');
    if (!found.method) return madeOf(cls);
    const out = new Map(madeOf(cls));
    const vars = bind(found.method.params, args, scope, found.cls.file);
    for (const p of found.method.params) if (p.promoted && vars.get(p.name)) out.set(p.name, vars.get(p.name));
    const inner = { file: found.cls.file, cls, vars };
    for (const { e } of php.bodyOf(found.cls.file, found.method)) if (e?.k === 'assign' && e.l.k === 'prop' && e.l.obj.name === 'this') out.set(e.l.name, follow(e.r, inner));
    return out;
  };
  const classIn = (e, scope) => {
    if (e.k === 'name') return /^(?:self|static)$/i.test(e.v) ? scope.cls : /^parent$/i.test(e.v) ? (scope.cls?.parent ? php.classOf(scope.cls.parent, scope.cls.file) : null) : php.classOf(php.resolve(scope.file, e.v), scope.file);
    return e.k === 'var' && e.name === 'this' ? scope.cls : null;
  };
  const constOf = (cls, name, depth = 0) => {
    if (!cls || depth > 6) return null;
    if (cls.consts.get(name)) return { e: cls.consts.get(name), scope: { file: cls.file, cls, vars: new Map() } };
    for (const t of [...cls.traits, cls.parent, ...cls.interfaces]) { const found = t && constOf(php.classOf(t, cls.file), name, depth + 1); if (found) return found; }
    return null;
  };

  /** The expression a name stands for in the end, with the scope it has to be read in */
  const follow = (e, scope, depth = 0) => {
    const at = { e, scope };
    if (!e || depth > 12) return at;
    const on = (next) => next ? follow(next.e, next.scope, depth + 1) : at;
    if (e.k === 'var') return on(scope.vars.get(e.name));
    if (e.k === 'un' && e.op === 'cast') return follow(e.e, scope, depth + 1);
    if (e.k === 'assign') return follow(e.r, scope, depth + 1);
    if (e.k === 'const' && e.name !== 'class') return on(constOf(classIn(e.cls, scope), e.name));
    if (e.k === 'prop' || e.k === 'sprop') {
      const cls = classIn(e.k === 'prop' ? e.obj : e.cls, scope);
      if (!cls || !e.name) return at;
      const made = madeOf(cls).get(e.name);
      if (made) return on(made);
      const prop = php.propOf(cls, e.name);
      return prop?.value ? on({ e: prop.value, scope: { file: prop.cls.file, cls, vars: new Map() } }) : at;
    }
    if ((e.k === 'mcall' || e.k === 'scall') && e.name) {
      const cls = classIn(e.k === 'mcall' ? e.obj : e.cls, scope);
      const found = cls ? php.methodOf(cls, e.name) : {};
      const last = found.method && php.bodyOf(found.cls.file, found.method);
      return last?.length === 1 && last[0].s === 'return' && last[0].e ? on({ e: last[0].e, scope: { file: found.cls.file, cls, vars: bind(found.method.params, e.args, scope, found.cls.file) } }) : at;
    }
    if (e.k === 'idx' && e.i) {
      const o = follow(e.obj, scope, depth + 1);
      const key = text(e.i, scope, depth + 1);
      const item = o.e.k === 'arr' && key !== null ? o.e.items.find(i => i.key && text(i.key, o.scope, depth + 1) === key) : null;
      return item ? follow(item.value, o.scope, depth + 1) : at;
    }
    if (e.k === 'call' && e.fn.k === 'name' && /^\\?(?:untrailingslashit|trailingslashit|esc_\w+|trim|ltrim|rtrim|strtolower|apply_filters|array_values|array_filter|array_unique)$/i.test(e.fn.v)) {
      const n = /apply_filters$/i.test(e.fn.v) ? 1 : 0;
      return e.args[n] ? follow(e.args[n].e, scope, depth + 1) : at;
    }
    return at;
  };
  const bind = (params, args, scope, file) => {
    const vars = new Map();
    params.forEach((p, i) => { const a = args.find(x => x.name === p.name)?.e || (args[i] && !args[i].name ? args[i].e : null); if (a) vars.set(p.name, { e: a, scope }); else if (p.value) vars.set(p.name, { e: p.value, scope: { file, cls: null, vars: new Map() } }); });
    return vars;
  };

  /** The text of an expression, null when nothing about it is known */
  const text = (e, scope, depth = 0) => {
    if (!e || depth > 12) return null;
    const { e: x, scope: s } = follow(e, scope, depth);
    if (x.k === 'str') {
      if (x.v !== null) return x.v;
      return x.raw.replace(/\{?\$(\w+)(?:->(\w+)|\[['"]?(\w+)['"]?\])?\}?|\{\$[^}]*\}/g, (m, name, prop, key) => {
        if (!name) return GAP;
        const v = { k: 'var', name, at: x.at };
        return text(prop ? { k: 'prop', obj: v, name: prop, at: x.at } : key ? { k: 'idx', obj: v, i: { k: 'str', v: key }, at: x.at } : v, s, depth + 1) ?? GAP;
      });
    }
    if (x.k === 'num') return String(x.v);
    if (x.k === 'bin' && x.op === '.') { const a = text(x.l, s, depth + 1); const b = text(x.r, s, depth + 1); return a === null && b === null ? null : (a ?? GAP) + (b ?? GAP); }
    if (x.k === 'name') return /^__DIR__$/i.test(x.v) ? './' + relOf(s.file).replace(/\\/g, '/').replace(/\/?[^/]*$/, '') : constant(x.v, s.file);
    if (x.k === 'const' && x.name === 'class') return classNameIn(php, s.file, x);
    if (x.k === 'call' && x.fn.k === 'name') {
      const name = x.fn.v.split('\\').pop().toLowerCase();
      if (name === 'constant') return constant(text(x.args[0]?.e, s, depth + 1) || '', s.file);
      const first = text(x.args[0]?.e, s, depth + 1);
      if (name === 'sprintf' && first !== null) { let n = 0; return first.replace(/%(?:\d+\$)?[sd]/g, () => text(x.args[++n]?.e, s, depth + 1) ?? GAP); }
      if (name === 'dirname') return first === null ? null : first.replace(/\/?[^/]*$/, '');
      if (name === 'implode' || name === 'join') { const all = list(x.args[1]?.e, s); return all && first !== null ? all.map(i => text(i.e, i.scope, depth + 1) ?? GAP).join(first) : null; }
    }
    return null;
  };

  /** The items of an array, those of array_merge() and + together: [{ key, e, scope }], or null */
  const list = (e, scope) => {
    if (!e) return null;
    const { e: x, scope: s } = follow(e, scope);
    if (x.k === 'arr') return x.items.flatMap(i => i.spread ? list(i.value, s) || [] : [{ key: i.key ? text(i.key, s) ?? GAP : null, e: i.value, scope: s }]);
    const parts = x.k === 'call' && /^\\?(?:array_merge|array_replace|wp_parse_args)$/i.test(x.fn.v || '') ? x.args.map(a => a.e) : x.k === 'bin' && x.op === '+' ? [x.l, x.r] : null;
    const all = parts?.map(p => list(p, s));
    return all?.some(Boolean) ? all.flatMap(a => a || []) : null;
  };

  /**
   * Goes through statements in the order they run. visit(call, scope) sees every call; it answers true
   * when it has dealt with the arguments itself.
   */
  const walk = (body, scope, visit) => {
    const branch = (list, vars = scope.vars) => { const s = { ...scope, vars: new Map(vars) }; walk(list || [], s, visit); return s.vars; };
    const settle = (sides) => { for (const side of sides) for (const [k, v] of side) if (scope.vars.get(k)?.e !== v.e) { if (scope.vars.has(k) || sides.length > 1) scope.vars.delete(k); else scope.vars.set(k, v); } };
    for (const s of body || []) {
      if (s.s === 'expr' || s.s === 'return') look(s.e, scope, visit);
      else if (s.s === 'if') { look(s.cond, scope, visit); settle([branch(s.then), ...(s.other ? [branch(s.other)] : [])]); } else if (s.s === 'try') { settle([branch(s.body), ...s.catches.map(c => branch(c.body))]); walk(s.last, scope, visit); } else if (s.s === 'block') walk(s.body, scope, visit);
      else if (s.s === 'switch') settle(s.cases.map(c => branch(c.body)));
      else if (s.s === 'loop') {
        const over = s.as && s.head?.length === 1 ? list(s.head[0], scope) : null;
        for (const h of s.head || []) look(h, scope, visit);
        const name = s.as?.k === 'var' ? s.as.name : null;
        const key = s.key?.k === 'var' ? s.key.name : null; // foreach ($all as $key => $name)
        if (over && name && over.length <= 200) for (const i of over) { const vars = new Map(scope.vars).set(name, i); if (key) vars.set(key, { e: { k: 'str', v: i.key ?? GAP }, scope }); branch(s.body, vars); }
        else { const vars = new Map(scope.vars); if (name) vars.delete(name); if (key) vars.delete(key); settle([branch(s.body, vars)]); }
      }
    }
  };
  const look = (e, scope, visit) => {
    if (!e || typeof e !== 'object') return;
    if (e.k === 'assign') {
      look(e.r, scope, visit);
      if (e.l.k === 'var') {
        if (e.op === '.=') scope.vars.set(e.l.name, { e: { k: 'str', v: (text(e.l, scope) ?? GAP) + (text(e.r, scope) ?? GAP), at: e.at }, scope });
        else scope.vars.set(e.l.name, { e: e.r, scope: { ...scope, vars: new Map(scope.vars) } });
      }
      return;
    }
    if (e.k === 'call' || e.k === 'mcall' || e.k === 'scall' || e.k === 'new') {
      if (e.k !== 'new' && visit(e, scope)) return;
      if (e.k === 'mcall') look(e.obj, scope, visit);
      for (const a of e.args || []) look(a.e, scope, visit);
      return;
    }
    if (e.k === 'fn') { walk(e.body, { ...scope, vars: new Map(scope.vars) }, visit); return; }
    if (e.k === 'arr') { for (const i of e.items) look(i.value, scope, visit); return; }
    for (const part of [e.e, e.l, e.r, e.c, e.a, e.b, e.obj]) look(part, scope, visit);
  };

  /** What a callable stands for: { file, cls, params, body, name } or { name } when its code is not here */
  const callable = (e, scope) => {
    if (!e) return null;
    const { e: x, scope: s } = follow(e, scope);
    const ofClass = (cls, name) => { const found = cls ? php.methodOf(cls, name) : {}; return found.method ? { file: found.cls.file, cls, params: found.method.params, body: php.bodyOf(found.cls.file, found.method), name, at: found.method.at } : { name, outside: found.outside }; };
    const byName = (name) => {
      if (name.includes('::')) { const [c, m] = name.split('::'); return ofClass(php.classOf(c.replace(/^\\/, ''), s.file), m); }
      const fn = php.functionOf(name, s.file);
      return fn ? { file: fn.file, cls: null, params: fn.params, body: php.bodyOf(fn.file, fn), name, at: fn.at } : { name };
    };
    if (x.k === 'fn') return { file: s.file, cls: s.cls, params: x.params, body: x.body, name: 'closure', at: x.at };
    if (x.k === 'str' && x.v) return byName(x.v);
    if (x.k === 'arr' && x.items.length === 2) {
      const name = text(x.items[1].value, s);
      if (!name || name.includes(GAP)) return { name: 'callback' };
      const { e: o, scope: os } = follow(x.items[0].value, s);
      const full = o.k === 'str' ? o.v : o.k === 'name' && /^__CLASS__$/i.test(o.v) ? null : o.k === 'new' && o.cls?.k === 'name' ? php.resolve(os.file, o.cls.v) : classNameIn(php, os.file, o);
      const own = (o.k === 'var' && o.name === 'this') || (o.k === 'name' && /^__CLASS__$/i.test(o.v)) || (o.k === 'const' && o.name === 'class' && /^(?:self|static)$/i.test(o.cls.v || ''));
      return ofClass(own ? os.cls : full ? php.classOf(full.replace(/^\\/, ''), os.file) : null, name);
    }
    if (x.k === 'new' && x.cls?.k === 'name') return ofClass(php.classOf(php.resolve(s.file, x.cls.v), s.file), '__invoke');
    if (x.k === 'const' && x.name === 'class') return ofClass(php.classOf(classNameIn(php, s.file, x), s.file), '__invoke');
    if (x.k === 'mcall' && x.args.first && x.obj.name === 'this') return ofClass(s.cls, x.name);
    if (x.k === 'scall' && x.args.first) return ofClass(classIn(x.cls, s), x.name);
    if (x.k === 'call' && x.args.first && x.fn.k === 'name') return byName(x.fn.v);
    return { name: 'callback' };
  };
  /** The project file that require __DIR__ . '/../routes.php' stands for */
  const fileOf = (path) => {
    if (!path || !/\.php$/i.test(path)) return null;
    const near = path.startsWith('./');
    const parts = [];
    for (const p of path.split(GAP).pop().split('/')) { if (p === '..') parts.pop(); else if (p && p !== '.') parts.push(p); }
    const want = parts.join('/').toLowerCase();
    const all = php.files.filter(f => { const rel = relOf(f).replace(/\\/g, '/').toLowerCase(); return near && !path.includes(GAP) ? rel === want : `/${rel}`.endsWith(`/${want}`); });
    return all.length === 1 || near ? all[0] || null : null;
  };
  return { follow, text, list, walk, bind, callable, constOf, made, fileOf };
}
