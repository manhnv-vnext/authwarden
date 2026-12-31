import { getCode, isTestSource, lineAt } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';
import { createPhpCaller } from './phpCaller.js';
import { phpProject } from './phpSource.js';
import { createPhpValues } from './phpValues.js';
import { createReporter, joinUrl } from './report.js';

/**
 * WordPress plugins and themes: register_rest_route() with its permission_callback, and the actions
 * wp_ajax_*, wp_ajax_nopriv_*, wc_ajax_* and admin_post_*. A permission_callback counts for what it says
 * to somebody who has not signed in, not for being there.
 */
const REST_FIX = "Give the route a permission_callback that checks the caller, e.g. 'permission_callback' => fn () => current_user_can('edit_posts').";
const HOOK_FIX = 'Remove the nopriv hook, or check the caller in the handler, e.g. with current_user_can().';
const METHODS = { READABLE: ['GET'], CREATABLE: ['POST'], EDITABLE: ['POST', 'PUT', 'PATCH'], DELETABLE: ['DELETE'], ALLMETHODS: ['ANY'] };
const REGISTERS = /\bregister_rest_route\s*\(/;
const HOOKS = /\badd_action\s*\(\s*(?:'|"|\$|\w+\s*\.)[^,;]*\b(?:(?:wp|wc)_ajax_|admin_post_)/;
const HOOK = /^(wp_ajax|wc_ajax|admin_post)_(nopriv_)?(.+)$/;
const GAP = '{…}';

/** '/books/(?P<id>\d+)' -> '/books/{id}' */
export function pathOfPattern(pattern) {
  const inside = (text) => {
    let out = '';
    for (let i = 0; i < text.length;) {
      if (text.startsWith(GAP, i)) { out += GAP; i += GAP.length; continue; }
      const c = text[i];
      if (c === '\\') { out += /[dws]/i.test(text[i + 1] || '') ? '{}' : text[i + 1] || ''; i += 2; continue; }
      if (c === '[') { i = skip(text, i, '[', ']'); out += '{}'; continue; }
      if (c === '(') {
        const end = skip(text, i, '(', ')');
        const said = text.slice(i + 1, end - 1);
        const named = /^\?P?<(\w+)>/.exec(said);
        out += named ? `{${named[1]}}` : /^\?:/.test(said) && !said.includes('|') ? inside(said.slice(2)) : '{}';
        i = end;
        continue;
      }
      if (/[?*+^$]/.test(c)) { i++; continue; }
      if (c === '{' && /^\{\d*,?\d*\}/.test(text.slice(i))) { i = text.indexOf('}', i) + 1; continue; }
      out += c;
      i++;
    }
    return out;
  };
  return inside(pattern).replace(/(?:\{\}){2,}/g, '{}').replace(/\{\}/g, GAP);
}
function skip(text, i, open, close) {
  for (let depth = 0; i < text.length; i++) {
    if (text[i] === '\\') { i++; continue; }
    if (text[i] === open) depth++;
    else if (text[i] === close && --depth === 0) return i + 1;
  }
  return text.length;
}

export function scanWordpress(files, ctx) {
  const { route, findings } = createReporter(ctx);
  const uses = (f) => /\.php$/i.test(relOf(f)) && !isTestSource(relOf(f)) && (REGISTERS.test(getCode(f) || '') || HOOKS.test(getCode(f) || ''));
  if (!files.some(uses)) return findings;
  const php = phpProject(files);
  const values = createPhpValues(php);
  const { text, list, callable } = values;
  const filters = new Map(); // name -> [{ file, at }]
  for (const f of php.files) if (!isTestSource(relOf(f))) for (const m of (getCode(f) || '').matchAll(/\badd_filter\s*\(\s*['"]([\w./-]+)['"]/g)) {
    // added for the time of one call and taken away again
    if (new RegExp(`\\bremove_filter\\s*\\(\\s*['"]${m[1].replace(/[.]/g, '\\.')}['"]`).test(getCode(f))) continue;
    if (!filters.has(m[1])) filters.set(m[1], []); filters.get(m[1]).push({ file: f, at: m.index });
  }
  const read = new Map();
  const filtersOf = (name) => {
    if (!name) return null;
    if (!read.has(name)) read.set(name, (filters.get(name) || []).map(({ file, at }) => {
      const e = php.expressionAt(file, at);
      const around = [...php.classes.values()].flat().filter(c => c.file === file && c.at < at).sort((a, b) => b.at - a.at)[0];
      return e?.k === 'call' && e.args[1] ? callable(e.args[1].e, { file, cls: around ? php.classOf(around.full, file) : null, vars: new Map() }) : { name: '' };
    }));
    return read.get(name);
  };
  const caller = createPhpCaller(php, { extraAuth: ctx.project?.extraAuth || null, wordpress: { filters: filtersOf }, lenient: true });

  const routes = [];
  const hooks = [];
  const names = new Set(['register_rest_route', 'add_action']); // and the functions and methods that wrap them
  const wrappers = new Map(); // body -> whether it registers what it is given
  const wraps = (file, params, body) => {
    if (!wrappers.has(body)) {
      let given = false;
      const mine = new Set(params.map(p => p.name));
      const mentions = (e, depth = 0) => Boolean(e) && typeof e === 'object' && depth < 9 && ((e.k === 'var' && mine.has(e.name)) || (e.k === 'str' && e.v === null && [...e.raw.matchAll(/\$(\w+)/g)].some(m => mine.has(m[1]))) || Object.values(e).some(v => (Array.isArray(v) ? v.some(x => mentions(x, depth + 1)) : v?.k && mentions(v, depth + 1))));
      if (mine.size) values.walk(body, { file, cls: null, vars: new Map() }, (e) => { if (e.k === 'call' && names.has(e.fn.v)) given = given || e.args.some(a => a.e.k !== 'fn' && mentions(a.e.k === 'arr' ? { e: null, items: a.e.items.map(i => i.value) } : a.e)); return false; });
      wrappers.set(body, given);
    }
    return wrappers.get(body);
  };

  const visitor = (depth, from) => (e, scope) => {
    if (e.k === 'call' && e.fn.k === 'name') {
      const name = e.fn.v.replace(/^\\/, '');
      if (name === 'register_rest_route') { rest(e, scope, from); return true; }
      if (name === 'add_action') { hook(e, scope, from); return false; }
      const fn = depth < 4 ? php.functionOf(name, scope.file) : null;
      if (fn) enter(fn.file, null, fn.params, php.bodyOf(fn.file, fn), e, scope, depth);
      return false;
    }
    if ((e.k === 'mcall' || e.k === 'scall') && e.name && depth < 4) {
      const cls = e.k === 'mcall' ? (e.obj.name === 'this' ? scope.cls : null) : e.cls.k === 'name' ? (/^(?:self|static|parent)$/i.test(e.cls.v) ? scope.cls : php.classOf(php.resolve(scope.file, e.cls.v), scope.file)) : null;
      const found = cls ? php.methodOf(cls, e.name) : {};
      if (found.method) enter(found.cls.file, cls, found.method.params, php.bodyOf(found.cls.file, found.method), e, scope, depth);
    }
    return false;
  };
  const enter = (file, cls, params, body, e, scope, depth) => {
    if (!params.length || !uses(file) || !wraps(file, params, body)) return;
    values.walk(body, { file, cls, vars: values.bind(params, e.args, scope, file) }, visitor(depth + 1, { file: scope.file, at: e.at }));
  };

  const methodsOf = (e, scope) => {
    if (!e) return ['GET'];
    const { e: x, scope: s } = values.follow(e, scope);
    if (x.k === 'const' && METHODS[x.name]) return METHODS[x.name];
    if (x.k === 'arr') return x.items.flatMap(i => methodsOf(i.value, s));
    const said = text(x, s);
    return said && !said.includes(GAP) ? said.toUpperCase().split(/[\s,|]+/).filter(Boolean) : ['ANY'];
  };
  const rest = (e, scope, from) => {
    const [space, path, options] = e.args.map(a => a.e);
    const front = text(space, scope);
    const back = text(path, scope);
    if (front === null && back === null) return;
    const items = list(options, scope);
    const single = items?.some(i => i.key === 'callback' || i.key === 'methods');
    const ends = !items ? [null] : single ? [items] : items.filter(i => i.key === null || /^\d+$/.test(i.key)).map(i => list(i.e, i.scope));
    const url = joinUrl('wp-json', pathOfPattern(front ?? GAP), pathOfPattern(back ?? GAP));
    ends.forEach((end, n) => {
      const get = (key) => end?.filter(i => i.key === key).pop() || null;
      const at = !single && items && items.filter(i => i.key === null || /^\d+$/.test(i.key))[n]?.scope.file === scope.file ? items.filter(i => i.key === null || /^\d+$/.test(i.key))[n].e.at : e.at;
      const methods = get('methods');
      routes.push({ file: from?.file || scope.file, at: from?.at ?? at ?? e.at, methods: end ? methodsOf(methods?.e, methods?.scope) : ['ANY'], path: url, read: Boolean(end), permission: get('permission_callback'), callback: get('callback'), scope });
    });
  };
  const hook = (e, scope, from) => {
    const name = text(e.args[0]?.e, scope);
    const m = name && HOOK.exec(name);
    if (m && e.args[1]) hooks.push({ file: from?.file || scope.file, at: from?.at ?? e.at, kind: m[1], open: Boolean(m[2]) || m[1] === 'wc_ajax', name: m[3], callback: e.args[1].e, scope });
  };

  // ── every place routes are registered ──
  const heirs = new Map(); // full name -> classes that extend it
  for (const all of php.classes.values()) for (const c of all) {
    if (c.kind !== 'class' || !/\bextends\b/.test((getCode(c.file) || '').slice(c.at, c.at + 200))) continue;
    const cls = php.classOf(c.full, c.file);
    if (cls?.parent) { const key = cls.parent.toLowerCase(); if (!heirs.has(key)) heirs.set(key, []); heirs.get(key).push(cls); }
  }
  const heirsOf = (cls, depth = 0) => depth > 5 ? [] : (heirs.get(cls.full.toLowerCase()) || []).flatMap(h => [h, ...heirsOf(h, depth + 1)]);
  for (const file of php.files) {
    if (!uses(file)) continue;
    ctx.routedFiles?.add(file);
    const code = getCode(file);
    values.walk(php.statements(file), { file, cls: null, vars: new Map() }, visitor(0, null));
    for (const all of php.functions.values()) for (const f of all) {
      if (f.file !== file) continue;
      const fn = php.functionOf(f.name, file);
      if (fn?.file !== file) continue;
      const body = php.bodyOf(file, fn);
      if (!wraps(file, fn.params, body)) values.walk(body, { file, cls: null, vars: new Map() }, visitor(0, null));
    }
    for (const all of php.classes.values()) for (const c of all) {
      if (c.file !== file) continue;
      const cls = php.classOf(c.full, file);
      if (!cls || cls.file !== file) continue;
      const bare = /\babstract\s+class\s+$/.test(code.slice(Math.max(0, cls.at - 40), cls.at));
      for (const method of cls.methods.values()) {
        const from = method.at;
        const next = Math.min(...[...cls.methods.values()].map(m => m.at).filter(at => at > from), code.length);
        const said = code.slice(from, next);
        if (method.abstract || !/register_rest_route|add_action|->\w+\s*\(|::\w+\s*\(/.test(said)) continue;
        const body = php.bodyOf(file, method);
        if (wraps(file, method.params, body)) continue;
        // the classes that take the method over register the routes under their own names
        const own = REGISTERS.test(said) ? heirsOf(cls).filter(h => php.methodOf(h, method.name).method === method) : [];
        for (const as of [...(bare ? [] : [cls]), ...own]) values.walk(body, { file, cls: as, vars: new Map() }, visitor(0, null));
      }
    }
  }

  // ── who gets through ──
  const VISITORS = 'callers who have not signed in';
  const judge = (r) => {
    if (!r.read) return { auth: 'unknown', evidence: 'its options could not be read' };
    let state = null;
    let why = 'it has no permission_callback';
    if (r.permission) {
      const { e, scope } = values.follow(r.permission.e, r.permission.scope);
      if (e.k === 'str' && e.v === '__return_false') return { auth: 'protected', evidence: 'permission_callback __return_false' };
      const f = callable(e, scope);
      if (e.k === 'str' && e.v === '__return_true') why = 'permission_callback __return_true lets everybody through';
      else if (e.k === 'str' && e.v === 'is_user_logged_in') return { auth: 'protected', evidence: 'permission_callback is_user_logged_in' };
      else if (!f?.body) state = { auth: 'unknown', evidence: `permission_callback ${f?.name || ''}: ${f?.outside ? `it comes from ${f.outside.split('\\').pop()}, whose code is not in this project` : 'its code was not found'}` };
      else {
        const v = caller.permission(f.file, f.cls, f.params, f.body, r);
        if (v.state === 'refuses') return { auth: 'protected', evidence: `permission_callback ${f.name}` };
        if (v.state === 'partly') state = { auth: 'unknown', evidence: `permission_callback ${f.name}: ${v.why}` };
        else why = `permission_callback ${f.name} lets ${VISITORS} through`;
      }
    }
    const f = r.callback && callable(r.callback.e, r.callback.scope);
    if (f?.body) {
      const v = handled(f, r);
      if (v) return v;
    }
    return state || { auth: 'unprotected', evidence: why };
  };
  const handled = (f, r) => {
    const v = caller.handler(f.file, f.cls, f.params.map((p, i) => (i || p.type ? p : { ...p, type: '\\WP_REST_Request' })), f.body, r);
    if (v.state === 'stop') return { auth: 'protected', evidence: `check in ${f.name}()` };
    if (v.state === 'late') return { auth: 'unknown', evidence: `the check in ${f.name}() comes after the change on line ${v.line}` };
    return v.state === 'maybe' ? { auth: 'unknown', evidence: `${f.name}() asks about the caller, but ${v.why}` } : null;
  };
  const seen = new Set();
  for (const r of routes) {
    const line = lineAt(getCode(r.file), r.at);
    if (r.path.split('/').slice(2).every(p => p === GAP)) continue;
    const said = judge({ ...r, method: r.methods[0] });
    [...new Set(r.methods)].forEach((method, n) => {
      const id = `${method} ${r.path} ${relOf(r.file)}:${line}`;
      if (seen.has(id)) return;
      seen.add(id);
      route({ file: r.file, line, framework: 'WordPress', method, path: r.path, ...said, fix: REST_FIX, harmless: n > 0 });
    });
  }
  const open = new Set(hooks.filter(h => h.open).map(h => `${h.kind}|${h.name}`));
  for (const h of hooks) {
    if (h.name.replace(GAP, '') === '' || (!h.open && open.has(`${h.kind}|${h.name}`))) continue;
    const path = h.kind === 'wc_ajax' ? `/?wc-ajax=${h.name}` : `/wp-admin/${h.kind === 'wp_ajax' ? 'admin-ajax' : 'admin-post'}.php?action=${h.name}`;
    const line = lineAt(getCode(h.file), h.at);
    const f = callable(h.callback, h.scope);
    const code = f?.body ? (getCode(f.file) || '').slice(f.at, endOf(f.body)) : '';
    const method = /\$_POST\b|INPUT_POST/.test(code) ? 'POST' : /\$_GET\b|INPUT_GET/.test(code) ? 'GET' : 'ANY';
    const said = !h.open ? { auth: 'protected', evidence: `${h.kind}_${h.name}: WordPress only runs it for users who have signed in` }
      : !f?.body ? { auth: 'unknown', evidence: `its handler ${f?.name || ''} was not found` }
        : handled(f, { method, path }) || { auth: 'unprotected', evidence: `${h.kind === 'wc_ajax' ? 'a wc_ajax' : 'the nopriv'} hook runs it for ${VISITORS}` };
    route({ file: h.file, line, framework: 'WordPress', method, path, ...said, fix: HOOK_FIX, about: `/${h.name}`, mutates: /\$_(?:POST|FILES)\b|\b(?:update|delete|add)_\w+\s*\(|\bwp_(?:insert|update|delete|create|mail|set)\w*\s*\(|\$wpdb->(?:insert|update|delete|replace|query)\b/.test(code) });
  }
  return findings;
}

/** Offset behind the last thing of a list of statements */
function endOf(body) {
  let last = 0;
  const go = (x, depth) => {
    if (!x || typeof x !== 'object' || depth > 14) return;
    if (typeof x.at === 'number') last = Math.max(last, x.at + 60);
    for (const v of Array.isArray(x) ? x : Object.values(x)) if (v && typeof v === 'object') go(v, depth + 1);
  };
  go(body, 0);
  return last;
}
