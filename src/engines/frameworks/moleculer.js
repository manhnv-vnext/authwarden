import { getCode, getSkeleton, isTestSource, lineAt, readText, withPieces } from '../../utils/fileContext.js';
import { firstWrite } from '../helperAuth.js';
import { JS_EXTS, argsOf, functionAt, literalAt, methodAt, propertiesOf, relOf, skipSpace } from './jsSource.js';
import { createJsGuards } from './jsGuards.js';
import { createReporter, joinUrl } from './report.js';
import { stateOf } from './routerTree.js';

/**
 * Moleculer with moleculer-web: a gateway service has routes, whose aliases lead to actions of other services.
 *
 *   settings: { routes: [{ path: '/api', authorization: true, aliases: { 'POST orders': 'orders.create' }, autoAliases: true }] },
 *   methods: { async authorize(ctx, route, req) { ... } }
 *
 * autoAliases reads the `rest` of every action. authorize() often looks at the action that is asked for
 * (req.$action.auth === 'required'); that is filled in for each action before the method is judged.
 */
const REST = [['list', 'GET', ''], ['get', 'GET', '/:id'], ['create', 'POST', ''], ['update', 'PUT', '/:id'], ['patch', 'PATCH', '/:id'], ['remove', 'DELETE', '/:id']];
const CALLERS = ['ctx\\s*\\.\\s*meta\\s*\\??\\.\\s*(?:user|userId|userID|account|session)(?![\\w$])'];
const FIX = 'Set authorization: true on the route of the gateway, and let authorize() throw for a caller without a valid token.';

export function scanMoleculer(files, ctx) {
  const sources = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative));
  if (!sources.some(f => /['"]moleculer-web['"]/.test(getCode(f) || '')) && !files.some(f => f.name === 'package.json' && /"moleculer-web"\s*:/.test(readText(f) || ''))) return [];
  const guards = createJsGuards(ctx.project || null);
  const { names } = guards;
  const { route, findings } = createReporter(ctx);
  const cut = (file, p) => getSkeleton(file).slice(p.from, p.to).trim();
  const word = (file, p) => (p ? literalAt(getSkeleton(file), getCode(file), p.from, p.to) ?? names.textOf(file, p.from, p.to) : null);
  const objectAt = (file, from) => { const skel = getSkeleton(file); const at = skipSpace(skel, from); return skel[at] === '{' ? new Map(propertiesOf(skel, getCode(file), at).map(p => [p.key, p])) : null; };
  const inside = (file, p) => (p && !p.method ? objectAt(file, p.from) || (() => { const v = /^[\w$.]+$/.test(cut(file, p)) && names.valueOf(file, cut(file, p), p.from); return v && v.file === file ? objectAt(file, v.from) : null; })() : null);

  // ── services ──
  const services = [];
  for (const file of sources) {
    const skel = getSkeleton(file) || '';
    if (!/\b(?:actions|settings)\s*:\s*\{/.test(skel) || !/\bname\s*:/.test(skel)) continue;
    const places = [...skel.matchAll(/(?:\bmodule\.exports\s*=\s*|\bexport\s+default\s+|\b(?:createService|parseServiceSchema)\s*\(\s*|\bconst\s+[\w$]+\s*(?::[^=;]+)?=\s*)(?=\{)/g)].map(m => m.index + m[0].length);
    for (const at of places) {
      const props = objectAt(file, at);
      const name = word(file, props.get('name'));
      if (!name || !(props.has('actions') || props.has('settings') || props.has('mixins'))) continue;
      const settings = inside(file, props.get('settings'));
      const version = props.has('version') ? cut(file, props.get('version')).replace(/['"\s]/g, '') || word(file, props.get('version')) : null;
      const full = version ? `${/^\d/.test(version) ? 'v' : ''}${version}.${name}` : name;
      const rest = settings?.get('rest');
      const bases = rest ? (getSkeleton(file)[skipSpace(getSkeleton(file), rest.from)] === '[' ? argsOf(getSkeleton(file), skipSpace(getSkeleton(file), rest.from)).map(([a, b]) => word(file, { from: a, to: b })) : [word(file, rest)]).filter(x => x !== null) : [];
      const s = { file, at, name: full, bases: bases.length ? bases : [full.replace(/\./g, '/')], settings, methods: inside(file, props.get('methods')), actions: new Map(), gateway: Boolean(props.get('mixins') && settings && /['"]moleculer-web['"]/.test(getCode(file))) };
      for (const [key, p] of inside(file, props.get('actions')) || []) {
        if (key === '...') continue;
        const own = p.method || functionAt(getSkeleton(file), p.from) ? null : objectAt(file, p.from);
        if (/^false$/.test(cut(file, p)) || /^(?:private|protected)$/.test(word(file, own?.get('visibility')) || '')) continue;
        s.actions.set(key, { file, service: s, name: `${full}.${key}`, props: own, run: own ? own.get('handler') : p, at: p.from });
      }
      services.push(s);
    }
  }
  const actions = new Map(services.flatMap(s => [...s.actions.values()].map(a => [a.name, a])));

  /** 'GET /:id', '/find', { method, path }, a list of these */
  const restOf = (file, p) => {
    const skel = getSkeleton(file);
    const at = skipSpace(skel, p.from);
    if (skel[at] === '[') return argsOf(skel, at).flatMap(([from, to]) => restOf(file, { from, to }));
    const o = objectAt(file, at);
    if (o) return [{ method: (word(file, o.get('method')) || 'ANY').toUpperCase(), path: word(file, o.get('path')), full: word(file, o.get('fullPath')) }];
    const said = word(file, p);
    if (said === null) return [];
    const m = /^(?:(\w+)\s+)?(\/?\S*)$/.exec(said.trim());
    return m ? [{ method: m[1] || 'ANY', path: m[2] || '/' }] : [];
  };

  const judged = new Map();
  /** authorize() or authenticate() of the gateway for one action */
  const gate = (gateway, name, action) => {
    const p = gateway.methods?.get(name);
    if (!p) return { state: 'other', label: `${name}() of the gateway, which was not found` };
    const facts = action?.props ? [...action.props].filter(([k]) => !/^(?:handler|params|rest|cache)$/.test(k)) : [];
    const key = `${relOf(gateway.file)}:${p.from}:${facts.map(([k, v]) => `${k}=${getCode(action.file).slice(v.from, v.to)}`).join()}`;
    if (!judged.has(key)) {
      const line = lineAt(getCode(gateway.file), p.from);
      const said = (prop) => { const f = facts.find(([k]) => k === prop); return f ? getCode(action.file).slice(f[1].from, f[1].to).trim() : 'undefined'; };
      const ACTION = '(?:req\\s*\\.\\s*\\$action|(?:route|alias|action)\\s*\\.\\s*action|req\\s*\\.\\s*\\$endpoint\\s*\\.\\s*action)\\s*\\??\\.\\s*([\\w$]+)';
      const simple = /^(?:(['"])[^'"\\]*\1|true|false|null|undefined|\d+)$/;
      const plain = (v) => v.replace(/^(['"])([\s\S]*)\1$/, '$2');
      const falsy = (v) => /^(?:false|null|undefined|0|''|"")$/.test(v);
      const real = getCode(gateway.file);
      const view = getSkeleton(gateway.file);
      const pieces = [];
      for (const m of real.matchAll(new RegExp(`(!\\s*)?${ACTION}(?:\\s*(===?|!==?)\\s*((['"])[^'"\\n]*\\5|true|false|null|undefined))?(?=\\s*(?:\\)|&&|\\|\\|))`, 'g'))) {
        const value = said(m[2]);
        if (!simple.test(value) || view.startsWith(' ', m.index)) continue;
        const yes = m[3] ? (plain(value) === plain(m[4])) === (m[3][0] === '=') : falsy(value) === Boolean(m[1]);
        const [from, to] = [m.index, m.index + m[0].length];
        // if (true && !user) reads if (!user); if (false && ...) is never true
        const next = /^\s*&&\s*/.exec(view.slice(to));
        const before = /\s*&&\s*$/.exec(view.slice(0, from));
        const open = /\bif\s*\(\s*$/.exec(view.slice(0, from));
        const alone = !/\|\|/.test(view.slice(view.lastIndexOf('if', from), view.indexOf('{', to) === -1 ? to : Math.min(view.indexOf('{', to), to + 200)));
        if (yes && next) pieces.push([from, to + next[0].length, '']);
        else if (yes && before) pieces.push([from - before[0].length, to, '']);
        else if (!yes && alone && open) pieces.push([open.index, open.index + 2, 'while'], [from, to, 'false']);
        else if (!yes && alone && before) { const at = view.lastIndexOf('if', from); pieces.push([at, at + 2, 'while'], [from, to, 'false']); } else pieces.push([from, to, String(yes)]);
      }
      const made = pieces.length ? withPieces(gateway.file, pieces) : gateway.file;
      const at = names.declaration(made, null);
      const text = getSkeleton(made);
      const start = new RegExp(`(?<![\\w$.])${name}\\s*(?::\\s*(?:async\\s+)?(?:function\\s*[\\w$]*\\s*)?)?(?=\\()`).exec(text.slice(at?.from || 0));
      const from = start ? (at?.from || 0) + start.index : -1;
      const fn = from === -1 ? null : methodAt(text, from) || functionAt(text, from + start[0].length);
      // user = await ctx.call('users.resolveToken', { token }): in this method, who is looked up is the caller
      const found = fn ? [...text.slice(fn.from, fn.to).matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*=(?![=>])\s*await\b[^;\n]*\(/g)].map(m => m[1].replace(/\$/g, '\\$')) : [];
      const v = fn ? guards.body(made, fn.from, fn.to + 1, { more: [...CALLERS, ...found.map(n => `${n}(?![\\w$])`)], flow: 'end' }) : null;
      judged.set(key, { state: v?.checked ? 'checked' : v?.doubt || !v ? 'partly' : 'open', why: v?.doubt, line, file: gateway.file });
    }
    return { ...judged.get(key), label: `${name}() of the gateway` };
  };

  // Several gateways in one repository are several applications
  const packageDirs = files.filter(f => f.name === 'package.json').map(f => relOf(f).slice(0, -'package.json'.length)).sort((a, b) => b.length - a.length);
  const packageOf = (file) => packageDirs.find(d => relOf(file).startsWith(d)) ?? '';
  const several = new Set(services.filter(s => s.settings?.has('routes')).map(s => packageOf(s.file))).size > 1;
  for (const g of services) {
    const routes = g.gateway && g.settings.get('routes');
    const skel = getSkeleton(g.file);
    const code = getCode(g.file);
    if (!routes || skel[skipSpace(skel, routes.from)] !== '[') continue;
    ctx.routedFiles?.add(g.file);
    const base = word(g.file, g.settings.get('path')) || '';
    for (const [from] of argsOf(skel, skipSpace(skel, routes.from))) {
      const r = objectAt(g.file, from);
      if (!r) continue;
      const prefix = joinUrl(base, word(g.file, r.get('path')) || '/');
      const on = (key) => { const p = r.get(key); return p ? { off: /^(?:false|null)$/.test(cut(g.file, p)), name: word(g.file, p) || key.replace('authorization', 'authorize').replace('authentication', 'authenticate') } : null; };
      const gates = ['authentication', 'authorization'].map(on).filter(x => x && !x.off).map(x => x.name);
      const uses = r.has('use') && skel[skipSpace(skel, r.get('use').from)] === '[' ? argsOf(skel, skipSpace(skel, r.get('use').from)).map(([a, b]) => ({ ...guards.argument(g.file, a, b), label: code.slice(a, b).slice(0, 40), line: lineAt(code, a) })) : [];
      const seen = new Set();
      const add = (file, at, method, path, action, inline = null, extra = []) => {
        const full = path.full ? joinUrl(path.full) : joinUrl(prefix, path);
        const id = `${method} ${full}`;
        if (seen.has(id)) return;
        seen.add(id);
        const run = inline || action?.run;
        const where = inline ? g.file : action?.file;
        const fn = run && ((run.method ? methodAt : functionAt)(getSkeleton(where), run.from) || functionAt(getSkeleton(where), run.from));
        const verdict = fn ? guards.body(where, fn.from, fn.to + 1, { more: CALLERS }) : null;
        const before = [...uses, ...extra, ...gates.map(name => gate(g, name, action))];
        const mutates = method === 'ANY' ? Boolean(fn && firstWrite(getSkeleton(where).slice(fn.from, fn.to))) : method !== 'GET';
        route({ file, line: lineAt(getCode(file), at), framework: 'Moleculer', method, path: full, mutates, ...stateOf(full, method === 'ANY' ? 'POST' : method, before, verdict, { file }), fix: FIX });
      };
      const alias = (key, p, before = []) => {
        const m = /^(?:(\w+)\s+)?(\/?\S*)$/.exec(key.trim());
        if (!m) return;
        const method = (m[1] || 'ANY').toUpperCase();
        if (p.method || functionAt(skel, p.from)) { add(g.file, p.from, method, m[2], null, p, before); return; }
        const at = skipSpace(skel, p.from);
        if (skel[at] === '[') {
          const items = argsOf(skel, at).map(([a, b]) => ({ from: a, to: b }));
          const own = items.slice(0, -1).map(x => ({ ...guards.argument(g.file, x.from, x.to), label: cut(g.file, x).slice(0, 40), line: lineAt(code, x.from) }));
          if (items.length) alias(key, items.at(-1), [...before, ...own]);
          return;
        }
        const o = objectAt(g.file, at);
        const target = o ? word(g.file, o.get('action')) : word(g.file, p);
        if (method === 'REST') { for (const [name, verb, tail] of REST) if (actions.has(`${target}.${name}`)) add(g.file, p.from, verb, m[2] + tail, actions.get(`${target}.${name}`), null, before); return; }
        if (target) add(g.file, p.from, method, m[2], actions.get(target) || { props: null, run: null }, null, before);
      };
      for (const [key, p] of inside(g.file, r.get('aliases')) || []) if (key !== '...') alias(key, p);
      if (r.has('autoAliases') && !/^false$/.test(cut(g.file, r.get('autoAliases')))) for (const a of actions.values()) {
        if (!a.props?.has('rest') || (several && packageOf(a.file) !== packageOf(g.file))) continue;
        for (const x of restOf(a.file, a.props.get('rest'))) for (const b of x.full ? [''] : a.service.bases) add(a.file, a.at, x.method.toUpperCase(), x.full ? { full: x.full } : `${b}/${x.path ?? a.name.split('.').pop()}`, a);
      }
    }
  }
  return findings;
}
