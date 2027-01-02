import { getCode, getSkeleton, isTestSource, lineAt, readText, withPieces } from '../../utils/fileContext.js';
import { firstWrite } from '../helperAuth.js';
import { JS_EXTS, argsOf, escapeRe, functionAt, literalAt, methodAt, paramsOf, propertiesOf, relOf, skipSpace } from './jsSource.js';
import { createJsGuards } from './jsGuards.js';
import { createReporter, joinUrl } from './report.js';
import { stateOf } from './routerTree.js';

/**
 * Sails: config/routes.js names an action for each address, config/policies.js names what runs before each action:
 *
 *   module.exports.routes   = { 'POST /api/orders': 'orders/create', 'GET /orders': { action: 'orders/find' } }
 *   module.exports.policies = { '*': 'is-logged-in', 'orders/*': ['is-logged-in', 'is-admin'], 'entrance/*': true }
 *
 * Only the closest entry of the policies counts, and policies do not run for a function or a view that is written
 * in the routes. config/blueprints.js adds routes for models and for actions that no route names.
 */
const VERB = /^(get|post|put|patch|delete|head|options|all)\s+(?=\S)/i;
const REST = [['find', 'GET', ''], ['create', 'POST', ''], ['findone', 'GET', '/:id'], ['update', 'PATCH', '/:id'], ['destroy', 'DELETE', '/:id']];
/** The caller as the custom hook of an application puts it on the request. */
const CALLERS = ['(?:this\\s*\\.\\s*)?req\\s*\\??\\.\\s*(?:me|currentUser|user|session\\s*\\??\\.\\s*(?:userId|user|me|authenticated))(?![\\w$])'];
const FIX = "Give the action a policy in config/policies.js, such as '*': 'is-logged-in'.";

export function scanSails(files, ctx) {
  const sources = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative));
  const configs = sources.filter(f => /(?:^|\/)config\/routes\.[cm]?[jt]s$/.test(relOf(f)) && /\bexports\s*\.\s*routes\s*=|\broutes\s*:/.test(getSkeleton(f) || ''));
  if (!configs.length) return [];
  const manifests = files.filter(f => /(?:^|\/)package\.json$/.test(relOf(f)));
  const guards = createJsGuards(ctx.project || null);
  const { names } = guards;
  const { route, findings } = createReporter(ctx);

  for (const config of configs) {
    const root = relOf(config).replace(/config\/routes\.[cm]?[jt]s$/, '');
    const version = manifests.filter(f => relOf(f) === `${root}package.json`).map(f => (readText(f) || '').match(/"sails"\s*:\s*"[^\d"]*(\d+)/)).find(Boolean);
    const under = (dir) => sources.filter(f => relOf(f).startsWith(`${root}${dir}/`));
    if (!version && !under('api/controllers').length && !under('api/policies').length) continue;

    /** The object that config/<name>.js gives for its name: { file, props } */
    const setting = (name) => {
      const file = under('config').find(f => new RegExp(`^${escapeRe(root)}config/${name}\\.[cm]?[jt]s$`).test(relOf(f)));
      if (!file) return null;
      const skel = getSkeleton(file);
      const said = new RegExp(`\\bexports\\s*\\.\\s*${name}\\s*=\\s*(?=\\{)`).exec(skel) || new RegExp(`\\bexports\\s*=\\s*\\{\\s*${name}\\s*:\\s*(?=\\{)`).exec(skel);
      return said ? { file, props: propertiesOf(skel, getCode(file), said.index + said[0].length) } : null;
    };
    const textIn = (file, p) => (p && getSkeleton(file).slice(p.from, p.to).trim()) || '';

    /** req.me is who signed in; read as req.user, which is known. Lines stay where they are. */
    const plain = new Map();
    const readable = (file) => {
      if (!plain.has(file)) plain.set(file, /\breq\s*\??\.\s*me\b/.test(getSkeleton(file) || '') ? withPieces(file, [...getSkeleton(file).matchAll(/\breq\s*\??\.\s*me\b/g)].map(m => [m.index + m[0].length - 2, m.index + m[0].length, 'user'])) : file);
      return plain.get(file);
    };

    // ── actions: 'orders/create' -> what runs ──
    const actions = new Map();
    for (const own of under('api/controllers')) {
      const file = readable(own);
      const rel = relOf(file).slice(`${root}api/controllers/`.length).replace(/\.\w+$/, '');
      const skel = getSkeleton(file);
      const made = names.declaration(file, null);
      if (!made) continue;
      const open = skipSpace(getSkeleton(made.file), made.from);
      const props = getSkeleton(made.file)[open] === '{' ? propertiesOf(getSkeleton(made.file), getCode(made.file), open) : null;
      const id = (s) => s.toLowerCase().replace(/\./g, '/');
      if (/Controller$/.test(rel)) for (const p of props || []) {
        if (p.key === '...' || !(p.method || functionAt(getSkeleton(made.file), p.from) || /^[\w$.]+$/.test(textIn(made.file, p)))) continue;
        actions.set(`${id(rel.replace(/Controller$/, ''))}/${p.key.toLowerCase()}`, { file: made.file, from: p.from, to: p.to, method: p.method });
      } else {
        const fn = props?.find(p => p.key === 'fn');
        actions.set(id(rel), fn ? { file: made.file, from: fn.from, to: fn.to, method: fn.method, machine: true } : { file: made.file, from: made.from, to: made.to, unread: Boolean(props) || !skel });
      }
    }

    // ── policies ──
    const policyFiles = new Map(under('api/policies').map(f => [relOf(f).slice(`${root}api/policies/`.length).replace(/\.\w+$/, '').toLowerCase(), f]));
    const judged = new Map();
    const policy = (name) => {
      const key = name.toLowerCase();
      if (!judged.has(key)) {
        const file = policyFiles.has(key) ? readable(policyFiles.get(key)) : null;
        const made = file && names.declaration(file, null);
        judged.set(key, made ? { ...asPolicy(made.file, made.from, made.to), file: made.file, line: lineAt(getCode(made.file), made.from) } : { state: 'other' });
      }
      return { ...judged.get(key), label: name };
    };
    /** The third parameter has any name (proceed, ok, cb): it is what next() is elsewhere. */
    const asPolicy = (file, from, to) => {
      const skel = getSkeleton(file);
      const fn = functionAt(skel, from);
      const next = fn && paramsOf(skel, fn)[2];
      if (!next || next === 'next' || !/^[\w$]+$/.test(next)) return guards.argument(file, from, to, { more: CALLERS });
      const places = [...skel.slice(fn.params[0], fn.to + 1).matchAll(new RegExp(`(?<![\\w$.])${escapeRe(next)}(?![\\w$])`, 'g'))].map(m => fn.params[0] + m.index);
      const made = withPieces(file, places.map(at => [at, at + next.length, 'next']));
      return guards.argument(made, from, functionAt(getSkeleton(made), from).to + 1, { more: CALLERS });
    };
    const policies = new Map();
    const given = setting('policies');
    const read = (file, p) => {
      const skel = getSkeleton(file);
      const text = textIn(file, p);
      if (/^(?:true|false)$/.test(text)) return text === 'true' ? [] : [{ state: 'checked', label: 'false: nobody may call it' }];
      const said = literalAt(skel, getCode(file), p.from, p.to);
      if (said !== null) return [policy(said)];
      if (text[0] === '[') return argsOf(skel, skipSpace(skel, p.from)).flatMap(([from, to]) => read(file, { from, to }));
      if (functionAt(skel, p.from)) return [{ ...asPolicy(file, p.from, p.to), label: 'a policy of config/policies.js', line: lineAt(getCode(file), p.from), file }];
      const value = names.valueOf(file, text, p.from);
      return value ? read(value.file, value) : [{ state: 'other', label: text.slice(0, 40) }];
    };
    let unreadable = false;
    for (const p of given?.props || []) {
      if (p.key === '...') { unreadable = true; continue; }
      const key = p.key.toLowerCase().replace(/\./g, '/');
      const skel = getSkeleton(given.file);
      // UserController: { '*': 'isLoggedIn', find: true }
      if (skel[skipSpace(skel, p.from)] === '{') for (const inner of propertiesOf(skel, getCode(given.file), skipSpace(skel, p.from))) policies.set(`${key.replace(/controller$/, '')}/${inner.key.toLowerCase()}`, read(given.file, inner));
      else policies.set(/controller$/.test(key) ? `${key.replace(/controller$/, '')}/*` : key, read(given.file, p));
    }
    const policiesOf = (action) => {
      if (policies.has(action)) return policies.get(action);
      const parts = action.split('/');
      while (parts.length) { parts.pop(); const key = [...parts, '*'].join('/'); if (policies.has(key)) return policies.get(key); }
      return [];
    };

    const verdictOn = (a) => {
      if (!a) return null;
      if (a.unread) return { checked: false, doubt: 'the action could not be read' };
      if (!a.machine && !a.method) return guards.handler(a.file, a.from, a.to, { more: CALLERS });
      const skel = getSkeleton(a.file);
      const fn = (a.method ? methodAt : functionAt)(skel, a.from) || functionAt(skel, a.from);
      return fn ? guards.body(a.file, fn.from, fn.to + 1, { more: CALLERS }) : { checked: false, doubt: 'the action could not be read' };
    };
    const add = (file, at, method, path, before, action, handler, extra = {}) => {
      const from = handler && getSkeleton(handler.file).slice(handler.from, handler.to);
      route({ file, line: lineAt(getCode(file), at), framework: 'Sails', method, path, ...stateOf(path, method === 'ANY' ? 'POST' : method, before, action === 'missing' ? { checked: false, doubt: 'its action was not found' } : verdictOn(handler), { file }), ...(method === 'ANY' ? { mutates: Boolean(from && firstWrite(from)) } : {}), fix: FIX, ...extra });
    };

    // ── config/routes.js ──
    const routes = setting('routes');
    ctx.routedFiles?.add(config);
    const normal = (text) => text.toLowerCase().replace(/\./g, '/').replace(/controller(?=\/|$)/, '').replace(/^\//, '');
    const doubt = unreadable ? [{ state: 'other', label: 'policies that are added by a spread' }] : [];
    const target = (file, p, address, before = []) => {
      const skel = getSkeleton(file);
      const code = getCode(file);
      const [, verb] = VERB.exec(address) || [];
      const path = joinUrl(address.replace(VERB, '').trim());
      const method = !verb || /^all$/i.test(verb) ? 'ANY' : verb.toUpperCase();
      const at = skipSpace(skel, p.from);
      const said = literalAt(skel, code, p.from, p.to);
      const named = (name) => {
        const id = normal(name);
        const found = actions.get(id) || actions.get(`${id}/index`);
        const blueprint = /\/(?:find|findone|create|update|destroy|populate|add|remove|replace)$/.test(id);
        add(file, p.at ?? p.from, method, path, [...before, ...policiesOf(id), ...doubt], found || blueprint ? id : 'missing', found);
      };
      if (said !== null) { if (!/^(?:\/|https?:|r\|)/.test(said)) named(said); return; }
      if (p.method || functionAt(skel, at)) { add(file, p.from, method, path, before, null, { file, from: p.from, to: p.to, method: p.method }); return; }
      if (skel[at] === '[') {
        const items = argsOf(skel, at);
        const own = [...before];
        items.forEach(([from, to], i) => {
          const policyName = skel[from] === '{' ? propertiesOf(skel, code, from).find(x => x.key === 'policy') : null;
          if (policyName) own.push(policy(literalAt(skel, code, policyName.from, policyName.to) || ''));
          else if (i < items.length - 1) own.push(functionAt(skel, from) ? { ...asPolicy(file, from, to), label: 'a function of the route' } : { state: 'other', label: skel.slice(from, to).slice(0, 40) });
          else target(file, { from, to, at: p.from }, address, own);
        });
        return;
      }
      if (skel[at] === '{') {
        const props = new Map(propertiesOf(skel, code, at).map(x => [x.key, x]));
        const word = (key) => { const x = props.get(key); return x ? literalAt(skel, code, x.from, x.to) : null; };
        if (props.has('action') || props.has('controller') || props.has('target')) { named([word('controller'), word('action') || word('target') || 'index'].filter(Boolean).join('/')); return; }
        if (props.has('fn')) { const fn = props.get('fn'); add(file, p.from, method, path, before, null, { file, from: fn.from, to: fn.to, method: fn.method }); return; }
        if (props.has('policy')) { add(file, p.from, method, path, [...before, policy(word('policy') || '')], null, null); return; }
        if (props.has('view') || props.has('response')) add(file, p.from, method, path, before, null, null);
        return;
      }
      const value = names.valueOf(file, skel.slice(p.from, p.to).trim(), p.from);
      if (value) target(value.file, value, address, before);
      else add(file, p.from, method, path, before, 'missing', null);
    };
    for (const p of routes?.props || []) if (p.key !== '...' && /^(?:[a-z]+\s+)?\//i.test(p.key)) target(config, p, p.key);

    // ── blueprints ──
    const shape = setting('blueprints');
    const option = (key) => { const p = shape?.props.find(x => x.key === key); return p ? textIn(shape.file, p) : null; };
    const said = (key) => { const p = shape?.props.find(x => x.key === key); return p ? literalAt(getSkeleton(shape.file), getCode(shape.file), p.from, p.to) || '' : ''; };
    const modern = Number(version?.[1] ?? 1) >= 1;
    if (option('rest') !== 'false') {
      const models = under('api/models').map(f => ({ file: f, name: relOf(f).split('/').pop().replace(/\.\w+$/, '') }));
      for (const [id, a] of actions) { const name = id.split('/').slice(0, -1).join('/'); if (!modern && name && !name.includes('/') && !models.some(m => m.name.toLowerCase() === name)) models.push({ file: a.file, name }); }
      for (const m of models) {
        const name = m.name.toLowerCase();
        const base = option('pluralize') === 'true' ? `${name.replace(/([^aeiou])y$/, '$1ie')}s` : name;
        for (const [action, method, tail] of REST) add(m.file, 0, method, joinUrl(said('prefix'), said('restPrefix'), base, tail), [...policiesOf(`${name}/${action}`), ...doubt], null, actions.get(`${name}/${action}`) || null, { mutates: method !== 'GET' });
      }
    }
    if (option('actions') === 'true' || (!modern && option('actions') !== 'false')) for (const [id, a] of actions) add(a.file, a.from, 'ANY', joinUrl(said('prefix'), id.replace(/\/index$/, '')), [...policiesOf(id), ...doubt], id, a);
  }
  return findings;
}
