import { balancedRange, getCode, getSkeleton, isTestSource, lineAt } from '../../utils/fileContext.js';
import { pyFunctionBody } from '../authContext.js';
import { createPyDependencies } from '../fastapiDependencies.js';
import { relOf } from './jsSource.js';
import { createPyClasses, pyDefs } from './pyClasses.js';
import { pyArgs, pyText } from './pySource.js';
import { createReporter, joinUrl } from './report.js';

/**
 * Pyramid: config.add_route("name", "/path"), and the views that carry the name in @view_config, @view_defaults or
 * config.add_view(); Cornice services and resources. A view is protected by its permission, when a security policy is
 * set and no ACL gives that permission to Everyone, by a predicate that asks for a user, or by what it does itself.
 */

const VERBS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'];
const FIX = 'Add permission="..." to the view configuration and grant it to signed-in principals in the ACL of the context, or set a default permission.';
const NOBODY = /\bNO_PERMISSION_REQUIRED\b|__no_permission_required__/;
const ASKS = /\b(?:authenticated_userid|unauthenticated_userid|\w*authenticat\w*|\w*authoriz\w*|identity|jwt|bearer|api_key)\b|['"](?:Authorization|X-Api-Key)['"]/i;
const REFUSES = /\b40[13]\b|\bHTTP(?:Unauthorized|Forbidden)\b/;
const SOUNDS_LIKE_AUTH = /(?:^|[._])(?:requires?|protect(?:ed)?|auth\w*|permissions?|token|access|roles?|login|secured?|admin)(?:$|[._])/i;

export function scanPyramid(files, ctx) {
  const own = files.filter(f => f.ext === '.py' && !isTestSource(relOf(f)));
  const using = own.filter(f => /^[ \t]*(?:from|import)[ \t]+(?:pyramid|cornice)\b/m.test(getSkeleton(f) || ''));
  if (!using.length) return [];
  const { names, classNamed, lineage, methodsOf } = createPyClasses(own);
  const deps = ctx.project?.pyDependencies || createPyDependencies(files, ctx.project?.extraAuth || null);
  const { route, findings } = createReporter(ctx);
  const code = (file, a) => getCode(file).slice(a.from, a.to).trim();
  const textOf = (file, a) => {
    if (!a) return null;
    const said = pyText(file, a);
    if (said !== null) return said;
    const hit = names.lookup(file, getSkeleton(file).slice(a.from, a.to).trim());
    return hit?.kind === 'value' ? pyText(hit.file, hit) : null;
  };
  /** 'POST', ('GET', 'HEAD') or ["GET"] */
  const wordsOf = (file, a) => (a ? [...getCode(file).slice(a.from, a.to).matchAll(/["'](\w+)["']/g)].map(m => m[1].toUpperCase()) : []);
  const arg = (args, name, place = -1) => args.find(a => a.name === name) || (place >= 0 ? args.filter(a => !a.name)[place] : undefined) || null;

  /* ── where the configuration is written: functions that take `config`, and what includes them ── */

  const calls = []; // { file, at, name, args }
  for (const file of own) {
    const skel = getSkeleton(file) || '';
    if (!/\.\s*(?:add_route|add_view|include|set_\w+|add_tween)\s*\(|\bConfigurator\s*\(/.test(skel)) continue;
    if (!using.includes(file) && !/\bdef\s+\w+\s*\(\s*config\b/.test(skel)) continue;
    for (const m of skel.matchAll(/\b(\w+)\s*\.\s*(add_route|add_view|include|set_default_permission|set_root_factory|set_security_policy|set_authorization_policy|set_authentication_policy|add_tween|route_prefix_context)\s*\(|(?<![\w.])(?:config\s*\.\s*)?(Configurator)\s*\(/g)) {
      const name = m[2] || m[3];
      if (m[2] && !/config|^cfg$/i.test(m[1]) && !new RegExp(`\\b${m[1]}\\s*(?:=|:|as)\\s*(?:\\w+\\.)*Configurator\\b|\\bConfigurator\\s*\\([^\\n]*\\bas\\s+${m[1]}\\b`).test(skel)) continue;
      calls.push({ file, at: m.index, name, args: pyArgs(skel, m.index + m[0].length - 1) });
    }
  }
  const holderOf = (file, at) => pyDefs(file).filter(d => d.kind === 'def' && d.at < at && (d.body.length ? d.body[d.body.length - 1].end >= at || endOf(d) >= at : false)).pop() || null;
  const endOf = (d) => { const last = (list) => (list.length ? Math.max(list[list.length - 1].end, last(list[list.length - 1].body)) : 0); return last(d.body); };
  /** The function that config.include("app.api", route_prefix="v1") runs: { file, name } */
  const targetOf = (file, a) => {
    const said = textOf(file, a);
    const from = said !== null ? said.replace(':', '.') : getSkeleton(file).slice(a.from, a.to).trim();
    const direct = said === null ? names.lookup(file, from) : null;
    if (direct?.kind === 'def') return { file: direct.file, name: direct.name };
    const module = names.moduleAt(from, file) || (said === null ? names.importsOf(file).get(from)?.module : null);
    if (module) return { file: module, name: 'includeme' };
    const cut = from.lastIndexOf('.');
    const above = cut > 0 ? names.moduleAt(from.slice(0, cut), file) : null;
    return above ? { file: above, name: from.slice(cut + 1) } : null;
  };
  const includes = calls.filter(c => c.name === 'include').map(c => { const a = arg(c.args, 'callable', 0); return { ...c, to: a && targetOf(c.file, a), prefix: arg(c.args, 'route_prefix', 1) }; }).filter(c => c.to);
  /** The route prefixes at a place */
  const prefixesAt = (file, at, seen = []) => {
    const holder = holderOf(file, at);
    // with config.route_prefix_context("v1"):
    const skel = getSkeleton(file);
    const around = calls.filter(c => c.name === 'route_prefix_context' && c.file === file && c.at < at).filter(c => {
      const start = skel.lastIndexOf('\n', c.at) + 1;
      const indent = skel.slice(start).match(/^[ \t]*/)[0].length;
      const between = skel.slice(skel.indexOf('\n', balancedRange(skel, skel.indexOf('(', c.at), skel.length)[1]) + 1, skel.lastIndexOf('\n', at) + 1).split('\n');
      return /^\s*with\b/.test(skel.slice(start, c.at)) && between.concat(skel.slice(skel.lastIndexOf('\n', at) + 1, at + 1)).every(l => !l.trim() || l.match(/^[ \t]*/)[0].length > indent);
    }).map(c => textOf(file, c.args[0]) ?? '{prefix}').join('/');
    const by = holder && seen.length < 6 ? includes.filter(c => c.to.file === file && c.to.name === holder.name && !seen.includes(c)) : [];
    const made = calls.find(c => c.name === 'Configurator' && holder && holderOf(c.file, c.at) === holder && arg(c.args, 'route_prefix'));
    const base = made ? textOf(made.file, arg(made.args, 'route_prefix')) || '' : '';
    if (!by.length) return [joinUrl(base, around)];
    return [...new Set(by.flatMap(c => prefixesAt(c.file, c.at, [...seen, c]).map(p => joinUrl(p, c.prefix ? textOf(c.file, c.prefix) ?? '{prefix}' : '', around))))];
  };

  /* ── routes ── */

  const routes = new Map(); // name -> [{ path, methods, factory }]
  const put = (name, value) => routes.set(name, [...(routes.get(name) || []), value]);
  for (const c of calls.filter(x => x.name === 'add_route')) {
    const name = textOf(c.file, arg(c.args, 'name', 0));
    const pattern = arg(c.args, 'pattern', 1) || arg(c.args, 'path');
    if (name === null || !pattern) continue;
    const said = textOf(c.file, pattern);
    if (said === null || /^https?:/.test(said)) continue;
    // {id:\d+} -> {id}, *subpath -> {subpath}
    const path = said.replace(/\{(\w+):(?:[^{}]|\{[^{}]*\})*\}/g, '{$1}').replace(/\/?\*(\w+)$/, '/{$1}');
    const full = prefixesAt(c.file, c.at).map(p => joinUrl(p, path) + (/.\/$/.test(path) ? '/' : ''));
    for (const p of new Set(full)) put(name, { path: p, methods: wordsOf(c.file, arg(c.args, 'request_method')), factory: arg(c.args, 'factory'), file: c.file, traverse: Boolean(arg(c.args, 'traverse')) });
  }

  /* ── the rules of the application ── */

  const policy = calls.some(c => /^set_(?:security|authorization|authentication)_policy$/.test(c.name) || (c.name === 'Configurator' && c.args.some(a => /^(?:security|authorization|authentication)_policy$/.test(a.name)))) || own.some(f => /\binclude\(\s*["']pyramid_(?:jwt|multiauth|jwtauth|authsanity)/.test(getCode(f) || ''));
  /** def permits(self, request, context, permission): return Allowed("..."), and nothing else */
  const permitsAll = calls.some(c => {
    const given = arg(c.args, c.name === 'Configurator' ? 'security_policy' : 'policy', /^set_(?:security|authorization)_policy$/.test(c.name) ? 0 : -1);
    const cls = given && classNamed(c.file, getSkeleton(c.file).slice(given.from, given.to).trim().replace(/\s*\([\s\S]*$/, ''));
    const permits = cls && lineage(cls).classes.flatMap(methodsOf).find(m => m.name === 'permits');
    const answers = permits ? [...(pyFunctionBody(getSkeleton(permits.file), permits.at) || '').matchAll(/\breturn\b[ \t]*([^\n]*)/g)].map(m => m[1]) : [];
    return answers.length > 0 && answers.every(a => /^(?:True\s*$|(?:\w+\.)*Allowed\s*\()/.test(a));
  });
  const usual = calls.filter(c => c.name === 'set_default_permission' || (c.name === 'Configurator' && arg(c.args, 'default_permission'))).map(c => ({ file: c.file, a: arg(c.args, 'permission', c.name === 'Configurator' ? -1 : 0) || arg(c.args, 'default_permission') })).filter(x => x.a)[0] || null;
  /** (Allow, Everyone, "view") in the code: [{ file, at, perms }] */
  const grants = own.flatMap(file => [...(getSkeleton(file) || '').matchAll(/\(\s*(?:\w+\.)*Allow\s*,\s*(?:\w+\.)*Everyone\s*,\s*/g)].map(m => {
    const [from, to] = [m.index + m[0].length, balancedRange(getSkeleton(file), m.index, getSkeleton(file).length)[1]];
    return { file, at: m.index, perms: getCode(file).slice(from, to).trim().replace(/,\s*$/, '') };
  }));
  const last = (text) => text.replace(/["'\s]/g, '').split('.').pop();
  const gives = (grant, permission) => /\bALL_PERMISSIONS\b/.test(grant.perms) || grant.perms.replace(/^[[({]|[\])}]$/g, '').split(',').some(p => last(p) === last(permission));
  const factoryOf = (r) => {
    const root = calls.filter(c => c.name === 'set_root_factory' || (c.name === 'Configurator' && arg(c.args, 'root_factory')))[0];
    const [file, a] = r.factory ? [r.file, r.factory] : root ? [root.file, arg(root.args, 'factory', root.name === 'Configurator' ? -1 : 0) || arg(root.args, 'root_factory')] : [null, null];
    if (!a) return null;
    const said = pyText(file, a);
    if (said === null) return classNamed(file, getSkeleton(file).slice(a.from, a.to).trim());
    const [module, name] = said.includes(':') ? said.split(':') : [said.replace(/\.\w+$/, ''), said.split('.').pop()];
    const at = names.moduleAt(module, file);
    return at && classNamed(at, name);
  };
  /** What a permission does on a route: true when it turns strangers away, false when Everyone has it, null when that is not known */
  const holds = (permission, r) => {
    const open = grants.filter(g => gives(g, permission));
    if (!open.length) return true;
    const factory = factoryOf(r);
    if (!factory || r.traverse) return null; // the context decides
    const classes = lineage(factory).classes;
    return !open.some(g => classes.some(c => c.file === g.file && c.at < g.at && g.at < endOf(c)));
  };

  /** A tween that knows about signing in */
  const tween = calls.filter(c => c.name === 'add_tween').map(c => {
    const said = textOf(c.file, arg(c.args, 'tween_factory', 0));
    const file = said && names.moduleAt(said.replace(/\.\w+$/, ''), c.file);
    const d = file && pyDefs(file).find(x => x.name === said.split('.').pop());
    const body = d ? getCode(file).slice(d.at, endOf(d)) : '';
    return ASKS.test(body) && REFUSES.test(body) ? d.name : null;
  }).find(Boolean) || null;

  /* ── views ── */

  /** The decorators that are @view_config or made with it */
  const kinds = new Map();
  const isViewConfig = (file, name) => {
    const key = `${relOf(file)}:${name}`;
    if (kinds.has(key)) return kinds.get(key);
    kinds.set(key, false);
    const hit = names.lookup(file, name);
    let is = /(?:^|\.)view_config$/.test(name) || (Boolean(hit?.spec) && /^pyramid\.view$/.test(hit.spec) && hit.name === 'view_config');
    if (hit?.kind === 'class') is = lineage(classNamed(file, name)).outside.some(b => /(?:^|\.)view_config$/.test(b));
    else if (hit?.kind === 'def') is = /\bview_config\s*\(/.test(pyFunctionBody(getSkeleton(hit.file), hit.at) || '');
    else if (hit?.kind === 'value') is = /\bview_config\b/.test(getSkeleton(hit.file).slice(hit.from, hit.to));
    kinds.set(key, is);
    return is;
  };
  const decoratorName = (d) => d.name.split('.').pop();

  /** if request.authenticated_userid is None: raise HTTPForbidden(), before anything else can answer */
  const asksFirst = (d) => {
    const skel = getSkeleton(d.file);
    for (const st of d.body) {
      const text = skel.slice(st.at, st.end);
      if (st.type === 'return' || st.type === 'try' || st.type === 'with') return false;
      if (!st.body.length) continue;
      const cond = text.match(/^if\s+([^:\n]*)/)?.[1] || '';
      const who = '(?:self\\s*\\.\\s*)?request\\s*\\.\\s*(?:authenticated_userid|identity|user|is_authenticated)';
      const last = st.body[st.body.length - 1];
      if (st.type === 'if' && new RegExp(`^(?:not\\s+${who}|${who}\\s+is\\s+None)\\s*$`).test(cond.trim()) && /^(?:raise|return)\s+(?:\w+\.)*HTTP(?:Unauthorized|Forbidden|Found|SeeOther)\b/.test(skel.slice(last.at, last.end))) return true;
      if (/\breturn\b/.test(skel.slice(st.at, endOf({ body: [st] })))) return false;
    }
    return false;
  };

  /** What the view does itself */
  const ownGuard = (view, below) => {
    if (!view) return null;
    const skel = getSkeleton(view.file);
    const found = [];
    const texts = view.decorators.filter(d => d.at > below && !isViewConfig(view.file, d.name) && !/^(?:view_defaults|property|staticmethod|classmethod)$/.test(decoratorName(d)));
    const text = texts.map(d => skel.slice(d.at, d.end)).join('\n');
    if (ctx.project?.extraAuth?.test(text)) return { checked: 'auth decorator on the view' };
    const by = text && deps.decoratorGuard(view.file, text);
    if (by?.checked) return { checked: `@${by.checked}` };
    if (by?.doubt) found.push(`@${by.doubt}`);
    const named = texts.find(d => SOUNDS_LIKE_AUTH.test(d.name) && !deps.isFunction(view.file, d.name));
    if (named) found.push(`@${named.name}`);
    for (const d of [view, view.cls && methodsOf(view.cls).find(m => m.name === '__init__')].filter(Boolean)) {
      if (asksFirst(d)) return { checked: 'auth check in view' };
      const judged = deps.viewGuard(d.file, d.at, true);
      if (judged?.checked) return { checked: 'auth check in view' };
      if (judged?.doubt) found.push('check in the view');
      const body = pyFunctionBody(getCode(d.file), d.at) || '';
      if (/\bauthenticated_userid\b|\bhas_permission\s*\(/.test(body) && /\braise\b|\bHTTP(?:Unauthorized|Forbidden|Found|SeeOther)\b/.test(body)) found.push('check in the view');
    }
    // A webhook that compares a signature
    const body = pyFunctionBody(getCode(view.file), view.at) || '';
    if (/signature|\bhmac\b|_verify_\w+\s*\(/i.test(body) && /\braise\b|\b40[013]\b/.test(body)) found.push('signature check in the view');
    return found.length ? { doubt: found[0] } : null;
  };

  const strict = own.some(f => /\badd_view_deriver\s*\(\s*\w*require_method/.test(getSkeleton(f) || ''));
  /** view: the def that answers; sets: arguments of the configuration, nearest first: [{ file, args }] */
  const report = ({ file, at, view, sets, places, label = 'Pyramid', verb = null }) => {
    const said = (name) => { for (const s of sets) { const a = arg(s.args, name); if (a) return { file: s.file, a, text: code(s.file, a) }; } return null; };
    const given = said('permission');
    const permission = given ? given.text : usual ? code(usual.file, usual.a) : null;
    const needs = permission && !NOBODY.test(permission) && permission !== 'None' ? permission : null;
    const own = ownGuard(view, view?.file === file ? at : -1);
    const signed = said('is_authenticated')?.text === 'True' || /\bAuthenticated\b/.test(said('effective_principals')?.text || '') && !/\bEveryone\b/.test(said('effective_principals').text);
    const extra = sets.flatMap(s => s.args).find(a => /^(?:require_?(?:auth|login|user|admin)\w*|login_required|auth_required)$/.test(a.name || '') && !/^(?:False|None)$/.test(code(sets.find(s => s.args.includes(a)).file, a)));
    const wrapped = said('decorator');
    for (const r of places) {
      const listed = verb ? [verb] : wordsOf(said('request_method')?.file, said('request_method')?.a);
      const must = said('require_methods');
      const methods = listed.length ? listed : r.methods.length ? r.methods : must && must.text !== 'False' && wordsOf(must.file, must.a).length ? wordsOf(must.file, must.a) : strict && must?.text !== 'False' ? ['GET'] : ['ANY'];
      // The route takes only some methods: a view for others is never reached
      const real = r.methods.length && listed.length ? methods.filter(m => r.methods.includes(m)) : methods;
      const ok = needs ? (policy && !permitsAll ? holds(needs, r) : null) : false;
      let auth = 'unprotected';
      let evidence = needs ? `permission ${needs} is given to Everyone` : 'no permission on the view';
      if (needs && ok) [auth, evidence] = ['protected', `permission ${needs}`];
      else if (own?.checked) [auth, evidence] = ['protected', own.checked];
      else if (signed) [auth, evidence] = ['protected', 'the view is only for signed-in callers'];
      else if (needs && ok === null) [auth, evidence] = ['unknown', permitsAll ? `permission ${needs}, but the security policy permits everything` : policy ? `permission ${needs} is given to Everyone in some ACL` : `permission ${needs}, but no security policy was found`];
      else if (own?.doubt || extra || (wrapped && SOUNDS_LIKE_AUTH.test(wrapped.text)) || tween) [auth, evidence] = ['unknown', own?.doubt ? `not proven to check the caller: ${own.doubt}` : extra ? `not proven to check the caller: ${extra.name}` : wrapped && SOUNDS_LIKE_AUTH.test(wrapped.text) ? `not proven to check the caller: decorator ${wrapped.text}` : `middleware ${tween}`];
      else if (!view) [auth, evidence] = ['unknown', 'the view was not found'];
      for (const method of real) if (method !== 'HEAD' || real.length === 1) route({ file, line: lineAt(getCode(file), at), framework: label, method, path: r.path, auth, evidence, fix: FIX });
    }
  };
  const placesFor = (sets) => { for (const s of sets) { const a = arg(s.args, 'route_name'); if (a) return routes.get(textOf(s.file, a)) || []; } return []; };

  for (const file of own) {
    if (!/@/.test(getSkeleton(file) || '')) continue;
    for (const d of pyDefs(file)) {
      const configs = d.decorators.filter(x => isViewConfig(file, x.name));
      if (!configs.length) continue;
      const classes = d.kind === 'class' ? lineage(d).classes : d.cls ? lineage(d.cls).classes : [];
      const defaults = classes.flatMap(c => c.decorators.filter(x => decoratorName(x) === 'view_defaults').map(x => ({ file: c.file, args: x.args })));
      for (const x of configs) {
        const sets = [{ file, args: x.args }, ...defaults];
        const name = d.kind === 'class' ? textOf(file, arg(x.args, 'attr')) || '__call__' : null;
        const view = d.kind === 'def' ? d : classes.flatMap(methodsOf).find(m => m.name === name) || null;
        report({ file, at: x.at, view, sets, places: placesFor(sets) });
      }
    }
  }
  for (const c of calls.filter(x => x.name === 'add_view')) {
    const sets = [{ file: c.file, args: c.args }];
    const a = arg(c.args, 'view', 0);
    let view = null;
    if (a) {
      const said = textOf(c.file, a);
      const hit = said === null ? names.lookup(c.file, getSkeleton(c.file).slice(a.from, a.to).trim()) : null;
      const home = hit?.file || (said && names.moduleAt(said.replace(/[.:]\w+$/, ''), c.file));
      const d = home && pyDefs(home).find(x => !x.cls && x.name === (hit?.name || said.split(/[.:]/).pop()));
      if (d?.kind === 'class') {
        const { classes } = lineage(d);
        sets.push(...classes.flatMap(k => k.decorators.filter(x => decoratorName(x) === 'view_defaults').map(x => ({ file: k.file, args: x.args }))));
        view = classes.flatMap(methodsOf).find(m => m.name === (textOf(c.file, arg(c.args, 'attr')) || '__call__')) || null;
      } else view = d || null;
    }
    report({ file: c.file, at: c.at, view, sets, places: placesFor(sets) });
  }

  /* ── Cornice ── */

  for (const file of using) {
    const skel = getSkeleton(file);
    if (!/\bcornice\b/.test(skel)) continue;
    const services = new Map(); // variable -> arguments
    for (const m of skel.matchAll(/^[ \t]*(\w+)[ \t]*=[ \t]*(?:\w+\.)*(?:Service|\w*Service)[ \t]*\(/gm)) services.set(m[1], pyArgs(skel, m.index + m[0].length - 1));
    const at = (args, key, place) => { const p = textOf(file, arg(args, key, place)); return p === null ? [] : [{ path: joinUrl(p.replace(/\{(\w+):(?:[^{}]|\{[^{}]*\})*\}/g, '{$1}')), methods: [], factory: arg(args, 'factory'), file }]; };
    for (const d of pyDefs(file)) {
      if (d.kind === 'def') for (const x of d.decorators) {
        const m = /^(\w+)\.(\w+)$/.exec(x.name);
        if (m && VERBS.includes(m[2]) && services.has(m[1])) report({ file, at: x.at, view: d, sets: [{ file, args: x.args }, { file, args: services.get(m[1]) }], places: at(services.get(m[1]), 'path', 1), label: 'Cornice', verb: m[2].toUpperCase() });
      }
      const res = d.kind === 'class' && d.decorators.find(x => /(?:^|\.)resource$/.test(x.name) && arg(x.args, 'path'));
      if (res) for (const fn of methodsOf(d)) {
        const m = /^(collection_)?(\w+)$/.exec(fn.name);
        if (!m || !VERBS.includes(m[2])) continue;
        const v = fn.decorators.find(x => /(?:^|\.)view$/.test(x.name));
        report({ file, at: fn.at, view: fn, sets: [...(v ? [{ file, args: v.args }] : []), { file, args: res.args }], places: at(res.args, m[1] ? 'collection_path' : 'path'), label: 'Cornice', verb: m[2].toUpperCase() });
      }
    }
  }
  return findings;
}
