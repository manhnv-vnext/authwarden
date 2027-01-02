import { getCode, getSkeleton, isTestSource, lineAt } from '../../utils/fileContext.js';
import { JS_EXTS, argsOf, classesOf, closeOf, functionAt, literalsAt, methodAt, paramsOf, propertiesOf, relOf, skipSpace } from './jsSource.js';
import { createJsGuards } from './jsGuards.js';
import { createReporter, joinUrl } from './report.js';
import { stateOf } from './routerTree.js';

/**
 * Feathers: a service is added under a path, and its hooks say who may call which method:
 *
 *   app.use('messages', new MessageService(options), { methods: ['find', 'create'] });
 *   app.service('messages').hooks({ around: { all: [authenticate('jwt')] }, before: { create: [...] } });
 */
const METHODS = [['find', 'GET', ''], ['get', 'GET', '/:id'], ['create', 'POST', ''], ['update', 'PUT', '/:id'], ['patch', 'PATCH', '/:id'], ['remove', 'DELETE', '/:id']];
const CALLERS = ['(?:context|hook|ctx|c)\\s*\\.\\s*params\\s*\\??\\.\\s*(?:user|authentication|authenticated)(?![\\w$])', 'params\\s*\\??\\.\\s*user(?![\\w$])'];
const FIX = "Add authenticate('jwt') to the `all` hooks of the service.";

const packages = ({ spec, name }, own) => {
  if (!/^(?:@feathersjs\/|feathers-)/.test(spec)) return null;
  if (name === 'authenticate') return /anonymous/i.test(own) ? 'open' : 'checked';
  if (name === 'disallow') return 'checked'; // nobody outside of the server may call it
  return 'open';
};

export function scanFeathers(files, ctx) {
  const sources = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative));
  if (!sources.some(f => /['"]@feathersjs\/(?:feathers|express|koa)['"]/.test(getCode(f) || ''))) return [];
  const guards = createJsGuards(ctx.project || null, { packages });
  const { names } = guards;
  const { route, findings } = createReporter(ctx);
  const cut = (file, a, b) => getSkeleton(file).slice(a, b).trim();

  /** What a hook does; the list may be nested. */
  const hook = (file, from, to, depth = 0) => {
    const skel = getSkeleton(file);
    from = skipSpace(skel, from);
    if (depth > 5) return [];
    if (skel[from] === '[') return argsOf(skel, from).flatMap(([a, b]) => hook(file, a, b, depth + 1));
    if (skel.startsWith('...', from)) return hook(file, from + 3, to, depth + 1);
    const label = getCode(file).slice(from, to).trim().replace(/\s+/g, ' ').slice(0, 40);
    const line = lineAt(getCode(file), from);
    const call = /^([\w$.]+)\s*(?=\()/.exec(skel.slice(from, to));
    const name = call?.[1].split('.').pop();
    // iff(isProvider('external'), authenticate('jwt')): the server itself may do without
    if (/^(?:iff|iffElse|when|unless)$/.test(name || '')) {
      const args = argsOf(skel, from + call[0].length);
      const outside = name !== 'unless' && args[0] && /^(?:\w+\.)?isProvider\s*\(\s*['"]external['"]\s*\)$/.test(getCode(file).slice(...args[0]).trim());
      const inner = args.slice(1, name === 'iffElse' ? 2 : undefined).flatMap(([a, b]) => hook(file, a, b, depth + 1));
      return inner.map(g => outside ? g : { ...g, conditional: true });
    }
    const packaged = names.packagesOf(file).get(call ? call[1].split('.')[0] : label);
    if (!call && !functionAt(skel, from) && /^[\w$]+$/.test(label)) {
      const value = names.valueOf(file, label, from);
      if (value && /^\[/.test(cut(value.file, value.from, value.to))) return hook(value.file, value.from, value.to, depth + 1);
    }
    let verdict = guards.argument(file, from, to, { more: CALLERS });
    if (verdict.state !== 'checked' && !packaged) {
      // A hook gets one parameter and goes on by returning: judged like a handler
      const value = functionAt(skel, from) ? { file, from } : names.valueOf(file, call ? call[1] : label, from);
      const text = value && getSkeleton(value.file);
      let fn = value && (value.method ? methodAt : functionAt)(text, value.from);
      const made = fn && /^\{?\s*(?:return\s+)?(?=(?:async\s*)?(?:\(|function\b|[\w$]+\s*=>))/.exec(text.slice(fn.from, fn.to));
      const inner = call && made && functionAt(text, fn.from + made[0].length);
      if (inner && inner.to <= fn.to + 1) fn = inner;
      if (fn && paramsOf(text, fn).length === 1) {
        const v = guards.body(value.file, fn.from, fn.to + 1, { more: CALLERS, flow: 'end' });
        verdict = { ...verdict, state: v.checked ? 'checked' : v.doubt ? 'partly' : 'open', why: v.doubt };
      }
    }
    return [{ ...verdict, label, line, file }];
  };
  /** { before: { all: [...], find: [...] }, around: {...} } -> (method) => the hooks before it */
  const table = (file, from, to, depth = 0) => {
    const skel = getSkeleton(file);
    const at = skipSpace(skel, from);
    const said = cut(file, from, to);
    if (skel[at] !== '{') {
      const value = depth < 4 && /^[\w$.]+$/.test(said) ? names.valueOf(file, said, at) : null;
      const bound = !value && names.bindingsOf(file).get(said);
      const whole = bound && names.declaration(bound.file, bound.exported === '*' ? null : bound.exported);
      return value || whole ? table((value || whole).file, (value || whole).from, (value || whole).to, depth + 1) : () => [{ state: 'other', label: `hooks ${said.slice(0, 30)}`, file, line: lineAt(getCode(file), at) }];
    }
    const out = new Map();
    for (const kind of propertiesOf(skel, getCode(file), at)) {
      if (!/^(?:before|around)$/.test(kind.key)) continue;
      const open = skipSpace(skel, kind.from);
      if (skel[open] === '{') for (const p of propertiesOf(skel, getCode(file), open)) out.set(p.key, [...(out.get(p.key) || []), ...hook(file, p.from, p.to)]);
      else if (skel[open] === '[') out.set('all', [...(out.get('all') || []), ...hook(file, open, kind.to)]);
    }
    return (method) => [...(out.get('all') || []), ...(out.get(method) || [])];
  };

  // One repository may hold several applications: a file belongs to the closest folder that makes one
  const dirOf = (file) => relOf(file).slice(0, relOf(file).lastIndexOf('/') + 1);
  const roots = [...new Set(sources.filter(f => /(?<![\w$.])feathers\s*(?:<[^()]*>\s*)?\(\s*\)/.test(getSkeleton(f) || '')).map(dirOf))].sort((a, b) => b.length - a.length);
  const appOf = (file) => roots.find(d => relOf(file).startsWith(d)) ?? null;

  const services = [];
  const hooks = [];
  const clean = (path) => path.replace(/^\/+|\/+$/g, '');
  for (const file of sources) {
    const skel = getSkeleton(file) || '';
    const code = getCode(file);
    for (const m of skel.matchAll(/(?<![\w$.])(?:app|this\.app|application)\s*\.\s*(use|service|hooks)\s*(?=\()/g)) {
      const open = m.index + m[0].length;
      const args = argsOf(skel, open);
      if (!args.length) continue;
      if (m[1] === 'hooks') { hooks.push({ path: null, file, find: table(file, ...args[0]) }); continue; }
      const path = names.textOf(file, ...args[0]);
      if (m[1] === 'use') {
        const what = args[1] && cut(file, ...args[1]);
        if (path === null || !what || !(/^(?:new\s+[\w$.]+\s*\(|\{|create\w*\s*\()/.test(what) || /Service$/.test(what) || new RegExp(`\\bnew\\s+\\w*Service\\b`).test(names.valueOf(file, what, args[1][0]) ? cut(names.valueOf(file, what, args[1][0]).file, names.valueOf(file, what, args[1][0]).from, names.valueOf(file, what, args[1][0]).to) : ''))) continue;
        services.push({ file, at: m.index, path: clean(path), what: args[1], options: args[2] });
        continue;
      }
      // app.service('messages').hooks(...), const service = app.service('messages'); service.hooks(...)
      const after = closeOf(skel, open) + 1;
      const direct = /^\s*\.\s*hooks\s*(?=\()/.exec(skel.slice(after));
      const bound = /(?:const|let|var)\s+([\w$]+)\s*(?::[^=;]+)?=\s*$/.exec(skel.slice(0, m.index));
      const late = bound && new RegExp(`(?<![\\w$.])${bound[1].replace(/\$/g, '\\$')}\\s*\\.\\s*hooks\\s*(?=\\()`).exec(skel.slice(after));
      const found = direct || late;
      const [given] = found ? argsOf(skel, after + found.index + found[0].length) : [];
      if (given) hooks.push({ path: path === null ? undefined : clean(path), file, find: table(file, ...given) });
    }
  }
  for (const s of services) {
    const code = getCode(s.file);
    const what = cut(s.file, ...s.what);
    const made = /^new\s+([\w$]+)/.exec(what)?.[1];
    const login = /^(?:new\s+)?\w*Authentication(?:Service)?\b/.test(what) || /(?:^|\/)authentication$/.test(s.path);
    const holder = made && names.valueOf(s.file, made, s.what[0]);
    const cls = holder && classesOf(getSkeleton(holder.file)).find(c => c.name === made || c.at === holder.from);
    const inline = what[0] === '{' ? new Set(propertiesOf(getSkeleton(s.file), code, skipSpace(getSkeleton(s.file), s.what[0])).map(p => p.key)) : null;
    const own = inline || (cls && !cls.parent ? new Set(cls.members.map(m => m.name)) : null);
    if (own && !METHODS.some(([m]) => own.has(m))) continue;
    const listed = s.options && getSkeleton(s.file)[skipSpace(getSkeleton(s.file), s.options[0])] === '{' ? propertiesOf(getSkeleton(s.file), code, skipSpace(getSkeleton(s.file), s.options[0])).find(p => p.key === 'methods') : null;
    const at = listed && (getSkeleton(s.file)[skipSpace(getSkeleton(s.file), listed.from)] === '[' ? { file: s.file, from: listed.from } : names.valueOf(s.file, cut(s.file, listed.from, listed.to), listed.from));
    const only = at && literalsAt(getSkeleton(at.file), getCode(at.file), skipSpace(getSkeleton(at.file), at.from), closeOf(getSkeleton(at.file), skipSpace(getSkeleton(at.file), at.from)) + 1);
    ctx.routedFiles?.add(s.file);
    for (const [name, method, tail] of METHODS) {
      if ((login && !/^(?:create|remove)$/.test(name)) || (own && !own.has(name)) || (only?.length && !only.includes(name))) continue;
      const before = hooks.filter(h => (h.path === null || h.path === s.path) && appOf(h.file) === appOf(s.file)).flatMap(h => h.find(name));
      if (hooks.some(h => h.path === undefined && h.file === s.file)) before.push({ state: 'other', label: 'hooks of a service whose path could not be read' });
      const member = cls?.members.find(m => m.name === name);
      const verdict = member ? guards.body(holder.file, member.body[0], member.body[1] + 1, { more: CALLERS }) : null;
      const path = joinUrl(s.path, tail);
      route({ file: s.file, line: lineAt(code, s.at), framework: 'Feathers', method, path, mutates: method !== 'GET', ...stateOf(path, method, before, verdict, { file: s.file }), fix: FIX });
    }
  }
  return findings;
}
