import { getCode, getSkeleton, lineAt, isTestSource, readText } from '../../utils/fileContext.js';
import { firstWrite } from '../helperAuth.js';
import { RATE_LIMIT_SIGNALS } from '../apiAuthScanner.js';
import { JS_EXTS, argsOf, closeOf, escapeRe, expressionEnd, functionAt, literalAt, literalsAt, methodAt, paramsOf, propertiesOf, relOf, skipSpace } from './jsSource.js';
import { createJsGuards } from './jsGuards.js';
import { createReporter, joinUrl } from './report.js';
import { stateOf } from './routerTree.js';

/**
 * hapi: a route is an object that is handed to server.route(), and says itself who may call it:
 *
 *   server.auth.strategy('jwt', 'jwt', { key, validate });
 *   server.auth.default('jwt');
 *   server.route({ method: 'DELETE', path: '/orders/{id}', options: { auth: 'jwt' }, handler });
 *
 * The default counts for every route of the server that does not name an `auth` of its own, also for those of
 * plugins and for those that were added before it. `mode: 'try'` and `mode: 'optional'` let strangers in.
 */

const SIGNAL = /['"](?:@hapi\/(?:hapi|glue)|hapi|glue|@hapipal\/[\w-]+|haute-couture)['"]/;
const COMES_WITH_ROUTES = /['"](?:@hapipal\/haute-couture|haute-couture|hapi-router|hapi-glob|glob|globby|fast-glob|require-dir(?:ectory)?|require-all|bulk-require|include-all)['"]|\breaddir(?:Sync)?\s*\(/;
const CONTINUES = /(?<![\w$.])(?:h|reply|toolkit|tk|responseToolkit|\w*[hH])\s*\.\s*continue\b|(?<![\w$.])reply\s*\.\s*continue\s*\(/;
/** Steps of a request that come before the handler. */
const BEFORE = new Set(['onRequest', 'onPreAuth', 'onCredentials', 'onPostAuth', 'onPreHandler']);
const METHOD = /^(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|\*)$/i;

/** '/users/{id?}/{rest*}' -> '/users/:id?/*rest' */
const pathOf = (path) => path.replace(/\{([\w$]*)(\?|\*\d*)?\}/g, (_, name, how) => (how === '?' ? `:${name}?` : how ? `*${name}` : `:${name}`));

export function scanHapi(files, ctx) {
  const project = ctx.project || null;
  const sources = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative));
  const own = sources.filter(f => SIGNAL.test(getCode(f) || ''));
  const manifests = files.filter(f => /(?:^|\/)package\.json$/.test(relOf(f)));
  const uses = manifests.filter(f => /"(?:@hapi\/hapi|hapi|@hapipal\/[\w-]+|@hapi\/glue)"\s*:/.test(readText(f) || ''));
  if (!own.length && !uses.length) return [];
  const guards = createJsGuards(project);
  const { names } = guards;
  const { route, findings } = createReporter(ctx);

  // One server for each package: the default of one says nothing about the other
  const dirOf = (rel) => rel.slice(0, rel.lastIndexOf('/') + 1);
  const packages = manifests.map(f => dirOf(relOf(f))).sort((a, b) => b.length - a.length);
  const rootOf = (file) => packages.find(d => relOf(file).startsWith(d)) ?? '';
  const roots = new Set([...own, ...uses].map(rootOf));
  const mine = sources.filter(f => roots.has(rootOf(f)) || own.includes(f));

  // ── functions, and the values of expressions ──
  const functionMemo = new Map();
  /** Every function of a file with its parameters: [{ file, start, from, to, params }] */
  const functionsOf = (file) => {
    if (functionMemo.has(file)) return functionMemo.get(file);
    const skel = getSkeleton(file) || '';
    const out = [];
    const add = (fn, start) => { if (fn && !out.some(x => x.from === fn.from)) out.push({ file, start, from: fn.from, to: fn.to, params: paramsOf(skel, fn).map(p => p.replace(/\s*[=:][\s\S]*$/, '').trim()) }); };
    for (const m of skel.matchAll(/\bfunction\b\s*\*?\s*[\w$]*\s*(?:<[^(]*>\s*)?\(|(?<![\w$.])[A-Za-z_$][\w$]*\s*=>|\((?=[^()]*(?:\([^()]*\)[^()]*)*\)\s*(?::[^={;()]+)?=>)/g)) add(functionAt(skel, m.index), m.index);
    for (const m of skel.matchAll(/(?:^|[{,;}\n])\s*(?:(?:public|private|protected|static|override|async)\s+)*(?!(?:if|for|while|switch|catch|function|return|with)\b)[\w$]+\s*(?=\([^()]*\)\s*(?::[^={;]+)?\{)/g)) {
      const at = m.index + m[0].search(/[\w$]/);
      add(methodAt(skel, at), at);
    }
    functionMemo.set(file, out);
    return out;
  };
  const functionFrom = (value) => {
    if (!value) return null;
    const skel = getSkeleton(value.file);
    const fn = (value.method ? methodAt : functionAt)(skel, value.from);
    return fn && functionsOf(value.file).find(f => f.from === fn.from) || (fn ? { file: value.file, start: value.from, ...fn, params: paramsOf(skel, fn) } : null);
  };
  /** What a function hands back: the ranges of its results */
  const resultsOf = (fn) => {
    const skel = getSkeleton(fn.file);
    if (skel[fn.from] !== '{') { const from = skipSpace(skel, fn.from); return [{ file: fn.file, ...unwrapped(skel, from, expressionEnd(skel, from)) }]; }
    const inner = functionsOf(fn.file).filter(f => f.from > fn.from && f.to < fn.to);
    const out = [];
    for (const m of skel.slice(fn.from, fn.to).matchAll(/(?<![\w$.])return\s+/g)) {
      const from = fn.from + m.index + m[0].length;
      if (!inner.some(f => f.from <= from && from < f.to)) out.push({ file: fn.file, ...unwrapped(skel, from, expressionEnd(skel, from)) });
    }
    return out;
  };
  /** (x), await x, x as const, <Type>x -> x */
  const unwrapped = (skel, from, to) => {
    for (;;) {
      from = skipSpace(skel, from);
      while (to > from && /[\s;]/.test(skel[to - 1])) to--;
      const tail = skel.slice(from, to).match(/\s+(?:as|satisfies)\s+[\w$.<>[\]|\s]+$/);
      if (tail && skel[from] !== '(') to -= tail[0].length;
      if (skel.startsWith('await ', from)) from += 6; else if (skel[from] === '(' && closeOf(skel, from) === to - 1) { from++; to--; } else return { from, to };
    }
  };
  /** The files that require(`../plugins/${name}`) may load */
  const loadedBy = (file, from, to) => {
    const code = getCode(file).slice(from, to);
    const m = code.match(/^(?:require|import)\s*\(\s*(['"`])([\s\S]*?)\1\s*\)/);
    if (!m) return [];
    if (!m[2].includes('${')) { const target = names.resolveSpec(file, m[2]); return target ? [target] : []; }
    if (m[2][0] !== '.') return [];
    const parts = dirOf(relOf(file)).split('/').filter(Boolean);
    const rest = m[2].split('/');
    while (rest[0] === '.' || rest[0] === '..') if (rest.shift() === '..') parts.pop();
    const shape = [...parts, ...rest].join('/').split(/\$\{[^}]*\}/).map(escapeRe).join('[^/]+');
    const re = new RegExp(`^${shape}(?:/index)?(?:\\.[cm]?[jt]s)?$`);
    return sources.filter(f => re.test(relOf(f)));
  };
  /** What an expression stands for: [{ file, from, to, method? }]; a name, a member, or a file that is loaded */
  const valuesOf = (file, from, to) => {
    const skel = getSkeleton(file);
    ({ from, to } = unwrapped(skel, from, to));
    const text = skel.slice(from, to);
    if (/^(?:require|import)\s*\(/.test(text) && closeOf(skel, skel.indexOf('(', from)) === to - 1) {
      return loadedBy(file, from, to).map(f => names.declaration(f, null) || { file: f, whole: true, from: 0, to: getSkeleton(f).length });
    }
    if (/^[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*$/.test(text)) {
      const value = names.valueOf(file, text, from);
      if (value) return [value];
      const bound = !text.includes('.') && names.bindingsOf(file).get(text);
      return bound && (bound.exported === null || bound.exported === '*') ? [{ file: bound.file, whole: true, from: 0, to: getSkeleton(bound.file).length }] : [];
    }
    return [];
  };
  /** The value of a name that a file exports: exports.plugin = ..., module.exports = { plugin }, export const plugin */
  const exported = (file, name) => names.declaration(file, name) || (() => {
    const all = names.declaration(file, null);
    const skel = all && getSkeleton(all.file);
    const prop = all && skel[all.from] === '{' ? propertiesOf(skel, getCode(all.file), all.from).find(p => p.key === name) : null;
    return prop ? { file: all.file, from: prop.from, to: prop.to, method: prop.method } : null;
  })();
  const objectOf = (file, from) => {
    const skel = getSkeleton(file);
    if (skel[from] !== '{') return null;
    const props = new Map();
    let open = null; // a spread that could not be read
    for (const p of propertiesOf(skel, getCode(file), from)) {
      if (p.key === '...') {
        const inner = valuesOf(file, p.from, p.to).map(v => objectOf(v.file, v.from)).find(Boolean);
        // ...(cors && { cors }): what it may add is written there, and says nothing about the caller
        const written = inner ? null : skel.slice(p.from, p.to).match(/^\(?\s*[\w$.!\s]+(?:&&|\?)\s*(?=\{)/);
        const keys = written && propertiesOf(skel, getCode(file), p.from + written[0].length).map(x => x.key);
        if (keys && !/:\s*\S/.test(skel.slice(closeOf(skel, p.from + written[0].length) + 1, p.to).replace(/\{\s*\}/g, '')) && !keys.some(k => /^(?:auth|mode|pre|ext|handler|method|path|\.\.\.)$/.test(k))) continue;
        if (!inner) open = getCode(file).slice(p.from, p.to);
        else for (const [k, v] of inner.props) props.set(k, v);
      } else props.set(p.key, { file, from: p.from, to: p.to, method: p.method });
    }
    return { file, from, props, open };
  };

  // ── who may call: server.auth ──
  const server = new Map(); // root -> { defaults, strategies, schemes, exts }
  const settingsOf = (root) => { if (!server.has(root)) server.set(root, { defaults: [], strategies: new Map(), schemes: new Map(), exts: [] }); return server.get(root); };
  const inIf = (file, at) => {
    const skel = getSkeleton(file);
    let depth = 0;
    for (let i = at - 1; i > 0; i--) {
      if (skel[i] === '}') depth++;
      else if (skel[i] === '{' && depth-- === 0) {
        if (/(?:\bif\s*\((?:[^()]|\([^()]*\))*\)|\belse)\s*$/.test(skel.slice(Math.max(0, i - 300), i))) return true;
        depth = 0;
      }
    }
    return /\bif\s*\((?:[^()]|\([^()]*\))*\)\s*[\w$.\s]*$/.test(skel.slice(Math.max(0, at - 200), at));
  };
  /** The function that lets a caller in never says no */
  const saysYes = (fn) => {
    const text = getCode(fn.file).slice(fn.from, fn.to + 1).replace(/\/\/[^\n]*/g, '');
    const said = [...text.matchAll(/\b(?:isValid|valid)\s*:\s*([^,}\n]+)/g)].map(m => m[1].trim());
    return said.length > 0 && said.every(x => x === 'true') && !/\bthrow\b|unauthorized|forbidden|\bnull\s*,\s*false\b/i.test(text);
  };
  const schemeState = (root, name) => {
    const { strategies, schemes } = settingsOf(root);
    const strategy = strategies.get(name);
    if (!strategy) return { state: 'checked' };
    const scheme = schemes.get(strategy.scheme);
    if (scheme) {
      const text = getCode(scheme.file).slice(scheme.from, scheme.to + 1);
      if (/\b(?:authenticated|continue)\b/.test(text) && !/\bthrow\b|unauthorized|unauthenticated|forbidden|reject|\breply\s*\(|\b40[13]\b|authenticate\w*\s*\([^)]*\breq|verif|validate/i.test(text)) return { state: 'partly', why: `the scheme "${strategy.scheme}" was not seen to turn anybody away` };
      return { state: 'checked' };
    }
    if (strategy.options) {
      const { props } = strategy.options;
      const verify = props.get('verify');
      if (/^(?:jwt|@hapi\/jwt)$/.test(strategy.scheme || '') && verify && getSkeleton(verify.file).slice(verify.from, verify.to) === 'false') return { state: 'partly', why: `the strategy "${name}" does not verify the token` };
      const judge = ['validate', 'validateFunc', 'validateFunction'].map(k => props.get(k)).find(Boolean);
      const fn = judge && (functionFrom(judge) || functionFrom(valuesOf(judge.file, judge.from, judge.to)[0]));
      if (fn && strategy.scheme !== 'jwt' && saysYes(fn)) return { state: 'partly', why: `the strategy "${name}" accepts whatever it is given` };
    }
    return { state: 'checked' };
  };
  /** auth: false | 'jwt' | { strategy, strategies, mode }: { state: 'none' | 'checked' | 'partly', label, why }; null when it says nothing */
  const authOf = (root, file, from, to, depth = 0) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    ({ from, to } = unwrapped(skel, from, to));
    const text = skel.slice(from, to);
    if (/^(?:null|undefined)$/.test(text)) return null;
    if (text === 'false') return { state: 'none' };
    const one = names.textOf(file, from, to);
    if (one !== null) return { ...schemeState(root, one), label: `auth: ${one}` };
    if (skel[from] === '{') {
      const { props, open } = objectOf(file, from);
      const mode = props.get('mode');
      const said = mode && names.textOf(mode.file, mode.from, mode.to);
      const which = props.get('strategies') || props.get('strategy');
      const list = which ? names.textsOf(which.file, which.from, which.to) : null;
      const label = `auth: ${list ? list.join(', ') : 'strategy'}`;
      if (said && /^(?:try|optional)$/.test(said)) return { state: 'none', mode: said };
      if ((mode && said === null) || open) return { state: 'partly', label, why: 'the mode of its auth could not be read, and "try" lets strangers in' };
      if (!which) return { inherits: true };
      const states = (list || []).map(n => schemeState(root, n));
      return { ...(states.find(s => s.state !== 'checked') || { state: 'checked' }), label };
    }
    const choice = splitChoice(skel, from, to);
    if (choice && depth < 4) {
      const [a, b] = choice.map(([x, y]) => authOf(root, file, x, y, depth + 1));
      return a?.state === 'checked' && b?.state === 'checked' ? a : a?.state === 'none' && b?.state === 'none' ? a : { state: 'partly', label: 'auth', why: 'its auth depends on a setting' };
    }
    const value = depth < 4 && valuesOf(file, from, to)[0];
    if (value && !value.whole && !(value.file === file && value.from === from)) return authOf(root, value.file, value.from, value.to, depth + 1);
    return { state: 'partly', label: `auth: ${code.slice(from, to).replace(/\s+/g, ' ').slice(0, 40)}`, why: 'its auth is made somewhere else and could not be read' };
  };
  /** a ? b : c -> [b, c] */
  const splitChoice = (skel, from, to) => {
    let depth = 0;
    let ask = -1;
    for (let i = from; i < to; i++) {
      if ('([{'.includes(skel[i])) depth++; else if (')]}'.includes(skel[i])) depth--;
      else if (!depth && skel[i] === '?' && skel[i + 1] !== '.' && skel[i + 1] !== '?' && skel[i - 1] !== '?') { if (ask < 0) ask = i; } else if (!depth && skel[i] === ':' && ask > 0) return [[skipSpace(skel, ask + 1), i], [skipSpace(skel, i + 1), to]];
    }
    return null;
  };

  const judgeStep = (file, from, to, method = false) => {
    const skel = getSkeleton(file);
    const value = method || functionAt(skel, from) ? { file, from, to, method } : valuesOf(file, from, to)[0];
    const fn = functionFrom(value);
    const label = method || functionAt(skel, from) ? 'function' : skel.slice(from, to).replace(/\s+/g, ' ').slice(0, 40);
    const at = { label, file, line: lineAt(getCode(file), from) };
    if (fn) return { ...guards.hook(fn.file, fn, { goesOn: CONTINUES }), ...at };
    // server.ext('onPreAuth', makeCheck(config)): only the name is known
    return { state: guards.isAuthName(label) ? 'partly' : 'open', ...at };
  };
  const stepsOf = (file, from, to) => {
    const skel = getSkeleton(file);
    ({ from, to } = unwrapped(skel, from, to));
    if (skel[from] === '[') return argsOf(skel, from).flatMap(([a, b]) => stepsOf(file, a, b));
    if (skel[from] === '{') {
      const { props } = objectOf(file, from);
      const m = props.get('method');
      return m ? stepsOfValue(m) : [];
    }
    if (functionAt(skel, from)) return [judgeStep(file, from, to)];
    const value = valuesOf(file, from, to)[0];
    if (value && /[[{]/.test(getSkeleton(value.file)[value.from]) && !value.method) return stepsOf(value.file, value.from, value.to);
    return [judgeStep(file, from, to)];
  };
  const stepsOfValue = (v) => (v.method ? [judgeStep(v.file, v.from, v.to, true)] : stepsOf(v.file, v.from, v.to));

  // ── where routes are added, and below which prefix ──
  const keyOf = (fn) => `${relOf(fn.file)}:${fn.from}`;
  /** The function that was given the server on which a call is made; null for a server that is made in the file */
  const unitOf = (file, at, receiver) => functionsOf(file).filter(f => f.from <= at && at <= f.to && f.params.some(p => p === receiver || (p[0] === '{' && new RegExp(`(?<![\\w$])${escapeRe(receiver)}(?![\\w$])`).test(p)))).sort((a, b) => b.from - a.from)[0] || null;
  const edges = new Map(); // unit -> [{ prefix, parent }]
  const link = (fn, prefix, parent) => { const k = keyOf(fn); if (!edges.has(k)) edges.set(k, []); const list = edges.get(k); if (parent !== k && !list.some(e => e.prefix === prefix && e.parent === parent)) list.push({ prefix, parent }); };
  const prefixesOf = (key, trail = []) => {
    const list = key && !trail.includes(key) ? edges.get(key) : null;
    return list?.length ? [...new Set(list.flatMap(e => prefixesOf(e.parent, [...trail, key]).map(p => joinUrl(p, e.prefix))))].slice(0, 20) : [''];
  };
  /** The register functions behind { plugin, routes }, a plugin object, a function, a list or a file */
  const pluginsOf = (file, from, to, prefix = '', depth = 0) => {
    const skel = getSkeleton(file);
    ({ from, to } = unwrapped(skel, from, to));
    if (depth > 6) return [];
    if (skel[from] === '[') return argsOf(skel, from).flatMap(([a, b]) => pluginsOf(file, skel.startsWith('...', a) ? a + 3 : a, b, prefix, depth + 1));
    if (skel[from] === '{') {
      const { props } = objectOf(file, from);
      const below = joinUrl(prefix, prefixIn(props)) === '/' ? '' : joinUrl(prefix, prefixIn(props));
      const p = props.get('plugin') || props.get('register');
      if (!p) return [];
      const spec = names.textOf(p.file, p.from, p.to);
      if (spec !== null && /^\./.test(spec)) return [file, ...own].map(f => names.resolveSpec(f, spec)).filter(Boolean).slice(0, 1).flatMap(f => pluginsOfFile(f, below, depth));
      const fn = functionFrom(p);
      return fn ? [{ fn, prefix: below }] : pluginsOf(p.file, p.from, p.to, below, depth + 1);
    }
    const fn = functionFrom({ file, from, to });
    if (fn) return [{ fn, prefix }];
    // plugin(options), new Plugin()
    const call = skel.slice(from, to).match(/^(?:new\s+)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*\(/);
    if (call && !/^(?:require|import)$/.test(call[1])) {
      const made = functionFrom(names.valueOf(file, call[1], from));
      return made ? resultsOf(made).flatMap(r => pluginsOf(r.file, r.from, r.to, prefix, depth + 1)) : [];
    }
    const text = skel.slice(from, to);
    if (/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?$/.test(text)) for (const key of ['plugin', 'register']) {
      const inner = names.valueOf(file, `${text}.${key}`, from);
      if (inner) { const f = functionFrom(inner); return f ? [{ fn: f, prefix }] : pluginsOf(inner.file, inner.from, inner.to, prefix, depth + 1); }
    }
    return valuesOf(file, from, to).flatMap(v => (v.whole ? pluginsOfFile(v.file, prefix, depth) : pluginOfValue(v, prefix, depth)));
  };
  const pluginOfValue = (v, prefix, depth) => {
    const fn = functionFrom(v);
    return fn ? [{ fn, prefix }] : pluginsOf(v.file, v.from, v.to, prefix, depth + 1);
  };
  const pluginsOfFile = (file, prefix, depth) => {
    const v = names.declaration(file, null) || exported(file, 'plugin') || exported(file, 'register');
    return v && depth < 6 ? pluginOfValue(v, prefix, depth + 1) : [];
  };
  const prefixIn = (props) => {
    const r = props.get('routes');
    const o = r && (objectOf(r.file, r.from) || valuesOf(r.file, r.from, r.to).map(v => objectOf(v.file, v.from)).find(Boolean));
    const p = o?.props.get('prefix');
    return p ? names.textOf(p.file, p.from, p.to) ?? '/:prefix' : '';
  };

  // ── the routes ──
  const seen = new Set(); // objects that were handed to a server
  let unread = new Set(); // roots with a server.route() whose routes could not be found
  const looksLikeRoute = (o) => o && o.props.has('method') && o.props.has('path');
  /** The route objects of an expression: [{ object, by }]; null when it cannot be read. `by`: a function that made it out of another object */
  const routesIn = (file, from, to, depth = 0) => {
    const skel = getSkeleton(file);
    ({ from, to } = unwrapped(skel, from, to));
    if (depth > 9 || from >= to) return null;
    const several = (list) => { const got = list.map(([f, a, b]) => routesIn(f, a, b, depth + 1)); return got.some(Boolean) ? got.filter(Boolean).flat() : null; };
    if (skel[from] === '[') {
      const rest = skel.slice(closeOf(skel, from) + 1, to);
      const items = argsOf(skel, from).map(([a, b]) => [file, skel.startsWith('...', a) ? a + 3 : a, b]);
      const more = rest.match(/^\s*\.\s*concat\s*\(/);
      if (more) items.push(...argsOf(skel, closeOf(skel, from) + more[0].length).map(([a, b]) => [file, a, b]));
      return items.length ? several(items) : [];
    }
    if (skel[from] === '{') {
      const o = objectOf(file, from);
      if (looksLikeRoute(o)) return [{ object: o }];
      return null;
    }
    const text = skel.slice(from, to);
    const listing = text.match(/^(?:Object\s*\.\s*values|(?:_|lodash|Hoek)\s*\.\s*flatten(?:Deep)?|flatten)\s*\(/);
    if (listing) {
      const [a] = argsOf(skel, from + listing[0].length - 1);
      if (!a) return null;
      if (skel[a[0]] === '[') return routesIn(file, a[0], a[1], depth + 1);
      return several(valuesOf(file, ...a).flatMap(v => (v.whole ? exportsOf(v.file) : getSkeleton(v.file)[v.from] === '{' ? [...objectOf(v.file, v.from).props.values()].map(p => (p.method ? null : [p.file, p.from, p.to])).filter(Boolean) : [[v.file, v.from, v.to]])));
    }
    const choice = splitChoice(skel, from, to);
    if (choice) return several(choice.map(([a, b]) => [file, a, b]));
    // a.concat(b), routes.map(withPrefix), routes.filter(Boolean), make(server), require('./orders')(server)
    const parts = lastCall(skel, from, to);
    if (parts) {
      const args = argsOf(skel, parts.open);
      if (parts.name === 'concat') return several([[file, from, parts.dot], ...args.map(([a, b]) => [file, a, b])]);
      if (/^(?:flat|filter|sort|reverse|slice)$/.test(parts.name)) return routesIn(file, from, parts.dot, depth + 1);
      if (/^(?:map|flatMap)$/.test(parts.name)) {
        const fn = args[0] && functionFrom({ file, from: args[0][0], to: args[0][1] });
        const base = routesIn(file, from, parts.dot, depth + 1);
        const made = fn ? resultsOf(fn).map(r => skel.slice(r.from, r.to)) : [];
        if (base) return base.map(r => (made.every(x => x === fn?.params[0]) ? r : { ...r, by: r.by || 'map()' }));
        // routes.map(r => r(server))
        return fn && made.length && new RegExp(`^${escapeRe(fn.params[0] || '\0')}\\s*\\(`).test(made[0]) ? several(itemsOf(file, from, parts.dot).flatMap(v => called(v))) : null;
      }
      const callee = [from, parts.dot >= 0 && parts.name ? parts.open : parts.open];
      const targets = valuesOf(file, ...trimEnd(skel, callee));
      const results = targets.flatMap(v => called(v));
      const got = results.length ? several(results) : null;
      if (got) return got;
      // withDefaults({ method, path }): made out of an object that is written here
      const inner = args.map(([a, b]) => (skel[a] === '{' ? objectOf(file, a) : null)).filter(looksLikeRoute);
      return inner.length ? inner.map(object => ({ object, by: `${skel.slice(...trimEnd(skel, callee)).replace(/\s+/g, '')}()` })) : null;
    }
    const each = /^[A-Za-z_$][\w$]*$/.test(text) ? itemName(file, from, text) : null;
    if (each) return routesIn(file, ...each, depth + 1);
    const values = valuesOf(file, from, to).filter(v => !(v.file === file && v.from <= from && from < v.to && v.from === from));
    return values.length ? several(values.flatMap(v => (v.whole ? exportsOf(v.file) : v.method ? [] : [[v.file, v.from, v.to]]))) : null;
  };
  const trimEnd = (skel, [a, b]) => { while (b > a && /\s/.test(skel[b - 1])) b--; return [a, b]; };
  const called = (v) => { const fn = v.whole ? functionFrom(names.declaration(v.file, null)) : functionFrom(v); return fn ? resultsOf(fn).map(r => [r.file, r.from, r.to]) : []; };
  const itemsOf = (file, from, to) => (getSkeleton(file)[from] === '[' ? argsOf(getSkeleton(file), from).flatMap(([a, b]) => valuesOf(file, a, b)) : []);
  /** What a file exports by name: [[file, from, to]] */
  const exportsOf = (file) => {
    const all = names.declaration(file, null);
    if (all) return [[all.file, all.from, all.to]];
    const code = getSkeleton(file) || '';
    const list = [...code.matchAll(/(?:\bexport\s+(?:const|let|var)\s+|(?<![\w$.])(?:module\s*\.\s*)?exports\s*\.\s*)([A-Za-z_$][\w$]*)/g)].map(m => m[1]);
    for (const m of code.matchAll(/\bexport\s*\{([^}]*)\}/g)) list.push(...m[1].split(',').map(x => x.trim().split(/\s+as\s+/).pop()).filter(Boolean));
    return [...new Set(list)].map(n => names.declaration(file, n)).filter(v => v && !v.method).map(v => [v.file, v.from, v.to]);
  };
  /** f(x), a.b(x): { name, dot, open } of the call that ends at `to`, or null */
  const lastCall = (skel, from, to) => {
    if (skel[to - 1] !== ')') return null;
    let depth = 0;
    for (let i = to - 1; i >= from; i--) {
      if (')]}'.includes(skel[i])) depth++;
      else if ('([{'.includes(skel[i]) && --depth === 0) {
        const head = skel.slice(from, i).match(/(\??\.)?\s*([A-Za-z_$][\w$]*)?\s*(?:<[^<>]*>)?\s*$/);
        return i === from ? null : { open: i, name: head[1] ? head[2] : null, dot: head[1] ? from + head.index : -1 };
      }
    }
    return null;
  };
  /** routes.forEach(r => server.route(r)), for (const r of routes) server.route(r): where r comes from */
  const itemName = (file, at, name) => {
    const skel = getSkeleton(file);
    const word = escapeRe(name);
    const loops = [...skel.slice(0, at).matchAll(new RegExp(`\\bfor\\s*(?:await\\s*)?\\(\\s*(?:const|let|var)\\s+${word}\\s+of\\s+`, 'g'))].pop();
    if (loops) {
      const open = skel.indexOf('(', loops.index);
      const close = closeOf(skel, open);
      if (close < at) { const body = skipSpace(skel, close + 1); if (skel[body] !== '{' ? at < expressionEnd(skel, body) + 1 : at < closeOf(skel, body)) return [loops.index + loops[0].length, close]; }
    }
    const fn = functionsOf(file).filter(f => f.from <= at && at <= f.to && f.params[0] === name).sort((a, b) => b.from - a.from)[0];
    const head = fn && skel.slice(Math.max(0, fn.start - 2000), fn.start).match(/\.\s*(?:forEach|map)\s*\(\s*(?:async\s+)?$/);
    if (!head) return null;
    const dot = fn.start - head[0].length;
    let from = dot;
    for (let depth = 0; from > 0; from--) {
      const c = skel[from - 1];
      if (')]}'.includes(c)) depth++;
      else if ('([{'.includes(c)) { if (depth-- === 0) break; } else if (!depth && !/[\w$.]/.test(c)) { if (/\s/.test(c) && /^\s*\./.test(skel.slice(from - 1))) continue; break; }
    }
    return from < dot ? [from, dot] : null;
  };

  const limits = own.some(f => RATE_LIMIT_SIGNALS.some(s => s.test(getSkeleton(f)))) || manifests.some(f => /"hapi-(?:rate-?limit\w*|limiter)"/.test(readText(f) || ''));
  const emit = ({ object, by }, root, prefixes, steps, note = null) => {
    const { file, from, props, open } = object;
    seen.add(`${relOf(file)}:${from}`);
    ctx.routedFiles?.add(file);
    const code = getCode(file);
    const m = props.get('method');
    const p = props.get('path');
    const skel = getSkeleton(m.file);
    const written = names.textsOf(m.file, m.from, m.to) || literalsAt(skel, getCode(m.file), m.from, m.to);
    const methods = (written || ['*']).map(x => (x === '*' ? 'ANY' : x.toUpperCase()));
    const path = p.method ? null : names.textOf(p.file, p.from, p.to);
    if (methods.some(x => x !== 'ANY' && !METHOD.test(x)) || (path === null && literalAt(getSkeleton(p.file), getCode(p.file), p.from, p.to) !== null)) return;
    const line = lineAt(code, m.file === file ? m.from : from);
    // options: { ... }, config: { ... }, options: (server) => ({ ... })
    const inside = props.get('options') || props.get('config');
    let options = null;
    let hidden = null;
    if (inside) {
      const fn = functionFrom(inside);
      const at = fn ? resultsOf(fn)[0] : inside;
      const value = at && getSkeleton(at.file)[at.from] !== '{' ? valuesOf(at.file, at.from, at.to)[0] : at;
      const maker = value && !value.whole ? functionFrom(value) : null;
      const end = maker ? resultsOf(maker)[0] : value;
      options = end && !end.whole ? objectOf(end.file, end.from) : null;
      if (!options) hidden = `its options (${getCode(inside.file).slice(inside.from, inside.to).replace(/\s+/g, ' ').slice(0, 40)}) could not be read`;
      else if (options.open) hidden = `its options are partly made by ${options.open.replace(/\s+/g, ' ').slice(0, 40)}`;
    }
    const settings = settingsOf(root);
    const said = options?.props.get('auth') || props.get('auth');
    let auth = said ? authOf(root, said.file, said.from, said.to) : null;
    if (!auth || auth.inherits) {
      const usual = settings.defaults.map(d => ({ ...authOf(root, d.file, d.from, d.to), conditional: d.conditional })).filter(a => a.state);
      auth = usual.find(a => a.state === 'checked' && !a.conditional) || usual.find(a => a.state !== 'none') || null;
      if (auth) auth = { ...auth, label: `default ${auth.label}` };
    }
    const list = [];
    if (auth && auth.state !== 'none') list.push({ state: auth.state, label: auth.label, why: auth.why, conditional: auth.conditional });
    if (auth?.state !== 'checked' || auth.conditional) {
      list.push(...settings.exts.filter(e => !e.unit || steps.includes(e.unit)).flatMap(e => e.steps));
      const pre = options?.props.get('pre');
      if (pre) list.push(...stepsOfValue(pre));
      const ext = options?.props.get('ext');
      const own_ = ext && objectOf(ext.file, ext.from);
      if (own_) for (const [k, v] of own_.props) if (BEFORE.has(k)) list.push(...stepsOfValue(v));
    }
    const h = props.get('handler') || options?.props.get('handler');
    const fn = h ? functionFrom(h) || functionFrom(valuesOf(h.file, h.from, h.to)[0]) : null;
    const verdict = !h ? null : h.method ? guards.handler(h.file, h.from, h.to, { method: true }) : guards.handler(h.file, h.from, h.to);
    const writes = fn ? Boolean(firstWrite(getSkeleton(fn.file).slice(fn.from, fn.to + 1))) : undefined;
    for (const prefix of prefixes) {
      const full = joinUrl(prefix, path === null ? '/:path' : pathOf(path));
      for (const method of methods) {
        let state = stateOf(full, method, list, verdict, { file });
        if (auth?.state === 'checked' && state.auth === 'protected') state = { ...state, evidence: state.evidence.replace(/^auth middleware /, '') };
        const why = state.auth !== 'unprotected' ? null : note || (said ? null : hidden || (open ? `the route is partly made by ${open.replace(/\s+/g, ' ').slice(0, 40)}` : by ? `${by} may add a check to it` : null));
        if (why) state = { auth: 'unknown', evidence: why, note: ` There may be an auth check, but ${why}.` };
        route({
          file, line, framework: 'hapi', method, path: full, ...state, mutates: method === 'ANY' ? writes : undefined,
          limited: limits || RATE_LIMIT_SIGNALS.some(s => s.test(getSkeleton(file))),
          fix: "Set options.auth to an authentication strategy, or make one the default with server.auth.default('...')."
        });
      }
    }
  };

  // ── the calls on servers ──
  const sites = [];
  const CALL = /(?<![\w$])([A-Za-z_$][\w$]*)((?:\s*\??\.\s*#?[A-Za-z_$][\w$]*|\s*\(\s*\))*?)\s*\.\s*(route|register|ext|auth\s*\.\s*(?:default|strategy|scheme))\s*(?:<[^()<>]*>\s*)?\(/g;
  const receivers = new Set();
  for (const file of mine) {
    const skel = getSkeleton(file) || '';
    if (!/\b(?:route|register|ext|auth)\b/.test(skel)) continue;
    for (const m of skel.matchAll(CALL)) {
      const open = m.index + m[0].length - 1;
      const what = m[3].replace(/\s+/g, '');
      const args = argsOf(skel, open);
      if (!args.length && what !== 'auth.default') continue;
      if (what === 'route' && /['"`]/.test(skel[args[0][0]])) continue; // app.route('/x') of Express
      if (what === 'register' && /['"`]/.test(skel[args[0][0]])) continue;
      const unit = unitOf(file, m.index, m[1]);
      sites.push({ file, at: m.index, what, args, unit, root: rootOf(file), receiver: m[1] });
      if (unit || /server|hapi/i.test(m[1])) receivers.add(m[1]);
    }
  }
  for (const { file, at, what, args, unit, root } of sites) {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const settings = settingsOf(root);
    const text = (i) => (args[i] ? names.textOf(file, ...args[i]) : null);
    if (what === 'auth.default') settings.defaults.push({ file, from: args[0][0], to: args[0][1], conditional: inIf(file, at) });
    else if (what === 'auth.scheme') { const fn = args[1] && (functionFrom({ file, from: args[1][0], to: args[1][1] }) || functionFrom(valuesOf(file, ...args[1])[0])); if (text(0) && fn) settings.schemes.set(text(0), fn); } else if (what === 'auth.strategy') {
      const last = args[args.length - 1];
      const target = skel[last[0]] === '{' ? { file, from: last[0] } : valuesOf(file, ...last)[0];
      if (text(0)) settings.strategies.set(text(0), { scheme: text(1), options: args.length > 2 && target && !target.whole ? objectOf(target.file, target.from) : null });
      // hapi up to 16: server.auth.strategy('jwt', 'jwt', 'required', options) makes it the default as well
      const mode = args.length > 2 ? skel.slice(...args[2]) === 'true' ? 'required' : literalAt(skel, code, ...args[2]) : null;
      if (mode === 'required') settings.defaults.push({ file, from: args[0][0], to: args[0][1], conditional: inIf(file, at) });
    } else if (what === 'ext') {
      const add = (event, from, to, method) => { if (BEFORE.has(event)) settings.exts.push({ unit: args[2] && /\bsandbox\s*:/.test(skel.slice(...args[2])) && unit ? keyOf(unit) : null, steps: (method ? [judgeStep(file, from, to, true)] : stepsOf(file, from, to)).map(s => ({ ...s, conditional: inIf(file, at) })) }); };
      if (text(0) !== null) { if (args[1]) add(text(0), ...args[1]); } else {
        const items = skel[args[0][0]] === '[' ? argsOf(skel, args[0][0]) : [args[0]];
        for (const [a] of items) { const o = objectOf(file, a); const type = o?.props.get('type'); const m = o?.props.get('method'); if (type && m && m.file === file) add(names.textOf(type.file, type.from, type.to), m.from, m.to, m.method); }
      }
    } else if (what === 'register') {
      const more = args[1] && skel[args[1][0]] === '{' ? prefixIn(objectOf(file, args[1][0]).props) : '';
      const item = /^[A-Za-z_$][\w$]*$/.test(skel.slice(...args[0])) ? itemName(file, at, skel.slice(...args[0])) : null;
      for (const { fn, prefix } of pluginsOf(file, ...(item || args[0]))) link(fn, joinUrl(more, prefix) === '/' ? '' : joinUrl(more, prefix), unit ? keyOf(unit) : null);
    }
  }
  // Glue: { register: { plugins: [{ plugin: '../lib', routes: { prefix: '/api' } }] } }
  for (const file of mine) if (rootOf(file) !== null && /\b(?:plugin|register)\s*:\s*['"]\.|\bregister\s*:\s*\{\s*plugins\b|\bregistrations\s*:/.test(getCode(file)) && own.some(f => /['"](?:@hapi\/)?glue['"]/.test(getCode(f)))) {
    const skel = getSkeleton(file);
    for (const m of skel.matchAll(/\b(?:plugins|registrations)\s*:\s*(?=\[)/g)) for (const [a, b] of argsOf(skel, m.index + m[0].length)) {
      const o = objectOf(file, a);
      const inner = o?.props.get('plugin');
      const shell = o?.props.get('options');
      const below = shell ? prefixIn(objectOf(shell.file, shell.from)?.props || new Map()) : '';
      for (const { fn, prefix } of pluginsOf(file, ...(below && inner ? [inner.from, inner.to] : [a, b]))) link(fn, joinUrl(below, prefix) === '/' ? '' : joinUrl(below, prefix), null);
    }
  }
  // addRoutes(server), require('./routes')(server): the function adds to the server it is given
  if (receivers.size) for (const file of mine) {
    const skel = getSkeleton(file) || '';
    for (const m of skel.matchAll(new RegExp(`(?:(?<![\\w$.])([A-Za-z_$][\\w$]*(?:\\s*\\.\\s*[A-Za-z_$][\\w$]*)?)|(?<![\\w$.])(require\\s*\\([^()]*\\)))\\s*\\((?=[^(){};]*(?<![\\w$.])(${[...receivers].map(escapeRe).join('|')})\\s*[,)}])`, 'g'))) {
      if (m[1] && /^(?:if|for|while|switch|function|return|catch|await)$/.test(m[1])) continue;
      const open = m.index + m[0].length - 1;
      const fn = m[1] ? functionFrom(names.valueOf(file, m[1], m.index)) : loadedBy(file, m.index, open).map(f => functionFrom(names.declaration(f, null) || exported(f, 'register')))[0];
      if (!fn || (fn.file === file && fn.start <= m.index && m.index <= fn.to)) continue;
      const unit = unitOf(file, m.index, m[3]);
      link(fn, '', unit ? keyOf(unit) : null);
    }
  }

  const trailOf = (key, out = []) => { if (key && !out.includes(key)) { out.push(key); for (const e of edges.get(key) || []) trailOf(e.parent, out); } return out; };
  for (const { file, args, unit, root } of sites.filter(s => s.what === 'route')) {
    const found = routesIn(file, ...args[0]);
    if (!found) { unread.add(root); continue; }
    const key = unit ? keyOf(unit) : null;
    for (const r of found) emit(r, root, prefixesOf(key), trailOf(key));
  }
  // Routes that are collected at run time: every list of them in the project is served by some server.route()
  for (const f of mine) if ((own.includes(f) || sites.some(s => s.file === f)) && COMES_WITH_ROUTES.test(getCode(f))) unread.add(rootOf(f));
  if (unread.size) for (const file of mine) {
    if (!unread.has(rootOf(file))) continue;
    const skel = getSkeleton(file) || '';
    for (const m of skel.matchAll(/(?<![\w$.])(?:method|path)\s*:/g)) {
      const open = opening(skel, m.index);
      if (open < 0 || seen.has(`${relOf(file)}:${open}`) || !/(?:[=([,?:]|=>|\breturn|\bdefault)\s*$/.test(skel.slice(Math.max(0, open - 40), open))) continue;
      const object = objectOf(file, open);
      seen.add(`${relOf(file)}:${open}`);
      if (!looksLikeRoute(object) || !(object.props.has('handler') || object.props.has('options') || object.props.has('config'))) continue;
      const by = skel.slice(Math.max(0, open - 80), open).match(/([A-Za-z_$][\w$.]*)\s*\(\s*$/);
      if (by && /^(?:fetch|request|axios|inject|server\.inject|\w+\.(?:inject|request|send|mock))$/.test(by[1])) continue;
      emit({ object, by: by && !/route$/.test(by[1]) ? `${by[1]}()` : null }, rootOf(file), [''], []);
    }
  }
  for (const s of sites) ctx.routedFiles?.add(s.file);
  return findings;
}

/** Offset of the `{` of the object literal that a property at `at` stands in, or -1 */
function opening(skel, at) {
  let depth = 0;
  for (let i = at - 1; i >= 0; i--) {
    if (')]}'.includes(skel[i])) depth++;
    else if ('([{'.includes(skel[i]) && depth-- === 0) return skel[i] === '{' ? i : -1;
  }
  return -1;
}
