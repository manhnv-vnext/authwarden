import path from 'node:path';
import { isBundled, isPacked, getCode, getSkeleton, balancedRange, braceBlocks, enclosingBlock, isTestSource, lineAt, filesWithWord, regexOf } from '../utils/fileContext.js';
import { JS_EXTS, argsOf, chainFrom, classesOf, escapeRe, expressionEnd, functionAt, literalAt, methodAt, propertiesOf, relOf, skipSpace, skipTypeArgs, startOfChain } from './frameworks/jsSource.js';
import { createJsGuards } from './frameworks/jsGuards.js';
import { coversPath, walkRouters, stateOf } from './frameworks/routerTree.js';
import { createRuns } from './frameworks/jsRuns.js';
import { allCovers, prefixCovers } from './authContext.js';
import { hollowGuards } from './hollowGuards.js';
import { createRouteHelpers } from './expressHelpers.js';
import { mayAsk } from '../routes/requirements.js';

// Paths of one route: routers that mount each other twice would reach millions
const MAX_PLACES = 200;

/**
 * Where the routers of Express and Fastify are mounted, across the files of a project:
 *
 *   app.use('/api', auth, require('./routes'));   module.exports = (app) => { app.get(...) };
 *   app.use('/v1', new UserRoutes().router);      fastify.register(plugin, { prefix: '/v1' });
 *   for (const { path, route } of routes) router.use(path, route);
 *
 * It finds the routes, the full path of each (one for every place its router is mounted), and what the middleware
 * in front of the mount says about the caller. The route's own middleware and handler are judged in apiAuthScanner.js.
 */

const VERBS = new Set(['get', 'post', 'put', 'delete', 'patch', 'all']);
const ROUTER_CALLS = /^(?:get|post|put|delete|patch|head|options|all|use|lazyUse|route|register|addHook|param|set|listen|enable|disable|engine|after|ready|decorate|decorateRequest|setErrorHandler|withTypeProvider)$/;
const HOOKS = /^(?:onRequest|preHandler|preValidation|preParsing)$/;
/** Names worth following when they are handed to a function. */
const HANDED = /app|router?|server|fastify|express|api|instance/i;
const PATH_WORD = /path|route|url|prefix|base|mount|version|endpoint|api|root/i;
/** Names that hold a router in a file that does not show where they come from. */
const USUAL = new Map([['router', 'express'], ['app', 'express'], ['fastify', 'fastify']]);
const SIGNAL = /['"](?:express|fastify)['"]|\b(?:router|app|fastify)\s*\.\s*(?:get|post|put|delete|patch|all|route|use|register)\b/;

const trees = new WeakMap();

/** The tree of a project, made once. Code it cannot read is reported through `ctx.failed`, as in frameworks/index.js. */
export function expressTree(project, routedElsewhere = new Set(), ctx = null) {
  if (!trees.has(project)) {
    let tree = { sitesOf: () => [], routerNames: () => new Set(), judge: () => null };
    try {
      tree = buildTree(project, routedElsewhere);
    } catch (err) {
      if (process.env.AUTHWARDEN_DEBUG || !ctx) throw err;
      (ctx.failed ||= []).push({ engine: 'Express and Fastify', message: String(err?.message || err), routes: 0 });
    }
    trees.set(project, tree);
  }
  return trees.get(project);
}

const joinPaths = (a, b) => `${a.replace(/\/+$/, '')}/${b.replace(/^\/+/, '')}`;

function buildTree(project, routedElsewhere) {
  const files = [...project.filesByRel.values()].filter(f => JS_EXTS.has(f.ext) && !isBundled(f));
  const guards = createJsGuards(project);
  const { names } = guards;
  const infos = new Map(); // file -> what is known about it
  const nodes = [];
  const runs = createRuns(files);
  const sites = new Map(); // file -> route sites
  const mountedNames = new Map(); // file -> names that hold a router

  /* ── what a file declares ── */

  const infoOf = (file) => {
    if (infos.has(file)) return infos.get(file);
    const skel = getSkeleton(file) || '';
    const code = getCode(file) || '';
    const info = { file, skel, code, blocks: null, decls: [], declared: new Set(), starts: new Map(), params: new Map(), classes: null, usual: new Map(), imported: new Map(), functions: new Map() };
    infos.set(file, info);
    if (!skel) return info;
    const local = { express: new Set(), router: new Set(), fastify: new Set(['Fastify', 'fastify']) };
    for (const [name, p] of names.packagesOf(file)) {
      if (p.spec === 'express') (p.name === 'Router' ? local.router : local.express).add(name);
      else if (p.spec === 'express-promise-router') local.router.add(name);
      else if (p.spec === 'fastify' && (!p.name || p.name === 'fastify' || p.name === 'default')) local.fastify.add(name);
    }
    if (/['"]express['"]/.test(code)) { local.express.add('express'); local.router.add('Router'); } else if (/\bexpress\s*[.(]/.test(skel)) local.express.add('express');
    const any = (set) => [...set].map(escapeRe).join('|');
    const makers = [];
    if (local.express.size) makers.push([`(?:${any(local.express)})\\s*(?:\\.\\s*(?:Router|default)\\s*)?\\(`, 'express']);
    if (local.router.size) makers.push([`(?:${any(local.router)})\\s*\\(`, 'express']);
    if (/fastify/i.test(skel)) makers.push([`(?:${any(local.fastify)})\\s*(?:<[^()]*>\\s*)?\\(`, 'fastify']);
    makers.push(['require\\s*\\(\\s*([\'"])\\s*\\1\\s*\\)\\s*(?:\\.\\s*Router\\s*)?\\(', null]);
    for (const [re, kind] of makers) {
      for (const m of skel.matchAll(new RegExp(`(?<![\\w$.])${re}`, 'g'))) {
        if (/\bfunction\s+$/.test(skel.slice(Math.max(0, m.index - 20), m.index))) continue;
        const spec = kind || (code.slice(m.index).match(/^require\s*\(\s*['"](express|fastify)['"]/) || [])[1];
        if (spec) addNode(info, m.index, spec);
      }
    }
    return info;
  };

  const blocksOf = (info) => info.blocks || (info.blocks = braceBlocks(info.skel));
  /** The blocks an offset stands in, innermost first. */
  const blocksAround = (info, at) => {
    if (!info.nested) {
      const all = [...blocksOf(info)].sort((a, b) => a[0] - b[0]);
      const open = [];
      info.nested = all.map((b, i) => {
        while (open.length && all[open[open.length - 1]][1] < b[0]) open.pop();
        const parent = open.length ? open[open.length - 1] : -1;
        open.push(i);
        return { block: b, parent };
      });
    }
    let low = 0;
    let high = info.nested.length;
    while (low < high) { const mid = (low + high) >> 1; if (info.nested[mid].block[0] < at) low = mid + 1; else high = mid; }
    const out = [];
    for (let i = low - 1; i >= 0; i = info.nested[i].parent) if (at < info.nested[i].block[1]) out.push(info.nested[i].block);
    return out;
  };
  const scopeAt = (info, at) => enclosingBlock(blocksOf(info), at, info.skel.length);
  const classesIn = (info) => info.classes || (info.classes = /\bclass\b/.test(info.skel) ? classesOf(info.skel) : []);
  const classAt = (info, at) => classesIn(info).filter(c => c.open < at && at < c.close).sort((a, b) => b.open - a.open)[0] || null;

  const newNode = (file, kind, extra) => {
    const node = { file, kind, prefix: '', events: [], ordered: true, ...extra };
    nodes.push(node);
    return node;
  };

  /** A router made at `at`, and the names it is given: const x =, x =, this.x =, a class field. */
  const addNode = (info, at, kind) => {
    if (info.starts.has(at)) return;
    const { skel } = info;
    const node = newNode(info.file, kind, { at });
    info.starts.set(at, node);
    const before = skel.slice(Math.max(0, at - 400), at).replace(/(?:\bnew\s+)$/, '');
    const head = before.match(/(?:\b(const|let|var)\s+|(\bthis\s*\.\s*)|(?<![\w$.]))([#A-Za-z_$][\w$]*)\s*[!?]?\s*(?::\s*[^=;{}()]+?)?=\s*(?:(?:module\s*\.\s*)?exports\s*(?:\.\s*[\w$]+\s*)?=\s*)?(?:await\s+)?(?:[\w$.]+\s*\(\s*)?$/);
    if (!head) return;
    const nameAt = at - (before.length - head.index);
    const cls = head[1] ? null : classAt(info, at);
    const field = head[2] || (cls && scopeAt(info, at)[0] === cls.open);
    info.declared.add(head[3]);
    info.decls.push({ name: head[3], at: nameAt, member: Boolean(field), scope: field && cls ? [cls.open, cls.close] : head[1] ? scopeAt(info, at) : [-1, skel.length], node });
  };

  /** The functions around an offset, innermost first: { open, names: [{ name, index, key }] }. */
  const functionsAround = (info, at) => {
    const out = [];
    for (const [open, close] of blocksAround(info, at)) {
      if (!info.functions.has(open)) info.functions.set(open, paramsBefore(info.skel, open));
      const fn = info.functions.get(open);
      if (fn) out.push({ ...fn, scope: [open, close] });
    }
    // (scope) => registerOrders(scope, services): a body without braces
    const from = Math.max(0, at - 400);
    for (const m of info.skel.slice(from, at).matchAll(/=>\s*(?![\s{])/g)) {
      const body = from + m.index + m[0].length;
      const fn = expressionEnd(info.skel, body) > at ? paramsBefore(info.skel, from + m.index + 2) : null;
      if (fn) out.push({ ...fn, scope: [body - 1, at + 1] });
    }
    return out.sort((a, b) => b.scope[0] - a.scope[0]);
  };

  /** The node of parameter `index` (or of its property `key`) of the function whose parameters start at `from`. */
  const paramNode = (info, from, index, key, kind) => {
    const id = `${from}:${index}:${key || ''}`;
    if (!info.params.has(id)) info.params.set(id, newNode(info.file, kind, { param: true, handed: false, home: { file: info.file, at: from } }));
    return info.params.get(id);
  };

  /** Every const { a, b } = c; of a file. */
  const unpacked = (info) => info.unpacked ||= [...info.skel.matchAll(/\b(?:const|let|var)\s*(\{[^{}=;]*\})\s*=\s*([A-Za-z_$][\w$]*)\s*[;\n]/g)];

  /** The router a name stands for at an offset, or null. */
  const nodeOfName = (info, name, at, member) => {
    const inside = info.decls.filter(d => d.name === name && d.member === member && d.scope[0] < at && at < d.scope[1])
      .sort((a, b) => b.scope[0] - a.scope[0] || (a.at <= at) - (b.at <= at) || b.at - a.at);
    const own = inside[0];
    if (member) {
      if (own) return own.node;
      const cls = classAt(info, at);
      return cls ? memberNode(info, cls, name) || inheritedNode(info, cls, name) : null;
    }
    const fn = functionsAround(info, at).find(f => f.names.some(p => p.name === name));
    if (fn && !(own && own.scope[0] >= fn.scope[0])) {
      const p = fn.names.find(x => x.name === name);
      const node = paramNode(info, fn.from, p.index, p.key, p.type || (/fastify/i.test(name) ? 'fastify' : 'express'));
      if (p.type) node.typed = true;
      return node;
    }
    if (own) return own.node;
    // const { router } = params;
    for (const f of functionsAround(info, at)) {
      const taken = unpacked(info).filter(m => f.scope[0] <= m.index && m.index + m[0].length <= at).map(m => ({ key: (m[1].match(regexOf(`[{,]\\s*(?:([\\w$]+)\\s*:\\s*)?${escapeRe(name)}\\s*(?=[,}])`)) || [])[0]?.match(/[\w$]+/)[0], p: f.names.find(x => x.name === m[2] && !x.key) })).find(t => t.key && t.p);
      if (taken) return paramNode(info, f.from, taken.p.index, taken.key, 'express');
    }
    if (names.bindingsOf(info.file).has(name)) {
      if (!info.imported.has(name)) {
        info.imported.set(name, null); // two files that import each other
        info.imported.set(name, declared(info.file, name, at)?.node || null);
      }
      return info.imported.get(name);
    }
    return null;
  };

  /** The class another one extends: { info, cls }, or null. */
  const baseOf = (info, cls) => {
    const name = info.skel.slice(cls.at, cls.open).match(/\bextends\s+([A-Za-z_$][\w$]*)/)?.[1];
    const d = name && names.declaration(info.file, name, cls.at);
    const home = d && infoOf(d.file);
    const base = home && classesIn(home).find(c => c.at === d.from || (c.at > d.from && c.at < d.from + 40));
    return base && (base.at !== cls.at || home !== info) ? { info: home, cls: base } : null;
  };

  /** this.app = Router() in the class it extends: every class has a router of its own, with what the base class adds to it. */
  const inheritedNode = (info, cls, name) => {
    const own = (cls.inherited ||= new Map());
    if (own.has(name)) return own.get(name);
    own.set(name, null);
    const up = baseOf(info, cls);
    const base = up && nodeOfName(up.info, name, up.cls.open + 1, true);
    if (base && !base.param) own.set(name, newNode(info.file, base.kind, { base }));
    return own.get(name);
  };

  /** this.app of a class: set from a constructor parameter, or `constructor(private app: Express)`. */
  const memberNode = (info, cls, name) => {
    const { skel } = info;
    const set = [...skel.slice(cls.open, cls.close).matchAll(regexOf(`\\bthis\\s*\\.\\s*${escapeRe(name)}\\s*=(?![=>])\\s*([A-Za-z_$][\\w$]*)\\s*(?=[;\\n}])`, 'g'))];
    if (set.length === 1) return nodeOfName(info, set[0][1], cls.open + set[0].index, false);
    const ctor = cls.members.find(m => m.name === 'constructor');
    const field = ctor && listOf(skel, ctor.params[0]).findIndex(t => regexOf(`^(?:public|private|protected|readonly)\\s[\\w\\s]*?\\b${escapeRe(name)}\\b`).test(t));
    return ctor && field !== -1 ? paramNode(info, ctor.params[0], field, null, 'express') : null;
  };

  /* ── what an expression stands for ──
   * { node } | { file, from, to } a function, class or object | { instance: { file, from } } | { module: file } | null */

  const declared = (file, name, at, depth = 0) => {
    const d = names.declaration(file, name, at);
    return d && depth < 6 ? settle(d, depth + 1) : null;
  };

  const settle = (d, depth) => {
    const info = infoOf(d.file);
    const start = skipSpace(info.skel, d.from);
    if (info.starts.has(start)) return { node: info.starts.get(start) };
    const text = info.skel.slice(start, start + 60);
    if (text[0] === '{' || /^(?:class|function|async\s+function)\b/.test(text) || functionAt(info.skel, start)) return { file: d.file, from: start, to: d.to };
    return valueAt(d.file, start, d.to, depth + 1);
  };

  const valueAt = (file, from0, to, depth = 0, env = null) => {
    if (depth > 8) return null;
    const info = infoOf(file);
    const { skel, code } = info;
    let from = skipSpace(skel, from0);
    const lead = skel.slice(from, to).match(/^(?:await\s+|\(\s*(?=await\b|require\b|new\b))/);
    if (lead) return valueAt(file, from + lead[0].length, to, depth + 1, env);
    let value = null;
    let pos = from;
    const text = skel.slice(from, to);
    let m;
    if (info.starts.has(from)) return { node: info.starts.get(from) };
    if ((m = text.match(/^new\s+([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*/))) {
      if (info.starts.has(from + m[0].indexOf(m[1]))) return { node: info.starts.get(from + m[0].indexOf(m[1])) };
      const cls = m[1].includes('.') ? names.valueOf(file, m[1], from) : names.declaration(file, m[1], from);
      if (!cls || !/^class\b/.test(getSkeleton(cls.file).slice(cls.from))) return null;
      value = { instance: { file: cls.file, from: cls.from } };
      pos = from + m[0].length;
      if (skel[pos] === '(') pos = balancedRange(skel, pos)[1] + 1;
    } else if ((m = text.match(/^(?:require|import)\s*\(/))) {
      const close = balancedRange(skel, from + m[0].length - 1)[1];
      const spec = (code.slice(from, close).match(/\(\s*(['"`])([^'"`$]+)\1\s*$/) || [])[2] || besideFile(code.slice(from + m[0].length, close));
      const target = spec ? names.resolveSpec(file, spec) : null;
      if (!target) return null;
      value = { module: target };
      pos = close + 1;
    } else if ((m = text.match(/^this\b/))) {
      const cls = classAt(info, from);
      if (!cls) return null;
      value = { instance: { file, from: cls.at } };
      pos = from + 4;
    } else if (functionAt(skel, from)) return { file, from, to };
    else if ((m = text.match(/^[A-Za-z_$][\w$]*/))) {
      const bound = env?.get(m[0]);
      if (bound && !bound.file) return null;
      if (bound) value = valueAt(bound.file, bound.from, bound.to, depth + 1);
      else {
        const node = nodeOfName(info, m[0], from, false);
        const imported = names.bindingsOf(file).get(m[0]);
        value = node ? { node } : imported && (imported.exported === '*' || imported.exported === null) ? { module: imported.file } : declared(file, m[0], from, depth);
      }
      pos = from + m[0].length;
    } else return null;

    for (;;) {
      const i = skipSpace(skel, pos);
      if (i >= to) break;
      const link = skel.slice(i, i + 120).match(/^(?:!\s*)?\??\.\s*([#A-Za-z_$][\w$]*)/);
      if (link) {
        const dotted = env && text.match(/^[A-Za-z_$][\w$]*/)?.[0];
        const item = dotted && env.get(`${dotted}.${link[1]}`);
        value = item?.file ? valueAt(item.file, item.from, item.to, depth + 1) : value && member(value, link[1], depth);
        pos = i + link[0].length;
      } else if (skel[skipTypeArgs(skel, i)] === '(') {
        const open = skipTypeArgs(skel, i);
        const close = balancedRange(skel, open)[1];
        // wrap(router): a function that is not the project's, given a router or a plugin
        if (value && !value.node) {
          const made = result(value, depth);
          // withAuth(router): a function of the project that hands on the router it is given
          const inside = made?.node ? null : argsOf(skel, open).map(a => valueAt(file, a[0], a[1], depth + 1, env)).find(v => v?.node && !v.node.param);
          value = inside ? { node: inside.node, wrapped: true } : made;
        }
        else if (!value) { const a = argsOf(skel, open)[0]; value = a ? valueAt(file, a[0], a[1], depth + 1, env) : null; }
        pos = close + 1;
      } else break;
    }
    if (/^\+/.test(skel.slice(skipSpace(skel, pos), to))) return null; // prefix + route.path
    if (value?.module) return defaultOf(value.module, depth);
    return value;
  };

  const defaultOf = (file, depth) => {
    const d = names.declaration(file, null);
    if (d) return settle(d, depth + 1);
    // module.exports = router, in a file that does not show how it was made
    const id = getSkeleton(file)?.match(/(?:\bexport\s+default\s+|\bmodule\s*\.\s*exports\s*=\s*)(router|app|fastify)\s*(?:;|$|\n)/);
    return id ? { node: usualNode(infoOf(file), id[1]) } : null;
  };

  const usualNode = (info, name) => {
    if (!info.usual.has(name)) info.usual.set(name, newNode(info.file, USUAL.get(name), { usual: true }));
    return info.usual.get(name);
  };

  const member = (value, name, depth) => {
    if (value.module) {
      if (name === 'default') return defaultOf(value.module, depth);
      const direct = declared(value.module, name, Infinity, depth);
      if (direct) return direct;
      const main = defaultOf(value.module, depth);
      return main ? member(main, name, depth) : null;
    }
    if (value.node) return ROUTER_CALLS.test(name) ? value : null;
    const at = value.instance || value;
    if (!at.file) return null;
    const info = infoOf(at.file);
    const { skel, code } = info;
    if (skel[at.from] === '{') {
      const p = propertiesOf(skel, code, at.from).find(x => x.key === name);
      if (!p) return null;
      return p.method ? { file: at.file, from: p.from, to: p.to, method: true } : valueAt(at.file, p.from, p.to, depth + 1);
    }
    const cls = classesIn(info).find(c => c.at === at.from || (c.at > at.from && c.at < at.from + 40));
    if (!cls) return null;
    const node = nodeOfName(info, name, cls.open + 1, true);
    if (node) return { node };
    let home = { info, cls };
    let fn = null;
    for (let i = 0; home && i < 5 && !(fn = home.cls.members.find(x => x.name === name)); i++) home = baseOf(home.info, home.cls);
    if (fn) {
      const text = home.info.skel;
      const getter = /^(?:(?:public|private|protected|static)\s+)*get\s/.test(text.slice(fn.at, fn.at + 60));
      // get router() { return this.app; } of the base class: the router of this class
      const field = getter && home.info !== info && text.slice(fn.body[0], fn.body[1]).match(/^\{\s*return\s+this\s*\.\s*([\w$]+)\s*;?\s*$/);
      if (field) { const own = nodeOfName(info, field[1], cls.open + 1, true); if (own) return { node: own }; }
      return getter ? returned(home.info.file, fn.body[0], fn.body[1], depth) : home.info !== info ? null : { file: at.file, from: fn.at, to: fn.body[1], method: true, body: fn.body, params: fn.params };
    }
    return null;
  };

  const functionOf = (value) => {
    if (!value?.file || value.instance) return null;
    if (value.body) return { from: value.body[0], to: value.body[1], params: value.params };
    const { skel } = infoOf(value.file);
    return value.method ? methodAt(skel, value.from) : functionAt(skel, value.from);
  };

  const result = (value, depth) => {
    const main = value.module ? defaultOf(value.module, depth) : value;
    if (main?.node) return main;
    const fn = functionOf(main);
    return fn ? returned(main.file, fn.from, fn.to, depth) : null;
  };

  /** What the function with this body returns: the first router, class instance or function. */
  const returned = (file, from, to, depth) => {
    const { skel } = infoOf(file);
    if (skel[from] !== '{') return valueAt(file, from, to + 1, depth + 1);
    const inner = [];
    for (const m of skel.slice(from, to).matchAll(/\breturn\s+(?=[\w$(])/g)) {
      const at = from + m.index + m[0].length;
      if (inner.some(([a, b]) => a < at && at < b)) continue;
      const end = expressionEnd(skel, at);
      const v = valueAt(file, at, end, depth + 1);
      if (v) return v;
    }
    return null;
  };

  /* ── what a parameter is given ── */

  /**
   * What the calls of the function around `at` pass for its parameter `name`: [{ file, from, to, others }], where
   * `others` is the text of the other arguments. null when the name is no parameter or a caller could not be read.
   */
  const passedTo = (info, name, at) => {
    const fn = functionsAround(info, at).find(f => f.names.some(p => p.name === name));
    if (!fn) return null;
    const p = fn.names.find(x => x.name === name);
    const id = `${fn.from}:${p.index}:${p.key || ''}`;
    info.passed ||= new Map();
    if (!info.passed.has(id)) {
      info.passed.set(id, null); // a function that calls itself
      info.passed.set(id, readCallers(info, fn, p));
    }
    return info.passed.get(id);
  };

  const readCallers = (info, fn, p) => {
    const { skel, file } = info;
    const before = skel.slice(Math.max(0, fn.from - 200), fn.from);
    const cls = classAt(info, fn.from);
    const named = before.match(/\bfunction\s+([A-Za-z_$][\w$]*)\s*(?:<[^()]*>\s*)?$/) || before.match(/(?:\b(?:const|let|var)\s+)([A-Za-z_$][\w$]*)\s*(?::[^=]*)?=\s*(?:async\s+)?(?:function\s*)?$/);
    const method = !named && cls && before.match(/(?:^|[\s;}])([A-Za-z_$][\w$]*)\s*$/);
    let places; // [file, regular expression of the text before "("]
    let target;
    if (named) {
      target = names.declaration(file, named[1], fn.from + 1);
      places = [new RegExp(`(?<![\\w$.])(?<!\\bfunction\\s+)${escapeRe(named[1])}\\s*\\(`, 'g'), filesNaming(named[1])];
    } else if (method?.[1] === 'constructor') {
      const name = skel.slice(cls.at, cls.open).match(/^(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)/)?.[1];
      if (!name) return null;
      target = { file, from: cls.at };
      places = [new RegExp(`\\bnew\\s+[A-Za-z_$][\\w$]*\\s*\\(`, 'g'), filesNaming(name)];
    } else if (method) places = [new RegExp(`\\bthis\\s*\\.\\s*${escapeRe(method[1])}\\s*\\(`, 'g'), [file]];
    else return null;
    const out = [];
    for (const f of places[1]) {
      if (isTestSource(relOf(f)) && !isTestSource(relOf(file))) continue;
      const other = infoOf(f);
      for (const m of other.skel.matchAll(places[0])) {
        const open = m.index + m[0].length - 1;
        if (method && method[1] !== 'constructor' && classAt(other, m.index) !== cls && classAt(other, m.index)?.at !== cls.at) continue;
        if (target) {
          const callee = m[0].replace(/^new\s+/, '').replace(/\s*\($/, '');
          const d = names.declaration(f, callee, m.index);
          if (!d || d.file !== target.file || d.from !== target.from) continue;
        }
        const args = argsOf(other.skel, open);
        let range = args[p.index];
        if (range && p.key) {
          const prop = other.skel[range[0]] === '{' ? propertiesOf(other.skel, other.code, range[0]).find(x => x.key === p.key) : null;
          range = prop && [prop.from, prop.to];
        }
        if (!range) {
          // apiPrefix = '/api/v1': the value it has when nothing is given
          const own = argsOf(skel, fn.from)[p.index];
          const preset = own && !p.key && skel.slice(...own).match(/^[^=]*=(?![=>])\s*/);
          if (!preset) return null;
          out.push({ file, from: own[0] + preset[0].length, to: own[1], others: '' });
          continue;
        }
        out.push({ file: f, from: range[0], to: range[1], others: args.filter((_, i) => i < p.index).map(r => other.skel.slice(...r)).join() });
        if (out.length > 40) return null;
      }
    }
    return out.length ? out : null;
  };

  const filesNaming = (word) => filesWithWord(files, word);

  /* ── paths ── */

  /** What each turn of a loop around `at` binds: [Map(name -> { file, from, to })], or null outside a loop. */
  const loopAt = (info, at) => {
    const { skel, file } = info;
    const text = skel.slice(Math.max(0, at - 1500), at);
    const base = at - text.length;
    let found = null;
    for (const m of text.matchAll(/\bfor\s*(?:await\s*)?\(\s*(?:const|let|var)\s+([\w$]+|\{[^{}]*\}|\[[^[\]]*\])\s+of\s+(Object\s*\.\s*entries\s*\(\s*\{[^{}]*\}\s*\)|[^{};]+?)\)\s*(?=[\w${])|(?<=(?:^|[^\w$.\])])([\w$][\w$.]*|\[[^;]*?\]|Object\s*\.\s*entries\s*\([^()]*\))\s*)\.\s*(?:forEach|map)\s*\(\s*(?:async\s+)?(?:function\s*)?(?:\(\s*([\w$]+|\{[^{}]*\}|\[[^[\]]*\])\s*(?::[^()]*)?(?:,[^()]*)?\)|([\w$]+)(?=\s*=>))/g)) {
      const start = base + m.index;
      const end = m[2] !== undefined ? statementEnd(skel, start + m[0].length) : balancedRange(skel, skel.indexOf('(', start))[1];
      if (end >= at) {
        const listText = m[2] ?? m[3];
        const listAt = m[2] !== undefined ? start + m[0].lastIndexOf(m[2]) : skel.lastIndexOf(m[3], start);
        found = { pattern: m[1] || m[4] || m[5], listAt, listEnd: listAt + listText.length };
      }
    }
    if (!found) return null;
    const items = itemsOf(file, found.listAt, found.listEnd);
    if (!items || items.length > 200) return null;
    return items.map(item => bindPattern(found.pattern, item));
  };

  /** The items of a list written in the project: [{ file, from, to } | { pair: [a, b] }]. */
  const itemsOf = (file, from, to, depth = 0) => {
    const skel = getSkeleton(file);
    const text = skel.slice(from, to).trim();
    const entries = text.match(/^Object\s*\.\s*entries\s*\(\s*/);
    if (entries) {
      const at = skipSpace(skel, from) + entries[0].length;
      const obj = skel[at] === '{' ? { file, from: at } : names.valueOf(file, (skel.slice(at, to).match(/^[\w$.]+/) || [''])[0], from);
      if (!obj || getSkeleton(obj.file)[obj.from] !== '{') return null;
      return propertiesOf(getSkeleton(obj.file), getCode(obj.file), obj.from).filter(p => p.key !== '...').map(p => ({ pair: [p.computed ? { file: obj.file, from: p.computed[0], to: p.computed[1] } : { text: p.key }, { file: obj.file, from: p.from, to: p.to }] }));
    }
    if (text[0] === '[') return argsOf(skel, skipSpace(skel, from)).map(([a, b]) => ({ file, from: a, to: b }));
    if (!/^[\w$]+(?:\.[\w$]+)?$/.test(text) || depth > 2) return null;
    const passed = passedTo(infoOf(file), text, from);
    if (passed) {
      const all = passed.map(p => itemsOf(p.file, p.from, p.to, depth + 1));
      return all.every(Boolean) ? all.flat() : null;
    }
    const value = names.valueOf(file, text, from);
    return value ? itemsOf(value.file, value.from, value.to, depth + 1) : null;
  };

  const bindPattern = (pattern, item) => {
    const env = new Map();
    const skel = item.file && getSkeleton(item.file);
    const props = item.file && skel[item.from] === '{' ? propertiesOf(skel, getCode(item.file), item.from) : [];
    const at = (p) => ({ file: item.file, from: p.from, to: p.to });
    if (pattern[0] === '{') {
      for (const part of pattern.slice(1, -1).split(',')) {
        const [key, alias] = part.trim().split(/\s*:\s*/);
        const p = props.find(x => x.key === key);
        if (p) env.set(alias || key, at(p));
      }
    } else if (pattern[0] === '[') {
      const list = item.pair || (item.file && skel[item.from] === '[' ? argsOf(skel, item.from).map(([a, b]) => ({ file: item.file, from: a, to: b })) : []);
      pattern.slice(1, -1).split(',').forEach((name, i) => { if (list[i]) env.set(name.trim(), list[i]); });
    } else if (item.file) {
      env.set(pattern, item);
      for (const p of props) env.set(`${pattern}.${p.key}`, at(p));
    }
    return env;
  };

  /** The text of an expression, with the names of a loop turn: null when it is not a text. */
  const textAt = (info, from, to, env, depth = 0) => {
    const { file, skel, code } = info;
    const lookup = (name) => {
      const item = env?.get(name);
      if (item) return item.text ?? (depth < 5 ? textAt(infoOf(item.file), item.from, item.to, null, depth + 1) : null);
      const own = name.match(/^this\.([\w$]+)$/);
      if (own) return fieldText(info, from, own[1], depth);
      // route.path, where route is an instance of a class of the project
      const [, object, field] = name.match(/^([\w$]+)\.([\w$]+)$/) || [];
      const made = field && env?.get(object)?.file ? valueAt(env.get(object).file, env.get(object).from, env.get(object).to, 1) : null;
      if (made?.instance) {
        const home = infoOf(made.instance.file);
        const cls = classesIn(home).find(c => c.at === made.instance.from);
        return cls ? fieldText(home, cls.open + 1, field, depth + 1) : null;
      }
      const passed = !field && depth < 4 ? passedTo(info, name, from) : null;
      if (!passed) return undefined;
      const texts = new Set(passed.map(p => textAt(infoOf(p.file), p.from, p.to, null, depth + 1)));
      return texts.size === 1 ? [...texts][0] : null;
    };
    return names.textOf(file, from, to, lookup) ?? (literalAt(skel, code, from, to));
  };

  /** The text a class gives to a field: path = '/x'; or this.path = '/x' in one place. */
  const fieldText = (info, at, name, depth) => {
    const cls = classAt(info, at);
    if (!cls || depth > 4) return null;
    const { skel } = info;
    const found = [...skel.slice(cls.open, cls.close).matchAll(new RegExp(`(?:^\\{|[;}\\n]|\\bthis\\s*\\.)\\s*(?:(?:public|private|protected|static|readonly)\\s+)*${escapeRe(name)}\\s*(?::\\s*[\\w$]+\\s*)?=(?![=>])\\s*`, 'g'))];
    if (found.length !== 1) return null;
    const from = cls.open + found[0].index + found[0][0].length;
    return textAt(info, from, expressionEnd(skel, from), null, depth + 1);
  };

  /** The paths an argument names: a text, a list, a regular expression; null when it is no path. */
  const pathsAt = (info, [from, to], env, { named = false } = {}) => {
    const { skel, code } = info;
    // resource(app, '/books'), resource(app, '/authors'): a path for each call that hands over the same router
    if (!env) {
      for (const m of skel.slice(from, to).matchAll(/(?<![\w$.])[A-Za-z_$][\w$]*(?![\w$]*\s*[.(])/g)) {
        const passed = passedTo(info, m[0], from + m.index);
        if (!passed || passed.length < 2 || new Set(passed.map(p => `${relOf(p.file)}|${p.others}`)).size > 1) continue;
        const each = passed.map(p => textAt(info, from, to, new Map([[m[0], p]])));
        if (each.some(t => t !== null)) return [...new Set(each.map(t => t ?? `/:${m[0]}`))];
      }
    }
    const text = textAt(info, from, to, env);
    if (text !== null) return [text];
    if (skel[from] === '[') {
      const items = argsOf(skel, from).map(r => pathsAt(info, r, env, { named }));
      return items.length && items.every(Boolean) ? items.flat() : null;
    }
    if (skel[from] === '/' || code[from] === '/') return [code.slice(from, to).replace(/^\/\^?(.*?)\$?\/[gimsuy]*$/, '$1').replace(/\\\//g, '/')].map(p => p[0] === '/' ? p : `/${p}`);
    const id = skel.slice(from, to).match(/^(?:[A-Za-z_$][\w$]*\s*\??\.\s*)*([A-Za-z_$][\w$]*)$/);
    if (id && named && (named === true || PATH_WORD.test(id[1]))) return [`/:${id[1]}`];
    return null;
  };

  /* ── the calls on a router ── */

  const readCalls = (file) => {
    const info = infoOf(file);
    const { skel } = info;
    const list = [];
    sites.set(file, list);
    const mine = new Set();
    mountedNames.set(file, mine);
    if (!/\.\s*(?:get|post|put|delete|patch|all|route|use|lazyUse|register|addHook)\b|[(,{]\s*(?:this\s*\.\s*)?\w*(?:app|router|server|fastify|express|api)\s*[,)}]|\w\s*\[\s*(?:(['"])\s*\1|[\w$.]+(?:\s*\(\s*\))?)\s*\]\s*\(/i.test(skel)) return;
    const wanted = new Set();
    for (const m of skel.matchAll(/(?<![\w$.])(this\s*\.\s*)?([#A-Za-z_$][\w$]*)\s*!?\s*\.\s*(?:get|post|put|delete|patch|all|route|use|lazyUse|register|addHook)\s*(?=[(<])/g)) wanted.add(m[2]);
    for (const m of info.code.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*\[\s*['"](?:get|post|put|delete|patch|all|route|use)['"]\s*\]\s*\(/g)) wanted.add(m[1]);
    const chained = new Set();
    const read = (node, name, end) => {
      const { calls } = chainFrom(skel, end, info.code);
      let route = null;
      for (const call of calls) {
        if (chained.has(call.at)) return;
        if (!ROUTER_CALLS.test(call.name)) return;
        chained.add(call.at);
        for (const env of loopFor(info, call.at) || [null]) route = readCall(info, node, name, call, env, route) ?? route;
      }
    };
    const loops = new Map();
    const loopFor = (i, at) => {
      const scope = scopeAt(i, at)[0];
      const key = `${scope}:${skel.lastIndexOf('\n', at)}`;
      if (!loops.has(key)) loops.set(key, /\b(?:forEach|map|of)\b/.test(skel.slice(Math.max(0, at - 1500), at)) ? loopAt(i, at) : null);
      return loops.get(key);
    };
    for (const m of skel.matchAll(new RegExp(`(?<![\\w$.])(this\\s*\\.\\s*)?(${[...wanted].map(escapeRe).join('|') || '(?!)'})(?=\\s*!?\\s*(?:\\.|\\[\\s*(['"])\\s*\\3\\s*\\]\\s*\\())`, 'g'))) {
      const node = nodeOfName(info, m[2], m.index, Boolean(m[1]));
      if (node) read(node, m[2], m.index + m[0].length);
      else if (USUAL.has(m[2]) && !fromLibrary(file, m[2])) read(usualNode(info, m[2]), m[2], m.index + m[0].length);
    }
    // server.app.use('/ops', router), where server is an instance of a class of the project
    for (const m of skel.matchAll(/(?<![\w$.])((?:this\s*\.\s*)?[A-Za-z_$][\w$]*)\s*\.\s*(app|router|server|express|fastify)(?=\s*\.\s*(?:get|post|put|delete|patch|all|route|use|register)\s*[(<])/g)) {
      if (m[1] === 'this') continue;
      const node = valueAt(file, m.index, m.index + m[0].length)?.node;
      if (node) read(node, m[2], m.index + m[0].length);
    }
    // router[verb](name, ...handlers), this.app[options.method](options.path, ...)
    for (const m of skel.matchAll(/(?<![\w$.])(this\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\[\s*([A-Za-z_$][\w$.]*(?:\s*\.\s*toLowerCase\s*\(\s*\))?)\s*(?:as\s[^\]]*)?\]\s*\(/g)) {
      const args = argsOf(skel, m.index + m[0].length - 1);
      const verbAt = m.index + m[0].indexOf(m[3], m[0].indexOf('['));
      if (args.length > 1 && (m[1] || /app|route|server|express|fastify/i.test(m[2]) || info.declared.has(m[2]))) later(file, m.index, { info, at: m.index, args, verbAt: [verbAt, verbAt + m[3].length], owner: m[2], member: Boolean(m[1]), node: nodeOfName(info, m[2], m.index, Boolean(m[1])) });
    }
    // Router().get(...).post(...) without a name, or the calls right after it is made
    for (const [at, node] of info.starts) {
      const open = skel.slice(at).match(/^(?:require\s*\([^)]*\)\s*(?:\.\s*Router\s*)?|[\w$.\s]+?(?:<[^()]*>\s*)?)\(/);
      if (open) read(node, null, balancedRange(skel, at + open[0].length - 1)[1] + 1);
    }
    if (/Fastify|Express|Application|Router/.test(skel)) for (const m of skel.matchAll(/(?<![\w$])([\w$]+)\s*\??\s*:\s*(?:Fastify\w*|Express|Application|I?Router)\b/g)) wanted.add(m[1]);
    for (const m of skel.matchAll(/\.\s*register\s*\(\s*(?:async\s+)?(?:function\s*[\w$]*\s*)?(?:\(\s*([\w$]+)|([\w$]+)\s*=>)/g)) wanted.add(m[1] || m[2]);
    // registerRoutes(app): the function adds routes to the router it is given
    for (const m of skel.matchAll(/[(,{]\s*(this\s*\.\s*)?([A-Za-z_$][\w$]*)(?=\s*[,)}]|\s+as\s)/g)) {
      const at = m.index + m[0].length - (m[1] || '').length - m[2].length;
      const node = info.declared.has(m[2]) || HANDED.test(m[2]) || wanted.has(m[2]) ? nodeOfName(info, m[2], at, Boolean(m[1])) : null;
      if (node) handOver(info, node, at);
    }
  };

  /** import { app } from 'electron': the name holds something of another library. */
  const fromLibrary = (file, name) => {
    const packaged = names.packagesOf(file).get(name);
    return Boolean(packaged) && !names.bindingsOf(file).has(name) && /^[@\w]/.test(packaged.spec) && !/router|app|server|express/i.test(packaged.spec);
  };

  /** f(app), new Routes(app), f({ app }): mounts the parameter on the router. `turn` is the turn of a loop it is called in. */
  const handOver = (info, node, at, turn = null) => {
    const { skel, file } = info;
    let open = at;
    let depth = 0;
    let index = 0;
    let key = null;
    for (let i = at - 1; i >= Math.max(0, at - 600); i--) {
      const ch = skel[i];
      if (')]}'.includes(ch)) depth++;
      else if (depth && '([{'.includes(ch)) depth--;
      else if (!depth && ch === ',') index++;
      else if (depth) continue;
      else if (ch === '(') { open = i; break; }
      else if (ch === '{' && !key && /[(,]\s*$/.test(skel.slice(Math.max(0, i - 40), i))) {
        key = (skel.slice(Math.max(i, at - 60), at).match(/([\w$]+)\s*:\s*$/) || [])[1] || skel.slice(at).match(/^(?:this\s*\.\s*)?([\w$]+)/)[1];
        index = 0;
      } else if ('[{;'.includes(ch)) return;
    }
    if (open === at) return;
    const before = skel.slice(Math.max(0, open - 200), open);
    if (/(?:\b(?:if|for|while|switch|return|catch|function|createServer|request|supertest)|=>)\s*$/.test(before) || /\bfunction\s*[\w$]*\s*$/.test(before)) return;
    const start = calleeAt(skel, open);
    if (start === -1 || /\.\s*(?:use|register|listen|route)\s*$/.test(before)) return;
    // withPrefix(app, '/orders'): the router as somebody else sees it
    if (/prefix\w*\s*$/i.test(before) && !key) {
      const other = argsOf(skel, open)[index ? 0 : 1];
      for (const env of turn ? [turn] : loopAt(info, at) || [null]) {
        const prefix = other && textAt(info, ...other, env);
        if (!prefix) continue;
        const view = newNode(file, node.kind, { handed: true, param: true });
        node.events.push({ type: 'mount', at: node.file === file ? at : 1e9 + at, prefix, child: view, guards: [], from: file, pos: { file, at } });
        handOver(info, view, start, env);
      }
      return;
    }
    const isNew = /\bnew\s+$/.test(skel.slice(Math.max(0, start - 8), start));
    let fn = null;
    let target = null;
    if (isNew) {
      const cls = names.declaration(file, skel.slice(start, open).trim(), start);
      const c = cls && classesIn(infoOf(cls.file)).find(x => x.at === cls.from);
      const ctor = c?.members.find(x => x.name === 'constructor');
      if (ctor) { fn = { params: ctor.params }; target = cls; }
    } else {
      target = valueAt(file, start, open, 0, turn);
      fn = functionOf(target);
    }
    const found = fn ? [{ fn, target }] : [];
    // for (const [name, register] of Object.entries(ROUTES)) register(app)
    if (!fn && !isNew && !turn) for (const env of loopAt(info, at) || []) {
      const callee = valueAt(file, start, open, 0, env);
      const each = functionOf(callee);
      if (each) found.push({ fn: each, target: callee });
    }
    if (!found.length) node.leaked = true;
    for (const f of found) {
      const child = paramNode(infoOf(f.target.file), f.fn.params[0], index, key, node.kind);
      child.kind = node.kind;
      child.handed = true;
      if (child !== node) node.events.push({ type: 'mount', at: node.file === file ? at : 1e9 + at, prefix: '', child, guards: [], from: file, view: !turn, pos: { file, at } });
    }
  };

  const readCall = (info, node, name, call, env, route) => {
    const { file, skel, code } = info;
    const args = argsOf(skel, call.open);
    const at = node.file === file ? call.at : 1e9 + call.at;
    const guard = (range) => judge(info, range);
    const literal = route ? route.literal : Boolean(args[0]) && /['"`]/.test(skel[args[0][0]]);
    const add = (methods, paths, more, event = {}) => {
      for (const p of paths) for (const method of methods) {
        const site = { receiver: name, kind: node.kind, method, localPath: p, index: call.at, open: call.open, places: [], placed: new Set(), node, literal, ...more };
        list(file).push(site);
        node.events.push({ type: 'route', at, method: method.toUpperCase(), path: p, site, pos: { file, at: call.at }, ...event });
      }
    };
    if (VERBS.has(call.name)) {
      if (route) { // router.route('/x').get(handler)
        if (call.name === 'all') route.all.push(...args);
        else if (args.length) {
          const before = [...route.all];
          const old = () => route.paths && add([call.name], route.paths, { pathInArgs: false, before });
          if (route.arg) later(file, call.at, { info, at: call.at, args: [route.arg, ...before, ...args], verb: call.name, owner: name, member: route.member, node }, old); else old();
        }
        return route;
      }
      if (args.length < 2) return null;
      if (call.name !== 'all' && !call.again) {
        later(file, call.at, { info, at: call.at, args, verb: call.name, owner: name, member: ownerIs(skel, call.at, name), node }, () => readCall(info, node, name, { ...call, again: true }, env, null));
        return null;
      }
      const paths = pathsAt(info, args[0], env, { named: true });
      if (!paths) {
        // router.all(adminRoutes(prefix), requireLogin): some paths are guarded, and which ones is not known
        const g = call.name === 'all' && args.length > 1 ? args.slice(1).map(guard).find(x => x.state === 'checked') : null;
        if (g && !isTestSource(relOf(file))) node.events.push({ type: 'use', at, guard: g, covers: () => null, pos: { file, at: call.at } });
        return null;
      }
      if (call.name === 'all') {
        const own = args.slice(1).map(guard);
        const last = args[args.length - 1];
        const fn = functionAt(skel, last[0]);
        const passes = fn ? /(?<![\w$.])next\s*\(/.test(skel.slice(fn.from, fn.to)) : own[own.length - 1].state !== 'other' && own[own.length - 1].state !== 'open';
        const checks = own.filter(g => g.state !== 'open' && g.state !== 'other');
        if (passes) { for (const g of checks) node.events.push({ type: 'use', at, guard: g, covers: (p) => paths.some(x => allCovers(x, p)), pos: { file, at: call.at } }); return null; }
        if (paths.every(p => /^\/?\*$|^\/?\(\.\*\)$|^\/?\{?\/?\*\w*\}?$/.test(p))) return null; // the last word for what no route takes
        add(['any'], paths, { pathInArgs: true });
        return null;
      }
      add([call.name], paths, { pathInArgs: true });
      return null;
    }
    if (call.name === 'route') {
      // fastify.route({ ... }), or fastify.route(route) with the object in a variable or a list
      const name0 = args.length === 1 && skel[args[0][0]] !== '{' ? skel.slice(...args[0]).match(/^[A-Za-z_$][\w$.]*$/)?.[0] : null;
      const given = name0 ? env?.get(name0) || (env ? null : names.valueOf(file, name0, args[0][0])) : null;
      const options = args[0] && skel[args[0][0]] === '{' ? { file, from: args[0][0] } : given?.file && getSkeleton(given.file)[given.from] === '{' ? given : null;
      if (options) {
        const home = infoOf(options.file);
        const props = new Map(propertiesOf(home.skel, home.code, options.from).map(p => [p.key, p]));
        const url = props.get('url') || props.get('path');
        const method = props.get('method') || props.get('methods');
        const own = options === given ? null : env;
        const paths = url && pathsAt(home, [url.from, url.to], own, { named: true });
        const verbs = method ? verbsAt(home, method).filter(x => VERBS.has(x) && x !== 'all') : [];
        if (!paths) return null;
        if (options !== given) add(verbs, paths, { pathInArgs: false, options: true });
        else {
          const hooks = [...props.values()].filter(p => HOOKS.test(p.key)).map(p => judge(home, [p.from, p.to], null, true));
          add(verbs, paths, { pathInArgs: false, options: true, elsewhere: true }, { guards: hooks, handler: props.get('handler') && guards.handler ? () => guards.handler(home.file, props.get('handler').from, props.get('handler').to) : null });
        }
        return null;
      }
      const paths = args.length === 1 ? pathsAt(info, args[0], env, { named: true }) : null;
      return paths || args.length === 1 ? { paths, all: [], literal, arg: literal && !code.slice(...args[0]).includes('${') ? null : args[0], member: ownerIs(skel, call.at, name) } : null;
    }
    if (call.name === 'addHook') {
      const hook = args[0] && literalAt(skel, code, ...args[0]);
      if (args[1] && HOOKS.test(hook || '')) node.events.push({ type: 'use', at, guard: judge(info, args[1], null, true), covers: null, pos: { file, at: call.at } });
      return null;
    }
    if (call.name === 'register') {
      if (args[0]) register(info, node, call, args, env, at);
      return null;
    }
    // Ghost: app.lazyUse('/admin/', require('./admin/app')) loads the app with the first request
    if (call.name === 'use' || call.name === 'lazyUse') use(info, node, { ...call, owner: name, answers: (paths) => add(['any'], paths, { pathInArgs: true }) }, args, env, at, guard);
    return null;
  };
  const list = (file) => sites.get(file);
  const pending = new Map(); // calls on a router, read when all files are
  /** `old` reads the call as it stands, once for every turn of a loop around it. */
  const later = (file, at, entry, old) => {
    const key = `${relOf(file)}:${at}`;
    if (!pending.has(key)) pending.set(key, { ...entry, olds: [] });
    if (old) pending.get(key).olds.push(old);
  };
  const ownerIs = (skel, at, name) => new RegExp(`\\bthis\\s*\\.\\s*${escapeRe(name || '')}\\s*[!?]?\\s*\\??\\.?\\s*$`).test(skel.slice(Math.max(0, at - 80), at));

  /** method: 'GET', method: ['GET', PATCH] or the name of either: the methods in lower case. */
  const verbsAt = (info, { from, to }, depth = 0) => {
    const text = names.textOf(info.file, from, to);
    if (text !== null) return [text.toLowerCase()];
    if (info.skel[from] === '[') return argsOf(info.skel, from).flatMap(([a, b]) => depth < 3 ? verbsAt(info, { from: a, to: b }, depth + 1) : []);
    const id = info.skel.slice(from, to).match(/^[A-Za-z_$][\w$.]*$/);
    const value = id && depth < 3 ? names.valueOf(info.file, id[0], from) : null;
    return value ? verbsAt(infoOf(value.file), value, depth + 1) : [];
  };

  /** What a middleware says about the caller; one that only looks like a check is in doubt. */
  const judge = ({ file, skel }, [a, b], values = null, hook = false) => {
    const g = guards.argument(file, a, b, values, { hook });
    const why = g.state === 'open' || g.state === 'other' ? null : hollowGuards(project).guard(file, skel.slice(a, b).trim(), a);
    return { ...g, ...(why ? { state: 'partly', why } : {}), region: { file, from: a, to: b } };
  };

  const use = (info, node, call, args, env, at, guard) => {
    const { file, skel, code } = info;
    if (!args.length) return;
    // use(path, router) { this.app.use(path, router); }: every call of it mounts a router
    if (args.length > 1 && !call.again && !isTestSource(relOf(file))) {
      later(file, call.at, { mount: true, info, at: call.at, args, owner: call.owner, member: ownerIs(skel, call.at, call.owner), node }, () => use(info, node, { ...call, again: true }, args, env, at, guard));
      return;
    }
    const read = valueOfArg(info, args[0], env);
    // app.use(prefix, router), where a caller gives the prefix
    const first = read?.node?.param && args.length > 1 && !read.node.handed && textAt(info, ...args[0], env) !== null ? null : read;
    const paths = first?.node ? null : pathsAt(info, args[0], env, { named: args.length > 1 && !first ? 'word' : false });
    // app.use(config.adminPath, auth): it covers something, and what that is could not be read
    const named = skel.slice(...args[0]).trim();
    const unread = !paths && args.length > 1 && !first && /^[\w$.\s]+$/.test(named) && (/^[A-Z][A-Z0-9_]*$/.test(named) || /path|route|url|prefix|base|endpoint|mount/i.test(named.split('.').pop())) && guard(args[0]).state === 'other';
    const before = [];
    const pos = { file, at: call.at };
    for (const arg of paths || unread ? args.slice(1) : args) {
      const items = skel[arg[0]] === '[' && balancedRange(skel, arg[0], arg[1])[1] >= arg[1] - 1 ? argsOf(skel, arg[0]) : [arg];
      for (const item of items) {
        const found = arg === args[0] && !paths ? first : valueOfArg(info, item, env);
        const v = call.name === 'lazyUse' && found && !found.node ? result(found, 0) : found;
        if (v?.node && v.node !== node) {
          const id = skel.slice(...item).match(/^[A-Za-z_$][\w$]*$/);
          if (id) mountedNames.get(file).add(id[0]);
          const around = v.wrapped ? [guard(item)].filter(g => g.state !== 'open' && g.state !== 'other') : [];
          for (const p of paths || ['']) node.events.push({ type: 'mount', at, prefix: p.replace(/\/?\*$/, ''), child: v.node, guards: isTestSource(relOf(file)) ? [] : [...before, ...around].map(g => ({ ...g, below: (x) => x })), pos, from: file });
          continue;
        }
        const g = guard(item);
        // app.use('/health', (req, res) => res.send('ok')): it answers whatever comes there
        const fn = paths && item === items[items.length - 1] && arg === args[args.length - 1] && paths.every(p => /[\w]/.test(p)) ? functionAt(skel, item[0]) : null;
        if (fn && /^(?:open|other)$/.test(g.state) && argsOf(skel, fn.params[0]).length <= 2 && skel[fn.params[0]] === '(' && /(?<![\w$.])(?:res|response|reply)\b/.test(skel.slice(fn.from, fn.to)) && !/\b(?:40[134]|5\d\d|NOT_FOUND|UNAUTHORIZED|FORBIDDEN)\b|not[\s_]?found/i.test(code.slice(fn.from, fn.to)) && !isTestSource(relOf(file))) call.answers?.(paths);
        if (g.state === 'open' || g.state === 'other') {
          // It says nothing about who is signed in, but it may name a role: routes/requirements.js
          if (!mayAsk(code.slice(...item)) || functionAt(skel, item[0])) continue;
          Object.assign(g, { state: 'open' });
        }
        if (paths && !/['"`]/.test(skel.slice(...args[0]))) g.region.named = true; // app.use(config.adminPath, ...): where that is was guessed
        before.push(g);
        // The same line again in the same place adds nothing
        const run = runs(file, call.at);
        const key = `${skel.slice(...item)}|${paths}|${run.places.map(p => p.scope)}|${run.only}`;
        if ((node.uses ||= new Set()).has(key) || isTestSource(relOf(file))) continue;
        node.uses.add(key);
        node.events.push({ type: 'use', at, guard: g, pos, below: (p) => p.slice((paths || []).map(x => x.replace(/\/\*?$/, '')).find(x => prefixCovers(x, p, { caseInsensitive: true }))?.length || 0) || '/', covers: unread ? () => null : paths ? (p) => paths.some(x => prefixCovers(x, p, { caseInsensitive: true })) || (paths.some(x => /^\/?:\w+\//.test(x) && prefixCovers(x.replace(/^\/?:\w+/, ''), p, { caseInsensitive: true })) ? null : false) : null });
      }
    }
  };

  const valueOfArg = (info, [from, to], env) => {
    const { skel } = info;
    if (/^['"`/[]/.test(skel[from]) || functionAt(skel, from)) return null;
    return valueAt(info.file, from, to, 0, env);
  };

  /** fp(plugin) of fastify-plugin: its hooks belong to the instance that registers it, and it takes no prefix. */
  const sharesScope = (file, from, depth = 0) => {
    const { skel, code } = infoOf(file);
    const text = skel.slice(from, from + 200);
    const wrap = text.match(/^([A-Za-z_$][\w$]*)\s*(\()?/);
    if (depth > 4 || !text) return false;
    if (wrap?.[1] === 'require' && wrap[2]) {
      const spec = code.slice(from, from + 300).match(/^require\s*\(\s*['"]([^'"]+)['"]/)?.[1];
      const target = spec && spec !== 'fastify-plugin' ? names.resolveSpec(file, spec) : null;
      const d = target && names.declaration(target, null);
      return spec === 'fastify-plugin' || Boolean(d && (sharesScope(d.file, d.from, depth + 1) || /\[\s*Symbol\.for\(\s*['"]skip-override['"]\s*\)\s*\]\s*=\s*true/.test(infoOf(d.file).code)));
    }
    if (wrap?.[2]) {
      // fp(plugin, { encapsulate: true }) is a plugin like any other
      const options = argsOf(skel, from + wrap[0].length - 1)[1];
      return names.packagesOf(file).get(wrap[1])?.spec === 'fastify-plugin' && (!options || (/^[{'"]/.test(skel[options[0]]) && !/\bencapsulate\b/.test(skel.slice(...options))));
    }
    const d = wrap && names.declaration(file, wrap[1], from);
    return Boolean(d) && (d.file !== file || d.from !== from) && (sharesScope(d.file, d.from, depth + 1) || new RegExp(`(?:${escapeRe(wrap[1])}|exports)\\s*\\[\\s*Symbol\\.for\\(\\s*['"]skip-override['"]\\s*\\)\\s*\\]\\s*=\\s*true`).test(infoOf(d.file).code));
  };

  const register = (info, node, call, args, env, at) => {
    const { file, skel, code } = info;
    let prefix = '';
    let options = null;
    let shared = false;
    if (args[1] && skel[args[1][0]] === '{') {
      options = new Map(propertiesOf(skel, code, args[1][0]).map(p => [p.key, p]));
      const p = options.get('prefix');
      if (p) prefix = (pathsAt(info, [p.from, p.to], env, { named: true }) || [''])[0];
    }
    const mount = (value, more = '') => {
      const fn = value && !value.node ? functionOf(value) : null;
      const child = value?.node || (fn ? paramNode(infoOf(value.file), fn.params[0], 0, null, 'fastify') : null);
      if (!child || child === node) return;
      child.handed = true;
      child.kind = 'fastify';
      node.events.push({ type: 'mount', at, prefix: joinPaths(prefix, more), child, guards: [], from: file, view: shared, pos: { file, at: call.at } });
    };
    const spec = names.packagesOf(file).get(skel.slice(...args[0]).trim())?.spec;
    if (spec === '@fastify/autoload' || spec === 'fastify-autoload') {
      const dir = options?.get('dir');
      const inner = options?.get('options');
      const p = inner && skel[inner.from] === '{' ? propertiesOf(skel, code, inner.from).find(x => x.key === 'prefix') : null;
      if (p) prefix = (pathsAt(info, [p.from, p.to], env, { named: true }) || [''])[0];
      const parts = dir ? [...code.slice(dir.from, dir.to).matchAll(/['"`]([^'"`]+)['"`]/g)].map(x => x[1]) : [];
      if (!parts.length) return;
      const params = options?.get('routeParams');
      const plain = !params || /^\s*false/.test(skel.slice(params.from, params.to));
      const root = path.posix.join(path.posix.dirname(relOf(info.file)), ...parts) + '/';
      for (const f of files) {
        const r = relOf(f);
        if (!r.startsWith(root) || isTestSource(r)) continue;
        const own = (getCode(f).match(/\bautoPrefix\s*=\s*['"`]([^'"`]*)['"`]/) || [])[1];
        const sub = path.posix.dirname(r.slice(root.length)).split('/').filter(x => x !== '.').map(x => plain ? x : x.replace(/^_(?!_)/, ':').replace(/^__(\w+)-__(\w+)$/, ':$1-:$2')).join('/');
        mount(defaultOf(f, 0), own ?? sub);
      }
      return;
    }
    if (sharesScope(file, args[0][0])) { shared = true; prefix = ''; }
    mount(functionAt(skel, args[0][0]) ? { file, from: args[0][0], to: args[0][1] } : valueAt(file, ...args[0], 0, env));
  };

  /* ── read everything ── */

  const hasSignal = files.some(f => /['"](?:express|fastify|express-promise-router)['"]/.test(getCode(f) || ''));
  const read = files.filter(f => !routedElsewhere.has(f) && !isPacked(f) && (hasSignal || SIGNAL.test(getCode(f) || '')));
  for (const file of read) readCalls(file);
  // A function that registers a route for its caller: every call of it is a route
  const helpers = createRouteHelpers({ infoOf, names, files: read, functionsAround, classAt, classesIn, baseOf, valueAt, textAt, loopAt, judge, fieldNode: (info, cls, name) => nodeOfName(info, name, cls.open + 1, true) });
  for (const p of [...pending.values()].sort((a, b) => Boolean(b.mount) - Boolean(a.mount))) {
    if (p.mount) {
      const mounted = helpers.mounts(p.info, p);
      if (!mounted) p.olds.forEach(f => f());
      else for (const m of mounted) if (m.child !== m.node) m.node.events.push({ type: 'mount', at: m.node.file === m.info.file ? m.at : 1e9 + m.at, prefix: m.path.replace(/\/?\*$/, ''), child: m.child, guards: m.guards, from: m.info.file, pos: { file: m.info.file, at: m.at } });
      continue;
    }
    const routes = helpers.expand(p.info, p);
    if (!routes) { p.olds.forEach(f => f()); continue; }
    for (const r of routes) {
      const site = { receiver: null, kind: r.node.kind, method: r.method, localPath: r.path, index: r.at, open: r.open, places: [], placed: new Set(), node: r.node, literal: true, pathInArgs: false, options: true, elsewhere: true };
      if (r.node.param) r.node.typed = true; // a function that makes routes was given it
      if (!sites.has(r.info.file)) sites.set(r.info.file, []);
      sites.get(r.info.file).push(site);
      r.node.events.push({ type: 'route', at: r.node.file === r.info.file ? r.at : 1e9 + r.at, method: r.method.toUpperCase(), path: r.path, site, guards: r.guards, pos: { file: r.info.file, at: r.at }, handler: r.handler && guards.handler ? () => guards.handler(r.handler.file, r.handler.from, r.handler.to) : null });
    }
  }
  for (const n of nodes) n.home = n.home || (n.at === undefined ? null : { file: n.file, at: n.at });
  const perhaps = (n, e) => e.conditional || Boolean(e.pos && runs(e.pos.file, e.pos.at, n.home?.file === e.pos.file ? n.home.at : undefined).only);
  // setupAuth(app) { app.use(auth); }: it counts for what is registered after the call as well
  const usedIn = (node, trail) => trail.includes(node) ? [] : node.events.flatMap(e => e.type === 'use' ? [{ ...e, conditional: perhaps(node, e) }] : e.type === 'mount' && e.view && !isTestSource(relOf(e.from)) ? usedIn(e.child, [...trail, node]).map(u => ({ ...u, conditional: u.conditional || perhaps(node, e) })) : []);
  const lifted = nodes.map(n => n.events.filter(e => e.type === 'mount' && e.view && !isTestSource(relOf(e.from))).flatMap(e => usedIn(e.child, [n]).map(u => ({ ...u, at: e.at, pos: e.pos }))));
  nodes.forEach((n, i) => n.events.push(...lifted[i]));
  for (const n of nodes) if (n.base) n.events = [...n.base.events.map(e => ({ ...e, at: e.at - 1e10, pos: null, conditional: e.type === 'use' && perhaps(n.base, e) })), ...n.events];

  // A test may mount a router with a guard of its own, or without the real one: the application's mounts decide
  const mounts = nodes.flatMap(n => n.events.filter(e => e.type === 'mount').map(e => ({ n, e })));
  // scripts/generate-openapi.ts registers the routes to describe them
  const aside = (file) => isTestSource(relOf(file)) || /(?:^|\/)scripts?\//.test(relOf(file));
  const byApp = new Set(mounts.filter(({ e }) => !aside(e.from)).map(({ e }) => e.child));
  for (const n of nodes) {
    n.events = n.events.filter(e => e.type !== 'mount' || !aside(e.from) || !byApp.has(e.child));
    n.events.sort((a, b) => a.at - b.at);
  }

  // A router that is mounted in its own file and handed on, or exported to nobody seen here, may be served elsewhere too
  const mountedFrom = new Map();
  for (const { e } of mounts) mountedFrom.set(e.child, [...(mountedFrom.get(e.child) || []), e.from]);
  for (const n of nodes) {
    const from = mountedFrom.get(n) || [];
    if (n.at === undefined || !from.length || from.some(f => f !== n.file)) { n.leaked = false; continue; }
    const name = infoOf(n.file).decls.find(d => d.node === n)?.name;
    if (name && new RegExp(`\\bexports\\s*\\.\\s*[\\w$]+\\s*=\\s*${escapeRe(name)}\\s*[;\\n]|\\b(?:module\\s*\\.\\s*)?exports\\s*=\\s*(?:${escapeRe(name)}\\s*[;\\n]|\\{[^{}]*(?<![\\w$.])${escapeRe(name)}(?![\\w$]))|\\bexport\\s+(?:default\\s+|(?:const|let)\\s+)${escapeRe(name)}(?![\\w$])|\\bexport\\s*\\{[^{}]*(?<![\\w$])${escapeRe(name)}(?![\\w$])`).test(infoOf(n.file).skel)) n.leaked = true;
  }

  // Fastify puts the hooks on its routes when all plugins are loaded, whatever comes first in the file
  for (const n of nodes) if (n.kind === 'fastify') n.late = true;
  walkRouters(nodes, (event, { path: full, base, node, guards: around }) => {
    const { site } = event;
    if (site.places.length > MAX_PLACES) return;
    if (site.places.length === MAX_PLACES) { site.places.push({ path: full, auth: 'unknown', evidence: `the router is served at more than ${MAX_PLACES} paths` }); return; }
    const own = around.some(g => g.owner) ? around.filter(g => !g.owner) : around;
    const handler = event.handler?.() || null;
    let state = stateOf(full, event.method, own, handler, { file: null, base });
    if (state.auth !== 'protected' && own.length < around.length) {
      state = stateOf(full, event.method, around, handler, { file: null, base });
      if (state.auth === 'protected' && node.leaked) state = { auth: 'unknown', evidence: `${state.evidence}, but the router is handed on as well, and where it is served then could not be read` };
    }
    const seen = `${state.auth} ${full}`;
    if (site.placed.has(seen)) return;
    site.placed.add(seen);
    site.places.push({ path: full, auth: state.auth, evidence: state.evidence, behind: around.filter(g => g.region).map(g => [g, coversPath(g, full, event.method)]).filter(([g, covers]) => covers !== false || g.region.named).map(([g, covers]) => ({ ...g.region, unsure: !covers || Boolean(g.conditional) })) });
  }, 200000, runs);

  /** A parameter called `client` is a router only when a router is handed to it; a bare `app.get(x, y)` may be a cache. */
  const isRoute = ({ node, receiver, literal, options }) => node.param ? node.typed || node.handed || (USUAL.has(receiver) && (literal || options)) : !node.usual || literal || options;

  return {
    /** What a middleware argument says about the caller: { state, why } as in jsGuards.js. */
    judge: (file, range) => judge(infoOf(file), range, null, true),
    wraps: guards.wraps,
    /** The routes a file registers, with the places they are served at: [{ method, localPath, places: [{ path, auth, evidence }] }]. */
    sitesOf: (file) => (sites.get(file) || []).filter(isRoute),
    routerNames: (file) => mountedNames.get(file) || new Set()
  };
}

/** Where the callee of the call whose "(" is at `open` begins: a.b( or require('x')(. */
const calleeAt = (skel, open) => {
  const plain = skel.slice(Math.max(0, open - 200), open).match(/(?<![\w$.)\]])[A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*\s*$/);
  return plain ? open - plain[0].length : startOfChain(skel, open);
};

/** __dirname + '/routes/pets', `${__dirname}/routes/pets`, path.join(__dirname, 'routes', 'pets'): the module beside the file. */
const besideFile = (text) => {
  const parts = text.match(/^\s*(?:__dirname\s*\+|`\$\{\s*__dirname\s*\}|(?:path\s*\.\s*)?(?:join|resolve)\s*\(\s*__dirname\s*,)([\s\S]*)$/);
  if (!parts) return null;
  const words = /^\s*`/.test(text) ? [parts[1].replace(/`\s*$/, '')] : [...parts[1].matchAll(/['"]([^'"]*)['"]/g)].map(m => m[1]);
  return words.length && !words.some(w => w.includes('${')) ? `./${words.join('/').replace(/^\/+/, '')}` : null;
};

const listOf = (skel, open) => argsOf(skel, open).map(([a, b]) => skel.slice(a, b));

/** End of the statement that starts at `at`: a block, or up to the ";". */
function statementEnd(skel, at) {
  const i = skipSpace(skel, at);
  return skel[i] === '{' ? balancedRange(skel, i, skel.length)[1] : expressionEnd(skel, i);
}

/** The parameters of the function whose body opens at `open`: { from, names: [{ name, index, key, type }] }, or null. */
function paramsBefore(skel, open) {
  let i = open - 1;
  const back = () => { while (i >= 0 && /\s/.test(skel[i])) i--; };
  back();
  if (skel[i] === '>' && skel[i - 1] === '=') { i -= 2; back(); }
  if (/[\w$]/.test(skel[i])) {
    // x => {        or   (x): Promise<void> {
    const word = skel.slice(Math.max(0, i - 200), i + 1);
    const single = word.match(/(?<![\w$.)])([A-Za-z_$][\w$]*)$/);
    if (/=>\s*$/.test(skel.slice(Math.max(0, open - 10), open)) && single && !/[:.]\s*$/.test(word.slice(0, single.index))) return { from: i - single[1].length, names: [{ name: single[1], index: 0, key: null, type: '' }] };
  }
  if (skel[i] !== ')') {
    const typed = skel.slice(Math.max(0, i - 200), i + 1).match(/\)\s*:\s*[^(){};]*$/);
    if (!typed) return null;
    i = i + 1 - typed[0].length;
  }
  const close = i;
  let depth = 0;
  for (; i >= 0; i--) {
    if (skel[i] === ')') depth++;
    else if (skel[i] === '(' && --depth === 0) break;
  }
  if (i < 0 || close - i > 3000) return null;
  if (/(?<![\w$.])(?:if|for|while|switch|catch|with)\s*$/.test(skel.slice(Math.max(0, i - 12), i))) return null;
  const names = [];
  listOf(skel, i).forEach((text, index) => {
    if (text[0] === '{') {
      const end = balancedRange(text, 0)[1];
      for (const part of text.slice(1, end).split(',')) {
        const m = part.trim().match(/^([\w$]+)(?:\s*:\s*([\w$]+))?/);
        if (m) names.push({ name: m[2] || m[1], index, key: m[1], type: '' });
      }
    } else {
      const m = text.match(/^(?:(?:public|private|protected|readonly)\s+)*([A-Za-z_$][\w$]*)\s*\??\s*(?::\s*([\s\S]*))?/);
      if (m) names.push({ name: m[1], index, key: null, type: /Fastify/.test(m[2] || '') ? 'fastify' : /\b(?:Express|Application|Router|IRouter)\b/.test(m[2] || '') ? 'express' : '' });
    }
  });
  return { from: i, names };
}
