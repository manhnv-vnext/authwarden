import { balancedRange, isTestSource } from '../utils/fileContext.js';
import { argsOf, escapeRe, expressionEnd, functionAt, literalAt, methodAt, propertiesOf, relOf, skipSpace } from './frameworks/jsSource.js';

/**
 * Functions of a project that register a route for whoever calls them:
 *
 *   setupApiRoute(router, 'get', '/:uid', [auth], handler)      function (...args) { router[verb](name, middlewares, handler) }
 *   this.route({ method: 'get', path: '/tags', handler })       a method of the class the controllers extend
 *
 * Every call of such a function is a route of its own: with the path, the method, the middleware and the handler that
 * are given there, behind the middleware the function adds itself.
 */

const VERB = /^(?:get|post|put|delete|patch|head|options)$/;
const IDENT = /(?<![\w$]|(?<!\.\.)\.)[A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*/g;
const WORDS = new Set(['async', 'await', 'const', 'false', 'function', 'let', 'new', 'null', 'return', 'this', 'true', 'typeof', 'undefined', 'var', 'void']);

export function createRouteHelpers({ infoOf, names, files, functionsAround, classAt, classesIn, baseOf, valueAt, textAt, loopAt, fieldNode, judge }) {
  const naming = new Map();
  const filesNaming = (word) => {
    if (!naming.has(word)) naming.set(word, files.filter(f => infoOf(f).skel.includes(word)));
    return naming.get(word);
  };

  /** The parameters of the function whose list opens at `from`: [{ from, to, text }]. */
  const listed = (info, from) => info.skel[from] === '(' ? argsOf(info.skel, from).map(([a, b]) => ({ from: a, to: b, text: info.skel.slice(a, b) }))
    : [{ from, to: from, text: (info.skel.slice(from).match(/^[\w$]+/) || [''])[0] }];

  /** The name others call the function by: { name, method: class or null }, or null for a callback. */
  const nameOf = (info, fn) => {
    const before = info.skel.slice(Math.max(0, fn.from - 260), fn.from).replace(/<(?:[^<>()]|<[^<>]*>)*>\s*$/, '');
    const plain = before.match(/\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*$/)
      || before.match(/(?<![\w$])([A-Za-z_$][\w$]*)\s*(?::[^=;{}]*)?=\s*(?:async\s*)?(?:function\s*\*?\s*[\w$]*\s*)?$/)
      || before.match(/(?<![\w$])([A-Za-z_$][\w$]*)\s*:\s*(?:async\s*)?(?:function\s*\*?\s*[\w$]*\s*)?$/);
    if (plain && !WORDS.has(plain[1])) return { name: plain[1], cls: null };
    const method = before.match(/(?:^|[\s;}{,])([#A-Za-z_$][\w$]*)\s*$/);
    if (!method || WORDS.has(method[1]) || /^(?:if|for|while|switch|catch|constructor)$/.test(method[1])) return null;
    return { name: method[1], cls: classAt(info, fn.from) };
  };

  /** The nearest function around `at` that has a name and parameters. */
  const helperAround = (info, at) => {
    for (const fn of functionsAround(info, at)) {
      const named = nameOf(info, fn);
      if (named) return { ...fn, ...named };
    }
    return null;
  };

  const extendsClass = (info, cls, home, base) => {
    let at = { info, cls };
    for (let i = 0; at && i < 6; i++) {
      if (at.info === home && at.cls.at === base.at) return true;
      at = baseOf(at.info, at.cls);
    }
    return false;
  };

  /** Where the function is called: [{ info, at, open, args, cls }]. */
  const callersOf = (info, fn) => {
    const memo = (info.helperCalls ||= new Map());
    if (memo.has(fn.from)) return memo.get(fn.from);
    const out = [];
    memo.set(fn.from, out);
    const re = new RegExp(`(?<![\\w$.])((?:[A-Za-z_$][\\w$]*\\s*\\.\\s*)*)${escapeRe(fn.name)}\\s*(?:<[^()]*>\\s*)?\\(`, 'g');
    for (const file of filesNaming(fn.name)) {
      if (isTestSource(relOf(file)) && !isTestSource(relOf(info.file))) continue;
      const other = infoOf(file);
      for (const m of other.skel.matchAll(re)) {
        if (/\bfunction\s*\*?\s*$/.test(other.skel.slice(Math.max(0, m.index - 12), m.index))) continue;
        const owner = m[1].replace(/\s+/g, '').slice(0, -1);
        let cls = null;
        if (fn.cls) {
          cls = owner === 'this' ? classAt(other, m.index) : null;
          // const server = new HttpServer(); server.get('/x', handler)
          const made = !cls && owner && owner !== 'super' ? valueAt(file, m.index, m.index + m[1].length - 1 - (m[1].match(/\.\s*$/)[0].length - 1))?.instance : null;
          if (made && infoOf(made.file) !== info && !extendsClass(infoOf(made.file), classesIn(infoOf(made.file)).find(c => c.at === made.from) || fn.cls, info, fn.cls)) continue;
          if (made && infoOf(made.file) === info && made.from !== fn.cls.at) continue;
          if (made) { const open = m.index + m[0].length - 1; out.push({ info: other, at: m.index, open, args: argsOf(other.skel, open), cls: fn.cls, home: info }); continue; }
          if (!cls || !extendsClass(other, cls, info, fn.cls)) continue;
        } else {
          if (/^this\b/.test(owner)) continue;
          const value = names.valueOf(file, `${owner ? `${owner}.` : ''}${fn.name}`, m.index);
          if (!value || value.file !== info.file || value.from > fn.from) continue;
          const made = (value.method ? methodAt : functionAt)(info.skel, value.from);
          if (!made || (made.params[0] !== fn.from && !(value.from < fn.from && fn.from < made.from))) continue;
        }
        const open = m.index + m[0].length - 1;
        // its own definition as a method: name(params) {
        if (/^\s*(?::[^;(){}]*)?\{/.test(other.skel.slice(balancedRange(other.skel, open)[1] + 1)) && !owner) continue;
        out.push({ info: other, at: m.index, open, args: argsOf(other.skel, open), cls });
        if (out.length > 2000) return out;
      }
    }
    return out;
  };

  /* ── what the parameters are at a call ── */

  /** { file, from, to, env } for an expression; the same thing further out when it is a name of `env`. */
  const itemAt = (info, [from, to], env) => {
    const name = info.skel.slice(from, to).match(/^[A-Za-z_$][\w$]*(?:\.[\w$]+)*$/)?.[0];
    const known = name && env?.get(name);
    if (known) return known;
    const text = textAt(info, from, to, env);
    return { file: info.file, from, to, env, ...(text === null ? {} : { text }) };
  };

  const bindObject = (env, name, item, info) => {
    if (!item.file || infoOf(item.file).skel[item.from] !== '{') return;
    const home = infoOf(item.file);
    for (const p of propertiesOf(home.skel, home.code, item.from)) if (p.key !== '...') env.set(name ? `${name}.${p.key}` : p.key, itemAt(home, [p.from, p.to], item.env));
  };

  const bind = (info, fn, call, outer) => {
    const env = new Map();
    const given = call.args.map(r => itemAt(call.info, r, outer));
    listed(info, fn.from).forEach((p, i) => {
      const rest = p.text.match(/^\.\.\.\s*([\w$]+)/);
      if (rest) { env.set(rest[1], { list: given.slice(i) }); return; }
      const name = p.text.match(/^(?:(?:public|private|protected|readonly)\s+)*([A-Za-z_$][\w$]*)/)?.[1];
      const preset = p.text.match(/^[^={]*=(?![=>])\s*/);
      const item = given[i] || (preset ? itemAt(info, [p.from + preset[0].length, p.to], null) : { absent: true });
      if (name) {
        env.set(name, item);
        bindObject(env, name, item, call.info);
        // this.route(options), where options is a parameter of the function around the call
        const own = call.args[i] && call.info.skel.slice(...call.args[i]);
        if (outer && /^[\w$]+$/.test(own || '')) for (const [key, value] of outer) if (key.startsWith(`${own}.`)) env.set(name + key.slice(own.length), value);
      } else if (p.text[0] === '{') destructure(env, info, p.from, (key) => { const all = new Map(); bindObject(all, '', item, call.info); return all.get(key); });
    });
    // const [router, verb, name] = args;   const { path, method } = options;
    const body = info.skel.slice(fn.scope[0], fn.scope[1]);
    for (const m of body.matchAll(/\b(?:const|let|var)\s*([[{][^=;]*?[\]}])\s*(?::[^=;]*)?=\s*([A-Za-z_$][\w$]*)\s*[;\n]/g)) {
      const from = env.get(m[2]);
      if (!from) continue;
      if (m[1][0] === '[') {
        if (from.list) argsOf(m[1], 0).forEach(([a, b], i) => { const name = m[1].slice(a, b).match(/^[\w$]+$/); if (name && from.list[i]) env.set(name[0], from.list[i]); });
      } else destructure(env, info, fn.scope[0] + m.index + m[0].indexOf(m[1]), (key) => env.get(`${m[2]}.${key}`));
    }
    return env;
  };

  const destructure = (env, info, open, get) => {
    const close = balancedRange(info.skel, open)[1];
    for (const part of info.skel.slice(open + 1, close).split(',')) {
      const m = part.trim().match(/^([\w$]+)(?:\s*:\s*([\w$]+))?\s*(?:=|$)/);
      const item = m && get(m[1]);
      if (item) env.set(m[2] || m[1], item);
      else if (m) env.set(m[2] || m[1], { absent: true });
    }
  };

  /** The names an expression uses, also inside `${ }`. */
  const namesIn = (info, [from, to]) => {
    const text = info.skel.slice(from, to);
    const inner = [...info.code.slice(from, to).matchAll(/\$\{([^{}]*)\}/g)].map(m => m[1]).join(' ');
    return [...`${text} ${inner}`.matchAll(IDENT)].map(m => m[0].replace(/[\s?]/g, '')).filter(n => !WORDS.has(n));
  };

  /** The names that depend on the parameters of a function, with the locals made from them. */
  const dependent = (info, fn) => {
    if (fn.dependent) return fn.dependent;
    const out = new Set();
    for (const p of listed(info, fn.from)) for (const m of p.text.replace(/:[^,{}]*(?=[,}]|$)/g, (t) => (p.text[0] === '{' ? t : '')).matchAll(/[A-Za-z_$][\w$]*/g)) out.add(m[0]);
    const body = info.skel.slice(fn.scope[0], fn.scope[1]);
    for (const m of body.matchAll(/(?:\b(?:const|let|var)\s+|[;{}\n]\s*)([A-Za-z_$][\w$]*|[[{][^=;]*?[\]}])\s*(?::[^=;]*)?=(?![=>])\s*/g)) {
      const from = fn.scope[0] + m.index + m[0].length;
      const end = expressionEnd(info.skel, from);
      if (functionAt(info.skel, from) || !namesIn(info, [from, end]).some(n => out.has(n.split('.')[0]))) continue;
      for (const x of m[1].matchAll(/[A-Za-z_$][\w$]*/g)) out.add(x[0]);
    }
    return (fn.dependent = out);
  };

  const uses = (info, fn, range) => namesIn(info, range).some(n => dependent(info, fn).has(n.split('.')[0]));

  /** Every way the function is called: [{ env, call, cls }], from the calls that say what is given. */
  const turnsOf = (info, fn, depth = 0) => {
    const out = [];
    for (const call of callersOf(info, fn)) {
      const outer = helperAround(call.info, call.at);
      const loop = /\b(?:forEach|map|of)\b/.test(call.info.skel.slice(Math.max(0, call.at - 1500), call.at)) ? loopAt(call.info, call.at) : null;
      const nested = outer && depth < 3 && outer.from !== fn.from && call.args.some(r => uses(call.info, outer, r) && !valueAt(call.info.file, ...r)?.node);
      const around = nested ? turnsOf(call.info, outer, depth + 1) : [];
      if (around.length) for (const t of around) out.push({ env: bind(info, fn, call, t.env), call: t.call, cls: fn.cls ? t.cls || call.cls : null });
      else for (const env of loop || [null]) out.push({ env: bind(info, fn, call, env), call, cls: call.cls });
      if (out.length > 3000) return out;
    }
    return out;
  };

  /* ── what of a call reaches the route ── */

  /**
   * What reaches an argument of the router's call: { items, own }. `items` come from outside, `own` are the ranges of what
   * the function itself puts there; one that may be left out has `maybe`, or true as the third value.
   */
  const reach = (info, fn, [from0, to], env, at, seen = new Set()) => {
    const { skel } = info;
    const from = skel.startsWith('...', from0) ? skipSpace(skel, from0 + 3) : from0;
    const none = { items: [], own: [] };
    const maybe = (x) => ({ items: x.items.map(i => ({ ...i, maybe: true })), own: x.own.map(([a, b]) => [a, b, true]) });
    const merge = (list, sure = true) => ({ items: list.flatMap(x => (sure ? x : maybe(x)).items), own: list.flatMap(x => (sure ? x : maybe(x)).own) });
    const text = skel.slice(from, to);
    if (!text.trim() || seen.size > 30) return none;
    if (text[0] === '[') return merge(argsOf(skel, from).map(r => reach(info, fn, r, env, at, seen)));
    if (functionAt(skel, from)) return { ...none, own: [[from, to]] };
    // args.length > 3 ? args[args.length - 2] : []
    const choice = topChoice(skel, from, to);
    if (choice) {
      const [test, yes, no] = choice;
      const count = skel.slice(...test).match(/^\s*([\w$]+)\s*\.\s*length\s*(>=?|<=?|={2,3})\s*(\d+)\s*$/);
      const list = count && env.get(count[1])?.list;
      if (list) return reach(info, fn, holds(list.length, count[2], Number(count[3])) ? yes : no, env, at, seen);
      return merge([yes, no].map(r => reach(info, fn, r, env, at, seen)), false);
    }
    const either = text.match(/^([\w$.\s]+?)\s*(?:\?\?|\|\|)\s*\[\s*\]\s*$/);
    if (either) return reach(info, fn, [from, from + either[1].length], env, at, seen);
    const last = text.match(/^([\w$]+)\s*\[\s*(?:(\d+)|([\w$]+)\s*\.\s*length\s*-\s*(\d+))\s*\]$/);
    if (last && env.get(last[1])?.list) {
      const { list } = env.get(last[1]);
      const item = list[last[2] !== undefined ? Number(last[2]) : list.length - Number(last[4])];
      return item ? { ...none, items: [item] } : none;
    }
    const name = text.match(/^[A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*$/)?.[0].replace(/[\s?]/g, '');
    if (name) {
      const known = env.get(name);
      if (known?.file && infoOf(known.file).skel[known.from] === '{') {
        const [key] = [...env.keys()].filter(k => k.startsWith(`${name}.`) && /^(?:middlewares?|guards?|pre|before|auth\w*)$/i.test(k.slice(name.length + 1)));
        return key ? { ...none, items: [env.get(key)] } : none;
      }
      if (known) return known.list ? { ...none, items: known.list } : known.absent ? none : { ...none, items: [known] };
      if (!name.includes('.') && dependent(info, fn).has(name)) {
        // let list = []; list = wrap([auth, ...list]): the last one before the call holds the ones before it
        const sets = [...skel.slice(fn.scope[0], at).matchAll(new RegExp(`(?<![\\w$.])${escapeRe(name)}\\s*(?::[^=;]*)?=(?![=>])\\s*`, 'g'))].map(m => ({ from: fn.scope[0] + m.index + m[0].length, at: fn.scope[0] + m.index }));
        const always = (s) => depthOf(skel, fn.scope[0], s.at) <= 1;
        const last = sets.map(always).lastIndexOf(true);
        const from1 = (s) => reach(info, fn, [s.from, expressionEnd(skel, s.from)], env, s.at, new Set([...seen, s.at]));
        if (sets.length) return merge([...(last === -1 ? [] : [from1(sets[last])]), ...sets.slice(last + 1).map(s => merge([from1(s)], false))]);
        return { ...none, own: [[from, to]] };
      }
      return { ...none, own: [[from, to]] };
    }
    const call = text.match(/^(?:await\s+)?(?:new\s+)?([A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*)\s*(?:<[^()]*>\s*)?\(/);
    if (call && uses(info, fn, [from, to])) {
      const open = from + call[0].length - 1;
      const close = balancedRange(skel, open)[1];
      // options.middleware.flat(), handler.bind(this)
      const method = call[1].match(/^(.*?)\s*\??\.\s*(?:flat|bind|filter|concat|slice)$/s);
      const root = call[1].replace(/[\s?]/g, '').split('.')[0];
      if (method && env.has(root)) return merge([reach(info, fn, [from, from + text.indexOf(call[1]) + method[1].length], env, at, seen), ...(/concat$/.test(call[1]) ? argsOf(skel, open).map(r => reach(info, fn, r, env, at, seen)) : [])]);
      const inner = argsOf(skel, open).map(r => reach(info, fn, r, env, at, seen));
      // checkPermission(options.permission): it makes a middleware out of values
      if (inner.some((x, i) => x.items.some(y => y.text !== undefined) || (x.items.length && /\.\s*permissions?\s*$/.test(skel.slice(...argsOf(skel, open)[i]))))) return { ...none, own: [[from, to]] };
      const all = merge(inner);
      const things = all.items.filter(x => x.text === undefined && !x.absent);
      // wrap([auth, ...middlewares]), asyncHandler(handler)
      if (close + 1 >= to && inner.length) return { items: things, own: [...(things.length || all.own.length ? [] : [[from, to]]), ...all.own] };
    }
    if (/^\(/.test(text)) {
      const end = balancedRange(skel, from)[1];
      const inner = reach(info, fn, [from + 1, end], env, at, seen);
      if (inner.items.length || inner.own.length) return inner;
    }
    const wide = namesIn(info, [from, to]).map(n => env.get(n)).filter(x => x && !x.list && !x.absent && x.text === undefined);
    return { items: wide.map(i => ({ ...i, maybe: true })), own: [[from, to, wide.length > 0]] };
  };

  /** The texts an expression of the function stands for at a call: a list, null when unknown, undefined when it is no name of it. */
  const valuesIn = (info, env) => (file, from, to) => {
    const name = file === info.file && info.skel.slice(from, to).match(/^[A-Za-z_$][\w$]*(?:\.[\w$]+)*$/)?.[0];
    if (!name || !(env.has(name) || env.has(name.split('.')[0]))) return undefined;
    const item = env.get(name) || { absent: true };
    if (item.absent) return [];
    if (item.text !== undefined) return [item.text];
    return item.file ? names.textsOf(item.file, item.from, item.to) : null;
  };

  const guardsOf = (info, fn, ranges, env, at) => ranges.flatMap(range => {
    if (!uses(info, fn, range)) return [judge(info, range)];
    const { items, own } = reach(info, fn, range, env, at);
    const given = items.filter(x => x.text === undefined && x.file).map(x => ({ ...judge(infoOf(x.file), [x.from, x.to]), maybe: x.maybe }));
    return [...own.map(r => ({ ...judge(info, r, valuesIn(info, env)), maybe: r[2] })), ...given].map(g => (g.state === 'open' && g.unsure ? { ...g, state: 'other' } : g)).map(({ maybe, ...g }) => !maybe || g.state !== 'checked' ? g : { ...g, state: 'partly', why: `${g.label || 'a middleware'} is there, but not provably on every path` });
  });

  /**
   * The routes of a call on a router that stands in a function and takes its path or method from the parameters:
   * [{ info, at, open, method, path, node, guards, handler: { file, from, to } }], or null when no call could be read.
   */
  const expand = (info, { at, args, verb, verbAt, owner, member, node }) => {
    const fn = helperAround(info, at);
    if (!fn || args.length < 2) return null;
    const depends = uses(info, fn, args[0]) || (verbAt && uses(info, fn, verbAt));
    if (!depends) return null;
    const routes = [];
    let read = 0;
    const turns = turnsOf(info, fn);
    if (!turns.length && fn.cls && verb && /^[\w$.]+$/.test(info.skel.slice(...args[0]))) return []; // nobody calls it
    const inner = /\b(?:forEach|map|of)\b/.test(info.skel.slice(fn.scope[0], at)) ? loopAt(info, at) : null;
    for (const turn of turns) for (const extra of inner || [null]) {
      const env = extra ? new Map([...turn.env, ...extra]) : turn.env;
      const path = pathOf(info, args[0], env);
      const word = verb || verbOf(info, verbAt, env);
      if (path === null || !word || !VERB.test(word)) continue;
      read++;
      if (word === 'head' || word === 'options') continue;
      const own = member ? turn.cls && fieldNode(turn.call.home || turn.call.info, turn.cls, owner) || node : routerOf(env.get(owner)) || node;
      if (!own || (path && !/^[/*(:]/.test(path))) continue;
      // db.get(key, value) in a function with a name for its cache is no route
      if (own.param && !own.typed && !own.handed && !(owner && /app|route|server|express|fastify/i.test(owner))) continue;
      const last = reach(info, fn, args[args.length - 1], env, at);
      const handler = last.items.filter(x => x.text === undefined && x.file).pop() || (last.own.length ? { file: info.file, from: last.own[0][0], to: last.own[0][1] } : null);
      routes.push({ info: turn.call.info, at: turn.call.at, open: turn.call.open, method: word, path, node: own, guards: guardsOf(info, fn, args.slice(1, -1), env, at), handler });
    }
    if (!read || read < turns.length / 2) return null;
    // app.get(`${config.base}/x`): the callers add nothing to what stands there
    const plain = verb && textAt(info, ...args[0], null);
    return plain !== null && routes.every(r => r.path === plain) ? null : routes;
  };

  /** The routers a call of `use` in a function mounts for its callers: [{ info, at, node, child, path, guards }], or null. */
  const mounts = (info, { at, args, owner, member, node }) => {
    const fn = helperAround(info, at);
    if (!fn || !uses(info, fn, args[0]) || !uses(info, fn, args[args.length - 1]) || (n => n && !n.param)(valueAt(info.file, ...args[args.length - 1])?.node)) return null;
    const out = [];
    const turns = turnsOf(info, fn);
    for (const { env, call, cls } of turns) {
      const path = pathOf(info, args[0], env);
      const own = member ? cls && fieldNode(call.home || call.info, cls, owner) || node : routerOf(env.get(owner)) || node;
      const child = reach(info, fn, args[args.length - 1], env, at).items.map(routerOf).find(Boolean);
      if (path === null || !own || !child) continue;
      out.push({ info: call.info, at: call.at, node: own, child, path, guards: guardsOf(info, fn, args.slice(1, -1), env, at).filter(g => g.state !== 'open' && g.state !== 'other') });
    }
    return out.length ? out : null;
  };

  const routerOf = (item) => item?.file ? valueAt(item.file, item.from, item.to, 0, item.env)?.node || null : null;

  const pathOf = (info, [from, to], env) => {
    const item = itemAt(info, [from, to], env);
    if (item.text !== undefined) return item.text;
    // A name of the function with no text at this call: it says nothing about the path
    return null;
  };

  const verbOf = (info, [from, to], env) => {
    const text = info.skel.slice(from, to).replace(/\s*\.\s*toLowerCase\s*\(\s*\)\s*$/, '');
    const item = itemAt(info, [from, from + text.length], env);
    return item.text?.toLowerCase() || (literalAt(info.skel, info.code, from, from + text.length) || '').toLowerCase() || null;
  };

  return { expand, mounts };
}

const holds = (a, op, b) => op === '>' ? a > b : op === '>=' ? a >= b : op === '<' ? a < b : op === '<=' ? a <= b : a === b;

/** [test, yes, no] of `test ? yes : no` at the top of an expression, or null. */
function topChoice(skel, from, to) {
  let depth = 0;
  let ask = -1;
  for (let i = from; i < to; i++) {
    const ch = skel[i];
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) depth--;
    else if (depth) continue;
    else if (ch === '?' && ask === -1 && !'.?'.includes(skel[i + 1]) && skel[i - 1] !== '?') ask = i;
    else if (ch === ':' && ask !== -1) return [[from, ask], [skipSpace(skel, ask + 1), i - (skel.slice(ask, i).match(/\s*$/)[0].length)], [skipSpace(skel, i + 1), to]];
  }
  return null;
}

/** How many blocks open between two places. */
function depthOf(skel, from, to) {
  let depth = 0;
  for (let i = from; i < to; i++) if (skel[i] === '{') depth++; else if (skel[i] === '}') depth--;
  return depth;
}
