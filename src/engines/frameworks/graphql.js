import { getCode, getSkeleton, lineAt, isTestSource, readText } from '../../utils/fileContext.js';
import { JS_EXTS, argsOf, chainFrom, expressionEnd, functionAt, literalAt, methodAt, propertiesOf, property, relOf, skipSpace } from './jsSource.js';
import { createJsGuards } from './jsGuards.js';
import { createReporter } from './report.js';
import { stateOf } from './routerTree.js';

/**
 * GraphQL resolvers of JavaScript and TypeScript servers without decorators: Apollo Server, GraphQL Yoga, Mercurius,
 * graphql-tools, graphql-js, Pothos and Nexus. (@Resolver() classes are in nest.js.)
 *
 * A resolver is protected by a check in its function, a wrapper around it (authenticated(fn)), a rule of
 * graphql-shield, authScopes / authorize, or a context function that turns callers without a session away.
 */

const SERVER = /['"](?:@apollo\/(?:server|subgraph)[\w/-]*|apollo-server[\w-]*|graphql-yoga|@graphql-yoga\/[\w-]+|@graphql-tools\/schema|graphql-tools|mercurius|graphql-modules|express-graphql|graphql-http[\w/-]*|@pothos\/core|nexus|graphql-shield)['"]|\bnew\s+GraphQLObjectType\b/;
const KIND = { Query: 'QUERY', Mutation: 'MUTATION', Subscription: 'SUBSCRIPTION' };
const CALLERS = '(?:user|userId|session|viewer|viewerId|currentUser|currentUserId|remoteUser|me|account|auth|authToken|token|member)';
const FIX = 'Check the caller at the start of the resolver (if (!context.user) throw new GraphQLError(...)), or wrap it in a function that does.';
const RULE_NAME = /auth|user|admin|role|member|owner|viewer|login|logged|signed|permission|scope|leader|staff|grant/i;

const GRAPHQL_KIND = /^(?:Query|Mutation|Subscription)$/;

export function scanGraphql(files, ctx) {
  const sources = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative) && !/(?:^|\/)(?:__generated__|generated|mocks?)\//i.test(relOf(f)));
  if (!sources.some(f => SERVER.test(getCode(f) || ''))) return [];
  const guards = createJsGuards(ctx.project || null);
  const { names } = guards;
  const { route, findings } = createReporter(ctx);
  const seen = new Set();
  const wide = []; // context functions that refuse

  /* ───────────── rules of graphql-shield ───────────── */

  const ruleState = (file, from, to) => {
    const text = getSkeleton(file).slice(from, to).trim();
    const label = `rule ${text.replace(/\s+/g, ' ').slice(0, 40)}`;
    const at = { label, file, line: lineAt(getCode(file), from) };
    if (/^allow\b/.test(text)) return { ...at, state: 'open' };
    if (/^deny\b/.test(text)) return { ...at, state: 'checked' };
    const call = text.match(/^(and|chain|race|or|not)\s*\(/);
    if (call) {
      const inner = argsOf(getSkeleton(file), getSkeleton(file).indexOf('(', from)).map(([a, b]) => ruleState(file, a, b).state);
      if (call[1] === 'not') return { ...at, state: 'other' };
      if (call[1] === 'or' || call[1] === 'race') return { ...at, state: inner.every(s => s === 'checked') ? 'checked' : inner.includes('checked') ? 'partly' : inner[0] || 'other' };
      return { ...at, state: ['checked', 'partly', 'other'].find(s => inner.includes(s)) || 'open' };
    }
    if (/^(?:\w*rate_?limit\w*)/i.test(text)) return { ...at, state: 'open' };
    const name = text.match(/^[\w$.]*/)[0];
    // const isOwner = rule()(async (parent, args, ctx) => ctx.user.id === ...): it looks at the caller
    const value = names.valueOf(file, name, from);
    const body = value ? getSkeleton(value.file).slice(value.from, functionAt(getSkeleton(value.file), value.from)?.to || value.to) : '';
    if (/\brule\s*\(/.test(body)) return { ...at, state: /user|viewer|session|\bauth|token|role|permission/i.test(body.replace(/\brule\b/g, '')) ? 'checked' : 'other' };
    return { ...at, state: guards.isAuthName(name) || RULE_NAME.test(name) ? 'checked' : 'other' };
  };
  // Every schema of a project can have its own rules: [{ dir, Query: Map, Mutation: Map, Subscription: Map }]
  const ruleMaps = [];
  const ruleFiles = new Set();
  for (const file of sources) {
    const skel = getSkeleton(file) || '';
    const code = getCode(file);
    const shield = /['"]graphql-shield['"]/.test(code);
    if (!shield && !/['"]\*['"]\s*:/.test(code)) continue;
    const map = { dir: relOf(file).replace(/[^/]*$/, ''), Query: new Map(), Mutation: new Map(), Subscription: new Map() };
    let found = false;
    for (const m of skel.matchAll(/(?<![\w$.])(Query|Mutation|Subscription)\s*:\s*(?=(\{)|[a-z][\w$]*\s*(?:\(|[,}\n]))/g)) {
      const from = m.index + m[0].length;
      const props = m[2] ? propertiesOf(skel, code, from) : [{ key: '*', from, to: expressionEnd(skel, from) }];
      if (!shield && !props.some(p => p.key === '*')) continue;
      for (const p of props) if (p.key !== '...') { map[m[1]].set(p.key, ruleState(file, p.from, p.to)); found = true; }
    }
    if (found) { ruleMaps.push(map); ruleFiles.add(file); }
  }
  const manifests = new Map(files.filter(f => /(?:^|\/)package\.json$/.test(relOf(f)) && !/node_modules\//.test(relOf(f))).map(f => [relOf(f).replace(/package\.json$/, ''), f]));
  /** The package a path belongs to: { dir, name, uses }, or null. */
  const packageMemo = new Map();
  const packageOf = (rel) => {
    let dir = rel.replace(/[^/]*$/, '');
    while (dir && !manifests.has(dir)) dir = dir.replace(/[^/]*\/$/, '');
    if (!manifests.has(dir)) return null;
    if (!packageMemo.has(dir)) {
      let json = {};
      try { json = JSON.parse(readText(manifests.get(dir))) || {}; } catch { /* a package without a readable name */ }
      packageMemo.set(dir, { dir, name: json.name, uses: new Set(Object.entries({ ...json.dependencies, ...json.devDependencies, ...json.peerDependencies }).filter(([name, version]) => name[0] === '@' || /^(?:workspace:|file:|link:|\*)/.test(version)).map(([name]) => name)) });
    }
    return packageMemo.get(dir);
  };
  /** Rules hold for the schema of their own package, and of packages that one of the two is made of. */
  const together = (a, b) => !a || !b || a.dir === b.dir || b.dir.startsWith(a.dir) || a.uses.has(b.name) || b.uses.has(a.name);

  /** The rule for a field, from the rules nearest to its file. */
  const ruleFor = (file, kind, name) => {
    const rel = relOf(file);
    const shared = (dir) => { let i = 0; while (i < dir.length && dir[i] === rel[i]) i++; return dir.slice(0, i).lastIndexOf('/'); };
    const home = packageOf(rel);
    const maps = ruleMaps.filter(m => together(packageOf(m.dir), home));
    if (!maps.length) return null;
    const best = Math.max(...maps.map(m => shared(m.dir)));
    const near = maps.filter(m => shared(m.dir) === best);
    return near.map(m => m[kind].get(name)).find(Boolean) || near.map(m => m[kind].get('*')).find(Boolean) || null;
  };

  /* ───────────── resolvers ───────────── */

  /** Names in the code of a resolver that stand for the caller. */
  const callers = (text) => {
    const out = [`(?:ctx|context|contextValue|req|request)\\??\\.(?:(?:req|request|state|auth|session)\\??\\.)?${CALLERS}`];
    const params = text.slice(0, 2000).match(/\(([^()]*)\)\s*(?::[^=;{]*)?(?:=>|\{)/);
    for (const m of (params ? params[1] : '').matchAll(/\{([^{}]*)\}/g)) {
      for (const id of m[1].split(',')) {
        const name = id.trim().replace(/\s*[=:][\s\S]*$/, '');
        if (new RegExp(`^${CALLERS}$`).test(name)) out.push(name);
      }
    }
    return out;
  };

  /** injector.get(OrderManager).remove(...): the check may be in the class; it is read when it can be found. */
  const injected = (file, text) => {
    const m = /\binjector\s*\.\s*get\s*\(\s*([A-Z][\w$]*)\s*\)(?:\s*\.\s*([\w$]+)\s*\()?/.exec(text);
    if (!m) return null;
    for (const call of text.matchAll(/\binjector\s*\.\s*get\s*\(\s*([A-Z][\w$]*)\s*\)\s*\.\s*([\w$]+)\s*\(/g)) {
      const value = names.valueOf(file, `${call[1]}.${call[2]}`);
      const made = value && (value.method ? methodAt : functionAt)(getSkeleton(value.file), value.from);
      const asks = made && /\bawait\s+[\w$.\s]*\b(?:assert|ensure|require|check|verify)\w*(?:Action|Access|Permission|Role|Auth|User|Session|Viewer|Owner|Member|Admin)\w*\s*\(/i.test(getSkeleton(value.file).slice(made.from, made.to));
      if (made && (asks || guards.body(value.file, made.from, made.to + 1).checked)) return { checked: true, helper: `${call[1]}.${call[2]}()` };
    }
    return { checked: false, doubt: `it hands the request to ${m[1]}, whose own checks could not be read` };
  };

  const resolver = (kind, name, file, from, to, method, extra = []) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    let at = skipSpace(skel, from);
    const list = [...extra];
    if (!method && skel[at] === '{') {
      // { type, args, authorize, resolve }
      const props = new Map(propertiesOf(skel, code, at).map(p => [p.key, p]));
      const run = props.get('resolve') || props.get('subscribe');
      if (!run) return;
      const scope = props.get('authScopes') || props.get('authorize') || props.get('shield');
      if (scope && !/^\s*(?:\{\s*(?:public\s*:\s*true|\$any)?\s*,?\s*\}|\(?\)?\s*=>\s*true)\s*$/.test(skel.slice(scope.from, scope.to))) {
        list.push({ state: 'checked', label: scope.key, file, line: lineAt(code, scope.at) });
      }
      resolver(kind, name, file, run.from, run.to, run.method, list);
      return;
    }
    let where = file;
    let end = to;
    let isMethod = method;
    const id = !method && skel.slice(at, to).match(/^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*(?:as\s[\s\S]*)?$/);
    if (id) {
      const value = names.valueOf(file, id[1], at);
      if (!value) return;
      [where, at, end, isMethod] = [value.file, value.from, value.to, value.method];
      if (getSkeleton(where)[skipSpace(getSkeleton(where), at)] === '{' && !isMethod) { resolver(kind, name, where, at, end, false, list); return; }
    }
    const there = getSkeleton(where);
    const fn = (isMethod ? methodAt : functionAt)(there, at);
    if (!fn && !/^\s*(?:await\s+)?[A-Za-z_$][\w$.]*\s*(?:<[^()]*>\s*)?\(/.test(there.slice(at, end))) return;
    // admin: () => ({}): the fields of what it returns have resolvers of their own
    if (fn && /^\s*\{?\s*(?:return\s*)?\(?\s*(?:\{\s*\}|true)\s*\)?\s*;?\s*\}?\s*$/.test(there.slice(fn.from, fn.to + 1))) return;
    const line = lineAt(getCode(where), at);
    const key = `${relOf(where)}:${line}:${kind}:${name}`;
    if (seen.has(key)) return;
    seen.add(key);
    ctx.routedFiles?.add(where);
    const rule = ruleMaps.length ? ruleFor(where, kind, name) : null;
    if (rule) list.push(rule);
    list.push(...wide.filter(w => relOf(where).startsWith(w.dir)));
    let verdict = null;
    if (!list.some(g => g.state === 'checked')) {
      const text = there.slice(at, fn ? fn.to + 1 : end);
      const more = callers(text);
      verdict = fn ? guards.body(where, fn.from, fn.to + 1, { more }) : guards.handler(where, at, end, { more });
      if (!verdict?.checked) verdict = injected(where, text) || verdict;
    }
    route({ file: where, line, framework: 'GraphQL', method: KIND[kind], path: name, ...stateOf(name, KIND[kind], list, verdict, { file: where }), mutates: kind === 'Mutation', fix: FIX });
  };

  /** The fields of a resolver map: an object, a name, a function that returns one, or several of them put together. */
  const fields = (kind, file, from, to, depth = 0) => {
    if (depth > 6) return;
    const skel = getSkeleton(file);
    const at = skipSpace(skel, from);
    if (skel[at] === '{') {
      for (const p of propertiesOf(skel, getCode(file), at)) {
        if (p.key === '...') fields(kind, file, p.from, p.to, depth + 1);
        else resolver(kind, p.key, file, p.from, p.to, p.method);
      }
      return;
    }
    const fn = functionAt(skel, at);
    if (fn) {
      const body = skel.slice(fn.from, fn.to + 1);
      const made = body[0] === '{' ? body.match(/\breturn\s+/) : body.match(/^\s*\(?/);
      if (made) fields(kind, file, fn.from + (made.index || 0) + made[0].length, fn.to, depth + 1);
      return;
    }
    const text = skel.slice(at, to);
    const call = text.match(/^(?:Object\s*\.\s*assign|\w*[mM]erge\w*)\s*\(/);
    if (call) { for (const [a, b] of argsOf(skel, at + call[0].length - 1)) fields(kind, file, a, b, depth + 1); return; }
    const id = text.match(/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?(?=\s*(?:as\b|satisfies\b|$))/);
    const value = id && names.valueOf(file, id[0], at);
    if (value) { fields(kind, value.file, value.from, value.to, depth + 1); return; }
    // withTracing(mutations)
    const wrapped = !id && text.match(/^[A-Za-z_$][\w$.]*\s*(?=\()/);
    if (wrapped && !/^(?:object|extend|input|interface)Type\b/.test(wrapped[0])) for (const [a, b] of argsOf(skel, at + wrapped[0].length)) fields(kind, file, a, b, depth + 1);
  };

  for (const file of sources) {
    const skel = getSkeleton(file) || '';
    if (!/\bcontext\b/.test(skel) || !SERVER.test(getCode(file))) continue;
    // new ApolloServer({ context: async ({ req }) => { ... throw ... } })
    for (const m of skel.matchAll(/(?<![\w$.])context\s*:\s*/g)) {
      const from = m.index + m[0].length;
      const to = expressionEnd(skel, from);
      const value = functionAt(skel, from) ? { file, from } : names.valueOf(file, (skel.slice(from, to).match(/^[\w$]+$/) || [''])[0] || '-', from);
      const fn = value && functionAt(getSkeleton(value.file), value.from);
      if (fn && guards.body(value.file, fn.from, fn.to + 1).checked) {
        wide.push({ state: 'checked', label: 'context function', file, line: lineAt(getCode(file), m.index), dir: relOf(file).replace(/(?:^|(?<=\/))(?:src|server|lib|app)\/.*$|[^/]*$/, '') });
      }
    }
  }

  for (const file of sources) {
    const skel = getSkeleton(file) || '';
    const code = getCode(file) || '';
    if (ruleFiles.has(file) || /['"](?:@apollo\/client|urql|@urql\/)/.test(code)) continue;
    // { Query: { ... }, Mutation }; the types of a schema have the same form, but no functions in them
    for (const m of skel.matchAll(/[{,(]\s*(Query|Mutation|Subscription)(?=\s*[:,}])/g)) {
      const at = m.index + m[0].length - m[1].length;
      const colon = skel.slice(at + m[1].length).match(/^\s*:\s*/);
      const from = colon ? at + m[1].length + colon[0].length : at;
      if (colon && /\b(?:type|interface)\s+[\w$]+[^;{}]*=?\s*\{$/.test(skel.slice(Math.max(0, at - 120), at).trimEnd())) continue;
      fields(m[1], file, from, colon ? expressionEnd(skel, from) : at + m[1].length);
    }
    // const Mutation: MutationResolvers = { ... }
    for (const m of skel.matchAll(/\bconst\s+[\w$]+\s*:\s*(?:[\w$]+\s*\.\s*)?(Query|Mutation|Subscription)Resolvers\s*(?:<[^=]*>)?\s*=\s*/g)) fields(m[1], file, m.index + m[0].length, skel.length);
    // const deleteOrder: MutationResolvers['deleteOrder'] = async (_, args, context) => { ... }
    for (const m of code.matchAll(/\bconst\s+([\w$]+)\s*:\s*(?:NonNullable\s*<\s*)?(?:[\w$]+\s*\.\s*)?(Query|Mutation|Subscription)Resolvers\s*(?:<[^[\]=]*>)?\s*\[\s*['"](\w+)['"]\s*\]\s*>?\s*=\s*/g)) {
      const from = m.index + m[0].length;
      resolver(m[2], m[3], file, from, expressionEnd(skel, from), false);
    }
    // new GraphQLObjectType({ name: 'Mutation', fields: () => ({ ... }) })
    for (const m of skel.matchAll(/\bnew\s+GraphQLObjectType\s*(?:<[^()]*>\s*)?\(\s*(?=\{)/g)) {
      const open = m.index + m[0].length;
      const name = property(skel, code, open, 'name');
      const list = property(skel, code, open, 'fields');
      const kind = name && list && (literalAt(skel, code, name.from, name.to) || '').match(/^(?:Root)?(Query|Mutation|Subscription)(?:Type|Root)?$/);
      if (kind && !list.method) fields(kind[1], file, list.from, list.to);
      else if (kind) fields(kind[1], file, list.from + skel.slice(list.from, list.to).search(/\breturn\s+/) + 7, list.to);
    }
    builders(file, skel, code);
  }

  /** Pothos: builder.mutationField('x', (t) => t.field({ resolve })), builder.queryFields((t) => ({ x: t.field(...) })). Nexus: mutationField('x', { resolve }). */
  function builders(file, skel, code) {
    if (!/['"](?:@pothos\/core|nexus)['"]/.test(code) && !/\bbuilder\s*\.\s*(?:query|mutation|subscription)/.test(skel)) return;
    const options = (kind, name, at) => {
      // t.field({ ... }), t.withAuth({ loggedIn: true }).prismaField({ ... })
      const head = skel.slice(at).match(/^\s*(?:t|tt?|field)\b/);
      if (!head) return;
      const { calls } = chainFrom(skel, at + head[0].length);
      const last = calls[calls.length - 1];
      const args = last ? argsOf(skel, last.open) : [];
      const open = args.length ? args.find(([a]) => skel[a] === '{') : null;
      const scoped = calls.filter(c => c.name === 'withAuth').map(c => ({ state: 'checked', label: 'withAuth', file, line: lineAt(code, c.at) }));
      if (open) resolver(kind, name, file, open[0], open[1], false, scoped);
    };
    // Nexus: objectType({ name: 'Mutation', definition(t) { t.nonNull.field('signup', { resolve }) } }), extendType({ type: 'Query', ... })
    for (const m of skel.matchAll(/(?<![\w$.])(?:objectType|extendType|mutationType|queryType|subscriptionType)\s*\(\s*(?=\{)/g)) {
      const open = m.index + m[0].length;
      const named = property(skel, code, open, 'name') || property(skel, code, open, 'type');
      const kind = /^(query|mutation|subscription)Type/.test(m[0]) ? m[0][0].toUpperCase() + m[0].match(/^[a-z]+/)[0].slice(1) : named && literalAt(skel, code, named.from, named.to);
      const definition = property(skel, code, open, 'definition');
      const fn = GRAPHQL_KIND.test(kind || '') && definition ? (definition.method ? methodAt : functionAt)(skel, definition.from) : null;
      if (!fn) continue;
      for (const f of skel.slice(fn.from, fn.to).matchAll(/(?<![\w$.])t(?:\s*\.\s*(?:nonNull|nullable|list))*\s*\.\s*(\w+)\s*\(/g)) {
        const [name, def] = argsOf(skel, fn.from + f.index + f[0].length - 1);
        const field = name && names.textOf(file, ...name);
        if (field && def && skel[def[0]] === '{') resolver(kind, field, file, def[0], def[1], false);
      }
    }
    for (const m of skel.matchAll(/(?<![\w$])(?:\w*[bB]uilder\s*\.\s*)?(query|mutation|subscription)(Field|Fields|Type)\s*\(/g)) {
      const kind = m[1][0].toUpperCase() + m[1].slice(1);
      const args = argsOf(skel, m.index + m[0].length - 1);
      if (!args.length) continue;
      if (m[2] === 'Field') {
        const name = names.textOf(file, ...args[0]);
        const def = args[1];
        if (!name || !def) continue;
        const fn = functionAt(skel, def[0]);
        if (!fn) { resolver(kind, name, file, def[0], def[1], false); continue; }
        const body = skel.slice(fn.from, fn.to + 1);
        const made = body[0] === '{' ? body.match(/\breturn\s+/) : { index: 0, 0: '' };
        if (made) options(kind, name, fn.from + made.index + made[0].length);
        continue;
      }
      let [from] = args[0];
      if (skel[from] === '{') { const list = property(skel, code, from, 'fields'); if (!list || list.method) continue; from = list.from; }
      const fn = functionAt(skel, from);
      if (!fn) continue;
      const open = skel.slice(fn.from, fn.to + 1).match(/^\s*\(?\s*(?=\{)|\breturn\s+\(?\s*(?=\{)/);
      if (!open) continue;
      const start = fn.from + open.index + open[0].length;
      // () => ({ ... }) has its object right after the bracket; a block body returns it
      const object = skel[fn.from] === '{' ? skel.slice(fn.from, fn.to).match(/\breturn\s+\(?\s*(?=\{)/) : null;
      const at = object ? fn.from + object.index + object[0].length : start;
      for (const p of propertiesOf(skel, code, at)) if (!p.method && p.key !== '...') options(kind, p.key, p.from);
    }
  }
  return findings;
}
