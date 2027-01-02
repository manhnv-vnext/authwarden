import { balancedRange, getCode, getSkeleton, readText, isTestPath } from '../utils/fileContext.js';
import { branchesAround } from '../utils/branches.js';
import { splitArgs, typesOf } from './frameworks/jvmSource.js';
import { spelSays } from './springExpressions.js';

/**
 * Reads the SecurityFilterChain beans, WebSecurityConfigurerAdapters and ignoring() lists of a file.
 *
 * chain: { file, order, orderKnown, sometimes, scope, scopeUnknown, rules, anyAction, hasRules }
 *   scope   null, or the matchers of securityMatcher(): [{ patterns, methods }]
 *   rules   in order: [{ patterns, methods, unresolved, setting, action, sometimes }]
 *   action  'auth' | 'permit' | 'unsure'; anyAction the same for anyRequest(), or null
 * `sometimes`: only there under a condition (if, @Profile, @ConditionalOnProperty).
 */

const VERB = 'GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS';
const AUTH_ACTION = /^(?:authenticated|fullyAuthenticated|has(?:Any|All)?(?:Role|Authority|Roles|Authorities|Scope)|denyAll|rememberMe)$/;
const PERMIT_ACTION = /^(?:permitAll|anonymous)$/;
const UNSURE_ACTION = /^(?:not|hasIpAddress|hasVariable)$/;
const MATCHERS = 'requestMatchers|antMatchers|mvcMatchers|regexMatchers|pathMatchers|anyRequest|anyExchange';
const RULES = new RegExp(`\\b(?:${MATCHERS}|permitAll)\\b|(?<![\\w.])authorize\\s*\\(`);
const LOWEST = 2147483647;
const MOST = 5000; // rules of one chain, with those of the helpers it calls

/** String constants declared in a Java / Kotlin file: NAME -> [values]. */
function stringConstants(code, globalConstants) {
  const consts = new Map();
  const re = /\b(\w+)\s*=\s*(?:new\s+String\s*\[\s*\]\s*)?(?:\{|(?:List|Set)\.of\s*\(|Arrays\.asList\s*\(|arrayOf\s*\(|listOf\s*\()([^;}]*)/g;
  for (const m of code.matchAll(re)) {
    const values = [...m[2].matchAll(/"([^"]*)"/g)].map(x => x[1]);
    if (values.length) consts.set(m[1], values);
  }
  for (const m of code.matchAll(/\b(\w+)\s*=\s*"([^"]*)"\s*;/g)) consts.set(m[1], [m[2]]);
  if (globalConstants) {
    for (const [k, v] of globalConstants) if (!consts.has(k)) consts.set(k, [v]);
  }
  return consts;
}

/** What one matcher argument names: string literals and resolvable constants, and the HTTP methods it is limited to. */
function matcherOf(text, consts) {
  // Everything but this path, or a path and something else
  if (/\b(?:Negated|And|Regex|MediaType|Ip)\w*Matcher\b|(?<![\w.])(?:not|allOf|regexMatcher)\s*\(|^\s*!/.test(text)) return { patterns: [], unresolved: true, methods: null };
  const patterns = [];
  let unresolved = false;
  const methods = [...text.matchAll(new RegExp(`\\bHttpMethod\\.(${VERB})\\b`, 'g'))].map(m => m[1]);
  const isMatcher = /Matcher\w*(?:\.\w+(?:\(\))?)*\s*\(/i.test(text);
  for (const s of text.matchAll(/"([^"]*)"/g)) {
    if (isMatcher && new RegExp(`^(?:${VERB})$`).test(s[1])) methods.push(s[1]); // new AntPathRequestMatcher("/x", "POST")
    else patterns.push(s[1]);
  }
  const bare = text.replace(/"[^"]*"/g, ' ').replace(/\bHttpMethod\.\w+(?:\s*\.\s*(?:name|toString)\s*\(\s*\))?/g, ' ');
  for (const id of bare.matchAll(/(?<![\w])([A-Za-z_][\w.]*)(?![\w(])/g)) {
    const name = id[1];
    if (/^(?:GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD|new|String)$/.test(name)) continue;
    const short = name.split('.').pop();
    if (consts.has(name)) patterns.push(...consts.get(name));
    else if (consts.has(short)) patterns.push(...consts.get(short));
    else unresolved = true;
  }
  if (/\.\w+\s*\(/.test(bare)) unresolved = true; // PathRequest.toStaticResources()...
  return { patterns, unresolved, methods: methods.length ? methods : null };
}

/** The matchers of a call: requestMatchers(HttpMethod.POST, "/api/**") applies to that method only. */
function matchersOf(code, [from, to], skeleton, consts) {
  let shared = null;
  const out = [];
  for (const [a, b] of splitArgs(skeleton, from, to)) {
    const text = code.slice(a, b);
    const verb = text.match(new RegExp(`^(?:method\\s*=\\s*)?(?:HttpMethod\\.)?(${VERB})$`));
    if (verb) { shared = [verb[1]]; continue; }
    const either = text.match(/^(?:new\s+)?Or\w*Matcher\s*\(/);
    const found = either ? matchersOf(code, [a + either[0].length, balancedRange(skeleton, a + either[0].length - 1, skeleton.length)[1]], skeleton, consts) : [matcherOf(text, consts)];
    for (const m of found) {
      const methods = m.methods || shared;
      const same = out.find(x => String(x.methods) === String(methods));
      if (same) { same.patterns.push(...m.patterns); same.unresolved ||= m.unresolved; } else out.push({ ...m, methods });
    }
  }
  return out.length ? out : [{ patterns: [], unresolved: false, methods: shared }];
}

/** What .access(...) asks for: an expression of Spring Security, or a decision made in code. */
function accessSays(text) {
  const said = text.trim().match(/^"([^"]*)"$/);
  if (said) return spelSays(said[1]) || 'unsure';
  if (/\bpermitAll\b|\bAuthorizationDecision\s*\(\s*true\b|\banonymous\b/i.test(text)) return 'permit';
  if (/\bhas(?:Any|All)?(?:Role|Authorit|Scope|Perm)|\bauthenticated\b|\bisAuthenticated\b|\bgetAuthorities\b|\bgetPrincipal\b|\bAuthorizationDecision\s*\(\s*false\s*\)\s*$/.test(text)) return 'auth';
  // (authentication, context) -> new AuthorizationDecision(rules.allow(authentication.get()))
  const lambda = text.match(/^\s*\{?\s*\(?\s*(\w+)\s*(?:,\s*\w+\s*)?\)?\s*->([\s\S]*)$/);
  return lambda && new RegExp(`\\b${lambda[1]}\\b`).test(lambda[2]) ? 'auth' : 'unsure';
}

/** The rules of a piece of code in the order Spring gets them; those of helper methods stand where the helper is called. */
function eventsOf(place, helpers, depth = 0) {
  const { code, skeleton, consts, range: [from, to], file } = place;
  const kotlin = /\.kt$/.test(file);
  const events = [];
  const scopes = [];
  const add = (at, event) => events.push({ at, sometimes: branchesAround(skeleton, from, at, { returns: true, kotlin }).length > 0, ...event });
  const within = (re) => { const out = []; const r = new RegExp(re.source, 'g'); r.lastIndex = from; for (let m; (m = r.exec(skeleton)) && m.index < to;) out.push(m); return out; };
  /** requestMatchers(url) in `for (String url : ignoreUrls.getUrls())`, with urls from application.yml: its key. */
  const settingOf = (args) => {
    const id = args.trim().match(/^\w+$/);
    const source = id ? (code.slice(from, to).match(new RegExp(`\\bfor\\s*\\(\\s*(?:(?:final\\s+)?(?:String|var)\\s+)?${id[0]}\\s*(?::|in)\\s*(\\w+)\\s*\\.\\s*(?:get)?(\\w+)`)) || []) : args.match(/^\s*(\w+)\s*\.\s*(?:get)?(\w+)\s*(?:\(\s*\))?\s*(?:\.\s*(?:toArray|toTypedArray)\s*\([^)]*(?:\([^)]*\))?[^)]*\))?\s*$/) || [];
    const type = source[1] && (code.match(new RegExp(`\\b([A-Z]\\w*)\\s+${source[1]}\\b`)) || code.match(new RegExp(`\\b${source[1]}\\s*:\\s*([A-Z]\\w*)`)) || [])[1];
    return type ? { type, field: source[2] } : null;
  };
  const scope = (range) => scopes.push(...matchersOf(code, range, skeleton, consts).map(m => ({ ...m, unresolved: m.unresolved || (!m.patterns.length && !m.methods) })));

  // http.securityMatcher("/api/**") / http.antMatcher(...): a method call; a static-imported antMatcher("...")
  // inside requestMatchers(...) builds a request matcher and is not a chain scope
  const scoping = [];
  for (const m of within(/(?:\.\s*(?:securityMatcher|antMatcher|regexMatcher)|(?<![\w.])securityMatcher|\brequestMatchers\s*\(\s*\)\s*\.\s*(?:antMatchers|mvcMatchers))\s*\(/)) {
    const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
    scope([o + 1, c]);
    if (/regexMatcher/.test(m[0])) scopes.push({ patterns: [], methods: null, unresolved: true });
    scoping.push([m.index, c]);
  }
  // securityMatchers(m -> m.requestMatchers("/api/**", "/oauth/**")): the plural, lambda form
  for (const m of within(/\bsecurityMatchers\s*\(/)) {
    const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
    const inner = [...skeleton.slice(o + 1, c).matchAll(/\b(?:requestMatchers|antMatchers|mvcMatchers)\s*\(/g)];
    for (const r of inner) { const ro = o + 1 + r.index + r[0].length - 1; scope([ro + 1, balancedRange(skeleton, ro)[1]]); }
    if (!inner.length) scopes.push({ patterns: [], methods: null, unresolved: true });
    scoping.push([m.index, c]);
  }

  const following = /\s*\.\s*(\w+)\s*\(/y;
  for (const m of within(new RegExp(`\\b(${MATCHERS})\\s*\\(`))) {
    if (scoping.some(([a, b]) => a <= m.index && m.index < b)) continue;
    const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
    following.lastIndex = c + 1;
    const next = following.exec(skeleton);
    if (!next) continue;
    const given = code.slice(following.lastIndex, balancedRange(skeleton, following.lastIndex - 1)[1]);
    const action = next[1] === 'access' ? accessSays(given)
      : /^has/.test(next[1]) && /ANONYMOUS/.test(given) ? 'permit'
      : AUTH_ACTION.test(next[1]) ? 'auth' : PERMIT_ACTION.test(next[1]) ? 'permit' : UNSURE_ACTION.test(next[1]) ? 'unsure' : null;
    if (!action) continue;
    if (/^any/.test(m[1])) { add(m.index, { any: true, action }); continue; }
    for (const { patterns, unresolved, methods } of matchersOf(code, [o + 1, c], skeleton, consts)) {
      // requestMatchers(HttpMethod.GET) with no path applies to every path for that method
      const all = patterns.length === 0 && methods && !unresolved;
      const setting = unresolved && !patterns.length ? settingOf(code.slice(o + 1, c)) : null;
      add(m.index, { patterns: all ? ['/**'] : patterns, methods, unresolved: unresolved || m[1] === 'regexMatchers' || (patterns.length === 0 && !all), setting, action });
    }
  }
  // Kotlin DSL: authorize("/public/**", permitAll) / authorize(anyRequest, authenticated)
  //             authorize(HttpMethod.GET, "/items/**", permitAll)
  for (const m of within(/(?<![\w.])authorize\s*\(/)) {
    const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
    const args = splitArgs(skeleton, o + 1, c);
    const last = args.pop();
    const word = (last ? skeleton.slice(...last) : '').match(/^\w+/)?.[0] || '';
    const action = /^has/.test(word) && /ANONYMOUS/.test(code.slice(...last)) ? 'permit' : AUTH_ACTION.test(word) || word === 'access' ? 'auth' : PERMIT_ACTION.test(word) ? 'permit' : null;
    // authorize(access = ...) without a path is about every request
    if (!args.length || /^any(?:Request|Exchange)$/.test(skeleton.slice(...args[0]))) { if (action) add(m.index, { any: true, action }); continue; }
    for (const { patterns, unresolved, methods } of matchersOf(code, [args[0][0], args[args.length - 1][1]], skeleton, consts)) {
      add(m.index, { patterns, methods, unresolved: unresolved || !action || patterns.length === 0, action: action || 'auth' });
    }
  }
  // openPages(http), .authorizeHttpRequests(this::rules), .authorizeHttpRequests(rules()): the rules of a method of the project
  if (helpers.size && depth < 4) for (const m of within(/(?:(::)\s*|(?<![\w@]))(\w+)\b\s*(\()?/)) {
    const all = helpers.get(m[2]);
    if (!all || (!m[1] && !m[3])) continue;
    const near = all.filter(h => h.file === file);
    const found = near.length ? near : all;
    if (found.some(h => h.range[0] <= m.index && m.index < h.range[1])) continue;
    const args = m[3] ? splitArgs(skeleton, m.index + m[0].length, balancedRange(skeleton, m.index + m[0].length - 1)[1]).length : null;
    const fits = found.filter(h => args === null || h.count === args);
    if (!fits.length || /\b(?:void|fun|\w+(?:<[^;(){}]*>)?)\s+$/.test(skeleton.slice(Math.max(from, m.index - 60), m.index)) && !/\breturn\s+$/.test(skeleton.slice(Math.max(from, m.index - 60), m.index))) continue;
    if (fits.length > 1) { add(m.index, { patterns: [], methods: null, unresolved: true, action: 'unsure' }); continue; }
    fits[0].used = true;
    const inner = (fits[0].read ||= eventsOf(fits[0], helpers, depth + 1));
    if (events.length + inner.events.length > MOST) { add(m.index, { patterns: [], methods: null, unresolved: true, action: 'unsure' }); break; }
    scopes.push(...inner.scopes);
    for (const e of inner.events) { const { at, sometimes, ...event } = e; add(m.index, event); if (sometimes) events[events.length - 1].sometimes = true; }
  }
  events.sort((x, y) => x.at - y.at);
  return { events, scopes };
}

function chainOf(place, helpers) {
  const { events, scopes } = eventsOf(place, helpers);
  const chain = { scope: scopes.length ? scopes.filter(s => !s.unresolved || s.patterns.length) : null, scopeUnknown: scopes.some(s => s.unresolved), rules: [], anyAction: null, hasRules: events.length > 0 };
  for (const e of events) {
    if (chain.anyAction !== null) break;
    if (e.any && !e.sometimes) chain.anyAction = e.action;
    else chain.rules.push({ patterns: e.any ? ['/**'] : e.patterns, methods: e.methods || null, unresolved: Boolean(e.unresolved), setting: e.setting || null, action: e.action, sometimes: e.sometimes });
  }
  return chain;
}

/** The number of @Order(...): 1, Ordered.HIGHEST_PRECEDENCE + 5, a constant of the file; null when it cannot be read. */
function orderOf(annotations, code) {
  const a = annotations.find(x => x.name === 'Order');
  if (!a?.args) return LOWEST;
  const value = (text, depth = 0) => {
    const t = text.trim().replace(/^value\s*=\s*/, '');
    const sum = t.match(/^([\s\S]+?)\s*([+-])\s*(\d+)$/);
    if (sum && sum[1].trim()) { const left = value(sum[1], depth); return left === null ? null : left + (sum[2] === '+' ? 1 : -1) * Number(sum[3]); }
    if (/^-?\d+$/.test(t)) return Number(t);
    const name = t.split('.').pop();
    const known = { HIGHEST_PRECEDENCE: -2147483648, LOWEST_PRECEDENCE: LOWEST, BASIC_AUTH_ORDER: LOWEST - 5, ACCESS_OVERRIDE_ORDER: LOWEST - 7, DEFAULT_FILTER_ORDER: -100 }[name];
    if (known !== undefined) return known;
    const own = /^\w+$/.test(name) && depth < 3 && new RegExp(`\\b${name}\\s*(?::\\s*Int\\s*)?=\\s*([^;\\n]+)`).exec(code);
    return own ? value(own[1], depth + 1) : null;
  };
  return value(code.slice(...a.args));
}

const SOMETIMES = /^(?:Profile|Conditional\w*)$/;
const isChain = (skeleton, m) => /\bSecurity(?:Web)?FilterChain\s+$/.test(skeleton.slice(Math.max(0, m.start), m.at)) || /^\s*:\s*Security(?:Web)?FilterChain\b/.test(skeleton.slice(m.params[1] + 1, m.params[1] + 80));

/** Kotlin: fun chain(http: HttpSecurity) = http....build() */
function expressionBody(skeleton, m) {
  const head = /^\s*(?::\s*\w+\s*)?=\s*/.exec(skeleton.slice(m.params[1] + 1, m.params[1] + 200));
  if (!head) return null;
  const from = m.params[1] + 1 + head[0].length;
  let i = from;
  for (; i < m.type.close; i++) {
    if ('([{'.includes(skeleton[i])) { i = balancedRange(skeleton, i, skeleton.length)[1]; continue; }
    if (skeleton[i] === '\n' && !/^\s*[.?]/.test(skeleton.slice(i, i + 200))) break;
  }
  return [from, i];
}

/** { chains: [{ file, chain }], ignoring: [{ file, patterns, methods, unresolved, sometimes }] } of the project's own files. */
export function readSpringChains(files, relOf, globalConstants) {
  const chains = [];
  const ignoring = [];
  const helpers = new Map();
  const wanted = files.filter(f => (f.ext === '.java' || f.ext === '.kt') && !isTestPath(relOf(f)) && RULES.test(getSkeleton(f) || ''));
  const places = new Map(wanted.map(f => { const code = getCode(f); return [f, { file: relOf(f), code, skeleton: getSkeleton(f), consts: stringConstants(code, globalConstants) }]; }));
  const tops = [];
  for (const [f, place] of places) {
    const { skeleton } = place;
    for (const type of typesOf(f)) for (const m of type.methods) {
      const range = m.body ? [m.body[0], m.body[1] + 1] : f.ext === '.kt' ? expressionBody(skeleton, m) : null;
      if (!range) continue;
      const adapter = m.name === 'configure' && /^(?:HttpSecurity|ServerHttpSecurity)$/.test(m.types[0] || '') && type.supers.some(s => /Adapter$/.test(s.name));
      if (isChain(skeleton, m) || adapter) {
        // A bean that somebody has switched off by a comment
        if (!m.annotations.some(a => a.name === 'Bean') && /(?:\/\/|\/\*|^\s*\*)[^\n]*@Bean\b/m.test(String(readText(f) ?? '').slice(memberStart(skeleton, m), m.at))) continue;
        const around = typesOf(f).filter(t => t.open !== -1 && t.open <= m.at && m.at < t.close);
        const annotations = [...m.annotations, ...around.flatMap(t => t.annotations)];
        const order = orderOf(m.annotations.some(a => a.name === 'Order') ? m.annotations : adapter ? type.annotations : [], place.code);
        tops.push({ place: { ...place, range }, order: order ?? -2147483648, orderKnown: order !== null, sometimes: annotations.some(a => SOMETIMES.test(a.name)) });
      } else if (RULES.test(skeleton.slice(...range)) && !/\bignoring\s*\(/.test(skeleton.slice(...range))) helpers.set(m.name, [...(helpers.get(m.name) || []), { ...place, range, count: m.types.length }]);
    }
    for (const m of skeleton.matchAll(/\bignoring\s*\(\s*\)(?=\s*\.)/g)) {
      const link = /\s*\.\s*(?:requestMatchers|antMatchers|mvcMatchers)\s*\(/y;
      link.lastIndex = m.index + m[0].length;
      for (let l; (l = link.exec(skeleton));) {
        const [o, c] = balancedRange(skeleton, link.lastIndex - 1);
        for (const x of matchersOf(place.code, [o + 1, c], skeleton, place.consts)) ignoring.push({ file: place.file, ...x, patterns: x.methods && !x.patterns.length && !x.unresolved ? ['/**'] : x.patterns, sometimes: branchesAround(skeleton, methodStart(f, m.index), m.index).length > 0 });
        link.lastIndex = c + 1;
      }
    }
  }
  tops.forEach(({ place, order, orderKnown, sometimes }, seq) => chains.push({ file: place.file, order, orderKnown, sometimes, seq, ...chainOf(place, helpers) }));
  // Rules that stand somewhere else: a configurer, a customizer bean, or a helper nobody was seen to call
  for (const place of places.values()) {
    if (chains.some(c => c.file === place.file) || !/any(?:Request|Exchange)\b/.test(place.skeleton) || [...helpers.values()].flat().some(h => h.used && h.file === place.file)) continue;
    if (/\bSecurity(?:Web)?FilterChain\s+\w+\s*\(/.test(place.skeleton)) continue;
    chains.push({ file: place.file, order: LOWEST, orderKnown: true, sometimes: false, seq: chains.length, ...chainOf({ ...place, range: [0, place.skeleton.length] }, new Map()) });
  }
  return { chains, ignoring };
}

const methodStart = (file, at) => typesOf(file).flatMap(t => t.methods).find(m => m.body && m.body[0] < at && at < m.body[1])?.body[0] || 0;
/** Where the member in front of a method ends. */
function memberStart(skeleton, m) {
  let i = m.start;
  while (i > m.type.open && !/[;{}]/.test(skeleton[i - 1])) i--;
  return i;
}
