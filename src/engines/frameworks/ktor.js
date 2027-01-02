import { getCode, getSkeleton, lineAt, isTestPath } from '../../utils/fileContext.js';
import { closeOf, relOf, skipSpace } from './jsSource.js';
import { createReporter, joinUrl } from './report.js';
import { loosePath } from './jvmHandlers.js';
import { createJvmProject } from './jvmProject.js';
import { packageOf, splitArgs } from './jvmSource.js';

const VERB = /^(?:get|post|put|patch|delete|head|options|handle|webSocket|webSocketRaw|sse)$/;
// Builders that say something about the request, not about who sends it
const PLAIN = /^(?:routing|route|contentType|accept|header|param|optionalParam|host|port|method|rateLimit|localPort|install|apply|with|run|if|else|for|forEach|let|also|resource|rootPath|describe|openAPI|staticRootFolder|cors|createRouteFromPath)$/;
const REFUSES = /\bUnauthorized\b|\bForbidden\b|\b40[13]\b|\brespondRedirect\b/;
const CALLER = /\bprincipal\s*[<(]|\bsessions\s*\.\s*get\b|\bauthentication\b|"(?:Authorization|X-[\w-]*(?:Key|Token|Secret))"|\bHttpHeaders\s*\.\s*Authorization\b|\brequest\s*\.\s*cookies\b/i;
const FIX = 'Put the route inside authenticate("...") { }, with a provider that refuses unknown callers.';

/** Ktor: routes in routing { } and in Route extension functions, guarded by authenticate { }. */
export function scanKtor(files, ctx) {
  const own = files.filter(f => (f.ext === '.kt' || f.ext === '.kts') && !isTestPath(relOf(f)));
  if (!own.some(f => /\bio\.ktor\.server\b|\bio\.ktor\.(?:routing|application)\b/.test(getSkeleton(f)))) return [];
  const { route, findings } = createReporter(ctx);
  const { names } = createJvmProject(files, files.filter(f => /^\.(?:kt|kts|java)$/.test(f.ext) && !isTestPath(relOf(f))), ctx);
  const extraAuth = ctx.project?.extraAuth || null;

  // fun Route.userRoutes() { ... }
  const functions = new Map();
  for (const file of own) {
    const skel = getSkeleton(file);
    for (const m of skel.matchAll(/\bfun\s+(?:<[^>]*>\s*)?((?:\w+\.)*\w+\.)?(\w+)\s*\(/g)) {
      const open = m.index + m[0].length - 1;
      const close = closeOf(skel, open);
      const brace = /^\s*(?::\s*[\w<>?.]+\s*)?(=\s*(?:[\w.]+(?:\([^)]*\))?\s*)?)?\{/.exec(skel.slice(close + 1, close + 200));
      if (!brace) continue;
      const at = close + brace[0].length;
      if (!functions.has(m[2])) functions.set(m[2], []);
      functions.get(m[2]).push({ file, name: m[2], on: (m[1] || '').replace(/\.$/, '').split('.').pop(), at: m.index, params: [open, close], body: [at, closeOf(skel, at)] });
    }
  }
  const resolve = (file, name) => { const all = functions.get(name) || []; const here = all.filter(f => f.file === file); return here.length === 1 ? here[0] : all.length === 1 ? all[0] : null; };
  const providers = readProviders(own);

  /** The path among the arguments of route(...), get(...): named, or the first one */
  const textAt = (file, args, vars) => {
    const skel = getSkeleton(file);
    const all = splitArgs(skel, ...args);
    const named = all.find(r => /^\s*(?:path|name)\s*=(?!=)/.test(skel.slice(...r)));
    const first = named ? [named[0] + /^\s*\w+\s*=/.exec(skel.slice(...named))[0].length, named[1]] : all.find(r => !/^\s*(?:\w+\s*=(?!=)|(?:[\w.]*HttpMethod\s*\.\s*)\w+\s*$)/.test(skel.slice(...r)));
    return first ? loosePath(names, file, first, vars) : '';
  };
  const importsFrom = (file, name) => new RegExp(`\\bimport\\s+([\\w.]+)\\.${name}\\b`).exec(getSkeleton(file))?.[1] || null;
  /** @Resource("/articles") class Articles { @Resource("{id}") class Id(val parent: Articles) } */
  const resourceOf = (name, from) => {
    const parts = name.split('.');
    const alias = new RegExp(`\\bimport\\s+([\\w.]+)\\s+as\\s+${parts[0]}\\b`).exec(getSkeleton(from))?.[1];
    const wanted = alias ? alias.split('.').slice(0, -1).join('.') : importsFrom(from, parts[0]);
    if (alias) parts[0] = alias.split('.').pop();
    const top = relOf(from).split('/src/')[0];
    const order = (f) => (f === from ? 0 : wanted && packageOf(f) === wanted ? 1 : packageOf(f) === packageOf(from) ? 2 : 3) * 2 + (relOf(f).startsWith(top) ? 0 : 1);
    for (const f of [...own].sort((a, b) => order(a) - order(b))) {
      const skel = getSkeleton(f);
      let path = null;
      let range = [0, skel.length];
      for (const p of parts) {
        const m = new RegExp(`@(?:[\\w.]+\\.)?Resource\\s*(\\((?:[^()]|\\([^()]*\\))*\\))\\s*(?:@\\w+(?:\\([^()]*\\))?\\s*)*(?:(?:data|internal|public|private|sealed|open)\\s+)*(?:class|object)\\s+${p}\\b`).exec(skel.slice(...range));
        path = m ? joinUrl(path || '', textAt(f, [range[0] + m.index + m[0].indexOf(m[1]) + 1, range[0] + m.index + m[0].indexOf(m[1]) + m[1].length - 1])) : null;
        if (path === null) break;
        const at = range[0] + m.index + m[0].length;
        const brace = /^\s*(?:\((?:[^()]|\([^()]*\))*\))?\s*(?::[^{}\n]*)?\{/.exec(skel.slice(at, range[1]));
        if (brace && p !== parts[parts.length - 1]) range = [at + brace[0].length, closeOf(skel, at + brace[0].length - 1)];
      }
      if (path !== null) return path;
    }
    return null;
  };

  /** fun Route.users(prefix: String), called as users("/v1") */
  const varsOf = (fn, file, args, vars) => {
    const theirs = getSkeleton(fn.file);
    const out = {};
    splitArgs(theirs, fn.params[0] + 1, fn.params[1]).forEach((r, i) => {
      const p = /^\s*(\w+)\s*:\s*String\b/.exec(theirs.slice(...r));
      const given = p && args && splitArgs(getSkeleton(file), ...args)[i];
      if (given && !/^\s*\w+\s*=(?!=)/.test(getSkeleton(file).slice(...given))) out[p[1]] = loosePath(names, file, given, vars);
    });
    return out;
  };
  /** fun Route.group(path: String, block: Route.() -> Unit): what the arguments of a call are inside of it */
  const wrapperOf = (fn, file, args, body, vars) => {
    if (!fn || !/^(?:Route|Routing|RoutingRoot|Application)$/.test(fn.on)) return null;
    const theirs = getSkeleton(fn.file);
    const params = splitArgs(theirs, fn.params[0] + 1, fn.params[1]).map(r => ({ range: r, name: /^\s*(?:(?:noinline|crossinline|vararg)\s+)*(\w+)\s*:/.exec(theirs.slice(...r))?.[1], type: theirs.slice(...r).replace(/^[^:]*:/, '').split(/=(?!=)/)[0].trim() }));
    const last = params[params.length - 1];
    if (!last?.name || !/->|Handler|Interceptor/.test(last.type)) return null;
    const skel = getSkeleton(file);
    const out = {};
    let i = 0;
    for (const r of args ? splitArgs(skel, ...args) : []) {
      const label = /^\s*(\w+)\s*=(?!=)/.exec(skel.slice(...r));
      const p = label ? params.find(x => x.name === label[1]) : params[i++];
      if (p && p !== last && /^String\b/.test(p.type)) out[p.name] = loosePath(names, file, [label ? r[0] + label[0].length : r[0], r[1]], vars);
    }
    for (const p of params) { const d = /=(?!=)\s*(?=")/.exec(theirs.slice(...p.range)); if (p.name && !(p.name in out) && d) out[p.name] = loosePath(names, fn.file, [p.range[0] + d.index + d[0].length, p.range[1]]); }
    return { vars: out, block: { name: last.name, isRoutes: /^(?:Route|Routing)\s*\.\s*\(/.test(last.type), file, body, vars, seen: false } };
  };

  /** val key = call.request.headers["X-Api-Key"]; if (key == null || !keys.isValid(key)) { call.respond(Unauthorized); return@intercept finish() } */
  const refusesAll = (text) => {
    const m = /^\{\s*val\s+(\w+)\s*=\s*call\s*\.\s*(?:request\s*\.\s*(?:headers|cookies)\s*\[[^\]\n]*\]|request\s*\.\s*header\s*\([^()\n]*\))\s*;?\s*if\s*\(\s*\1\s*==\s*null\s*\|\|\s*(?:!\s*[\w.]+\(\s*\1\s*\)|\1\s*!=\s*\w+)\s*\)\s*\{([^{}]*)\}/.exec(text);
    return Boolean(m) && REFUSES.test(m[2]) && /\bfinish\s*\(\s*\)\s*$/.test(m[2]);
  };

  const visited = new Set();
  const walk = (file, [open, close], state, depth) => {
    const skel = getSkeleton(file);
    let i = open + 1;
    while (i < close) {
      const m = /[A-Za-z_]\w*/g;
      m.lastIndex = i;
      const hit = m.exec(skel);
      if (!hit || hit.index >= close) break;
      const name = hit[0];
      const at = hit.index;
      i = at + name.length;
      const before = skel.slice(Math.max(open + 1, at - 6), at);
      if (/\.\s*$/.test(before) && !/\bthis\.\s*$/.test(before)) continue;
      let j = i;
      let type = null;
      if (skel[j] === '<') { const m2 = /^<\s*([\w.]+)[^<>()]*(?:<[^<>]*>)?[^<>()]*>/.exec(skel.slice(j, j + 200)); if (!m2) continue; type = m2[1]; j += m2[0].length; }
      let args = null;
      if (skel[j] === '(') { const end = closeOf(skel, j); args = [j + 1, end]; j = end + 1; }
      const brace = /^[ \t]*\{/.exec(skel.slice(j, j + 40)) ? skipSpace(skel, j) : -1;
      const body = brace === -1 ? null : [brace, closeOf(skel, brace)];
      if (name === 'fun' || name === 'class' || name === 'object') { const b = skel.indexOf('{', at); if (b !== -1 && b < close) i = closeOf(skel, b) + 1; continue; }
      if (VERB.test(name) && body && (state.inside || type)) {
        const path = type && !(args && skel.slice(...args).trim()) ? resourceOf(type, file) : args ? textAt(file, args, state.vars) : '';
        emit(file, at, name, path === null ? '{path}' : path, body, state);
        i = body[1] + 1;
        continue;
      }
      // intercept(ApplicationCallPipeline.Plugins) { if (...) { call.respond(Unauthorized); finish() } }
      if (name === 'intercept' && body && state.inside) {
        const text = getCode(file).slice(...body);
        if (REFUSES.test(text) && /\bfinish\s*\(/.test(text)) state = { ...state, guard: strongest(state.guard, refusesAll(text) ? { auth: 'protected', evidence: 'an interceptor checks the key of every request' } : { auth: 'unknown', evidence: 'an interceptor refuses some requests, which was not judged' }) };
        i = body[1] + 1;
        continue;
      }
      if (name === 'authenticate' && body && state.inside) {
        walk(file, body, { ...state, guard: strongest(state.guard, provider(file, args, state)) }, depth);
        i = body[1] + 1;
        continue;
      }
      const block = state.block;
      if (block?.isRoutes && !body && args) {
        // block(), or route(path, block) and authenticate("x", build = block)
        const given = name === block.name || new RegExp(`(?:^|[,=]\\s*)${block.name}\\s*$`).test(skel.slice(...args));
        if (given && (name === block.name || name === 'route' || name === 'authenticate')) {
          block.seen = true;
          const outer = { ...state, vars: block.vars, block: block.outer, site: block.site };
          if (name === 'route') outer.path = joinUrl(state.path, textAt(file, args, state.vars));
          if (name === 'authenticate') outer.guard = strongest(state.guard, provider(file, [args[0], args[0] + skel.slice(...args).search(new RegExp(`(?:,\\s*)?(?:\\w+\\s*=\\s*)?${block.name}\\s*$`))], state));
          walk(block.file, block.body, outer, depth + 1);
          i = args[1] + 1;
          continue;
        }
      }
      const fn = args || body ? resolve(file, name) || resolve(file, new RegExp(`\\bimport\\s+[\\w.]+\\.(\\w+)\\s+as\\s+${name}\\b`).exec(skel)?.[1]) : null;
      const wrapper = body && state.inside && depth < 10 && !PLAIN.test(name) ? wrapperOf(fn, file, args, body, state.vars) : null;
      if (wrapper) {
        visited.add(fn);
        Object.assign(wrapper.block, { outer: state.block, site: state.site });
        // A wrapper that puts something of its own around the routes: withRole(ADMIN) { }
        const adds = /\b(?:install|intercept|createChild|insertPhase\w*|createRouteScopedPlugin)\s*[({]/.test(getSkeleton(fn.file).slice(...fn.body));
        const guard = extraAuth?.test?.(name) ? { auth: 'protected', evidence: `${name} { }` } : adds ? { auth: 'unknown', evidence: `routes inside ${name} { }, which was not judged` } : null;
        walk(fn.file, fn.body, { ...state, guard: strongest(state.guard, guard), vars: wrapper.vars, block: wrapper.block, site: state.site || { file, at } }, depth + 1);
        if (wrapper.block.isRoutes && !wrapper.block.seen) walk(file, body, { ...state, guard: strongest(state.guard, guard || { auth: 'unknown', evidence: `routes inside ${name} { }, which was not judged` }) }, depth);
        i = body[1] + 1;
        continue;
      }
      if (body && state.inside && !PLAIN.test(name) && !(fn && !/\bRoute\b/.test(getSkeleton(fn.file).slice(...fn.params)))) {
        // withRole(ADMIN) { get(...) }: a guard of the project's own, or anything else
        const known = extraAuth?.test?.(name) ? { auth: 'protected', evidence: `${name} { }` } : { auth: 'unknown', evidence: `routes inside ${name} { }, which was not judged` };
        walk(file, body, { ...state, guard: strongest(state.guard, known) }, depth);
        i = body[1] + 1;
        continue;
      }
      if (body) {
        const path = name === 'route' ? (args ? textAt(file, args, state.vars) ?? '{path}' : type ? resourceOf(type, file) ?? '' : '') : name === 'resource' && type ? resourceOf(type, file) ?? '' : '';
        walk(file, body, { ...state, inside: state.inside || name === 'routing', path: joinUrl(state.path, path), limited: state.limited || name === 'rateLimit' }, depth);
        i = body[1] + 1;
        continue;
      }
      if (fn && state.inside && depth < 10 && /^(?:Route|Routing|RoutingRoot|Application)?$/.test(fn.on) && !(fn.on === '' && !/\bRoute\b|\bRouting\b/.test(getSkeleton(fn.file).slice(...fn.params)))) {
        visited.add(fn);
        walk(fn.file, fn.body, { ...state, vars: wrapperOf(fn, file, args, null, state.vars)?.vars || varsOf(fn, file, args, state.vars), block: null }, depth + 1);
      }
    }
  };

  const provider = (file, args, state) => {
    const skel = getSkeleton(file);
    const text = args ? skel.slice(...args) : '';
    if (/\boptional\s*=\s*true\b/.test(text) || /\bAuthenticationStrategy\s*\.\s*Optional\b/.test(text)) return null;
    if (/\boptional\s*=\s*(?!false)/.test(text)) return { auth: 'unknown', evidence: 'authenticate { } that may be optional' };
    const names_ = [];
    if (args) for (const r of splitArgs(skel, ...args)) {
      const label = /^\s*(\w+)\s*=(?!=)\s*/.exec(skel.slice(...r));
      if (label && label[1] !== 'configurations') continue;
      const from = r[0] + (label ? label[0].length : 0);
      const s = skel.slice(from, r[1]).trim();
      if (s) names_.push(loosePath(names, file, [from, r[1]], state?.vars).replace(/^\{(.*)\}$/, '$1'));
    }
    const list = (names_.length ? names_ : [null]).map(n => ({ n, p: providers.get(n) }));
    // any one of them is enough to get in
    const weak = list.find(x => x.p?.state === 'open');
    if (weak) return { auth: 'unprotected', evidence: `the provider${weak.n ? ` "${weak.n}"` : ''} accepts every credential (${weak.p.where})` };
    const vague = list.find(x => !x.p);
    if (vague) return { auth: 'unknown', evidence: `authenticate${vague.n ? `("${vague.n}")` : ''}, whose provider was not found` };
    const partly = list.find(x => x.p.state === 'partly');
    if (partly) return { auth: 'unknown', evidence: `the provider${partly.n ? ` "${partly.n}"` : ''} was not seen to refuse anybody (${partly.p.where})` };
    return { auth: 'protected', evidence: `authenticate${names_.length ? `("${names_.join('", "')}")` : ''} (${list[0].p.where})` };
  };

  const judgeHandler = (file, body, answer) => {
    if (answer?.auth === 'protected') return answer;
    const code = getCode(file).slice(...body);
    const skel = getSkeleton(file).slice(...body);
    // val user = call.principal<User>() ?: return@get call.respond(Unauthorized), before anything else has happened
    const stop = /\b(?:principal|sessions\s*\.\s*get)\s*(?:<[^>]*>)?\s*\([^()]*\)\s*(?:\?\.[\w.]+(?:\([^()]*\))?\s*)*\?:\s*(?:return|throw)\b/.exec(skel);
    if (stop && depthAt(skel, stop.index) === 1) {
      // It has to refuse, or say nothing at all; and a basket or a language in the session is not a user
      const answered = skel.slice(stop.index + stop[0].length).replace(/^@\w+/, '').split(/\n(?!\s*[.?])|;/)[0];
      const refused = /throw$/.test(stop[0]) || !/\w/.test(answered) || REFUSES.test(answered) || /\brespondRedirect\s*\(/.test(answered);
      const held = /\bget\s*<\s*(\w+)/.exec(stop[0])?.[1] || '';
      const worked = skel.slice(0, stop.index).split(/[\n;{]/).some(x => /^\s*(?!val\b|var\b|if\b|[\w.]*\blog|print|call\b|require|check|ensure|assert)[A-Za-z_][\w.]*\s*\([^=]*$/.test(x)) || /\b(?:delete|insert|update|save|create|remove)\w*\s*[({]/i.test(skel.slice(0, stop.index));
      if (refused && !worked && !/cart|basket|lang|locale|theme|flash|visit|preference/i.test(held)) return { auth: 'protected', evidence: 'the handler stops without a signed-in user' };
      if (!answer) return { auth: 'unknown', evidence: 'the handler looks for a user, but does not provably refuse everybody else' };
    }
    if (!answer && CALLER.test(code) && (REFUSES.test(code) || /[!=]=\s*null\b/.test(skel))) return { auth: 'unknown', evidence: 'the handler has a refusal in it that was not judged' };
    return answer;
  };
  const emit = (file, at, verb, path, body, state) => {
    let answer = judgeHandler(file, body, state.guard);
    // get { block(call) } of a wrapper: the handler is where the wrapper is used
    const { block } = state;
    if (block && !block.isRoutes && new RegExp(`\\b${block.name}\\s*\\(`).test(getSkeleton(file).slice(...body))) answer = judgeHandler(block.file, block.body, answer);
    if (state.site) ({ file, at } = state.site);
    ctx.routedFiles.add(file);
    const method = /^(?:webSocket|webSocketRaw|sse)$/.test(verb) ? 'GET' : verb === 'handle' ? 'ANY' : verb.toUpperCase();
    route({ file, line: lineAt(getCode(file), at), framework: 'Ktor', method, path: joinUrl(state.path, path), auth: answer?.auth || 'unprotected', evidence: answer?.evidence || 'no auth check found', fix: FIX });
  };

  const start = { path: '', guard: null, inside: true };
  for (const file of own) {
    const skel = getSkeleton(file);
    for (const m of skel.matchAll(/(?<![\w.])routing\s*\{/g)) walk(file, [m.index + m[0].length - 1, closeOf(skel, m.index + m[0].length - 1)], start, 0);
  }
  // Route functions that nothing was seen to call, the outer ones first
  const rest = [...functions.values()].flat().filter(f => /^(?:Route|Routing)$/.test(f.on) && !visited.has(f));
  const called = new Set();
  for (const f of rest) for (const m of getSkeleton(f.file).slice(...f.body).matchAll(/(?<![\w.])(\w+)\s*\(/g)) { const g = resolve(f.file, m[1]); if (g && g !== f) called.add(g); }
  for (const f of [...rest.filter(x => !called.has(x)), ...rest]) if (!visited.has(f)) { visited.add(f); walk(f.file, f.body, start, 1); }
  return findings;
}

const depthAt = (skel, at) => { let d = 0; for (let i = 0; i < at; i++) { if (skel[i] === '{') d++; else if (skel[i] === '}') d--; } return d; };
const strongest = (a, b) => { const rank = { protected: 3, unknown: 2, unprotected: 1 }; return !a ? b : !b ? a : rank[b.auth] > rank[a.auth] ? b : a; };

/** install(Authentication) { jwt("x") { validate { ... } } }: name -> { state: 'checked' | 'partly' | 'open', where } */
function readProviders(files) {
  const out = new Map();
  for (const file of files) {
    const skel = getSkeleton(file);
    const code = getCode(file);
    if (!/\bAuthentication\b|\bauthentication\s*\{|AuthenticationConfig/.test(skel)) continue;
    for (const m of skel.matchAll(/(?<![\w.])(basic|bearer|digest|form|jwt|oauth|ldap|session|apiKey|firebase|provider|register)\s*(?:<[^>]*>\s*)?(\([^(){}]*\)\s*)?\{/g)) {
      const open = m.index + m[0].length - 1;
      const close = closeOf(skel, open);
      const paren = m[2] ? code.slice(m.index, open).match(/\(\s*(?:name\s*=\s*)?(?:"([^"]*)"|([\w.]+))/) : null;
      let name = paren?.[1] ?? null;
      if (paren?.[2] && paren[2] !== 'null') { const id = paren[2].split('.').pop(); name = files.map(f => new RegExp(`\\bval\\s+${id}\\s*(?::\\s*String\\s*)?=\\s*"([^"]*)"`).exec(getCode(f))?.[1]).find(Boolean) ?? id; }
      const body = skel.slice(open, close + 1);
      let state = 'checked';
      if (!/^(?:jwt|oauth|digest|ldap)$/.test(m[1])) {
        const v = /\b(?:validate|authenticate)\s*\{/.exec(body);
        if (!v) state = m[1] === 'session' ? 'partly' : m[1] === 'bearer' || m[1] === 'provider' || m[1] === 'register' ? 'partly' : 'checked'; // without validate { } nobody gets in
        else {
          const from = v.index + v[0].length - 1;
          const inner = body.slice(from, closeOf(body, from) + 1);
          // null, a lookup, or the session itself: somebody can be refused. UserIdPrincipal(it.name) alone: nobody is
          const decides = /\bnull\b|\?\.|\?:|\bif\b|\bwhen\b|\btakeIf\b|\w\s*\[[^\]]*\]/.test(inner);
          const looks = /\b(?:find|get|verify|check|validate|authenticate|lookup|auth|load|by)\w*\s*\(/i.test(inner);
          // Whether a name is filled in, or getName(token) of whatever was sent, decides nothing
          const rest = inner.replace(/!?\s*\b[\w.]+\s*\.\s*(?:isNotBlank|isNotEmpty|isBlank|isEmpty|isNullOrBlank|isNullOrEmpty)\s*\(\s*\)/g, ' ').replace(/(Principal\s*\([^()]*)\bget\w*(?=\s*\()/g, '$1X');
          const proves = /\?\.|\?:|\btakeIf\b|\bwhen\b|\w\s*\[[^\]]*\]|[!=]=(?!=?\s*(?:null|"")(?!\w))|\bin\b|(?<!\w)[a-z]\w*(?<!\bif|\bwhen)\s*\((?!\s*\))/.test(rest.replace(/\b(?:validate|authenticate)\s*\{/, ''));
          state = m[1] !== 'session' && (decides || looks) && !proves ? 'partly' : decides || looks ? 'checked' : m[1] === 'session' ? 'checked' : 'open';
        }
      } else if (m[1] === 'jwt' && !/\bverifier\b/.test(body)) state = 'partly';
      if (state === 'checked' && /\bskipWhen\s*\{/.test(body)) state = 'partly';
      // The same name twice in a file: one of them for development
      const twin = out.get(name);
      if (twin?.file === file && twin.state !== state) state = 'partly';
      out.set(name, { file, state, where: `${relOf(file)}:${lineAt(code, m.index)}` });
    }
  }
  return out;
}
