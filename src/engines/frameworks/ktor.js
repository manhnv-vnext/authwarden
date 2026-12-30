import { getCode, getSkeleton, lineAt, isTestPath } from '../../utils/fileContext.js';
import { closeOf, relOf, skipSpace } from './jsSource.js';
import { createReporter, joinUrl } from './report.js';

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

  /** 'x', "$prefix/y" -> the text, with a parameter where a value is put in */
  const textAt = (file, from, to) => {
    const src = getCode(file).slice(from, to).trim();
    const m = /^(?:(?:path|name)\s*=\s*)?"([^"]*)"/.exec(src);
    if (m) return m[1].replace(/\$\{?(\w+)[^}/]*\}?/g, (all, name) => constant(name) ?? `{${name}}`);
    return /^\w+(?:\.\w+)*$/.test(src) ? constant(src.split('.').pop()) : null;
  };
  const constant = (name) => { for (const f of own) { const m = new RegExp(`\\bval\\s+${name}\\s*(?::\\s*String\\s*)?=\\s*"([^"$]*)"`).exec(getCode(f)); if (m) return m[1]; } return null; };
  /** @Resource("/articles") class Articles { @Resource("{id}") class Id(val parent: Articles) } */
  const resourceOf = (name) => {
    const parts = name.split('.');
    for (const f of own) {
      const code = getCode(f);
      let path = null;
      for (const p of parts) { const m = new RegExp(`@Resource\\(\\s*"([^"]*)"\\s*\\)\\s*(?:data\\s+)?(?:class|object)\\s+${p}\\b`).exec(code); path = m ? joinUrl(path || '', m[1]) : null; if (path === null) break; }
      if (path !== null) return path;
    }
    return null;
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
        const path = type ? resourceOf(type) : args && skel.slice(...args).trim() ? textAt(file, ...firstArg(skel, args)) : '';
        emit(file, at, name, path === null ? '{path}' : path, body, state);
        i = body[1] + 1;
        continue;
      }
      // intercept(ApplicationCallPipeline.Plugins) { if (...) { call.respond(Unauthorized); finish() } }
      if (name === 'intercept' && body && state.inside) {
        const text = getCode(file).slice(...body);
        if (REFUSES.test(text) && /\bfinish\s*\(/.test(text)) state = { ...state, guard: strongest(state.guard, { auth: 'unknown', evidence: 'an interceptor refuses some requests, which was not judged' }) };
        i = body[1] + 1;
        continue;
      }
      if (name === 'authenticate' && body && state.inside) {
        walk(file, body, { ...state, guard: strongest(state.guard, provider(file, args)) }, depth);
        i = body[1] + 1;
        continue;
      }
      const fn = args ? resolve(file, name) : null;
      if (body && state.inside && !PLAIN.test(name) && !(fn && !/\bRoute\b/.test(getSkeleton(fn.file).slice(...fn.params)))) {
        // withRole(ADMIN) { get(...) }: a guard of the project's own, or anything else
        const known = extraAuth?.test?.(name) ? { auth: 'protected', evidence: `${name} { }` } : { auth: 'unknown', evidence: `routes inside ${name} { }, which was not judged` };
        walk(file, body, { ...state, guard: strongest(state.guard, known) }, depth);
        i = body[1] + 1;
        continue;
      }
      if (body) {
        const path = name === 'route' ? (args ? textAt(file, ...firstArg(skel, args)) ?? '{path}' : type ? resourceOf(type) ?? '' : '') : name === 'resource' && type ? resourceOf(type) ?? '' : '';
        walk(file, body, { ...state, inside: state.inside || name === 'routing', path: joinUrl(state.path, path), limited: state.limited || name === 'rateLimit' }, depth);
        i = body[1] + 1;
        continue;
      }
      if (fn && state.inside && depth < 10 && /^(?:Route|Routing|RoutingRoot|Application)?$/.test(fn.on) && !(fn.on === '' && !/\bRoute\b|\bRouting\b/.test(getSkeleton(fn.file).slice(...fn.params)))) {
        visited.add(fn);
        walk(fn.file, fn.body, state, depth + 1);
      }
    }
  };
  const firstArg = (skel, [from, to]) => { let depth = 0; for (let k = from; k < to; k++) { if ('([{'.includes(skel[k])) depth++; else if (')]}'.includes(skel[k])) depth--; else if (skel[k] === ',' && depth === 0) return [from, k]; } return [from, to]; };

  const provider = (file, args) => {
    const skel = getSkeleton(file);
    const text = args ? skel.slice(...args) : '';
    if (/\boptional\s*=\s*true\b/.test(text) || /\bAuthenticationStrategy\s*\.\s*Optional\b/.test(text)) return null;
    if (/\boptional\s*=\s*(?!false)/.test(text)) return { auth: 'unknown', evidence: 'authenticate { } that may be optional' };
    const names = [];
    if (args) for (const part of getCode(file).slice(...args).split(',')) { if (/^\s*\w+\s*=/.test(part) && !/^\s*configurations\s*=/.test(part)) continue; const s = part.trim(); if (s) names.push(/^"([^"]*)"$/.exec(s)?.[1] ?? constant(s.split('.').pop()) ?? s.split('.').pop()); }
    const list = (names.length ? names : [null]).map(n => ({ n, p: providers.get(n) }));
    // any one of them is enough to get in
    const weak = list.find(x => x.p?.state === 'open');
    if (weak) return { auth: 'unprotected', evidence: `the provider${weak.n ? ` "${weak.n}"` : ''} accepts every credential (${weak.p.where})` };
    const vague = list.find(x => !x.p);
    if (vague) return { auth: 'unknown', evidence: `authenticate${vague.n ? `("${vague.n}")` : ''}, whose provider was not found` };
    const partly = list.find(x => x.p.state === 'partly');
    if (partly) return { auth: 'unknown', evidence: `the provider${partly.n ? ` "${partly.n}"` : ''} was not seen to refuse anybody (${partly.p.where})` };
    return { auth: 'protected', evidence: `authenticate${names.length ? `("${names.join('", "')}")` : ''} (${list[0].p.where})` };
  };

  const emit = (file, at, verb, path, body, state) => {
    const code = getCode(file).slice(...body);
    let answer = state.guard;
    if (answer?.auth !== 'protected') {
      const skel = getSkeleton(file).slice(...body);
      // val user = call.principal<User>() ?: return@get call.respond(Unauthorized), before anything else has happened
      const stop = /\b(?:principal|sessions\s*\.\s*get)\s*(?:<[^>]*>)?\s*\([^()]*\)\s*(?:\?\.[\w.]+(?:\([^()]*\))?\s*)*\?:\s*(?:return|throw)\b/.exec(skel);
      if (stop && depthAt(skel, stop.index) === 1 && !/\b(?:delete|insert|update|save|create|remove)\w*\s*[({]/i.test(skel.slice(0, stop.index))) answer = { auth: 'protected', evidence: 'the handler stops without a signed-in user' };
      else if (!answer && CALLER.test(code) && (REFUSES.test(code) || /[!=]=\s*null\b/.test(skel))) answer = { auth: 'unknown', evidence: 'the handler has a refusal in it that was not judged' };
    }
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
          state = decides || looks ? 'checked' : m[1] === 'session' ? 'checked' : 'open';
        }
      } else if (m[1] === 'jwt' && !/\bverifier\b/.test(body)) state = 'partly';
      out.set(name, { state, where: `${relOf(file)}:${lineAt(code, m.index)}` });
    }
  }
  return out;
}
