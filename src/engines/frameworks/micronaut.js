import { getCode, getSkeleton, isTestPath, lineAt } from '../../utils/fileContext.js';
import { plainRegexMatches } from '../../utils/linearGlob.js';
import { antMatches } from '../authContext.js';
import { relOf } from './jsSource.js';
import { createReporter, joinUrl } from './report.js';
import { createJvmGuards } from './jvmGuards.js';
import { createJvmProject, plain } from './jvmProject.js';
import { sameMethod, typesOf } from './jvmSource.js';

/**
 * Micronaut controllers in Java and Kotlin.
 *
 * With Micronaut Security a route is closed until something opens it: @Secured on the method or the class, then the
 * intercept-url-map of the settings. Without it, only filters and the code of the method can refuse.
 */

const MAPPING = /^(Get|Post|Put|Delete|Patch|Head|Options|CustomHttpMethod)$/;
const FIX = 'Add Micronaut Security and annotate it with @Secured(SecurityRule.IS_AUTHENTICATED), or cover it with a server filter that refuses the request.';

/** "/users{?page,size}" -> "/users", "/files{/path:.*}" -> "/files/{path}" */
const template = (text) => plain(text.replace(/\{[?&;#][^}]*\}/g, '').replace(/\{\/(\w+)/g, '/{$1').replace(/\{[+.](\w+)/g, '{$1').replace(/\{(\w+)[^}]*\}/g, '{$1}'));

export function scanMicronaut(files, ctx) {
  const own = files.filter(f => (f.ext === '.java' || f.ext === '.kt') && !isTestPath(relOf(f)));
  if (!own.some(f => /\bio\.micronaut\.http\.annotation\b/.test(getSkeleton(f) || ''))) return [];
  const { route, findings } = createReporter(ctx);
  const jvm = createJvmProject(files, own, ctx);
  const { names, moduleOf, setting, anySetting, switchOf, settings, filled, lineage } = jvm;
  const { typeNamed, textsOf, argsOf } = names;
  const guards = createJvmGuards(names);
  const types = own.flatMap(typesOf);
  const builds = files.filter(f => /(?:^|\/)(?:pom\.xml|build\.gradle(?:\.kts)?)$/.test(relOf(f)));

  /* ── Micronaut Security ── */

  const secured = jvm.perModule(module => builds.some(f => (moduleOf(relOf(f)) === module || relOf(f).split('/').length === 1) && /\bmicronaut-security(?:-(?:jwt|session|oauth2|ldap))?(?![\w-])/.test(getCode(f) || '')) || !builds.length && own.some(f => /\bio\.micronaut\.security\b/.test(getSkeleton(f))));
  const switches = ['micronaut.security.enabled', 'micronaut.security.filter.enabled'].flatMap(k => anySetting(k)).map(switchOf);
  const isOff = switches.some(v => /^false$/i.test(v ?? ''));
  const mayBeOff = switches.includes(null);
  const isOn = (file) => secured(file) && !isOff;
  const maps = new Map();
  const interceptMap = (file) => {
    const all = settings(file);
    if (!maps.has(all)) {
      const list = new Map();
      for (const [k, v] of all) {
        const m = /^micronaut\.security\.intercepturlmap\[(\d+)\]\.(pattern|access|httpmethod)(?:\[\d+\])?$/.exec(k);
        if (m) list.set(Number(m[1]), { ...(list.get(Number(m[1])) || {}), [m[2]]: m[2] === 'access' ? [list.get(Number(m[1]))?.access || [], v].flat(2) : v });
      }
      maps.set(all, [...list].sort((a, b) => a[0] - b[0]).map(x => x[1]).filter(x => x.pattern && x.access));
    }
    return maps.get(all);
  };
  /** @Secured("isAnonymous()"), @PermitAll -> 'open'; roles, isAuthenticated(), denyAll() -> 'closed'; null when nothing is said. */
  const securityOf = (annotations, file, depth = 0) => {
    for (const a of annotations) {
      if (a.name === 'PermitAll') return 'open';
      if (/^(?:RolesAllowed|DenyAll)$/.test(a.name)) return 'closed';
      if (a.name === 'Secured') {
        const code = a.args ? getCode(file).slice(...a.args) : '';
        return /\bIS_ANONYMOUS\b|isAnonymous\s*\(\s*\)/.test(code) ? 'open' : 'closed';
      }
      const t = depth < 3 ? typeNamed(a.name, file) : null;
      const inner = t?.kind === 'annotation' ? securityOf(t.annotations, t.file, depth + 1) : null;
      if (inner) return inner;
    }
    return null;
  };

  /* ── filters ── */

  const patternsOf = (a, file) => {
    const args = argsOf(file, a.args);
    const isRegex = /\bREGEX\b/.test((args.get('patternStyle') || []).map(r => getSkeleton(file).slice(...r)).join());
    const list = [...(args.get('value') || []), ...(args.get('patterns') || [])].flatMap(r => (/MATCH_ALL_PATTERN\s*$/.test(getSkeleton(file).slice(...r)) ? ['/**'] : textsOf(file, ...r)));
    return (list.length ? list : ['/**']).map(p => (isRegex && p !== null ? { regex: p } : p));
  };
  const filters = types.flatMap(t => {
    const a = t.annotations.find(x => x.name === 'Filter' || x.name === 'ServerFilter');
    if (!a || !/\bio\.micronaut\b/.test(getSkeleton(t.file))) return [];
    const patterns = patternsOf(a, t.file);
    const doFilter = a.name === 'Filter' && t.supers.some(s => /ServerFilter$/.test(s.name)) ? t.methods.filter(m => m.name === 'doFilter' && m.body) : [];
    const methods = t.methods.filter(m => m.body && m.annotations.some(x => x.name === 'RequestFilter'));
    return [...doFilter.map(method => ({ type: t, method, patterns, passes: /\bchain\s*\.\s*proceed\s*\(/ })), ...methods.map(method => {
      const own = method.annotations.find(x => x.name === 'RequestFilter');
      return { type: t, method, patterns, inner: own.args ? patternsOf(own, t.file) : null, passes: null };
    })];
  });
  const filtersFor = (r) => {
    let doubt = null;
    for (const f of filters) {
      if (moduleOf(relOf(f.type.file)) !== moduleOf(relOf(r.file)) && types.some(t => t !== f.type && t.annotations.some(a => a.name === 'Controller') && moduleOf(relOf(t.file)) === moduleOf(relOf(f.type.file))) && moduleOf(relOf(f.type.file)).startsWith(`${moduleOf(relOf(r.file))}/`)) continue;
      // true, false, or null when a regular expression says more than this reads
      const covers = (list) => { const all = list.map(p => (p?.regex ? plainRegexMatches(p.regex, r.path) : p !== null && antMatches(p, r.path))); return all.includes(true) || (all.includes(null) ? null : false); };
      const where = [covers(f.patterns), f.inner ? covers(f.inner) : true];
      if (where.includes(false)) continue;
      const v = guards.judge(f.type.file, guards.bodyRange({ m: f.method, file: f.type.file }), { path: r.path, method: r.method, marks: r.marks, passes: f.passes, type: f.type });
      if (v.checked && where.includes(null)) { doubt ||= { auth: 'unknown', evidence: `middleware ${f.type.name} is for paths of a regular expression that was not read` }; continue; }
      if (v.checked) return { auth: 'protected', evidence: `filter ${f.type.name} (${relOf(f.type.file)})` };
      if (v.doubt) doubt ||= { auth: 'unknown', evidence: `middleware ${f.type.name} checks the caller, but not provably on every path` };
    }
    return doubt;
  };

  /* ── routes ── */

  const answerFor = (r, versions, line) => {
    const answer = answerOf(r, versions, line);
    return mayBeOff && isOn(r.file) && answer?.auth === 'protected' && /^(?:@Secured|intercept-url-map|Micronaut Security)/.test(answer.evidence) ? { auth: 'unknown', evidence: `${answer.evidence}, but whether Micronaut Security is enabled is only known when it runs` } : answer;
  };
  const answerOf = (r, versions, line) => {
    const onMethod = versions.map(v => securityOf(v.annotations, v.type.file)).find(Boolean);
    const says = onMethod || line.map(t => securityOf(t.annotations, t.file)).find(Boolean);
    let open = !isOn(r.file);
    if (!open) {
      if (says === 'closed') return { auth: 'protected', evidence: `@Secured on the ${onMethod ? 'method' : 'class'}` };
      const rule = says ? null : interceptMap(r.file).find(x => antMatches(x.pattern, r.path) && (!x.httpmethod || x.httpmethod.toUpperCase() === r.method));
      if (rule) {
        if (!rule.access.some(x => /isAnonymous/i.test(x))) return { auth: 'protected', evidence: `intercept-url-map: ${rule.pattern}` };
        open = true;
      }
      if (!says && !rule) return { auth: 'protected', evidence: 'Micronaut Security refuses a route that nothing opens' };
    }
    const filter = filtersFor(r);
    if (filter?.auth === 'protected') return filter;
    const v = versions.find(x => x.body);
    const body = v && guards.judge(v.type.file, guards.bodyRange({ m: v, file: v.type.file }), { path: r.path, method: r.method, handler: true, marks: r.marks, type: v.type });
    if (body?.checked) return { auth: 'protected', evidence: 'checked in the method' };
    if (says === 'closed') return { auth: 'unknown', evidence: '@Secured is there, but Micronaut Security was not found or is switched off' };
    return filter || (body?.doubt ? { auth: 'unknown', evidence: 'the method looks at the caller, but not provably on every path' } : null);
  };

  for (const type of types) {
    if (!/^(?:class|object|record)$/.test(type.kind)) continue;
    const line = lineage(type);
    const holder = line.find(t => t.annotations.some(a => a.name === 'Controller'));
    if (!holder || !own.includes(type.file) || !/\bio\.micronaut\b/.test(getSkeleton(holder.file))) continue;
    if (/\babstract\b/.test(getSkeleton(type.file).slice(type.start, type.at))) continue;
    const at = argsOf(holder.file, holder.annotations.find(a => a.name === 'Controller').args);
    const bases = [...(at.get('value') || []), ...(at.get('uri') || [])].flatMap(r => textsOf(holder.file, ...r)).map(t => (t === null ? '{path}' : filled(template(t), holder.file).path));
    const root = setting(type.file, 'micronaut.server.context-path') || '';
    const done = [];
    for (const t of line) for (const method of t.methods) {
      if (method.isPrivate || done.some(d => d.type !== t && sameMethod(d, method))) continue;
      done.push(method);
      const versions = line.flatMap(x => (x === t ? [method] : x.methods.filter(y => sameMethod(y, method))));
      const mapped = versions.find(v => v.annotations.some(a => MAPPING.test(a.name)));
      if (!mapped) continue;
      const place = versions.find(v => v.type.file === type.file) || mapped;
      for (const a of mapped.annotations) {
        if (!MAPPING.test(a.name)) continue;
        const args = argsOf(mapped.type.file, a.args);
        const given = [...(args.get('value') || []), ...(args.get('uri') || []), ...(args.get('uris') || [])].flatMap(r => textsOf(mapped.type.file, ...r));
        const verb = a.name === 'CustomHttpMethod' ? textsOf(mapped.type.file, ...(args.get('method')?.[0] || [0, 0]))[0] || 'ANY' : a.name.toUpperCase();
        for (const base of bases.length ? bases : ['']) for (const p of given.length ? given : ['']) {
          const path = joinUrl(root, base, p === null ? '{path}' : filled(template(p), mapped.type.file).path);
          const marks = (on, name) => (on === 'class' ? line : versions).some(x => x.annotations.some(y => y.name === name));
          const answer = answerFor({ file: type.file, path, method: verb, marks }, versions, line);
          ctx.routedFiles?.add(place.type.file);
          route({ file: place.type.file, line: lineAt(getCode(place.type.file), place.at), framework: 'Micronaut', method: verb, path, auth: answer?.auth || 'unprotected', evidence: answer?.evidence || 'no auth check found', fix: FIX });
        }
      }
    }
  }
  return findings;
}
