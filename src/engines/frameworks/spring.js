import { getCode, getSkeleton, getLines, lineAt, isTestPath, balancedRange } from '../../utils/fileContext.js';
import { antMatches, springGuardFor } from '../authContext.js';
import { ADMIN_ROUTE_PATTERNS } from '../apiAuthScanner.js';
import { relOf } from './jsSource.js';
import { joinUrl } from './report.js';
import { createJvmProject } from './jvmProject.js';
import { defaultSecurity, scanSpringProvided } from './springProvided.js';
import { scanSpringRouters } from './springRouters.js';
import { isKotlin, packageOf, sameMethod, splitArgs, typesOf } from './jvmSource.js';

/**
 * Spring MVC and WebFlux in Java and Kotlin: annotated controllers with what they inherit from classes and
 * interfaces, composed annotations, functional routers and Spring Data REST repositories. A route is protected by a
 * SecurityFilterChain (authContext.js), a method-security annotation, or a HandlerInterceptor that refuses.
 */

const SECURITY = /^(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed|PermitAll|DenyAll|RequiresAuthentication|RequiresPermissions|RequiresRoles|RequiresUser|SaCheckLogin|SaCheckRole|SaCheckPermission)$/;
const VERBS = 'GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS';
const REPOSITORY = /^(?:Repository|CrudRepository|ListCrudRepository|PagingAndSortingRepository|ListPagingAndSortingRepository|JpaRepository|MongoRepository|CassandraRepository|Neo4jRepository|KeyValueRepository|ReactiveCrudRepository)$/;

export function scanSpring(files, ctx) {
  const own = files.filter(f => (f.ext === '.java' || f.ext === '.kt') && !isTestPath(relOf(f)));
  if (!own.some(f => /@(?:Rest)?Controller\b|@Dgs\w+|\bRouterFunction\b|\brouter\s*\{|\bcoRouter\b|\borg\.springframework\b/.test(getSkeleton(f) || ''))) return [];
  const project = ctx.project;
  const findings = [];

  const { names, moduleOf, perModule, setting, filled, carries, lineage } = createJvmProject(files, own, ctx);
  const { typeNamed, textsOf, textOf, argsOf } = names;
  const basePath = (file) => {
    const s = (k) => { const v = setting(file, k); return v && !/[$#]\{/.test(v) ? v : ''; };
    return joinUrl(s('server.servlet.context-path') || s('spring.webflux.base-path'), s('spring.mvc.servlet.path')).replace(/^\/$/, '');
  };

  /* ── annotations ── */

  /** { methods, paths: [text | null] | null } of @GetMapping("/x") or of a composed annotation; null for any other. */
  const mappingOf = (a, file, depth = 0) => {
    const std = a.name.match(/^(Get|Post|Put|Delete|Patch|Request)Mapping$/);
    const args = argsOf(file, a.args);
    if (std) {
      const given = [...(args.get('value') || []), ...(args.get('path') || [])];
      const methods = std[1] !== 'Request' ? [std[1].toUpperCase()] : (args.get('method') || []).flatMap(([x, y]) => [...getSkeleton(file).slice(x, y).matchAll(new RegExp(`\\b(${VERBS})\\b`, 'g'))].map(m => m[1]));
      const paths = given.flatMap(r => textsOf(file, ...r));
      return { methods, paths: paths.length ? paths : null };
    }
    const t = depth < 4 && /^[A-Z]/.test(a.name) ? typeNamed(a.name, file) : null;
    if (t?.kind !== 'annotation') return null;
    const inner = t.annotations.map(x => mappingOf(x, t.file, depth + 1)).find(Boolean);
    if (!inner) return null;
    // String[] value() default "/books", which stands for the path of the mapping
    const skel = getSkeleton(t.file);
    const attributes = isKotlin(t.file) ? [...skel.slice(...t.header).matchAll(/\bval\s+(\w+)/g)].map(m => ({ name: m[1], at: t.header[0] + m.index })) : [...skel.slice(t.open + 1, t.close).matchAll(/(\w+)\s*\(\s*\)/g)].map(m => ({ name: m[1], at: t.open + 1 + m.index }));
    const aliases = attributes.filter(x => {
      const before = getCode(t.file).slice(Math.max(t.at, x.at - 250), x.at);
      const alias = before.slice(Math.max(before.lastIndexOf(';'), before.lastIndexOf('AliasFor') - 1)).match(/AliasFor\s*\(([\s\S]*)$/);
      return alias ? /"(?:path|value|route)"/.test(alias[1]) || !/attribute/.test(alias[1]) : /^(?:value|path)$/.test(x.name);
    });
    for (const x of aliases) {
      const given = args.get(x.name);
      if (given) return { ...inner, paths: given.flatMap(r => textsOf(file, ...r)) };
    }
    for (const x of aliases) {
      const preset = skel.slice(x.at, x.at + 200).match(/^\w+\s*\(\s*\)\s*default\s+/);
      if (!preset) continue;
      const from = x.at + preset[0].length;
      const paths = textsOf(t.file, from, skel.indexOf(';', from));
      if (paths.length) return { ...inner, paths };
    }
    return inner;
  };

  /**
   * What the security annotations say: 'restrict', 'permit', 'inactive' or null.
   * @PreAuthorize("permitAll()") and @Secured("ROLE_ANONYMOUS") admit anybody. Without the matching
   * @Enable...MethodSecurity switch, Spring ignores the annotation at runtime.
   */
  const securityOf = (annotations, file, depth = 0) => {
    const ms = project?.methodSecurity;
    let result = null;
    for (const a of annotations) {
      if (!SECURITY.test(a.name)) {
        const t = depth < 3 && /^[A-Z]/.test(a.name) ? typeNamed(a.name, file) : null;
        const inner = t?.kind === 'annotation' ? securityOf(t.annotations, t.file, depth + 1) : null;
        if (inner === 'restrict') return inner;
        result = inner || result;
        continue;
      }
      const enabled = /^(?:Requires|SaCheck)/.test(a.name) ? otherSecurity(a.name) : !ms || inQuarkus(file) ? true : /^P(?:re|ost)Authorize$/.test(a.name) ? ms.prePost : a.name === 'Secured' ? ms.secured : ms.jsr250;
      if (!enabled) { result = result || 'inactive'; continue; }
      if (a.name === 'PermitAll') { result = 'permit'; continue; }
      if (a.name === 'DenyAll') return 'restrict';
      const values = a.args ? [...getCode(file).slice(...a.args).matchAll(/"([^"]*)"/g)].map(v => v[1]) : [];
      if (values.some(v => /^\s*(?:permitAll|isAnonymous)\b|^\s*true\s*$|IS_AUTHENTICATED_ANONYMOUSLY|^ROLE_ANONYMOUS$/i.test(v))) { result = 'permit'; continue; }
      return 'restrict';
    }
    return result;
  };
  /** Shiro and Sa-Token enforce their annotations through a bean or an interceptor of their own. */
  const sources = (re) => own.some(f => re.test(getSkeleton(f)));
  const otherMemo = new Map();
  const otherSecurity = (name) => {
    const kind = name.startsWith('Sa') ? 'sa' : 'shiro';
    if (!otherMemo.has(kind)) otherMemo.set(kind, kind === 'sa' ? sources(/\bSaInterceptor\b|\bSaAnnotationInterceptor\b/) : sources(/\bAuthorizationAttributeSourceAdvisor\b|\bShiroFilterFactoryBean\b|\bShiroFilterChainDefinition\b/));
    return otherMemo.get(kind);
  };

  /** Quarkus serves Spring controllers too, and always obeys their annotations. */
  const inQuarkus = perModule((module) => files.some(f => /(?:^|\/)(?:pom\.xml|build\.gradle(?:\.kts)?)$/.test(relOf(f)) && moduleOf(relOf(f)) === module && /\bio\.quarkus\b/.test(getCode(f) || '')));

  /* ── interceptors ── */

  const CALLER = /\bgetHeader\s*\(|\bgetSession\s*\(|\bgetCookies\s*\(|\bgetUserPrincipal\s*\(|\b\w*(?:[Tt]oken|[Jj]wt|[Ss]ession|[Cc]urrentUser|[Ll]oginUser)\w*\b|\bStpUtil\b/;
  const interceptors = perModule((module) => {
    const out = [];
    for (const f of own) {
      if (moduleOf(relOf(f)) !== module) continue;
      const skel = getSkeleton(f);
      if (!/\baddInterceptor\s*\(/.test(skel)) continue;
      for (const m of skel.matchAll(/\baddInterceptor\s*\(/g)) {
        const [o, c] = balancedRange(skel, m.index + m[0].length - 1, skel.length);
        const arg = skel.slice(o + 1, c).trim();
        // new LoginInterceptor(), a field `loginInterceptor`, or a @Bean method loginInterceptor()
        const cls = arg.match(/^(?:new\s+)?([A-Z]\w*)\s*\(/)?.[1] || skel.match(new RegExp(`\\b([A-Z]\\w*)\\s+${(arg.match(/^(?:this\s*\.\s*)?(\w+)/) || ['', '(?!)'])[1]}\\s*[;=,)(]`))?.[1] || skel.match(new RegExp(`\\b${(arg.match(/^(?:this\s*\.\s*)?(\w+)/) || ['', '(?!)'])[1]}\\s*(?:\\(\\s*\\))?\\s*:\\s*([A-Z]\\w*)`))?.[1];
        const verdict = cls ? interceptorOf(cls, f) : null;
        if (!verdict) continue;
        const entry = { ...verdict, label: cls, file: f, include: [], exclude: [], unread: false };
        let pos = c + 1;
        for (;;) {
          const link = skel.slice(pos).match(/^\s*(?:!!|\?)?\.\s*(\w+)\s*\(/);
          if (!link) break;
          const [a, b] = balancedRange(skel, pos + link[0].length - 1, skel.length);
          if (/^(?:add|exclude)PathPatterns$/.test(link[1])) {
            const texts = splitArgs(skel, a + 1, b).flatMap(r => textsOf(f, ...r));
            if (texts.includes(null)) entry.unread = true;
            entry[link[1][0] === 'a' ? 'include' : 'exclude'].push(...texts.filter(t => t !== null).map(t => filled(t, f).path));
          }
          pos = b + 1;
        }
        out.push(entry);
      }
    }
    return out;
  });
  const judged = new Map();
  /** { state: 'checked' | 'partly' } of a HandlerInterceptor of the project, or null when it refuses nobody. */
  const interceptorOf = (name, file) => {
    if (/^Sa(?:Annotation|Route|Token)?Interceptor$/.test(name)) return null; // reads its own annotations
    const t = typeNamed(name, file);
    if (!t) return null;
    if (!judged.has(t)) judged.set(t, judgeInterceptor(t));
    return judged.get(t);
  };
  const judgeInterceptor = (t) => {
    const m = t.methods.find(x => x.name === 'preHandle');
    if (!m?.body) return null;
    const skel = getSkeleton(t.file).slice(m.body[0], m.body[1] + 1);
    if (!CALLER.test(skel) && !CALLER.test(getCode(t.file).slice(...m.body))) return null;
    const refusals = [...skel.matchAll(/\breturn\s+false\b|\bthrow\b/g)];
    if (!refusals.length) return /\bStpUtil\s*\.\s*check\w+\s*\(/.test(skel) ? { state: 'checked' } : null;
    const conditionOf = (at) => {
      // The nearest `if (...)` whose statement or block holds this offset
      let found = null;
      for (const x of skel.matchAll(/\bif\s*\(/g)) {
        const [o, c] = balancedRange(skel, x.index + x[0].length - 1, skel.length);
        const next = c + 1 + skel.slice(c + 1).search(/\S/);
        const end = skel[next] === '{' ? balancedRange(skel, next, skel.length)[1] : skel.indexOf(';', next);
        if (next <= at && at <= end) found = { text: skel.slice(o + 1, c), at: x.index, depth: depthAt(skel, x.index) };
      }
      return found;
    };
    const harmless = (text) => /!\s*\(?\s*\w+\s+instanceof\s+HandlerMethod|\bis\s*HandlerMethod|\bOPTIONS\b|isPreFlight/i.test(text) && !/\|\|(?![^|]*(?:OPTIONS|HandlerMethod|isPreFlight))/i.test(text);
    const passes = [...skel.matchAll(/\breturn\s+true\b/g)].map(x => ({ at: x.index, cond: conditionOf(x.index) }));
    const early = passes.filter(p => p.at < refusals[refusals.length - 1].index && !(p.cond && harmless(p.cond.text)));
    const missing = (text) => /==\s*null|^\s*!|\bis(?:Empty|Blank|Null|NullOrEmpty|NullOrBlank)\b/.test(text) && !/&&/.test(text);
    const closes = refusals.some(r => { const c = conditionOf(r.index); return c && c.depth === 1 && missing(c.text); });
    const ends = refusals.some(r => depthAt(skel, r.index) === 1);
    const present = (p) => p.cond && /!=\s*null|\bisNot(?:Empty|Blank|Null)\b/.test(p.cond.text) && !/\|\|/.test(p.cond.text);
    if ((closes && !early.length) || (ends && early.every(present))) return { state: 'checked' };
    return { state: 'partly' };
  };

  const interceptorFor = (file, route) => {
    let doubt = null;
    for (const i of interceptors(file)) {
      if (i.include.length && !i.include.some(p => antMatches(p, route)) && !i.unread) continue;
      if (i.exclude.some(p => antMatches(p, route))) continue;
      if (i.state === 'checked' && !i.unread) return { state: 'protected', evidence: `interceptor ${i.label} (${relOf(i.file)})` };
      doubt = doubt || { state: 'unknown', evidence: i.unread ? `interceptor ${i.label} covers paths that could not be read (${relOf(i.file)})` : `interceptor ${i.label} checks the caller, but not provably on every path` };
    }
    return doubt;
  };

  /* ── recording ── */

  const byDefault = defaultSecurity({ files, own, project, perModule, moduleOf, setting });

  /** `served`: the path a request really has, when `path` is the name of a GraphQL operation. `known`: the path could be read. `security`: what the annotations say, with the place they stand at. */
  const record = ({ file, at, method, path, known = true, security = null, where = 'method', name = '', doubt = null, served = path, framework = 'Spring', actuator = null }) => {
    const line = lineAt(getCode(file), at);
    const effective = security;
    const chain = effective === 'restrict' ? null
      : !known ? (project?.springChains?.size ? { state: 'unknown', evidence: 'mapping path uses a constant that could not be resolved' } : null)
      : springGuardFor(project, served, relOf(file), served !== path ? 'POST' : method === 'WS' ? 'GET' : method)
        || (byDefault(file) && !(actuator === null && /\.(?:ya?ml|properties)$/.test(relOf(file)) && name === 'health') ? { state: 'protected', evidence: byDefault(file) } : null);
    const by = effective === 'restrict' ? null : [chain, interceptorFor(file, served)].filter(Boolean).sort((a, b) => (a.state === 'protected' ? 0 : 1) - (b.state === 'protected' ? 0 : 1))[0]
      || (effective === 'inactive' ? { state: 'unknown', evidence: 'security annotation present, but method security is not enabled (@EnableMethodSecurity) for it' } : null)
      || (doubt ? { state: 'unknown', evidence: doubt } : null);
    const auth = effective === 'restrict' ? 'protected' : by?.state || 'unprotected';
    const full = served !== path ? path : joinUrl(basePath(file), path);
    ctx.routes?.push({
      method, path: full === '/' && name ? (path === '/' ? '/' : name) : full, line, framework, file: relOf(file), auth,
      evidence: effective === 'restrict' ? `security annotation on ${where}` : by?.evidence || 'no security annotation'
    });
    if (actuator && auth === 'unprotected') {
      findings.push({
        ruleId: 'AUTH-001',
        severity: actuator.severity,
        title: `Spring Boot Actuator Endpoint Open to Everybody: ${method} ${full}`,
        file: relOf(file),
        line,
        snippet: getLines(file)[line - 1]?.trim(),
        description: `The settings expose the Actuator endpoint "${actuator.id}" over HTTP and no security rule covers it.`,
        remediation: 'Expose only health (management.endpoints.web.exposure.include=health), or require a role for the Actuator paths in the SecurityFilterChain.'
      });
      return;
    }
    if (auth === 'protected' || !(ADMIN_ROUTE_PATTERNS.some(p => p.test(path)) || /admin/i.test(name))) return;
    findings.push({
      ruleId: 'AUTH-001',
      severity: 'CRITICAL',
      title: `Spring Boot Admin Endpoint Missing Security Annotation: ${method} ${path === '/' ? name : path}`,
      file: relOf(file),
      line,
      snippet: getLines(file)[line - 1]?.trim(),
      ...(auth === 'unknown' ? { confidence: 'LOW' } : {}),
      description: `Spring Boot endpoint "${name || path}" at route "${path}" contains administrative keywords but lacks @PreAuthorize or @Secured annotation.`,
      remediation: 'Add @PreAuthorize("hasRole(\'ADMIN\')") to the method or class.'
    });
  };

  /* ── annotated controllers ── */

  const prefixes = perModule((module) => {
    const out = [];
    for (const f of own) {
      if (moduleOf(relOf(f)) !== module) continue;
      const skel = getSkeleton(f);
      for (const m of skel.matchAll(/\baddPathPrefix\s*\(/g)) {
        const [o, c] = balancedRange(skel, m.index + m[0].length - 1, skel.length);
        const [first, second] = splitArgs(skel, o + 1, c);
        if (!first || !second) continue;
        const text = textOf(f, ...first);
        out.push({ text: text === null ? null : filled(text, f), fits: predicate(f, second) });
      }
    }
    return out;
  });
  /** HandlerTypePredicate.forBasePackage("a.b") -> (type) => true | false | null */
  const predicate = (file, [from, to]) => {
    const skel = getSkeleton(file).slice(from, to);
    const tests = [];
    for (const m of skel.matchAll(/\b(forBasePackageClass|basePackageClass|forBasePackage|basePackage|forAnnotation|annotation|isAnnotationPresent|hasAnnotation|forAssignableType|assignableType)\s*\(/g)) {
      const at = from + m.index + m[0].length - 1;
      const range = [at + 1, balancedRange(getSkeleton(file), at, to)[1]];
      const classes = [...getSkeleton(file).slice(...range).matchAll(/(\w+)\s*(?:\.\s*class\b|::\s*class\b)/g)].map(x => x[1]);
      const kind = m[1].replace(/^for/, '').toLowerCase();
      const inPackage = (t, p) => { const own = packageOf(t.file); return own === p || own.startsWith(`${p}.`); };
      if (kind === 'basepackageclass') tests.push(t => classes.some(c => { const x = typeNamed(c, file); return x && inPackage(t, packageOf(x.file) || '?'); }));
      else if (kind === 'basepackage') { const texts = splitArgs(getSkeleton(file), ...range).flatMap(r => textsOf(file, ...r)); tests.push(t => texts.some(p => p && inPackage(t, p))); } else if (kind === 'assignabletype') tests.push(t => lineage(t).some(x => classes.includes(x.name)));
      else tests.push(t => carries(t.annotations, new RegExp(`^(?:${classes.join('|') || '(?!)'})$`), t.file));
    }
    return tests.length ? (t) => tests.some(test => test(t)) : () => null;
  };
  /** The prefix the project puts in front of a controller: { path, known }. */
  const prefixOf = (type) => {
    for (const p of prefixes(type.file)) {
      const fits = p.fits(type);
      if (fits === false) continue;
      return fits === null || !p.text ? { path: '', known: false } : p.text;
    }
    return { path: '', known: true };
  };

  /** Spring 5 maps every bean whose class has @RequestMapping; Spring 6 only controllers. */
  const before6 = perModule((module) => files.some(f => /(?:^|\/)(?:pom\.xml|build\.gradle(?:\.kts)?)$/.test(relOf(f)) && moduleOf(relOf(f)) === module && /spring-boot-starter-parent\s*<\/artifactId>\s*<version>\s*[12]\.|\borg\.springframework\.boot["']\)?\s*version\s*\(?["'][12]\./.test(getCode(f) || '')));
  /** @CompanyController out of a library: it may well carry @RestController */
  const fromLibrary = (a, file) => {
    if (!/(?:Controller|Endpoint|Resource|Api|Rest)\w*$/.test(a.name) || typeNamed(a.name, file)) return false;
    const spec = getCode(file).match(new RegExp(`\\bimport\\s+([\\w.]+)\\.${a.name}\\b`))?.[1];
    return Boolean(spec) && !/^(?:org\.springframework|io\.swagger|javax|jakarta|java|lombok|org\.springdoc)\b/.test(spec);
  };
  const isController = (type, file) => {
    if (carries(type.annotations, /^(?:Rest)?Controller$/, file)) return true;
    if (!type.annotations.some(a => a.name === 'RequestMapping') || /\babstract\b/.test(getSkeleton(file).slice(type.start, type.at))) return false;
    return type.annotations.some(a => fromLibrary(a, file)) || (carries(type.annotations, /^(?:Component|Service|Repository|Configuration)$/, file) && before6(file));
  };

  for (const file of own) for (const type of typesOf(file)) {
    if (!/^(?:class|object|record)$/.test(type.kind) || !isController(type, file)) continue;
    const line = lineage(type);
    // The mapping of the class, or the nearest one it inherits
    const classMapping = line.map(t => ({ t, m: t.annotations.map(a => mappingOf(a, t.file)).find(Boolean) })).find(x => x.m);
    const prefix = prefixOf(type);
    const classPaths = (classMapping?.m.paths || ['']).map(p => p === null ? { path: '', known: false } : filled(p, classMapping?.t.file || file));
    const done = [];
    for (const t of line) for (const method of t.methods) {
      if (method.isPrivate || done.some(d => d.type !== t && sameMethod(d, method))) continue;
      done.push(method);
      // The mapping and the security of a method may stand on the one it overrides
      const versions = line.flatMap(x => x === t ? [method] : x.methods.filter(y => sameMethod(y, method)));
      const mapped = versions.map(v => ({ v, all: v.annotations.map(a => ({ a, m: mappingOf(a, v.type.file) })).filter(x => x.m) })).find(x => x.all.length);
      if (!mapped) continue;
      const onMethod = versions.map(v => securityOf(v.annotations, v.type.file)).find(Boolean) || null;
      const home = line.indexOf(t);
      const onClass = line.slice(home).map(x => securityOf(x.annotations, x.file)).find(Boolean) || null;
      const onSub = onClass ? null : line.slice(0, home).map(x => securityOf(x.annotations, x.file)).find(Boolean) || null;
      for (const { a, m } of mapped.all) {
        const verbs = m.methods.length ? m.methods : classMapping?.m.methods.length ? classMapping.m.methods : ['ANY'];
        for (const c of classPaths) for (const p of (m.paths || [''])) {
          const sub = p === null ? { path: '', known: false } : filled(p, mapped.v.type.file);
          const path = joinUrl(prefix.path, c.path, sub.path);
          for (const verb of verbs) record({
            file: mapped.v.type.file === file ? file : method.type.file === file ? file : mapped.v.type.file,
            at: mapped.v.type.file === file || method.type.file !== file ? a.at : method.at,
            method: verb, path, known: prefix.known && c.known && sub.known, name: method.name,
            security: onMethod || onClass,
            where: onMethod ? 'method' : 'class',
            doubt: !onMethod && onSub === 'restrict' ? 'the security annotation is on the class, and this method is inherited: older versions of Spring Security ignore it' : null
          });
        }
      }
    }
  }

  /* ── functional routers ── */

  scanSpringRouters({ own, names, filled, record });

  scanSpringProvided({ files, own, names, filled, record, setting, securityOf, carries });

  /* ── Spring Data REST: every repository is an API ── */

  const dataRest = perModule((module) => files.some(f => /(?:^|\/)(?:pom\.xml|build\.gradle(?:\.kts)?)$/.test(relOf(f)) && moduleOf(relOf(f)) === module && /\bspring-(?:boot-starter-)?data-rest\b/.test(getCode(f) || '')));
  for (const file of own) {
    if (!dataRest(file)) continue;
    for (const type of typesOf(file)) {
      if (type.kind !== 'interface' || type.annotations.some(a => a.name === 'NoRepositoryBean')) continue;
      const line = lineage(type);
      const bases = line.flatMap(t => t.supers).filter(s => REPOSITORY.test(s.name));
      if (!bases.length) continue;
      const about = type.annotations.find(a => /^(?:RepositoryRestResource|RestResource)$/.test(a.name));
      const args = argsOf(file, about?.args);
      const off = (list) => list && /\bfalse\b/.test(getSkeleton(file).slice(...list[0]));
      if (off(args.get('exported'))) continue;
      const strategy = own.map(f => getSkeleton(f).match(/RepositoryDetectionStrategies\s*\.\s*(\w+)/)?.[1]).find(Boolean) || setting(file, 'spring.data.rest.detection-strategy') || 'DEFAULT';
      if (/^annotated$/i.test(strategy) && !about) continue;
      const isPublic = isKotlin(file) ? !/\b(?:private|internal)\b/.test(getSkeleton(file).slice(type.start, type.at)) : /\bpublic\b/.test(getSkeleton(file).slice(type.start, type.at));
      if (/^(?:default|visibility)$/i.test(strategy) && !isPublic && !(about && /^default$/i.test(strategy))) continue;
      const entity = type.supers.flatMap(s => s.generics)[0];
      const given = args.get('path') ? textOf(file, ...args.get('path')[0]) : null;
      if (!given && !entity) continue;
      const base = setting(file, 'spring.data.rest.base-path') || '';
      const path = joinUrl(base, given || plural(entity[0].toLowerCase() + entity.slice(1)));
      const crud = bases.some(s => s.name !== 'Repository');
      const hidden = new Set(type.methods.filter(m => m.annotations.some(a => a.name === 'RestResource' && off(argsOf(file, a.args).get('exported')))).map(m => m.name));
      const has = (...n) => (crud || line.some(t => t.methods.some(m => n.includes(m.name)))) && !n.some(x => hidden.has(x));
      const security = (names) => type.methods.filter(m => names.includes(m.name)).map(m => securityOf(m.annotations, file)).find(Boolean) || securityOf(type.annotations, file);
      const add = (method, p, ...n) => { if (has(...n)) record({ file, at: type.at, method, path: p, name: type.name, security: security(n), where: 'repository' }); };
      add('GET', path, 'findAll');
      add('POST', path, 'save');
      add('GET', `${path}/{id}`, 'findById');
      add('PUT', `${path}/{id}`, 'save');
      add('PATCH', `${path}/{id}`, 'save');
      add('DELETE', `${path}/{id}`, 'delete', 'deleteById');
      for (const t of line) for (const m of t.methods) {
        if (!/^(?:find|read|get|query|search|stream|count|exists)\w*(?:By|All\w)/.test(m.name) && !m.annotations.some(a => a.name === 'Query')) continue;
        if (/^(?:findById|findAll|existsById|findAllById)$/.test(m.name) || hidden.has(m.name)) continue;
        const own = m.annotations.find(a => a.name === 'RestResource');
        const custom = own && argsOf(t.file, own.args).get('path');
        record({ file, at: t.file === file ? m.at : type.at, method: 'GET', path: `${path}/search/${(custom && textOf(t.file, ...custom[0])) || m.name}`, name: m.name, security: securityOf(m.annotations, t.file) || securityOf(type.annotations, file) });
      }
    }
  }

  for (const f of own) ctx.routedFiles?.add(f);
  return findings;
}

const depthAt = (skel, at) => { let d = 0; for (let i = 0; i < at; i++) { if (skel[i] === '{') d++; else if (skel[i] === '}') d--; } return d; };

/** The plural Spring Data REST gives an entity: category -> categories, person -> people. */
function plural(word) {
  const odd = { person: 'people', child: 'children', man: 'men', woman: 'women', mouse: 'mice', foot: 'feet', datum: 'data', status: 'statuses' };
  const last = word.match(/[A-Z]?[a-z]+$/)?.[0] || word;
  const known = odd[last.toLowerCase()];
  if (known) return word.slice(0, -last.length) + (/[A-Z]/.test(last[0]) ? known[0].toUpperCase() + known.slice(1) : known);
  if (/[^aeiou]y$/.test(word)) return `${word.slice(0, -1)}ies`;
  if (/(?:s|x|z|ch|sh)$/.test(word)) return `${word}es`;
  return `${word}s`;
}
