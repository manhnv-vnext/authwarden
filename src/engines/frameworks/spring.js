import { getCode, getSkeleton, getLines, lineAt, isTestPath, balancedRange } from '../../utils/fileContext.js';
import { antMatches, methodSecurityFor, springGuardFor } from '../authContext.js';
import { spelSays } from '../springExpressions.js';
import { branchesAround } from '../../utils/branches.js';
import { createJvmGuards } from './jvmGuards.js';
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
const ASKS_CALLER = /\b(?:me|whoAmI)\s*\(\s*\)|\bSecurityContextHolder\b|\bSecurityUtils\b|\bgetAuthentication\s*\(|\bgetPrincipal\s*\(|\b\w*(?:[cC]urrent|[lL]ogin|[lL]ogged(?:In)?|[aA]uthenticated)\w*\b|\bprincipal\b|\bauthentication\b|\bauth\b|\bget\w*User\w*\s*\(\s*\)|\bStpUtil\b|\bSubject\b|\bgetAuthorities\b|\bhas(?:Role|Authority|Permission)\w*\s*\(/;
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
   * What the security annotations say, the strongest first: 'restrict', 'after' (refused when the method has already
   * run), 'unsure', 'permit', 'inactive' or null.
   * @PreAuthorize("permitAll()") and @Secured("ROLE_ANONYMOUS") admit anybody. Without the matching
   * @Enable...MethodSecurity switch, Spring ignores the annotation at runtime.
   */
  const RANK = ['restrict', 'after', 'unsure', 'permit', 'inactive'];
  const securityOf = (annotations, file, depth = 0) => annotations.map(a => saidBy(a, file, depth)).filter(Boolean).sort((a, b) => RANK.indexOf(a) - RANK.indexOf(b))[0] || null;
  const saidBy = (a, file, depth) => {
    if (!SECURITY.test(a.name)) {
      const t = depth < 3 && /^[A-Z]/.test(a.name) ? typeNamed(a.name, file) : null;
      return t?.kind === 'annotation' ? securityOf(t.annotations, t.file, depth + 1) : null;
    }
    const ms = project && switches(file);
    const isExpression = /^P(?:re|ost)Authorize$/.test(a.name);
    const enabled = /^(?:Requires|SaCheck)/.test(a.name) ? otherSecurity(a.name) : !ms || inQuarkus(file) ? true : isExpression ? ms.prePost : a.name === 'Secured' ? ms.secured : ms.jsr250;
    if (!enabled) return 'inactive';
    if (a.name === 'PermitAll') return 'permit';
    if (a.name === 'DenyAll') return 'restrict';
    const given = argsOf(file, a.args).get('value') || [];
    if (isExpression) {
      const says = given.length ? spelSays(expression(file, given[0]), beanSays) : null;
      return says === 'auth' ? (a.name === 'PostAuthorize' ? 'after' : 'restrict') : says === 'permit' ? 'permit' : 'unsure';
    }
    return given.flatMap(r => textsOf(file, ...r)).some(v => /^IS_AUTHENTICATED_ANONYMOUSLY$|ROLE_ANONYMOUS\b/.test(v || '')) ? 'permit' : 'restrict';
  };
  /** @perm.canEdit(#id): what the method of a bean of the project looks at; null for one that does not ask who is calling */
  const beanSays = (bean, name, args) => {
    const types = own.filter(f => getSkeleton(f).includes(name)).flatMap(typesOf).filter(t => t.annotations.some(a => argsOf(t.file, a.args).get('value')?.some(r => textOf(t.file, ...r) === bean)) || t.name[0].toLowerCase() + t.name.slice(1) === bean);
    const methods = types.flatMap(t => lineage(t).flatMap(x => x.methods)).filter(m => m.name === name && m.body);
    if (!methods.length) return 'auth'; // a bean of a library, or one that is made in a way that is not read here
    const asks = (file, range, type, depth) => {
      const text = getSkeleton(file).slice(...range);
      if (ASKS_CALLER.test(text)) return true;
      return depth < 3 && [...text.matchAll(/([A-Za-z_][\w.]*)\s*\(/g)].some(c => guards.callees(c[1], type, file).some(x => asks(x.file, guards.bodyRange(x), x.t, depth + 1)));
    };
    const given = /\b(?:authentication|principal)\b/.test(args);
    return methods.some(m => {
      const range = guards.bodyRange({ m, file: m.type.file });
      const text = getSkeleton(m.type.file).slice(...range);
      if (/^\s*(?:return\s+)?true\s*;?\s*$/.test(text)) return true;
      return !asks(m.type.file, range, m.type, 0) && !(given && splitArgs(getSkeleton(m.type.file), ...m.params).some(p => { const n = /(\w+)\s*(?::[^,]*)?$/.exec(getSkeleton(m.type.file).slice(...p))?.[1]; return n && new RegExp(`\\b${n}\\b`).test(text); }));
    }) ? null : 'auth';
  };
  const switches = (file) => { const m = moduleOf(relOf(file)); if (!switchMemo.has(m)) switchMemo.set(m, methodSecurityFor(project, relOf(file))); return switchMemo.get(m); };
  const switchMemo = new Map();
  /** "hasRole('" + Roles.ADMIN + "')": what cannot be resolved inside of quotes becomes a name. */
  const expression = (file, [from, to]) => textOf(file, from, to) ?? getCode(file).slice(from, to).split(/("(?:[^"\\]|\\.)*")/).map(p => (p[0] === '"' ? p.slice(1, -1) : p.replace(/[\s+]+/g, '') && 'x')).join('');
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

  const guards = createJvmGuards(names);
  const CALLER = /\bgetHeader\s*\(|\bgetSession\s*\(|\bgetCookies\s*\(|\bgetUserPrincipal\s*\(|\b(?!\w*(?:csrf|xsrf|captcha|bucket|rate|limit|idempot))\w*(?:token|jwt|session|currentUser|loginUser)\w*\b|\bStpUtil\b/i;
  const SOMETIMES = /^(?:Profile|Conditional\w*)$/;
  /** Whether a place is only reached under a condition: inside of an `if`, or in a class that is not always there. */
  const sometimes = (file, at) => {
    const around = typesOf(file).filter(t => t.open !== -1 && t.open < at && at < t.close);
    const method = around.flatMap(t => t.methods).find(m => m.body && m.body[0] < at && at < m.body[1]);
    return [...around, ...(method ? [method] : [])].some(x => x.annotations.some(a => SOMETIMES.test(a.name))) || branchesAround(getSkeleton(file), method?.body[0] || 0, at, { returns: true, kotlin: isKotlin(file) }).length > 0;
  };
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
        const type = cls ? interceptorOf(cls, f) : null;
        if (!type) continue;
        const entry = { type, label: cls, file: f, include: [], exclude: [], unread: false, sometimes: sometimes(f, m.index) };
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
  /** The class of a HandlerInterceptor of the project, or null. */
  const interceptorOf = (name, file) => (/^Sa(?:Annotation|Route|Token)?Interceptor$/.test(name) ? null : typeNamed(name, file)); // Sa-Token reads its own annotations
  /** What it does with a caller who is not signed in: 'checked', 'partly', or null when it does not look at callers. */
  const judgeInterceptor = (t, path, method) => {
    const m = lineage(t).flatMap(x => x.methods).find(x => x.name === 'preHandle' && x.body);
    if (!m) return null;
    const file = m.type.file;
    const fact = (f, r) => { const text = getSkeleton(f).slice(...r); return /^\w+\s+(?:instanceof|is)\s+(?:final\s+)?HandlerMethod\b[\s\w]*$/.test(text) ? true : /^(?:\w+\s*\.\s*)?isPreFlightRequest\s*\([^()]*\)$/.test(text) ? false : null; };
    const v = guards.judge(file, guards.bodyRange({ m, file }), { path, method, type: t, fact, answers: true, passes: /(?!)/ });
    if (v.checked) return 'checked';
    const skel = getSkeleton(file).slice(...m.body);
    return v.doubt || (/\breturn\s+(?!true\b)|\bthrow\b/.test(skel) && (CALLER.test(skel) || /\b(?:authorization|token|cookie)\b/i.test(getCode(file).slice(...m.body).replace(/[\w-]*(?:csrf|xsrf)[\w-]*/gi, '')))) ? 'partly' : null;
  };

  const interceptorFor = (file, route, method) => {
    let doubt = null;
    for (const i of interceptors(file)) {
      if (i.include.length && !i.include.some(p => antMatches(p, route)) && !i.unread) continue;
      if (i.exclude.some(p => antMatches(p, route))) continue;
      const state = judgeInterceptor(i.type, route, method);
      if (state === 'checked' && !i.unread && !i.sometimes) return { state: 'protected', evidence: `interceptor ${i.label} (${relOf(i.file)})` };
      if (state) doubt ||= { state: 'unknown', evidence: i.unread ? `interceptor ${i.label} covers paths that could not be read (${relOf(i.file)})` : state === 'checked' ? `interceptor ${i.label} is only added under a condition (${relOf(i.file)})` : `interceptor ${i.label} checks the caller, but not provably on every path` };
    }
    return doubt;
  };

  /* ── servlet filters that are beans ── */

  const FILTER = /^(?:OncePerRequestFilter|GenericFilterBean|Filter|HttpFilter)$/;
  const filters = perModule((module) => own.filter(f => moduleOf(relOf(f)) === module && /\bFilterChain\b/.test(getSkeleton(f))).flatMap(typesOf).filter(t => t.kind === 'class' && lineage(t).some(x => x.supers.some(s => FILTER.test(s.name)))).flatMap(type => {
    const method = lineage(type).flatMap(t => t.methods).find(m => /^(?:doFilter|doFilterInternal|doHttpFilter)$/.test(m.name) && m.body);
    const isBean = type.annotations.some(a => /^(?:Component|Service)$/.test(a.name));
    const registered = own.some(f => f !== type.file && /\b(?:FilterRegistrationBean|@?Bean)\b/.test(getSkeleton(f)) && new RegExp(`\\b${type.name}\\b`).test(getSkeleton(f)));
    return method && (isBean || registered) ? [{ type, method, always: isBean && !registered && !sometimes(type.file, method.at) && !lineage(type).some(t => t.methods.some(m => m.name === 'shouldNotFilter')) }] : [];
  }));
  /** A filter that refuses whoever is not signed in. One that lets some pass says nothing here. */
  const filterFor = (file, route, method) => {
    let doubt = null;
    for (const f of filters(file)) {
      const v = guards.judge(f.method.type.file, guards.bodyRange({ m: f.method, file: f.method.type.file }), { path: route, method, type: f.type, passes: /\b\w*[cC]hain\s*\.\s*doFilter\s*\(/ });
      if (!v.checked) continue;
      if (f.always) return { state: 'protected', evidence: `filter ${f.type.name} (${relOf(f.type.file)})` };
      doubt ||= { state: 'unknown', evidence: `filter ${f.type.name} refuses callers, but for which paths it runs was not read` };
    }
    return doubt;
  };

  /* ── recording ── */

  const byDefault = defaultSecurity({ files, own, project, perModule, moduleOf, setting });

  /** `intercepted`: whether the interceptors of Spring MVC stand in front of it; not so for Actuator, Data REST and WebSocket. `served`: the path a request really has, when `path` is the name of a GraphQL operation. `known`: the path could be read. `security`: what the annotations say, with the place they stand at. */
  const record = ({ file, at, method, path, known = true, security = null, where = 'method', name = '', doubt = null, served = path, framework = 'Spring', actuator = null, intercepted = true, inside = null }) => {
    const line = lineAt(getCode(file), at);
    // A method that only reads has done nothing yet when it is refused behind it
    const effective = security === 'after' && /^(?:GET|HEAD|QUERY)$/.test(method) ? 'restrict' : security;
    const chain = effective === 'restrict' ? null
      : !known ? (project?.springChains?.size ? { state: 'unknown', evidence: 'mapping path uses a constant that could not be resolved' } : null)
      : springGuardFor(project, served, relOf(file), served !== path ? 'POST' : method === 'WS' ? 'GET' : method)
        || (byDefault(file) && !(actuator === null && /\.(?:ya?ml|properties)$/.test(relOf(file)) && name === 'health') ? { state: 'protected', evidence: byDefault(file) } : null);
    const by = effective === 'restrict' ? null : [chain, intercepted ? interceptorFor(file, served, served !== path ? 'POST' : method) : null, filterFor(file, joinUrl(basePath(file), served), served !== path ? 'POST' : method === 'WS' ? 'GET' : method)].filter(Boolean).sort((a, b) => (a.state === 'protected' ? 0 : 1) - (b.state === 'protected' ? 0 : 1))[0]
      || (effective === 'inactive' ? { state: 'unknown', evidence: 'security annotation present, but method security is not enabled (@EnableMethodSecurity) for it' } : null)
      || (effective === 'after' ? { state: 'unknown', evidence: '@PostAuthorize refuses the caller when the method has already run' } : null)
      || (effective === 'unsure' ? { state: 'unknown', evidence: `the security annotation on the ${where} does not say that the caller has to be signed in` } : null)
      || (doubt ? { state: 'unknown', evidence: doubt } : null);
    const itself = by?.state === 'protected' || effective === 'restrict' ? null : inside?.checked ? 'protected' : !by && inside?.doubt ? 'unknown' : null;
    const auth = effective === 'restrict' ? 'protected' : itself || by?.state || 'unprotected';
    const full = served !== path ? path : joinUrl(basePath(file), path);
    ctx.routes?.push({
      method, path: full === '/' && name ? (path === '/' ? '/' : name) : full, line, framework, file: relOf(file), auth,
      evidence: effective === 'restrict' ? `security annotation on ${where}` : itself ? (itself === 'protected' ? 'the handler refuses callers who are not signed in' : 'the handler checks the caller, but not provably on every path') : by?.evidence || 'no security annotation'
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

  /** What a handler does itself: if (session.getAttribute("user") == null) return ResponseEntity.status(401).build(); */
  const ownMemo = new Map();
  const ownCheck = (method) => {
    if (!method.body) return null;
    if (!ownMemo.has(method)) ownMemo.set(method, readOwnCheck(method));
    return ownMemo.get(method);
  };
  const readOwnCheck = (method) => {
    const file = method.type.file;
    const skel = getSkeleton(file);
    const body = getCode(file).slice(...method.body);
    // Where somebody signs in, 401 is the answer to a wrong password
    if (!/\b40[13]\b|UNAUTHORIZED|FORBIDDEN|Unauthori[sz]ed|Forbidden|AccessDenied|redirect|\blog-?in\b/i.test(body) || /\b(?:authenticate|\w*[lL]ogin|signIn|matches|checkPassword|checkpw)\s*\(/.test(body)) return null;
    const carried = [];
    const found = [];
    const requests = [];
    for (const [a, b] of splitArgs(skel, ...method.params)) {
      const text = skel.slice(a, b);
      const name = isKotlin(file) ? /(\w+)\s*:/.exec(text.replace(/@\w+(?:\([^()]*\))?/g, ''))?.[1] : /(\w+)\s*$/.exec(text)?.[1];
      if (!name) continue;
      if (/\b(?:HttpServletRequest|ServerHttpRequest|ServerWebExchange|(?:Native)?WebRequest)\b/.test(text)) requests.push(name);
      else if (/@AuthenticationPrincipal\b|@CurrentUser\b|\b(?:Principal|Authentication|OAuth2User|OidcUser|Jwt)\b/.test(text)) found.push(name);
      else if (/@(?:RequestHeader|CookieValue)\b/.test(text) && /authori[sz]ation|token|api[-_]?key|session|jwt|secret/i.test(getCode(file).slice(a, b)) && !/csrf|xsrf|idempot/i.test(getCode(file).slice(a, b))) carried.push(name);
    }
    return guards.judge(file, guards.bodyRange({ m: method, file }), { handler: true, type: method.type, carried, found, requests });
  };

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
            security: onMethod === 'after' && onClass === 'restrict' ? onClass : onMethod || onClass,
            where: onMethod ? 'method' : 'class', inside: ownCheck(method),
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
      const add = (method, p, ...n) => { if (has(...n)) record({ file, at: type.at, method, path: p, name: type.name, security: security(n), where: 'repository', intercepted: false }); };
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
        record({ file, at: t.file === file ? m.at : type.at, method: 'GET', path: `${path}/search/${(custom && textOf(t.file, ...custom[0])) || m.name}`, name: m.name, intercepted: false, security: securityOf(m.annotations, t.file) || securityOf(type.annotations, file) });
      }
    }
  }

  for (const f of own) ctx.routedFiles?.add(f);
  return findings;
}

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
