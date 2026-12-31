import { balancedRange, getCode, getSkeleton, isTestPath, lineAt } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';
import { createReporter, joinUrl } from './report.js';
import { createJvmGuards } from './jvmGuards.js';
import { createJvmProject, plain } from './jvmProject.js';
import { createServletLayer } from './jvmServlets.js';
import { isKotlin, packageOf, sameMethod, splitArgs, typesOf } from './jvmSource.js';

/**
 * JAX-RS (Jersey, RESTEasy, Quarkus, Dropwizard) in Java and Kotlin, with the reactive routes of Quarkus.
 *
 * A route is protected by a role annotation the application enforces, by a ContainerRequestFilter that refuses
 * (global, bound by name, or registered by a DynamicFeature), by an interceptor, by the HTTP permissions of Quarkus,
 * by the servlet container under it, or by its own code.
 */

const VERBS = /^(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)$/;
const RESTRICTS = /^(?:RolesAllowed|DenyAll|Authenticated|PermissionsAllowed|RequiresAuthentication|RequiresPermissions|RequiresRoles|RequiresUser)$/;
const FIX = 'Annotate it with @RolesAllowed (and switch on its enforcement), or cover it with a ContainerRequestFilter that refuses the request.';

export function scanJaxrs(files, ctx) {
  const own = files.filter(f => (f.ext === '.java' || f.ext === '.kt') && !isTestPath(relOf(f)));
  const uses = own.filter(f => /\b(?:javax|jakarta)\.ws\.rs\b|\bio\.quarkus\.vertx\.web\b/.test(getSkeleton(f) || ''));
  if (!uses.length) return [];
  const { route, findings } = createReporter(ctx);
  const jvm = createJvmProject(files, own, ctx);
  const { names, moduleOf, setting, settings, filled, lineage, switchOf } = jvm;
  const { typeNamed, textsOf, argsOf } = names;
  const guards = createJvmGuards(names);
  const layer = createServletLayer(files, own, jvm, guards);
  const types = own.flatMap(typesOf);
  const isAbstract = (t) => /\babstract\b/.test(getSkeleton(t.file).slice(t.start, t.at));
  const concrete = (t) => /^(?:class|object|record)$/.test(t.kind) && !isAbstract(t);
  const extending = (re) => types.filter(t => concrete(t) && lineage(t).some(x => x.supers.some(s => re.test(s.name))));
  const sources = (re) => own.some(f => re.test(getSkeleton(f)));

  /* ── where resources are served ── */

  const pathsOf = (annotations, file, name = 'Path') => {
    const a = annotations.find(x => x.name === name);
    if (!a) return null;
    const given = argsOf(file, a.args);
    const list = [...(given.get('value') || []), ...(given.get('path') || []), ...(given.get('regex') || [])].flatMap(r => textsOf(file, ...r));
    return (list.length ? list : ['']).map(t => (t === null ? { path: '{path}', known: false } : filled(plain(t), file)));
  };
  const applications = extending(/^(?:Application|ResourceConfig|ResteasyApplication)$/);
  const bare = (pattern) => pattern.replace(/\/?\*$/, '');
  /** What an application or a servlet serves: { prefix, classes, packages, module } */
  const mountsOf = () => {
    const out = [];
    const contentOf = (file, range) => {
      const text = getSkeleton(file).slice(...range);
      const classes = [...text.matchAll(/\b([A-Z]\w*)\s*(?:\.\s*class\b|::\s*class\b)/g), ...text.matchAll(/\bregister\s*\(\s*(?:new\s+)?([A-Z]\w*)\s*\(/g)].map(m => typeNamed(m[1], file)).filter(t => t && (t.annotations.some(a => a.name === 'Path') || lineage(t).some(x => x.annotations.some(a => a.name === 'Path'))));
      const packages = [...text.matchAll(/\bpackages\s*\(/g)].flatMap(m => {
        const o = range[0] + m.index + m[0].length - 1;
        return splitArgs(getSkeleton(file), o + 1, balancedRange(getSkeleton(file), o, range[1])[1]).flatMap(r => {
          const cls = /([A-Z]\w*)\s*(?:\.|::)\s*class/.exec(getSkeleton(file).slice(...r));
          return cls ? [packageOf(typeNamed(cls[1], file)?.file || file)] : textsOf(file, ...r);
        });
      }).filter(Boolean).flatMap(p => p.split(/[;,\s]+/));
      return { classes: packages.length ? [] : classes, packages };
    };
    const served = new Set();
    for (const c of layer.mounts) {
      if (!/\b(?:ServletContainer|HttpServletDispatcher|HttpServlet30Dispatcher|CXFNonSpringJaxrsServlet)\b/.test(c.text)) continue;
      const skel = getSkeleton(c.file);
      const name = /(?:ServletContainer)\s*\(\s*(?:new\s+)?([\w.]+)/.exec(c.text)?.[1];
      const config = name && typeNamed(name.split('.').pop(), c.file);
      let content = { classes: [], packages: [] };
      if (config) { content = contentOf(config.file, [config.open, config.close]); served.add(config); } else if (name) {
        // The configuration is a variable of the method around, or comes out of a method: Config.create()
        const holder = typesOf(c.file).flatMap(t => t.methods).find(m => m.body && m.body[0] < c.at && c.at < m.body[1]);
        const body = holder?.body || [0, skel.length];
        const parts = [...skel.slice(...body).matchAll(new RegExp(`\\b${name}\\s*\\.\\s*(?:packages|register\\w*)\\s*\\(`, 'g'))].map(m => { const s = body[0] + m.index; return contentOf(c.file, [s, balancedRange(skel, s + m[0].length - 1, body[1])[1] + 1]); });
        const made = new RegExp(`\\b${name}\\s*=\\s*(?:new\\s+)?([\\w.]+)\\s*\\(`).exec(skel.slice(...body))?.[1];
        const from = made && typeNamed(made.split('.').find(x => /^[A-Z]/.test(x)) || '', c.file);
        if (from) { parts.push(contentOf(from.file, [from.open, from.close])); served.add(from); }
        content = { classes: parts.flatMap(p => p.classes), packages: parts.flatMap(p => p.packages) };
      }
      for (const p of c.patterns) out.push({ prefix: bare(p), ...content, module: moduleOf(relOf(c.file)) });
    }
    for (const f of own) for (const x of layer.webXmls(f)) {
      if (x.read) continue;
      x.read = true;
      for (const s of x.servlets) {
        if (!s.patterns.length) continue;
        const given = [...s.params].find(([k]) => /(?:javax|jakarta)\.ws\.rs\.Application$/.test(k))?.[1];
        const app = applications.find(t => t.name === layer.simple(given || s.cls) || t.name === s.name.split('.').pop());
        const container = /(?:ServletContainer|HttpServletDispatcher|HttpServlet30Dispatcher|RestServlet|CXFNonSpringJaxrsServlet|CXFServlet)$/.test(s.cls) || /(?:javax|jakarta)\.ws\.rs\.(?:core\.)?Application$/.test(s.cls);
        if (!app && !container) continue;
        const packages = [...s.params].filter(([k]) => /\.packages$/.test(k)).flatMap(([, v]) => v.split(/[;,\s]+/)).filter(Boolean);
        const content = app && app.open !== -1 ? contentOf(app.file, [app.open, app.close]) : { classes: [], packages };
        if (app) served.add(app);
        for (const p of s.patterns) out.push({ prefix: bare(p), ...content, near: app ? packageOf(app.file) : null, module: moduleOf(relOf(x.file)) });
      }
    }
    for (const app of applications) {
      if (served.has(app)) continue;
      const at = pathsOf(app.annotations, app.file, 'ApplicationPath');
      out.push({ prefix: bare(at?.[0].path || ''), ...(app.open === -1 ? { classes: [], packages: [] } : contentOf(app.file, [app.open, app.close])), near: packageOf(app.file), stated: Boolean(at), app, module: moduleOf(relOf(app.file)) });
    }
    return out;
  };
  const mounts = mountsOf();
  const dropwizard = own.map(f => { const m = /\bsetUrlPattern\s*\(/.exec(getSkeleton(f)); return m ? { file: f, path: textsOf(f, m.index + m[0].length, balancedRange(getSkeleton(f), m.index + m[0].length - 1)[1])[0] } : null; }).filter(x => x?.path);
  const isQuarkus = jvm.perModule(module => files.some(f => /(?:^|\/)(?:pom\.xml|build\.gradle(?:\.kts)?)$/.test(relOf(f)) && moduleOf(relOf(f)) === module && /\bio\.quarkus\b/.test(getCode(f) || '')) || own.some(f => moduleOf(relOf(f)) === module && /\bio\.quarkus\b/.test(getSkeleton(f))));
  const rooted = (file) => setting(file, 'quarkus.http.root-path') || '';

  /** The prefixes a resource class is served under. */
  const prefixesOf = (type) => {
    const module = moduleOf(relOf(type.file));
    const pkg = packageOf(type.file);
    const within = (p) => pkg === p || pkg.startsWith(`${p}.`);
    const near = mounts.filter(m => m.module === module);
    let fits = (near.length ? near : mounts).filter(m => (m.classes.length || m.packages.length ? m.classes.includes(type) || m.packages.some(within) : true));
    const named = fits.filter(m => m.classes.length || m.packages.length);
    if (named.length) fits = named;
    // Applications that list nothing serve every resource; one that stands over the package of the resource is meant
    else if (fits.length > 1) { const over = fits.filter(m => m.near && within(m.near)).sort((a, b) => b.near.length - a.near.length); if (over.length) fits = over.filter(m => m.near === over[0].near); }
    const base = [...new Set(fits.map(m => m.prefix))];
    const start = isQuarkus(type.file) ? [rooted(type.file), ...(fits.some(m => m.stated) ? [] : [setting(type.file, 'quarkus.rest.path') || setting(type.file, 'quarkus.resteasy-reactive.path') || setting(type.file, 'quarkus.resteasy.path') || ''])] : [dropwizard.filter(d => moduleOf(relOf(d.file)) === module).map(d => bare(d.path))[0] || ''];
    return (base.length ? base : ['']).map(b => joinUrl(...start, b));
  };

  /* ── checks ── */

  const jersey = sources(/\borg\.glassfish\.jersey\b/);
  const reads = (name) => own.some(f => new RegExp(`\\b${name}\\s*(?:\\.|::)\\s*class`).test(getSkeleton(f)) && /ContainerRequestFilter|DynamicFeature|AroundInvoke/.test(getSkeleton(f)));
  const enforcedAnywhere = sources(/\bRolesAllowedDynamicFeature\b|\bLoginConfig\b|\bMpJwt\w*\b/) || files.some(f => /(?:^|\/)web\.xml$/.test(relOf(f)) && /resteasy\.role\.based\.security/.test(getCode(f) || ''));
  const enforced = (name, type) => isQuarkus(type.file) || enforcedAnywhere || type.annotations.some(a => /^(?:Stateless|Stateful|Singleton|LoginConfig)$/.test(a.name) && !jersey) || reads(name) ||
    (/^Requires/.test(name) && sources(/\borg\.apache\.shiro\b/));
  const dropwizardAuth = sources(/\bAuthDynamicFeature\b/);

  const isBinding = (a, file) => { const t = typeNamed(a.name, file); return t?.kind === 'annotation' && t.annotations.some(x => x.name === 'NameBinding'); };
  const registeredText = own.map(f => getSkeleton(f)).filter(s => /\bregister\w*\s*\(|\bgetClasses\b|\bgetSingletons\b/.test(s)).join('\n');
  const isRegistered = (t) => t.annotations.some(a => a.name === 'Provider') || new RegExp(`\\b${t.name}\\b`).test(registeredText);
  const filterTypes = extending(/^ContainerRequestFilter$/).map(t => ({ type: t, bindings: t.annotations.filter(a => isBinding(a, t.file)).map(a => a.name), method: lineage(t).map(x => x.methods.find(m => m.name === 'filter' && m.body && m.types.length === 1)).find(Boolean) })).filter(f => f.method);
  const serverFilters = types.flatMap(t => t.methods.filter(m => m.body && m.annotations.some(a => a.name === 'ServerRequestFilter')).map(m => ({ type: t, bindings: m.annotations.filter(a => isBinding(a, t.file)).map(a => a.name), method: m })));
  const features = extending(/^DynamicFeature$/).filter(isRegistered).map(t => ({ type: t, method: t.methods.find(m => m.name === 'configure' && m.body) })).filter(f => f.method);
  const boundByFeature = new Set(features.flatMap(f => [...getSkeleton(f.type.file).slice(...f.method.body).matchAll(/\bregister\s*\(\s*(?:new\s+)?(\w+)/g)].map(m => m[1])));
  const sameApp = (a, b) => { const x = moduleOf(relOf(a)); const y = moduleOf(relOf(b)); return x === y || mounts.every(m => m.module !== x) || mounts.every(m => m.module !== y); };

  const judgeFilter = (f, r) => guards.judge(f.method.type.file, guards.bodyRange({ m: f.method, file: f.method.type.file }), { path: r.path, relative: r.relative, method: r.method, marks: r.marks, type: f.type });
  const filtersFor = (r) => {
    let doubt = null;
    const ask = (f, sure = true) => {
      const v = judgeFilter(f, r);
      const label = `${f.type.name} (${relOf(f.type.file)})`;
      if (v.checked && sure) return { auth: 'protected', evidence: `filter ${label}` };
      if (v.checked || v.doubt) doubt ||= { auth: 'unknown', evidence: `middleware ${f.type.name} checks the caller, but not provably ${sure ? 'on every path' : 'for this route'}` };
      return null;
    };
    for (const f of [...filterTypes, ...serverFilters]) {
      if (!sameApp(f.type.file, r.file)) continue;
      const bound = f.bindings.length > 0;
      if (bound && !f.bindings.every(b => r.marks('method', b) || r.marks('class', b) || applications.some(a => a.annotations.some(x => x.name === b)))) continue;
      if (!bound && boundByFeature.has(f.type.name)) continue;
      const got = ask(f, serverFilters.includes(f) || isRegistered(f.type));
      if (got) return got;
    }
    for (const x of features) {
      if (!sameApp(x.type.file, r.file)) continue;
      const { classes, doubted } = guards.registered(x.type.file, guards.bodyRange({ m: x.method, file: x.type.file }), r.marks);
      for (const [list, sure] of [[classes, true], [doubted, false]]) for (const c of list) {
        const f = filterTypes.find(y => y.type.name === c);
        const got = f && ask(f, sure);
        if (got) return got;
      }
    }
    return doubt;
  };

  /** @InterceptorBinding annotations of the project: an @AroundInvoke method that throws before proceed(). */
  const interceptors = types.filter(t => concrete(t) && t.annotations.some(a => a.name === 'Interceptor')).flatMap(t => {
    const method = t.methods.find(m => m.body && m.annotations.some(a => a.name === 'AroundInvoke'));
    const binds = t.annotations.map(a => a.name).filter(n => { const b = typeNamed(n, t.file); return b?.annotations.some(a => a.name === 'InterceptorBinding'); });
    return method && binds.length ? [{ type: t, method, binds }] : [];
  });
  const interceptedBy = (r) => {
    let doubt = null;
    for (const i of interceptors) {
      if (!i.binds.every(b => r.marks('method', b) || r.marks('class', b))) continue;
      const v = guards.judge(i.type.file, guards.bodyRange({ m: i.method, file: i.type.file }), { path: r.path, method: r.method, marks: r.marks, type: i.type, passes: /\.\s*proceed\s*\(/ });
      if (v.checked) return { auth: 'protected', evidence: `interceptor ${i.type.name} (${relOf(i.type.file)})` };
      if (v.doubt) doubt ||= { auth: 'unknown', evidence: `interceptor ${i.type.name} checks the caller, but not provably on every path` };
    }
    return doubt;
  };

  /* quarkus.http.auth.permission.<name>.paths */
  const permissions = new Map();
  const permissionFor = (r) => {
    if (!isQuarkus(r.file)) return null;
    const all = settings(r.file);
    if (!permissions.has(all)) {
      const list = new Map();
      for (const [k, v] of all) {
        const m = /^quarkus\.http\.auth\.permission\."?([^".]+)"?\.(paths|policy|methods|enabled)$/.exec(k);
        if (m) list.set(m[1], { ...(list.get(m[1]) || {}), [m[2]]: v });
      }
      permissions.set(all, [...list.values()].filter(p => p.paths && p.policy && !/^false$/i.test(switchOf(p.enabled) ?? '')).map(p => ({ ...p, paths: [p.paths].flat().join(',').split(',').map(x => x.trim()).filter(Boolean).map(x => (x[0] === '/' ? x : joinUrl(rooted(r.file), x))), methods: p.methods ? [p.methods].flat().join(',').split(',').map(x => x.trim()) : null })));
    }
    let best = [];
    let length = -1;
    for (const p of permissions.get(all)) for (const x of p.paths) {
      const wide = x.endsWith('*');
      const base = x.replace(/\/?\*$/, '');
      if (!(wide ? r.path === base || r.path.startsWith(`${base}${x.endsWith('/*') ? '/' : ''}`) : r.path === x.replace(/(.)\/$/, '$1'))) continue;
      const score = wide ? base.length : 10000;
      if (score > length) { best = [p]; length = score; } else if (score === length) best.push(p);
    }
    const meant = best.filter(p => !p.methods || p.methods.includes(r.method));
    if (!best.length) return null;
    if (!meant.length) return { auth: 'protected', evidence: 'the HTTP permissions of Quarkus refuse this method (application.properties)' };
    const policies = meant.map(p => {
      if (p.policy === 'permit') return 'open';
      if (/^(?:authenticated|deny)$/.test(p.policy) || all.has(`quarkus.http.auth.policy.${p.policy.toLowerCase().replace(/[-_]/g, '')}.rolesallowed`)) return 'closed';
      return 'other';
    });
    if (policies.includes('closed') && meant.some(p => switchOf(p.enabled) === null)) return { auth: 'unknown', evidence: 'an HTTP permission of Quarkus covers this path, and whether it is enabled is only known when it runs' };
    if (policies.includes('closed')) return { auth: 'protected', evidence: `HTTP permission of Quarkus for ${meant[policies.indexOf('closed')].paths.join(', ')}` };
    return policies.includes('other') ? { auth: 'unknown', evidence: 'an HTTP permission of Quarkus with a policy of its own covers this path' } : null;
  };

  /* ── routes ── */

  const verbOf = (a, file) => {
    if (VERBS.test(a.name)) return a.name;
    const t = typeNamed(a.name, file);
    const custom = t?.kind === 'annotation' && t.annotations.find(x => x.name === 'HttpMethod');
    return custom?.args ? textsOf(t.file, ...custom.args)[0] || /\.\s*(\w+)$/.exec(getSkeleton(t.file).slice(...custom.args))?.[1] || null : null;
  };
  /** What the annotations of a method or a class say: { kind: 'restrict' | 'permit', name } */
  const said = (annotations) => {
    const a = annotations.find(x => RESTRICTS.test(x.name));
    if (a) return { kind: 'restrict', name: a.name };
    return annotations.some(x => x.name === 'PermitAll') ? { kind: 'permit', name: 'PermitAll' } : null;
  };
  const answerFor = (r, versions, classes) => {
    const onMethod = versions.map(v => said(v.annotations)).find(Boolean);
    const says = onMethod || classes.map(t => said(t.annotations)).find(Boolean);
    const where = onMethod ? 'method' : 'class';
    if (says && dropwizardAuth && enforced(says.name, r.type)) return { auth: 'protected', evidence: `@${says.name} on the ${where}, which the AuthDynamicFeature of Dropwizard answers` };
    if (says?.kind === 'restrict' && enforced(says.name, r.type)) return { auth: 'protected', evidence: `@${says.name} on the ${where}` };
    const params = getSkeleton(versions[0].type.file).slice(...versions[0].params);
    if (/@Auth\b/.test(params) && !/@Auth\s+(?:final\s+)?Optional\b/.test(params) && sources(/\bio\.dropwizard\.auth\b/)) return { auth: 'protected', evidence: '@Auth parameter' };
    const answers = [filtersFor(r), interceptedBy(r), permissionFor(r), layer.answer(r.file, r.path, r.method)].filter(Boolean);
    const sure = answers.find(a => a.auth === 'protected');
    if (sure) return sure;
    const body = versions.map(v => v.body && guards.judge(v.type.file, guards.bodyRange({ m: v, file: v.type.file }), { path: r.path, relative: r.relative, method: r.method, handler: true, marks: r.marks, type: v.type })).find(Boolean);
    if (body?.checked) return { auth: 'protected', evidence: 'checked in the method' };
    if (says?.kind === 'restrict') return { auth: 'unknown', evidence: `@${says.name} is there, but nothing that enforces it was found` };
    if (!says && isQuarkus(r.file) && (/^true$/.test(setting(r.file, 'quarkus.security.jaxrs.deny-unannotated-endpoints') || '') || setting(r.file, 'quarkus.security.jaxrs.default-roles-allowed'))) return { auth: 'protected', evidence: 'endpoints without an annotation are refused (quarkus.security.jaxrs)' };
    return answers[0] || (body?.doubt ? { auth: 'unknown', evidence: 'the method looks at the caller, but not provably on every path' } : null);
  };

  const record = ({ file, at, method, path, answer, framework = 'JAX-RS' }) => {
    ctx.routedFiles?.add(file);
    route({ file, line: lineAt(getCode(file), at), framework, method, path, auth: answer?.auth || 'unprotected', evidence: answer?.evidence || 'no auth check found', fix: FIX });
  };

  /** The type a sub-resource locator hands over to. */
  const locatedType = (m) => {
    const skel = getSkeleton(m.type.file);
    const text = isKotlin(m.type.file) ? /^\s*:\s*([^={]+)/.exec(skel.slice(m.params[1] + 1, m.params[1] + 200))?.[1] || '' : skel.slice(m.start, m.at);
    const inner = /\bClass\s*<\s*(?:\?\s*extends\s+)?(\w+)/.exec(text)?.[1] || /([A-Z]\w*)\s*(?:<[^>]*>)?\s*$/.exec(text.trim())?.[1];
    const t = inner && inner !== 'Object' ? typeNamed(inner, m.type.file) : null;
    if (t && (concrete(t) || !m.body)) return t;
    const made = m.body && /\breturn\s+(?:new\s+(\w+)|[^;]*?\b([A-Z]\w*)\s*\.\s*class\b)/.exec(skel.slice(...m.body));
    return (made && typeNamed(made[1] || made[2], m.type.file)) || t;
  };

  const walk = (type, base, prefix, outer, depth) => {
    const line = lineage(type);
    const done = [];
    for (const t of line) for (const method of t.methods) {
      if (done.some(d => d.type !== t && sameMethod(d, method))) continue;
      done.push(method);
      const versions = line.flatMap(x => (x === t ? [method] : x.methods.filter(y => sameMethod(y, method))));
      const mapped = versions.find(v => v.annotations.some(a => a.name === 'Path' || verbOf(a, v.type.file)));
      if (!mapped) continue;
      const verbs = mapped.annotations.map(a => verbOf(a, mapped.type.file)).filter(Boolean);
      const place = versions.find(v => v.type.file === type.file) || mapped;
      for (const p of pathsOf(mapped.annotations, mapped.type.file) || [{ path: '' }]) {
        const relative = joinUrl(base, p.path);
        const path = joinUrl(prefix, relative);
        const marks = (on, name) => (on === 'class' ? [...line, ...outer.classes] : versions).some(x => x.annotations.some(a => a.name === name));
        const r = { file: type.file, type, path, relative, marks };
        if (!verbs.length) {
          const next = depth < 4 && locatedType(mapped === method || !method.body ? mapped : method);
          if (!next || next === type) continue;
          const v = method.body ? guards.judge(t.file, guards.bodyRange({ m: method, file: t.file }), { path, relative, method: null, handler: true, marks, type: t }) : null;
          const seen = said(method.annotations)?.kind === 'restrict' ? { auth: 'unknown', evidence: 'the method that hands over to this class has a role annotation, which counts for resource methods only' } : null;
          walk(next, relative, prefix, { classes: [], answer: outer.answer || (v?.checked ? { auth: 'protected', evidence: `checked in ${method.name}, which hands over to this class` } : seen) }, depth + 1);
          continue;
        }
        for (const verb of verbs) {
          const answer = answerFor({ ...r, method: verb }, versions, line);
          const by = answer?.auth === 'protected' || !outer.answer ? answer : outer.answer.auth === 'protected' || !answer ? outer.answer : answer;
          record({ file: place.type.file, at: place.at, method: verb, path, answer: by });
        }
      }
    }
  };
  for (const type of types) {
    if (!concrete(type)) continue;
    const line = lineage(type);
    const holder = line.find(t => t.annotations.some(a => a.name === 'Path'));
    if (!holder || (holder !== type && holder.annotations.some(a => a.name === 'RegisterRestClient'))) continue;
    if (!/\b(?:javax|jakarta)\.ws\.rs\b/.test(getSkeleton(holder.file))) continue;
    for (const prefix of prefixesOf(type)) for (const p of pathsOf(holder.annotations, holder.file)) walk(type, p.path, prefix, { classes: [], answer: null }, 0);
  }

  /* ── @Route of Quarkus ── */

  for (const type of types) {
    if (!/\bio\.quarkus\.vertx\.web\b/.test(getSkeleton(type.file))) continue;
    const base = type.annotations.find(a => a.name === 'RouteBase');
    const from = base ? pathsOf(type.annotations, type.file, 'RouteBase')[0].path : '';
    for (const m of type.methods) for (const a of m.annotations) {
      if (a.name !== 'Route') continue;
      const args = argsOf(type.file, a.args);
      if (/\b(?:FAILURE)\b/.test((args.get('type') || []).map(r => getSkeleton(type.file).slice(...r)).join())) continue;
      const verbs = (args.get('methods') || []).flatMap(r => [...getSkeleton(type.file).slice(...r).matchAll(/\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b/g)].map(x => x[1]));
      const named = args.get('path') || args.get('value') || args.get('regex');
      for (const p of named ? pathsOf([a], type.file, 'Route') : [{ path: m.name.replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase() }]) for (const verb of verbs.length ? verbs : ['ANY']) {
        const relative = joinUrl(from, p.path.replace(/:(\w+)/g, '{$1}'));
        const path = joinUrl(rooted(type.file), relative);
        const marks = (on, name) => (on === 'class' ? [type] : [m]).some(x => x.annotations.some(y => y.name === name));
        const says = said(m.annotations) || said(type.annotations);
        const r = { file: type.file, type, path, relative, marks, method: verb };
        const answer = says?.kind === 'restrict' ? { auth: 'protected', evidence: `@${says.name} on the ${said(m.annotations) ? 'method' : 'class'}` } : permissionFor(r);
        record({ file: type.file, at: m.at, method: verb, path, answer, framework: 'Quarkus' });
      }
    }
  }
  return findings;
}
