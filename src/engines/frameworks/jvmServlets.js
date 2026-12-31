import { balancedRange, getCode, getSkeleton, isTestPath, lineAt } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';
import { createReporter } from './report.js';
import { createJvmGuards } from './jvmGuards.js';
import { createJvmProject, readWebXml, servletMatches } from './jvmProject.js';
import { splitArgs, typesOf } from './jvmSource.js';

/**
 * The servlet container under a Java application: servlets as routes of their own, and what stands in front of
 * every path, whoever serves it: filters and the security constraints of web.xml.
 */

const DO = { doGet: 'GET', doPost: 'POST', doPut: 'PUT', doDelete: 'DELETE', doPatch: 'PATCH', service: 'ANY' };
const FIX = 'Add a <security-constraint> to web.xml, @ServletSecurity to the servlet, or a filter that refuses the request.';

/** { answer(file, path, method), webXmls(file), mounts(file) } for a set of Java and Kotlin files. */
export function createServletLayer(files, own, jvm, guards) {
  const { names, moduleOf, lineage } = jvm;
  const { typeNamed, textsOf, argsOf } = names;
  const xmls = files.filter(f => /(?:^|\/)web\.xml$/.test(relOf(f)) && !isTestPath(relOf(f))).map(readWebXml);
  const webXmls = jvm.perModule(module => xmls.filter(x => moduleOf(relOf(x.file)) === module));
  const simple = (cls) => cls.split(/[.$]/).pop();

  /** What addServlet(x, "/p/*") and addFilter(x, "/p/*") are given: [{ call, file, at, text, arg, patterns }]. */
  const calls = own.flatMap(file => {
    const skel = getSkeleton(file) || '';
    if (!/\badd(?:Servlet|Filter)\s*\(/.test(skel)) return [];
    return [...skel.matchAll(/\badd(Servlet|Filter)\s*\(/g)].flatMap(m => {
      const [o, c] = balancedRange(skel, m.index + m[0].length - 1, skel.length);
      const args = splitArgs(skel, o + 1, c);
      if (args.length < 2) return [];
      const at = args.findIndex((a, i) => i > 0 && /"|^[\w.]+$/.test(skel.slice(...a)));
      const patterns = at === -1 ? [] : textsOf(file, ...args[at]).filter(t => t?.startsWith('/') || t?.startsWith('*.'));
      const holder = at === 1 ? args[0] : args[at - 1] || args[0];
      return patterns.length ? [{ call: m[1], file, at: m.index, arg: holder, patterns }] : [];
    });
  });
  /** The code a holder variable stands for at an offset: its last assignment before it. */
  const madeFrom = (file, range, at, depth = 0) => {
    const skel = getSkeleton(file);
    const text = skel.slice(...range).trim();
    if (!/^\w+$/.test(text) || depth > 3) return text;
    const all = [...skel.slice(0, at).matchAll(new RegExp(`\\b${text}\\s*=(?!=)\\s*([^;]+)`, 'g'))];
    return all.length ? all[all.length - 1][1] : text;
  };
  const mounts = calls.filter(c => c.call === 'Servlet').map(c => ({ ...c, text: madeFrom(c.file, c.arg, c.at) }));

  const filters = [];
  const addFilter = (cls, patterns, file) => {
    const type = typeNamed(simple(cls), file);
    if (type) filters.push({ type, patterns, module: moduleOf(relOf(file)) });
  };
  for (const file of own) {
    for (const type of typesOf(file)) {
      const a = type.annotations.find(x => x.name === 'WebFilter');
      if (!a) continue;
      const args = argsOf(file, a.args);
      const patterns = [...(args.get('value') || []), ...(args.get('urlPatterns') || [])].flatMap(r => textsOf(file, ...r)).filter(Boolean);
      filters.push({ type, patterns: patterns.length ? patterns : ['/*'], module: moduleOf(relOf(file)) });
    }
  }
  for (const x of xmls) for (const f of x.filters) addFilter(f.cls, f.patterns.length ? f.patterns : x.servlets.filter(s => f.servlets.includes(s.name)).flatMap(s => s.patterns), x.file);
  for (const c of calls) {
    if (c.call !== 'Filter') continue;
    const cls = [...madeFrom(c.file, c.arg, c.at).matchAll(/\b([A-Z]\w*)\b/g)].map(m => m[1]).find(n => { const t = typeNamed(n, c.file); return t && t.methods.some(m => m.name === 'doFilter'); });
    if (cls) addFilter(cls, c.patterns, c.file);
  }

  /** How closely a pattern fits a path: exact, the longest /x/*, *.do, then /; -1 when it does not. */
  const fitOf = (pattern, path) => (!servletMatches(pattern, path) ? -1 : pattern === '/' ? 0 : pattern.endsWith('/*') ? 2 + pattern.length : pattern.startsWith('*.') ? 1 : 1e6);
  const answer = (file, path, method) => {
    const module = moduleOf(relOf(file));
    for (const x of webXmls(file)) {
      // Only the constraints on the pattern that fits best count; one of them without roles opens the path
      const near = Math.max(...x.constraints.flatMap(c => c.patterns.map(p => fitOf(p, path))));
      const all = near < 0 ? [] : x.constraints.filter(c => c.patterns.some(p => fitOf(p, path) === near) && !(c.methods.length && !c.methods.includes(method)) && !c.omitted.includes(method));
      if (all.length && all.every(c => c.roles)) return { auth: 'protected', evidence: `security-constraint in ${relOf(x.file)}` };
    }
    let doubt = null;
    for (const f of filters) {
      if (f.module !== module || !f.patterns.some(p => servletMatches(p, path))) continue;
      const holder = lineage(f.type).map(t => t.methods.find(m => m.name === 'doFilter' && m.body) || t.methods.find(m => /^doFilterInternal$|^doHttpFilter$/.test(m.name) && m.body)).find(Boolean);
      if (!holder) continue;
      const verdict = guards.judge(holder.type.file, guards.bodyRange({ m: holder, file: holder.type.file }), { path, method, passes: /\b\w*[cC]hain\s*\.\s*doFilter\s*\(/, type: holder.type });
      if (verdict.checked) return { auth: 'protected', evidence: `filter ${f.type.name} (${relOf(f.type.file)})` };
      if (verdict.doubt) doubt ||= { auth: 'unknown', evidence: `middleware ${f.type.name} checks the caller, but not provably on every path` };
    }
    return doubt;
  };
  return { answer, webXmls, mounts, simple, madeFrom };
}

/** Classes that extend HttpServlet, at the paths of @WebServlet, web.xml or addServlet. */
export function scanServlets(files, ctx) {
  const own = files.filter(f => (f.ext === '.java' || f.ext === '.kt') && !isTestPath(relOf(f)));
  if (!own.some(f => /\bHttpServlet\b/.test(getSkeleton(f) || ''))) return [];
  const { route, findings } = createReporter(ctx);
  const jvm = createJvmProject(files, own, ctx);
  const guards = createJvmGuards(jvm.names);
  const layer = createServletLayer(files, own, jvm, guards);
  for (const file of own) for (const type of typesOf(file)) {
    if (type.kind !== 'class' || !/Servlet\b/.test(getSkeleton(file).slice(...type.header)) || /\babstract\b/.test(getSkeleton(file).slice(type.start, type.at))) continue;
    const line = jvm.lineage(type);
    if (!line.some(t => t.supers.some(s => /^(?:HttpServlet|SlingAllMethodsServlet|SlingSafeMethodsServlet)$/.test(s.name)))) continue;
    const a = type.annotations.find(x => x.name === 'WebServlet');
    const args = jvm.names.argsOf(file, a?.args);
    const patterns = new Set([...(args.get('value') || []), ...(args.get('urlPatterns') || [])].flatMap(r => jvm.names.textsOf(file, ...r)).filter(Boolean));
    for (const x of layer.webXmls(file)) for (const s of x.servlets) if (layer.simple(s.cls) === type.name) for (const p of s.patterns) patterns.add(p);
    for (const m of layer.mounts) if (new RegExp(`\\b${type.name}\\b`).test(m.text)) for (const p of m.patterns) patterns.add(p);
    if (!patterns.size) continue;
    const done = new Set();
    for (const t of line) for (const m of t.methods) {
      const method = DO[m.name];
      if (!method || !m.body || done.has(method) || m.types[0] !== 'HttpServletRequest') continue;
      done.add(method);
      const security = type.annotations.find(x => x.name === 'ServletSecurity');
      const locked = security?.args && /\brolesAllowed\b|\bDENY\b/.test(getSkeleton(file).slice(...security.args)) && !/\bHttpMethodConstraint\b/.test(getSkeleton(file).slice(...security.args));
      for (const pattern of patterns) {
        const path = pattern.replace(/\/\*$/, '') || '/';
        const shown = pattern.endsWith('/*') ? `${path === '/' ? '' : path}/{path}` : path;
        const body = guards.judge(m.type.file, guards.bodyRange({ m, file: m.type.file }), { path: shown, method, handler: true, type: m.type });
        const by = locked ? { auth: 'protected', evidence: '@ServletSecurity on the class' }
          : body.checked ? { auth: 'protected', evidence: `checked in ${m.name}` }
          : layer.answer(file, shown, method)
          || (security ? { auth: 'unknown', evidence: '@ServletSecurity covers some methods only' } : null)
          || (body.doubt ? { auth: 'unknown', evidence: `${m.name} looks at the caller, but not provably on every path` } : null);
        route({ file: m.type.file, line: lineAt(getCode(m.type.file), m.at), framework: 'Servlet', method, path: shown, auth: by?.auth || 'unprotected', evidence: by?.evidence || 'no auth check found', fix: FIX });
      }
    }
  }
  return findings;
}
