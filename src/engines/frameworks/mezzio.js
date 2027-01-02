import { getCode, isTestSource, lineAt } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';
import { createPhpCaller } from './phpCaller.js';
import { outsideGuard, worst } from './phpGuards.js';
import { classNameIn, phpProject } from './phpSource.js';
import { createPhpValues } from './phpValues.js';
import { createReporter, joinUrl } from './report.js';
import { slimPaths } from './slim.js';

/**
 * Mezzio (Zend Expressive): $app->get('/x', [Auth::class, Handler::class]), $app->route(), the 'routes' of the
 * configuration, and what $app->pipe() puts in front of all of them or of a path.
 */
const FIX = 'Put a middleware that refuses requests without a valid credential in front of the handler, e.g. [AuthenticationMiddleware::class, Handler::class], or check the caller in the handler.';
const GAP = '{…}';

export function scanMezzio(files, ctx) {
  const { route, findings } = createReporter(ctx);
  const isPhp = (f) => /\.php$/i.test(relOf(f)) && !isTestSource(relOf(f));
  if (!files.some(f => isPhp(f) && /\b(?:Mezzio|Zend\\Expressive)\\/.test(getCode(f) || ''))) return findings;
  const php = phpProject(files.filter(f => !isTestSource(relOf(f))));
  const values = createPhpValues(php);
  const { follow, text, list } = values;
  const caller = createPhpCaller(php, { extraAuth: ctx.project?.extraAuth || null, plain: true, lenient: true });

  const routes = [];
  const pipes = [];
  const visit = (e, scope) => {
    if (e.k !== 'mcall' || !/^(?:get|post|put|patch|delete|any|route|pipe)$/.test(e.name || '')) return false;
    const on = follow(e.obj, scope).e;
    if (!(on.k === 'mezzio' || (e.obj.k === 'var' && e.obj.name === 'app') || (e.obj.k === 'prop' && /^app(?:lication)?$/.test(e.obj.name || '')))) return false;
    const [first, second, third] = e.args.map(a => a.e);
    if (e.name === 'pipe') { pipes.push(second ? { path: text(first, scope), use: second, scope } : { path: '/', use: first, scope }); return true; }
    if (!second) return false;
    const asked = e.name === 'route' ? list(third, scope) : null;
    const methods = e.name !== 'route' ? [e.name === 'any' ? 'ANY' : e.name.toUpperCase()] : asked?.length ? asked.map(i => text(i.e, i.scope) || 'ANY') : ['ANY'];
    routes.push({ file: scope.file, at: e.on ?? e.at, methods, pattern: text(first, scope) ?? GAP, use: second, scope });
    return true;
  };
  for (const file of php.files) {
    const code = getCode(file) || '';
    if (!isPhp(file) || /\bIlluminate\\|\bSlim\\/.test(code)) continue;
    if (/->\s*(?:get|post|put|patch|delete|any|route|pipe)\s*\(/.test(code) && /\bMezzio\\|\bZend\\Expressive\\|\$app\s*->/.test(code)) {
      const given = (ps) => new Map(ps.filter(p => /(?:^|\\)(?:Mezzio|Expressive)\\(?:Application|Router\\RouteCollector\w*)$/.test(php.resolve(file, (p.type || 'x').replace(/^\?/, '')))).map(p => [p.name, { e: { k: 'mezzio' }, scope: null }]));
      for (const s of php.statements(file)) {
        const fn = (s.s === 'return' || s.s === 'expr') && s.e?.k === 'fn' ? s.e : null;
        if (fn) values.walk(fn.body, { file, cls: null, vars: given(fn.params) }, visit); else values.walk([s], { file, cls: null, vars: new Map() }, visit);
      }
      for (const c of [...php.classes.values()].flat().filter(c => c.file === file)) { const cls = php.classOf(c.full, file); for (const m of cls?.methods.values() || []) values.walk(php.bodyOf(file, m), { file, cls, vars: given(m.params) }, visit); }
    }
    // 'routes' => [['path' => '/x', 'middleware' => X::class, 'allowed_methods' => ['GET']]]
    if (!/['"]allowed_methods['"]/.test(code)) continue;
    const config = (e, scope, depth = 0) => {
      const all = depth < 4 ? list(e, scope) : null;
      for (const i of all || []) {
        const own = list(i.e, i.scope) || [];
        const part = (key) => own.find(x => x.key === key);
        const path = part('path');
        const use = part('middleware') || part('handler');
        if (path && use) routes.push({ file: i.scope.file, at: i.e.at, methods: list(part('allowed_methods')?.e, i.scope)?.map(x => text(x.e, x.scope) || 'ANY') || ['ANY'], pattern: text(path.e, path.scope) ?? GAP, use: use.e, scope: use.scope });
        else config(i.e, i.scope, depth + 1);
      }
    };
    const bodies = [php.statements(file), ...[...php.classes.values()].flat().filter(c => c.file === file).flatMap(c => [...php.classOf(c.full, file)?.methods.values() || []].map(m => php.bodyOf(file, m)))];
    for (const body of bodies) for (const s of body) if (s.s === 'return' && s.e) config(s.e, { file, cls: null, vars: new Map() });
  }

  /** The middleware of an array, of $factory->pipeline(...), or the one there is */
  const chain = (e, scope, depth = 0) => {
    const { e: x, scope: s } = follow(e, scope);
    if (depth > 4) return [];
    if (x.k === 'mcall' && /^(?:pipeline|prepare|lazy|path)$/.test(x.name || '')) return x.args.flatMap(a => chain(a.e, s, depth + 1));
    const all = x.k === 'arr' ? list(x, s) : null;
    return all && !(all.length === 2 && all[0].e.k === 'var') ? all.flatMap(i => chain(i.e, i.scope, depth + 1)) : [{ e: x, scope: s }];
  };
  const judge = ({ e, scope }, r, ends) => {
    if (e.k === 'fn') return ends ? { label: 'the handler', end: caller.handler(scope.file, scope.cls, e.params, e.body, r) } : { label: 'closure', ...caller.middleware(scope.file, scope.cls, e.params, e.body, r) };
    const full = e.k === 'new' && e.cls?.k === 'name' ? php.resolve(scope.file, e.cls.v) : classNameIn(php, scope.file, e) || (e.k === 'str' ? e.v : null);
    const label = full?.split('\\').pop() || 'a middleware';
    if (/^(?:Mezzio|Zend\\Expressive)\\Authori[sz]ation\\Authori[sz]ationMiddleware$|^Zend\\Expressive\\Authentication\\AuthenticationMiddleware$/.test(full || '')) return { label, state: 'checked' };
    const cls = full ? php.classOf(full.replace(/^\\/, ''), scope.file) : null;
    if (!cls) return ends ? { label, end: null } : { label, ...(full ? outsideGuard(full) : { state: 'partly', why: 'which class this is could not be told' }) };
    const handle = ends && php.methodOf(cls, 'handle');
    const found = handle?.method ? handle : ['process', '__invoke'].map(n => php.methodOf(cls, n)).find(f => f.method);
    if (!found) return ends ? { label, end: null } : { label, ...outsideGuard(cls.parent || full) };
    const body = php.bodyOf(found.cls.file, found.method);
    return ends ? { label, end: caller.handler(found.cls.file, cls, found.method.params, body, r) } : { label, ...caller.middleware(found.cls.file, cls, found.method.params, body, r) };
  };
  const decide = (r) => {
    const before = pipes.filter(p => p.path === null || p.path === '/' || r.path === p.path.replace(/\/$/, '') || r.path.startsWith(`${p.path.replace(/\/$/, '')}/`));
    const own = chain(r.use, r.scope);
    const last = own.pop();
    let other = null;
    for (const { use, unsure } of [...before.flatMap(p => chain(p.use, p.scope).map(use => ({ use, unsure: p.path === null }))), ...own.map(use => ({ use }))]) {
      const v = judge(use, r, false);
      if (v.state === 'checked' && !unsure) return { auth: 'protected', evidence: `middleware ${v.label}` };
      if (v.state !== 'open') other = other || { auth: 'unknown', evidence: `middleware ${v.label}: ${v.why || 'the path it is for could not be told'}` };
    }
    const v = last ? judge(last, r, true) : { end: null };
    if (!v.end) return other || { auth: 'unknown', evidence: `its handler ${v.label || ''} was not found` };
    if (v.end.state === 'stop') return { auth: 'protected', evidence: 'auth check in the handler' };
    if (v.end.state === 'late') return { auth: 'unknown', evidence: `the check in the handler comes after the change on line ${v.end.line}` };
    if (v.end.state === 'maybe') return other || { auth: 'unknown', evidence: `the handler asks about the caller, but ${v.end.why}` };
    return other || { auth: 'unprotected', evidence: 'no auth check found' };
  };

  const all = new Map();
  for (const r of routes) {
    const line = lineAt(getCode(r.file), r.at);
    for (const p of slimPaths(r.pattern)) for (const method of r.methods) {
      const path = joinUrl(p);
      const key = `${relOf(r.file)}:${line}:${method}:${path}`;
      const one = { ...r, method, path };
      const said = decide(one);
      const seen = all.get(key);
      all.set(key, { file: r.file, line, method: method.toUpperCase(), path, ...(method === 'ANY' ? { mutates: one.writes || seen?.mutates } : {}), said: seen ? worst(seen.said, said) : said });
    }
  }
  for (const { said, ...r } of all.values()) { ctx.routedFiles?.add(r.file); route({ ...r, framework: 'Mezzio', ...said, fix: FIX }); }
  return findings;
}
