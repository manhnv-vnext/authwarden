import { getCode, lineAt, readText, isTestPath } from '../../utils/fileContext.js';
import { parseYaml } from '../../utils/miniYaml.js';
import { createPhpCaller } from './phpCaller.js';
import { argAt, phpProject } from './phpSource.js';
import { createReporter, joinUrl } from './report.js';
import { relOf } from './jsSource.js';

const FIX = 'Add #[IsGranted(\'ROLE_USER\')] to the action or the controller, or an access_control rule for the path in config/packages/security.yaml.';
const PUBLIC = /^(?:PUBLIC_ACCESS|IS_AUTHENTICATED_ANONYMOUSLY|IS_ANONYMOUS)$/;
const SIGNED_IN = /^(?:ROLE_\w+|IS_AUTHENTICATED|IS_AUTHENTICATED_FULLY|IS_AUTHENTICATED_REMEMBERED|IS_REMEMBERED|IS_IMPERSONATOR|IS_AUTHENTICATED_2FA_IN_PROGRESS)$/;

/**
 * Symfony: routes in #[Route] attributes and in config/routes*.yaml, guarded by #[IsGranted], by the
 * access_control rules of security.yaml, or in the action itself.
 */
export function scanSymfony(files, ctx) {
  if (!files.some(f => f.ext === '.php' && /\bSymfony\\(?:Component|Bundle)\\[\w\\]*(?:Route|AbstractController)\b/.test(readText(f) || ''))) return [];
  const php = phpProject(files.filter(f => !isTestPath(relOf(f))));
  const { route, findings } = createReporter(ctx);
  const access = readAccess(files);
  const { prefixes, routes: written } = readRouteFiles(files);
  const caller = createPhpCaller(php, { extraAuth: ctx.project?.extraAuth || null, granted: (name) => granted(name) });
  const asks = listenerThatRefuses(php);

  /** What isGranted(NAME) says to somebody who is not signed in: 'no', 'yes' or null */
  const voters = new Map();
  function granted(name) {
    if (!name) return null;
    if (PUBLIC.test(name)) return 'yes';
    if (SIGNED_IN.test(name)) return 'no';
    if (!voters.has(name)) voters.set(name, voterRefuses(php, name) ? 'no' : null);
    return voters.get(name);
  }

  /** What the attributes in front of a class or an action ask for: { auth, evidence } or null */
  const fromAttributes = (attributes, where) => {
    let doubt = null;
    for (const a of attributes || []) {
      const short = a.name.split('\\').pop();
      if (short !== 'IsGranted' && short !== 'Security') continue;
      const e = argAt(a.args, 0, 'attribute') || argAt(a.args, 0, 'data');
      const names = e?.k === 'str' ? short === 'Security' ? inExpression(e.v) : [e.v] : e?.k === 'const' && e.name !== 'class' ? [constantOf(php, e, where.file)] : null;
      const answers = names?.map(granted);
      if (answers?.includes('no')) return { auth: 'protected', evidence: `#[${short}('${names[answers.indexOf('no')]}')]${where.cls ? ` on ${where.cls}` : ''}` };
      if (answers?.length && answers.every(x => x === 'yes')) continue;
      doubt = doubt || { auth: 'unknown', evidence: `#[${short}] could not be shown to refuse callers who are not signed in` };
    }
    return doubt;
  };

  const judge = ({ cls, method, found, path, verbs, line, file, requirements, defaults }) => {
    const parts = [];
    if (method) parts.push(fromAttributes(method.attributes, { file: found.cls.file }));
    for (let c = cls, i = 0; c && i < 6; c = c.parent ? php.classOf(c.parent, c.file) : null, i++) parts.push(fromAttributes(c.attributes, { cls: c.name, file: c.file }));
    for (const verb of verbs) {
      const byPath = access.of(path, verb, requirements, defaults);
      let answer = [...parts, byPath].find(x => x?.auth === 'protected');
      let note = '';
      if (!answer) {
        answer = [...parts, byPath].find(x => x?.auth === 'unknown') || null;
        const body = method ? php.bodyOf(found.cls.file, method) : null;
        const run = body ? caller.handler(found.cls.file, cls, method.params, body, { method: verb, path, file: found.cls.file }) : { state: 'none' };
        if (run.state === 'stop') answer = { auth: 'protected', evidence: `${method.name}() refuses callers who are not signed in` };
        else if (run.state === 'maybe') answer = answer || { auth: 'unknown', evidence: `${method.name}(): ${run.why}` };
        else if (run.state === 'late') { answer = { auth: 'unprotected', evidence: `the check in ${method.name}() comes after the change on line ${run.line}` }; note = ` The check in ${method.name}() runs after it has already changed something (line ${run.line}).`; }
        else if (run.state === 'none') answer = answer || { auth: 'unknown', evidence: 'its controller was not found' };
      }
      if (!answer) answer = asks ? { auth: 'unknown', evidence: `${asks} may refuse the request` } : { auth: 'unprotected', evidence: 'no auth check found' };
      route({ file, line, framework: 'Symfony', method: verb, path, auth: answer.auth, evidence: answer.evidence, note, fix: FIX });
    }
  };

  const seen = new Set();
  for (const list of php.classes.values()) for (const c of list) {
    if (c.kind !== 'class' || !/#\[[^\]]*Route\b/.test(php.open(c.file).text)) continue;
    const cls = php.classOf(c.full, c.file);
    if (!cls || seen.has(cls)) continue;
    seen.add(cls);
    const onClass = routesIn(cls.attributes, php, c.file);
    const outer = prefixes.filter(p => relOf(c.file).startsWith(p.dir)).map(p => p.prefix);
    const line = (at) => lineAt(getCode(c.file), at);
    const add = (r, base, method) => {
      for (const front of outer.length ? outer : ['']) for (const b of base.paths) for (const p of r.paths) {
        ctx.routedFiles.add(c.file);
        judge({ cls, method, found: { cls }, path: joinUrl(front, b, p), verbs: r.methods || base.methods || ['ANY'], line: line(r.at), file: c.file, requirements: { ...base.requirements, ...r.requirements }, defaults: { ...base.defaults, ...r.defaults } });
      }
    };
    const none = { paths: [''], methods: null, requirements: {}, defaults: {} };
    const invoke = cls.methods.get('__invoke');
    let any = false;
    for (const method of cls.methods.values()) for (const r of routesIn(method.attributes, php, c.file)) {
      any = true;
      for (const base of onClass.length ? onClass : [none]) add(r, base, method);
    }
    if (!any && invoke) for (const r of onClass) add(r, none, invoke);
  }

  for (const w of written) {
    const [full, name = '__invoke'] = w.controller.split('::');
    const cls = php.classOf(full.replace(/^\\/, ''), null);
    const found = cls ? php.methodOf(cls, name) : {};
    judge({ ...w, cls, method: found.method, found });
  }
  return findings;
}

const inExpression = (text) => {
  // is_granted('A') or is_granted('B'): either is enough, and neither is judged here
  if (/\bor\b|\|\||\bnot\b|!|\?/.test(text)) return null;
  const names = [...text.matchAll(/is_granted\(\s*['"](\w+)['"]/g)].map(m => m[1]);
  return names.length ? names : null;
};

function constantOf(php, e, file) {
  const cls = e.cls?.k === 'name' ? php.classOf(php.resolve(file, e.cls.v), file) : null;
  const v = cls?.consts.get(e.name);
  // AuthenticatedVoter::IS_AUTHENTICATED_FULLY
  return v?.k === 'str' ? v.v : /^(?:IS_|PUBLIC_|ROLE_)/.test(e.name) ? e.name : null;
}

/** #[Route('/x', methods: ['GET'])], #[Route(path: ['en' => '/a', 'de' => '/b'])] */
function routesIn(attributes, php, file) {
  const out = [];
  const text = (e) => e?.k === 'str' ? e.v : e?.k === 'const' && e.name !== 'class' ? constantOf(php, e, file) : null;
  const table = (e) => Object.fromEntries(e?.k === 'arr' ? e.items.filter(i => i.key?.k === 'str' && i.value?.k === 'str').map(i => [i.key.v, i.value.v]) : []);
  for (const a of attributes || []) {
    if (!/(?:^|\\)Route$|^(?:Get|Post|Put|Patch|Delete)$/.test(a.name)) continue;
    if (!/Symfony\\|FOS\\/.test(php.resolve(file, a.name))) continue;
    const p = argAt(a.args, 0, 'path');
    const paths = p?.k === 'arr' ? p.items.map(i => text(i.value)) : p ? [text(p)] : [''];
    if (paths.some(x => x === null)) continue;
    const m = argAt(a.args, 5, 'methods');
    const list = m?.k === 'arr' ? m.items.map(i => i.value) : m ? [m] : [];
    const methods = list.map(e => e?.k === 'str' ? e.v.toUpperCase() : /^METHOD_(\w+)$/.exec(e?.name || '')?.[1]).filter(Boolean);
    const own = /^(?:Get|Post|Put|Patch|Delete)$/.test(a.name) ? [a.name.toUpperCase()] : null;
    out.push({ paths: [...new Set(paths)], at: a.at, methods: own || (methods.length ? methods : null), requirements: table(argAt(a.args, 2, 'requirements')), defaults: table(argAt(a.args, 4, 'defaults')) });
  }
  return out;
}

/** A voter that says no to everybody who is no user, before anything else */
function voterRefuses(php, name) {
  let found = false;
  for (const file of php.files) {
    const code = getCode(file);
    if (!/\bvoteOnAttribute\s*\(/.test(code) || !new RegExp(`['"]${name.replace(/\W/g, '\\$&')}['"]`).test(code)) continue;
    const body = code.slice(code.indexOf('voteOnAttribute'));
    if (!/^voteOnAttribute[^{]*\{\s*(?:\\?assert\([^;]*\);\s*)*(\$\w+)\s*=\s*\$\w+->getUser\(\);\s*if\s*\(\s*(?:!\s*\1(?:\s+instanceof\s+[\w\\]+)?|!\s*\(\1\s+instanceof\s+[\w\\]+\)|null\s*===\s*\1|\1\s*===\s*null)\s*\)\s*\{?\s*return\s+(?:false|self::ACCESS_DENIED)\s*;/.test(body)) return false;
    found = true;
  }
  return found;
}

/** A listener on every request that has a refusal in it: what it lets through is not worked out. */
function listenerThatRefuses(php) {
  for (const file of php.files) {
    const code = getCode(file);
    if (/KernelEvents::(?:REQUEST|CONTROLLER)\b|\bkernel\.(?:request|controller)\b|AsEventListener[^\]]*(?:Request|Controller)Event/.test(code) && /AccessDenied|HTTP_(?:UNAUTHORIZED|FORBIDDEN)|\b40[13]\b|UnauthorizedHttp/.test(code)) return `the listener in ${relOf(file)}`;
  }
  return null;
}

const readable = (file) => { try { return parseYaml(readText(file) || ''); } catch { return null; } };
const listOf = (v) => v === null || v === undefined ? [] : Array.isArray(v) ? v : String(v).split(/\s*,\s*/);

/** The firewalls and access_control rules of security.yaml. */
function readAccess(files) {
  const own = files.filter(f => /(?:^|\/)(?:app\/)?config\/(?:packages\/)?security\.(?:ya?ml|php|xml)$/.test(relOf(f)) && !isTestPath(relOf(f)));
  if (!own.length) return { of: () => null };
  const rules = [];
  const open = [];
  let unread = null;
  for (const file of own) {
    const doc = /\.ya?ml$/.test(file.name) ? readable(file) : null;
    const security = doc?.security;
    if (!security || typeof security !== 'object') { unread = relOf(file); continue; }
    for (const wall of Object.values(security.firewalls || {})) if (wall && typeof wall === 'object') open.push({ pattern: wall.pattern, off: wall.security === false, some: Boolean(wall.host || wall.methods || wall.request_matcher) });
    for (const rule of Array.isArray(security.access_control) ? security.access_control : []) if (rule && typeof rule === 'object') rules.push({ ...rule, line: relOf(file) });
  }
  const regex = (p) => { try { return new RegExp(p); } catch { return null; } };
  const first = (path, verb) => {
    const wall = open.find(w => !w.pattern || regex(w.pattern)?.test(path));
    if (wall?.off) return wall.some ? null : { open: true };
    for (const r of rules) {
      if (r.path) {
        const re = regex(r.path);
        if (!re) return null;
        if (!re.test(path)) continue;
      }
      const methods = listOf(r.methods).map(m => String(m).toUpperCase());
      if (methods.length && verb !== 'ANY' && !methods.includes(verb)) continue;
      if (r.ip || r.ips || r.host || r.port || r.route || r.attributes || r.request_matcher || r.allow_if || (methods.length && verb === 'ANY')) return null;
      const roles = listOf(r.roles ?? r.role).map(String);
      if (!roles.length || roles.some(x => PUBLIC.test(x))) return { open: true };
      return roles.every(x => SIGNED_IN.test(x)) ? { rule: r, roles } : null;
    }
    return { open: true };
  };
  return {
    of(path, verb, requirements = {}, defaults = {}) {
      if (unread && !rules.length) return { auth: 'unknown', evidence: `the rules in ${unread} could not be read` };
      if (!rules.length) return null;
      // A rule for /tags/(.*).xml decides about some addresses of /tags/{tag}: try the words of the rules too
      const words = new Set(['1', 'abc', 'Z-9']);
      for (const r of rules) for (const w of String(r.path || '').match(/[A-Za-z][\w-]*/g) || []) if (words.size < 40) words.add(w);
      const names = [...path.matchAll(/\{!?(\w+)(?:<([^>]*)>)?(?:\?[^}]*)?\}/g)].map(m => ({ name: m[1], re: m[2] || requirements[m[1]] }));
      const fill = (word) => {
        let some = false;
        const out = path.replace(/\{!?(\w+)[^}]*\}/g, (all, name) => {
          const { re } = names.find(n => n.name === name) || {};
          if (name === '_format') return defaults[name] || 'json';
          if (re && !regex(`^(?:${re})$`)?.test(word)) return regex(`^(?:${re})$`)?.test('1') ? '1' : re.match(/\w+/)?.[0] || '1';
          some = true;
          return word;
        });
        return some || word === '1' ? out : null;
      };
      const answers = [...words].map(fill).filter(Boolean).map(p => first(p, verb));
      if (answers.every(a => a?.roles)) return { auth: 'protected', evidence: `access_control ${answers[0].rule.path || ''} asks for ${answers[0].roles.join(' or ')}` };
      if (answers.every(a => a?.open)) return null;
      return { auth: 'unknown', evidence: 'access_control in security.yaml decides by more than the path, or differently for some values of it' };
    }
  };
}

/** config/routes.yaml, config/routes/*.yaml: prefixes of controller directories, and routes of their own */
function readRouteFiles(files) {
  const prefixes = [];
  const routes = [];
  for (const file of files) {
    const rel = relOf(file);
    const m = /^(.*?)(?:app\/)?config\/(?:routes|routing)(?:\/[\w-]+)?\.ya?ml$/.exec(rel);
    if (!m) continue;
    const doc = readable(file);
    if (!doc || typeof doc !== 'object') continue;
    for (const [name, r] of Object.entries(doc)) {
      if (!r || typeof r !== 'object' || /^when@/.test(name)) continue;
      const resource = typeof r.resource === 'string' ? r.resource : r.resource?.path;
      if (resource) {
        const front = typeof r.prefix === 'string' ? r.prefix : null;
        const dir = joinUrl(rel.slice(0, rel.lastIndexOf('/')), resource).slice(1).split('/').reduce((out, p) => p === '..' ? out.slice(0, -1) : p === '.' ? out : [...out, p], []).join('/');
        if (front && front !== '/' && !resource.startsWith('@')) prefixes.push({ dir, prefix: front });
        continue;
      }
      const controller = typeof r.controller === 'string' ? r.controller : r.defaults?._controller;
      if (typeof r.path !== 'string' || typeof controller !== 'string' || !/^\\?App\\|^\w+\\/.test(controller)) continue;
      const methods = listOf(r.methods).map(x => String(x).toUpperCase());
      const line = Math.max(1, (readText(file) || '').split('\n').findIndex(l => l.startsWith(`${name}:`)) + 1);
      routes.push({ file, line, path: joinUrl(r.path), verbs: methods.length ? methods : ['ANY'], controller, requirements: r.requirements || {}, defaults: r.defaults || {} });
    }
  }
  return { prefixes, routes };
}
