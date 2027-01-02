import { expressionAnswer, readApiPlatform } from './apiPlatform.js';
import { getCode, lineAt, readText, isTestPath } from '../../utils/fileContext.js';
import { parseYaml } from '../../utils/miniYaml.js';
import { safeRegex } from '../../utils/safeRegex.js';
import { createPhpCaller } from './phpCaller.js';
import { argAt, phpProject } from './phpSource.js';
import { createReporter, joinUrl } from './report.js';
import { commentAttributes, readSymfonyRoutes } from './symfonyRoutes.js';
import { relOf } from './jsSource.js';

const FIX = 'Add #[IsGranted(\'ROLE_USER\')] to the action or the controller, or an access_control rule for the path in config/packages/security.yaml.';
const PUBLIC = /^(?:PUBLIC_ACCESS|IS_AUTHENTICATED_ANONYMOUSLY|IS_ANONYMOUS)$/;
const SIGNED_IN = /^(?:ROLE_\w+|IS_AUTHENTICATED|IS_AUTHENTICATED_FULLY|IS_AUTHENTICATED_REMEMBERED|IS_REMEMBERED|IS_IMPERSONATOR|IS_AUTHENTICATED_2FA_IN_PROGRESS)$/;

/**
 * Symfony: routes in #[Route] attributes, of API Platform and in config/routes*.yaml, guarded by #[IsGranted], by the
 * access_control rules of security.yaml, or in the action itself.
 */
export function scanSymfony(files, ctx) {
  if (!files.some(f => f.ext === '.php' && /\bSymfony\\(?:Component|Bundle)\\[\w\\]*(?:Route|AbstractController|MicroKernelTrait|HttpKernel\\Kernel)\b|\buse\s+ApiPlatform\\(?:Metadata|Core)\b/.test(readText(f) || ''))) return [];
  const php = phpProject(files.filter(f => !isTestPath(relOf(f))));
  const { route, findings } = createReporter(ctx);
  const config = readSymfonyRoutes(files, php);
  const access = readAccess(files, config);
  const comments = new Map();
  /** The attributes at a class or a method, and the annotations in the comment before it */
  const saidAt = (file, at, attributes) => {
    if (!comments.has(file)) comments.set(file, commentAttributes(php.open(file).text));
    return [...attributes || [], ...comments.get(file).get(at) || []];
  };
  const caller = createPhpCaller(php, { extraAuth: ctx.project?.extraAuth || null, granted: (name) => granted(name), lenient: true });
  const asks = listenerThatRefuses(php);

  /** What isGranted(NAME) says to somebody who is not signed in: 'no', 'yes' or null */
  const voters = new Map();
  const refused = votersRefuse(php);
  function granted(name) {
    if (!name) return null;
    if (PUBLIC.test(name)) return 'yes';
    if (SIGNED_IN.test(name)) return 'no';
    if (!voters.has(name)) voters.set(name, refused(name) && !access.lenient ? 'no' : null);
    return voters.get(name);
  }

  /** What the attributes in front of a class or an action ask for: { auth, evidence } or null */
  const fromAttributes = (attributes, where, verb) => {
    let doubt = null;
    for (const a of attributes || []) {
      const short = a.name.split('\\').pop();
      if (short !== 'IsGranted' && short !== 'Security') continue;
      // methods: ['POST']: it says nothing about the other verbs
      const only = a.args.find(x => x.name === 'methods')?.e;
      const verbs = only && (only.k === 'arr' ? only.items.map(i => i.value) : [only]).map(x => (x.k === 'str' ? x.v?.toUpperCase() : null));
      if (verbs && !verbs.includes(null) && verb !== 'ANY' && !verbs.includes(verb)) continue;
      const e = argAt(a.args, 0, 'attribute') || argAt(a.args, 0, 'data');
      const expression = e?.k === 'new' && /(?:^|\\)Expression$/.test(e.cls?.v || '') ? e.args[0]?.e : null;
      const said = expression || (short === 'Security' ? e : null);
      const names = said ? (said.k === 'str' ? inExpression(said.v) : null) : e?.k === 'str' ? [e.v] : e?.k === 'const' && e.name !== 'class' ? [constantOf(php, e, where.file)] : null;
      const answers = names?.map(granted) || (said?.k === 'str' ? [expressionAnswer(said.v, granted)] : null);
      if (answers?.includes('no') && (!verbs || verbs.includes(verb))) return { auth: 'protected', evidence: `#[${short}('${names ? names[answers.indexOf('no')] : said.v.slice(0, 80)}')]${where.cls ? ` on ${where.cls}` : ''}` };
      if (answers?.length && answers.every(x => x === 'yes')) continue;
      doubt = doubt || { auth: 'unknown', evidence: `#[${short}] could not be shown to refuse callers who are not signed in` };
    }
    return doubt;
  };

  const judge = ({ cls, method, found, path, verbs, line, file, requirements, defaults, controller }) => {
    for (const verb of verbs) {
      const parts = [];
      if (method) parts.push(fromAttributes(saidAt(found.cls.file, method.at, method.attributes), { file: found.cls.file }, verb));
      for (let c = cls, i = 0; c && i < 6; c = c.parent ? php.classOf(c.parent, c.file) : null, i++) {
        const said = fromAttributes(saidAt(c.file, c.at, c.attributes), { cls: c.name, file: c.file }, verb);
        // PHP does not hand the attributes of a class down to the classes that extend it
        parts.push(i && said ? { auth: 'unknown', evidence: `${said.evidence}: an attribute of a parent class does not count for ${cls.name}` } : said);
      }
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
        else if (run.state === 'none') answer = answer || elsewhere(controller);
      }
      if (!answer) answer = asks(path) ? { auth: 'unknown', evidence: `${asks(path)} may refuse the request` } : { auth: 'unprotected', evidence: 'no auth check found' };
      route({ file, line, framework: 'Symfony', method: verb, path, auth: answer.auth, evidence: answer.evidence, note, fix: FIX });
    }
  };

  const seen = new Set();
  for (const list of php.classes.values()) for (const c of list) {
    if (c.kind !== 'class' || !/#\[[^\]]*(?:Route|Get|Post|Put|Patch|Delete)\b|@(?:\w+\\)?(?:Route|Get|Post|Put|Patch|Delete)\b/.test(php.open(c.file).text)) continue;
    const cls = php.classOf(c.full, c.file);
    if (!cls || seen.has(cls)) continue;
    seen.add(cls);
    const onClass = routesIn(saidAt(c.file, cls.at, cls.attributes), php, c.file, config.text);
    const outer = config.of(relOf(c.file).replace(/\\/g, '/'));
    const fronts = outer.length ? outer : [{ prefixes: [{ path: '' }], verbs: null, requirements: config.locale, defaults: {} }];
    const line = (at) => lineAt(getCode(c.file), at);
    const add = (r, base, method) => {
      ctx.routedFiles.add(c.file);
      const own = [...new Set([...base.methods || [], ...r.methods || []])];
      const done = new Set();
      for (const { prefixes, verbs, requirements, defaults } of fronts) for (const front of prefixes) for (const b of base.paths) for (const p of r.paths) {
        if (new Set([front.lang, b.lang, p.lang].filter(Boolean)).size > 1) continue;
        const path = joinUrl(front.path, b.path, p.path);
        if (done.has(`${path} ${verbs}`)) continue;
        done.add(`${path} ${verbs}`);
        judge({ cls, method, found: { cls }, path, verbs: verbs || (own.length ? own : ['ANY']), line: line(r.at), file: c.file, requirements: { ...base.requirements, ...r.requirements, ...requirements }, defaults: { ...base.defaults, ...r.defaults, ...defaults } });
      }
    };
    const none = { paths: [{ path: '' }], methods: null, requirements: {}, defaults: {} };
    const invoke = cls.methods.get('__invoke');
    let any = false;
    for (const method of cls.methods.values()) for (const r of routesIn(saidAt(c.file, method.at, method.attributes), php, c.file, config.text)) {
      any = true;
      for (const base of onClass.length ? onClass : [none]) add(r, base, method);
    }
    if (!any && invoke) for (const r of onClass) add(r, none, invoke);
  }

  for (const w of config.routes) {
    const [full, name = '__invoke'] = (w.controller || '').split(/::?/);
    const cls = full ? php.classOf(full.replace(/^\\/, ''), null) : null;
    const found = cls ? php.methodOf(cls, name) : {};
    for (const path of w.paths) judge({ ...w, path, cls, method: found.method, found });
  }

  // ── API Platform ──
  if (files.some(f => /\.(?:php|ya?ml)$/.test(f.name) && /\bApiPlatform\\/.test(readText(f) || ''))) for (const o of readApiPlatform(files, php, saidAt)) {
    const line = o.line || lineAt(getCode(o.file), o.at);
    /** public User $owner, or a column that must not be null */
    const sure = (name) => { const m = new RegExp(`((?:#\\[(?:[^\\]]|\\](?!\\s))*\\]\\s*)*)(?:(?:public|protected|private|readonly|final)\\s+(?:\\(set\\)\\s+)?)+(\\??[\\w\\\\|]*)\\s*\\$${name}\\b`).exec(getCode(o.cls.file).slice(o.cls.at)); return Boolean(m) && (/JoinColumn\([^)]*nullable\s*:\s*false/.test(m[1]) || (m[2] !== '' && !/^\?|\bnull\b|^mixed$/i.test(m[2]))); };
    let guard = null;
    let doubt = null;
    for (const s of o.security) {
      const says = typeof s === 'string' ? expressionAnswer(s, granted, sure) : null;
      const shown = typeof s === 'string' ? s.replace(/\s+/g, ' ').slice(0, 80) : '...';
      if (says === 'no') guard = guard || { auth: 'protected', evidence: `security: ${shown}` };
      else if (says === null) doubt = doubt || { auth: 'unknown', evidence: `security: ${shown} could not be shown to refuse callers who are not signed in` };
    }
    for (const { prefixes } of config.platform.length ? config.platform : [{ prefixes: [{ path: '/api' }] }]) for (const front of prefixes) {
      const path = joinUrl(front.path, o.path);
      let answer = guard || access.of(path, o.verb);
      let note = '';
      if (answer?.auth !== 'protected') for (const s of o.served) {
        const cls = php.classOf(s.name.replace(/^\\/, ''), o.cls.file);
        const found = cls ? php.methodOf(cls, s.method) : {};
        if (!found.method) continue;
        const run = caller.handler(found.cls.file, cls, found.method.params, php.bodyOf(found.cls.file, found.method), { method: o.verb, path, file: found.cls.file });
        if (run.state === 'stop') { answer = { auth: 'protected', evidence: `${cls.name}::${s.method}() refuses callers who are not signed in` }; break; }
        if (run.state === 'maybe') doubt = doubt || { auth: 'unknown', evidence: `${cls.name}::${s.method}(): ${run.why}` };
        if (run.state === 'late') note = ` The check in ${cls.name}::${s.method}() runs after it has already changed something (line ${run.line}).`;
      }
      if (answer?.auth !== 'protected') answer = doubt || answer || (asks(path) ? { auth: 'unknown', evidence: `${asks(path)} may refuse the request` } : { auth: 'unprotected', evidence: 'no security option, and no access_control rule for its path' });
      route({ file: o.file, line, framework: 'API Platform', method: o.verb, path, auth: answer.auth, evidence: answer.evidence, note, fix: "Add security: \"is_granted('ROLE_USER')\" to the operation or to #[ApiResource], or an access_control rule for the path in config/packages/security.yaml." });
    }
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
function routesIn(attributes, php, file, fill) {
  const out = [];
  const text = (e) => e?.k === 'str' ? fill(e.v) : e?.k === 'const' && e.name !== 'class' ? constantOf(php, e, file) : null;
  const table = (e) => Object.fromEntries(e?.k === 'arr' ? e.items.filter(i => i.key?.k === 'str' && i.value?.k === 'str').map(i => [i.key.v, i.value.v]) : []);
  for (const a of attributes || []) {
    if (!/(?:^|\\)(?:Route|Get|Post|Put|Patch|Delete)$/.test(a.name)) continue;
    if (!/Symfony\\|FOS\\/.test(php.resolve(file, a.name))) continue;
    const p = argAt(a.args, 0, 'path');
    const paths = p?.k === 'arr' ? p.items.map(i => ({ lang: i.key?.v, path: text(i.value) })) : [{ path: p ? text(p) : '' }];
    if (paths.some(x => x.path === null)) continue;
    const m = argAt(a.args, 5, 'methods');
    const list = m?.k === 'arr' ? m.items.map(i => i.value) : m ? [m] : [];
    const methods = list.map(e => e?.k === 'str' ? e.v.toUpperCase() : /^METHOD_(\w+)$/.exec(e?.name || '')?.[1]).filter(Boolean);
    const verb = a.name.split('\\').pop();
    const own = verb === 'Route' ? null : [verb.toUpperCase()];
    out.push({ paths, at: a.at, methods: own || (methods.length ? methods : null), requirements: table(argAt(a.args, 2, 'requirements')), defaults: table(argAt(a.args, 4, 'defaults')) });
  }
  return out;
}

/**
 * Voters that say no to everybody who is no user, before anything else. Those that name the permission count; when
 * none does (the names come from a table), all of them must refuse: what nobody votes for is refused as well.
 */
function votersRefuse(php) {
  const voters = [];
  for (const file of php.files) {
    const code = getCode(file);
    if (!/\bfunction\s+voteOnAttribute\s*\(|\bimplements\s[^{]*\bVoterInterface\b/.test(code)) continue;
    const body = code.slice(code.indexOf('voteOnAttribute'));
    const refuses = /^voteOnAttribute[^{]*\{\s*(?:\\?assert\([^;]*\);\s*)*(\$\w+)\s*=\s*\$\w+->getUser\(\);\s*if\s*\(\s*(?:!\s*\1(?:\s+instanceof\s+[\w\\]+)?|!\s*\(\1\s+instanceof\s+[\w\\]+\)|null\s*===\s*\1|\1\s*===\s*null)\s*(?:\|\|[^{;&]*)?\)\s*\{?\s*return\s+(?:false|self::ACCESS_DENIED)\s*;/.test(body);
    // if (!$token->getUser() instanceof UserInterface) { return false; }, after nothing that returns
    const direct = /^voteOnAttribute[^{]*\{\s*(?:if\s*\([^{};]*\)\s*\{(?:(?!\breturn\b)[^{}])*\}\s*)*if\s*\(\s*!\s*\(?\s*\$\w+->getUser\(\)\s+instanceof\s+[\w\\]+\s*\)?\s*\)\s*\{?\s*return\s+(?:false|self::ACCESS_DENIED)\s*;/.test(body);
    voters.push({ code, refuses: refuses || direct });
  }
  return (name) => {
    const naming = voters.filter(v => new RegExp(`['"]${name.replace(/\W/g, '\\$&')}['"]`).test(v.code));
    const asked = naming.length ? naming : voters;
    return asked.length > 0 && asked.every(v => v.refuses);
  };
}

/** A listener on every request that has a refusal in it: what it lets through is not worked out. */
function listenerThatRefuses(php) {
  const all = [];
  for (const file of php.files) {
    const code = getCode(file);
    if (!/KernelEvents::(?:REQUEST|CONTROLLER)\b|\bkernel\.(?:request|controller)\b|AsEventListener[^\]]*(?:Request|Controller)Event/.test(code) || !/AccessDenied|HTTP_(?:UNAUTHORIZED|FORBIDDEN)|\b40[13]\b|UnauthorizedHttp/.test(code)) continue;
    // if (... || self::PATH !== $request->getPathInfo() || ...) { return; }: it is about that one path
    const m = /\bif\s*\((?:[^{};&]*\|\|)?\s*(?:'([^']+)'|(?:self|static)::(\w+))\s*!==\s*\$\w+->getPathInfo\(\)\s*(?:\|\|[^{};&]*)?\)\s*\{?\s*return\s*;/.exec(code);
    const only = m && (m[1] || new RegExp(`\\bconst\\s+(?:string\\s+)?${m[2]}\\s*=\\s*'([^']+)'`).exec(code)?.[1]);
    all.push({ label: `the listener in ${relOf(file)}`, only: only && code.split(/\bAccessDenied\w*|HTTP_(?:UNAUTHORIZED|FORBIDDEN)/)[0].includes(m[0]) ? only : null });
  }
  return (path) => all.find(l => !l.only || l.only === path)?.label || null;
}

const readable = (file) => { try { return parseYaml(readText(file) || ''); } catch { return null; } };
const listOf = (v) => v === null || v === undefined ? [] : Array.isArray(v) ? v : String(v).split(/\s*,\s*/);

/** The firewalls and access_control rules of security.yaml. */
function readAccess(files, config) {
  const own = files.filter(f => /(?:^|\/)(?:app\/)?config\/(?:packages\/(?:prod\/)?)?security\.(?:ya?ml|php|xml)$/.test(relOf(f)) && !isTestPath(relOf(f)));
  if (!own.length) return { of: () => null };
  const rules = [];
  const open = new Map();
  let lenient = false;
  let unread = null;
  for (const file of own) {
    const yaml = /\.ya?ml$/.test(file.name) ? readable(file) : null;
    // when@prod: what production adds or changes
    const all = [yaml ? yaml.security : /\.php$/.test(file.name) ? config.settings(file, 'security') : null, yaml?.['when@prod']?.security].filter(s => s && typeof s === 'object');
    if (!all.length) unread = relOf(file);
    for (const security of all) {
    if (security.access_decision_manager?.allow_if_all_abstain) lenient = true;
    for (const [name, wall] of Object.entries(security.firewalls || {})) if (wall && typeof wall === 'object') open.set(name, { ...open.get(name), ...wall });
    for (const rule of Array.isArray(security.access_control) ? security.access_control : []) if (rule && typeof rule === 'object') rules.push({ ...rule, path: config.text(rule.path) });
    }
  }
  const walls = [...open.values()].map(wall => ({ pattern: config.text(wall.pattern), off: wall.security === false, some: Boolean(wall.host || wall.methods || wall.request_matcher) }));
  const regex = (p) => safeRegex(String(p).replace(/([^\\][+*?}])\+/g, '$1')); // a++ is a+ here
  const first = (path, verb) => {
    let wall = null;
    for (const w of walls) { const fits = !w.pattern || regex(w.pattern).test(path); if (fits === null) return null; if (fits) { wall = w; break; } }
    if (!wall && walls.length) return { open: true }; // access_control belongs to a firewall
    if (wall?.off) return wall.some ? null : { open: true };
    for (const r of rules) {
      if (r.path) {
        const fits = regex(r.path).test(path);
        if (fits === null) return null;
        if (!fits) continue;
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
    lenient,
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
          if (re && !regex(`^(?:${re})$`).test(word)) return ['1', 'en', 'abc', 'en_US'].find(x => regex(`^(?:${re})$`).test(x)) || re.match(/\w+/)?.[0] || '1';
          some = true;
          return word;
        });
        return some || word === '1' ? out : null;
      };
      const tried = [...new Set([...words].map(fill).filter(Boolean))];
      const answers = tried.map(p => first(p, verb));
      if (answers.every(a => a?.roles)) return { auth: 'protected', evidence: `access_control ${answers[0].rule.path || ''} asks for ${answers[0].roles.join(' or ')}` };
      if (answers.every(a => a?.open)) return null;
      if (answers.every(a => a?.roles || a?.open)) return { auth: 'unknown', evidence: `access_control asks for a role at ${tried[answers.findIndex(a => a.roles)]}, but not at ${tried[answers.findIndex(a => a.open)]}` };
      return { auth: 'unknown', evidence: 'access_control in security.yaml decides by more than the path, or differently for some values of it' };
    }
  };
}

/** A route whose controller is not a class of the project */
const elsewhere = (controller) => controller && /^\\?Symfony\\Bundle\\FrameworkBundle\\Controller\\(?:Redirect|Template)Controller\b/.test(controller)
  ? { auth: 'unprotected', evidence: 'no auth check found' }
  : { auth: 'unknown', evidence: controller ? `its controller ${controller} was not found` : 'no controller is named for it' };
