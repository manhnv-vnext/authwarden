import { getCode, readText } from '../../utils/fileContext.js';
import { parseYaml } from '../../utils/miniYaml.js';
import { relOf } from './jsSource.js';
import { joinUrl } from './report.js';

/**
 * API Platform (2 to 4) in a Symfony application: the operations that #[ApiResource] and #[Get], #[Post], ... make of
 * a class, and those written in YAML. Each comes with the texts of its `security` options and the classes that serve it.
 */
const OPERATION = /^(?:Get|GetCollection|Post|Put|Patch|Delete|HttpOperation|NotExposed)$/;
const VERB = { Get: 'GET', GetCollection: 'GET', Post: 'POST', Put: 'PUT', Patch: 'PATCH', Delete: 'DELETE' };
const SECURITY = ['security', 'securityPostDenormalize', 'securityPostValidation', 'access_control', 'security_post_denormalize', 'accessControl'];
const IRREGULAR = { person: 'people', child: 'children', man: 'men', woman: 'women', foot: 'feet', tooth: 'teeth', goose: 'geese', mouse: 'mice', index: 'indices', datum: 'data', criterion: 'criteria', medium: 'media' };
const SAME = /(?:news|equipment|information|species|series|fish|sheep|feedback|metadata|data|media|staff|police|software)$/;

const plural = (word) => word.replace(/[^_-]+$/, w => SAME.test(w) ? w : IRREGULAR[w] || (/(?:s|x|z|ch|sh)$/.test(w) ? `${w}es` : /[^aeiou]y$/.test(w) ? w.replace(/y$/, 'ies') : `${w}s`));
const snake = (name) => name.replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2').replace(/([a-z\d])([A-Z])/g, '$1_$2').toLowerCase();

export function readApiPlatform(files, php, attributesOf) {
  const out = [];
  const defaults = {};
  let dash = false;
  for (const f of files) {
    const rel = relOf(f).replace(/\\/g, '/');
    if (!/(?:^|\/)config\/(?:packages\/)?api_platform\.ya?ml$/.test(rel)) continue;
    let doc = null;
    try { doc = parseYaml(readText(f) || ''); } catch { continue; }
    const own = doc?.api_platform;
    if (own && typeof own === 'object') { Object.assign(defaults, own.defaults || {}); dash = /dash/.test(own.path_segment_name_generator || ''); }
  }

  /** A value of an attribute as plain data; undefined when it is not written out */
  const plain = (e, file) => {
    if (!e) return undefined;
    if (e.k === 'str') return e.v;
    if (e.k === 'arr') {
      if (!e.items.some(i => i.key)) return e.items.map(i => plain(i.value, file));
      return Object.fromEntries(e.items.map((i, n) => [i.key ? String(plain(i.key, file) ?? `?${n}`) : String(n), plain(i.value, file) ?? null]));
    }
    if (e.k === 'new') return operation(php.resolve(file, e.cls?.v || ''), e.args, file);
    if (e.k === 'bin' && e.op === '.') { const l = plain(e.l, file); const r = plain(e.r, file); return typeof l === 'string' && typeof r === 'string' ? l + r : undefined; }
    if (e.k === 'name') return /^(?:true|false)$/i.test(e.v) ? /^true$/i.test(e.v) : e.v === 'null' ? null : undefined;
    if (e.k !== 'const') return undefined;
    const full = e.cls?.k === 'name' ? php.resolve(file, e.cls.v) : '';
    if (e.name === 'class') return full;
    const v = php.classOf(full, file)?.consts.get(e.name);
    return v?.k === 'str' ? v.v : /^METHOD_\w+$/.test(e.name) ? e.name.slice(7) : undefined;
  };
  const operation = (full, args, file) => {
    const set = { type: full.split('\\').pop() };
    // The path is the first parameter of an operation
    args.forEach((a, i) => { if (a.name || i === 0) { const key = a.name || (set.type === 'ApiResource' && /Annotation\\/.test(full) ? 'description' : set.type === 'HttpOperation' ? 'method' : 'uriTemplate'); const v = plain(a.e, file); set[key] = v === undefined ? { unread: true } : v; } });
    return set;
  };

  const idOf = (cls) => {
    const code = getCode(cls.file).slice(cls.at);
    const named = /#\[[^;{]*?\bidentifier\s*:\s*true\b[^;{]*?\$(\w+)/.exec(code) || /#\[(?:ORM\\)?Id\b[^;{]*?\$(\w+)/.exec(code);
    return named && !/#\[[^;{]*?\bidentifier\s*:\s*false\b/.test(code) ? named[1] : /#\[[^;{]*?\bidentifier\s*:\s*true\b[^;{]*?\$(\w+)/.exec(code)?.[1] || 'id';
  };

  /** Operations of API Platform 2: ['get', 'post' => ['security' => ...], 'publish' => ['method' => 'POST', 'path' => ...]] */
  const older = (list, kind) => (Array.isArray(list) ? list.map(n => [n, {}]) : Object.entries(list || {}).map(([k, v]) => (/^\d+$/.test(k) ? [v, {}] : [k, v || {}])))
    .filter(([n]) => typeof n === 'string').map(([name, o]) => ({ ...o, type: 'HttpOperation', item: kind === 'item', method: o.method || name.toUpperCase(), uriTemplate: o.path ?? o.route ?? undefined, routeName: o.route_name }));

  const emit = (cls, resource, list, at, file) => {
    const attributes = resource.attributes && typeof resource.attributes === 'object' ? resource.attributes : {};
    const inherit = { ...defaults, ...attributes, ...Object.fromEntries(Object.entries(resource).filter(([, v]) => v !== null)) };
    const enumerated = cls.kind === 'enum';
    const id = idOf(cls);
    const base = plural(snake(typeof inherit.shortName === 'string' ? inherit.shortName : cls.name));
    const segment = dash ? base.replace(/_/g, '-') : base;
    for (const o of list || (enumerated ? ['GetCollection', 'Get'] : ['GetCollection', 'Post', 'Get', 'Patch', 'Delete']).map(type => ({ type }))) {
      if (!o || typeof o !== 'object' || !OPERATION.test(o.type || '') || o.type === 'NotExposed' || o.routeName) continue;
      const verb = VERB[o.type] || (typeof o.method === 'string' ? o.method.toUpperCase() : 'GET');
      const item = o.item ?? !/^(?:GetCollection|Post)$/.test(o.type);
      const template = o.uriTemplate ?? inherit.uriTemplate;
      if (template?.unread) continue;
      const front = o.routePrefix ?? o.route_prefix ?? inherit.routePrefix ?? inherit.route_prefix ?? '';
      const path = joinUrl(typeof front === 'string' ? front : '', String(template ?? `/${segment}${item ? `/{${id}}` : ''}`).replace(/\.?\{\._format\}|\.\{_format\}/g, ''));
      const security = SECURITY.map(k => o[k] ?? inherit[k]).filter(v => v !== undefined && v !== null);
      const served = [['controller', '__invoke'], ['processor', 'process'], ['provider', 'provide']].map(([k, method]) => ({ kind: k, name: o[k] ?? inherit[k], method })).filter(s => typeof s.name === 'string');
      out.push({ cls, file, at: o.at ?? at, verb, path, item, security, served });
    }
  };

  const listOf = (v) => (Array.isArray(v) ? v : v && typeof v === 'object' && !v.unread ? Object.values(v) : null);
  for (const all of php.classes.values()) for (const c of all) {
    if (!/ApiPlatform\\/.test(php.open(c.file).text)) continue;
    const cls = php.classOf(c.full, c.file);
    if (!cls) continue;
    const resources = [];
    for (const a of attributesOf(c.file, cls.at, cls.attributes)) {
      const full = php.resolve(c.file, a.name).replace(/^\\/, '');
      if (!/^ApiPlatform\\(?:Metadata|Core\\Annotation)\\/.test(full)) continue;
      const set = { ...operation(full, a.args, c.file), at: a.at };
      if (set.type === 'ApiResource') {
        const v2 = 'collectionOperations' in set || 'itemOperations' in set || /Core\\/.test(full);
        const ops = v2 ? [...older(set.collectionOperations ?? ['get', 'post'], 'collection'), ...older(set.itemOperations ?? ['get', 'put', 'patch', 'delete'], 'item')] : set.operations === undefined ? null : listOf(set.operations) || [];
        resources.push({ set, ops });
      } else if (OPERATION.test(set.type)) {
        const last = resources[resources.length - 1];
        if (last) (last.ops ||= []).push(set); else resources.push({ set: {}, ops: [set], alone: true });
      }
    }
    for (const r of resources) emit(cls, r.set, r.ops, r.set.at ?? cls.at, c.file);
  }

  // resources: { App\Entity\Book: { operations: { ApiPlatform\Metadata\Get: { security: ... } } } }
  for (const f of files) {
    if (!/\.ya?ml$/.test(f.name) || !/ApiPlatform\\Metadata\\/.test(readText(f) || '')) continue;
    let doc = null;
    try { doc = parseYaml(readText(f)); } catch { continue; }
    const resources = doc?.resources && typeof doc.resources === 'object' ? doc.resources : {};
    for (const [full, given] of Object.entries(resources)) {
      const cls = php.classOf(full.replace(/^\\/, ''), null);
      if (!cls) continue;
      const line = (readText(f).split('\n').findIndex(l => l.includes(full)) + 1) || 1;
      for (const set of Array.isArray(given) ? given : [given || {}]) {
        const ops = set.operations && typeof set.operations === 'object' ? Object.entries(set.operations).map(([k, v]) => ({ ...v, type: String(v?.class || k).split('\\').pop() })) : null;
        const before = out.length;
        emit(cls, set, ops, 0, f);
        for (const o of out.slice(before)) o.line = line;
      }
    }
  }
  return out;
}

/**
 * What an expression of the security component says to somebody who is not signed in: 'no', 'yes' or null.
 * is_granted('ROLE_USER') and object.owner == user; `sure(name)`: object.name is never null, so it is not equal to nobody.
 */
export function expressionAnswer(text, granted, sure = () => false) {
  const split = (s, words) => {
    const parts = [];
    let depth = 0;
    let quote = null;
    let from = 0;
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (quote) { if (ch === '\\') i++; else if (ch === quote) quote = null; continue; }
      if (ch === '"' || ch === "'") { quote = ch; continue; }
      if ('([{'.includes(ch)) depth++;
      else if (')]}'.includes(ch)) depth--;
      const m = depth === 0 && words.exec(s.slice(i));
      if (m && (/\W/.test(m[0][0]) || !/\w/.test(s[i - 1] || ' '))) { parts.push(s.slice(from, i)); i += m[0].length - 1; from = i + 1; }
    }
    return [...parts, s.slice(from)];
  };
  const ask = (raw) => {
    const s = raw.trim();
    if (split(s, /^\?/).length > 1) return null;
    const either = split(s, /^(?:\|\||or\b)/);
    if (either.length > 1) { const all = either.map(ask); return all.includes('yes') ? 'yes' : all.every(a => a === 'no') ? 'no' : null; }
    const both = split(s, /^(?:&&|and\b)/);
    if (both.length > 1) { const all = both.map(ask); return all.includes('no') ? 'no' : all.every(a => a === 'yes') ? 'yes' : null; }
    if (s[0] === '(' && split(s, /^\)/).length === 1 && s.endsWith(')') && closes(s)) return ask(s.slice(1, -1));
    const grant = /^is_granted\(\s*(['"])([\w.:-]+)\1\s*(?:,[\s\S]*)?\)$/.exec(s);
    if (grant && closes(s.slice(10))) return granted(grant[2]);
    if (/^(?:is_authenticated|is_fully_authenticated|is_remember_me)\(\)$/.test(s)) return 'no';
    if (/^true$/i.test(s)) return 'yes';
    if (/^false$/i.test(s) || /^user(?:\s*!==?\s*null)?$/.test(s) || /^null\s*!==?\s*user$/.test(s)) return 'no';
    // object.owner == user, user === object.getOwner(), object == user
    const m = /^(object)(?:\.(\w+)(?:\(\))?)?\s*===?\s*user$/.exec(s) || /^user\s*===?\s*(object)(?:\.(\w+)(?:\(\))?)?$/.exec(s);
    if (m) return !m[2] || sure(m[2].replace(/^get(?=[A-Z])/, '').replace(/^[A-Z]/, x => x.toLowerCase())) ? 'no' : null;
    return null;
  };
  const closes = (s) => { let depth = 0; for (let i = 0; i < s.length; i++) { if (s[i] === '(') depth++; else if (s[i] === ')' && --depth === 0) return i === s.length - 1; } return false; };
  return ask(text);
}
