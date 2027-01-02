import { isTestPath, readText } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';
import { jvmNames, relaxed, springSettings } from './jvmSource.js';

/** What the engines for Java and Kotlin share: modules, settings, placeholders in paths, inheritance, web.xml. */
export function createJvmProject(files, own, ctx) {
  const project = ctx.project;
  // A module is a folder with its own build file
  const moduleDirs = project?.springModuleDirs?.length ? project.springModuleDirs : null;
  const known = new Map();
  const find = (rel) => {
    if (!moduleDirs) return rel.includes('/src/') ? rel.slice(0, rel.indexOf('/src/')) : '';
    return moduleDirs.filter(d => d === '' || rel.startsWith(`${d}/`)).sort((a, b) => b.length - a.length)[0] ?? '';
  };
  const moduleOf = (rel) => { if (!known.has(rel)) known.set(rel, find(rel)); return known.get(rel); };
  const names = jvmNames(own, moduleOf);
  const { typeNamed } = names;
  const perModule = (make) => { const made = new Map(); return (file) => { const m = moduleOf(relOf(file)); if (!made.has(m)) made.set(m, make(m)); return made.get(m); }; };

  // The settings of the nearest folder around a file that has some: app/src/main/resources/application.yml is for app/
  const configs = new Map();
  for (const f of files) {
    const r = relOf(f);
    if (!/^(?:application|bootstrap)\.(?:ya?ml|properties)$/.test(r.split('/').pop()) || isTestPath(r)) continue;
    const root = r.replace(/(?:^|\/)src\/.*$|(?:^|\/)(?:resources\/|config\/)?[^/]+$/, '');
    configs.set(root, [...(configs.get(root) || []), f]);
  }
  const roots = [...configs.keys()].sort((x, y) => y.length - x.length);
  const read = new Map();
  const settings = (file) => {
    const root = roots.find(d => d === '' || relOf(file).startsWith(`${d}/`));
    if (root === undefined) return new Map();
    if (!read.has(root)) read.set(root, springSettings(configs.get(root)));
    return read.get(root);
  };
  /** A key as every application of the project sets it: a library module has no settings of its own. */
  const anySetting = (key) => roots.map(root => { if (!read.has(root)) read.set(root, springSettings(configs.get(root))); return read.get(root).get(relaxed(key)); }).filter(v => v !== undefined);
  /** The value of a switch: "${X:false}" stands for its default, and `null` for one that is only known when it runs. */
  const switchOf = (value) => { const m = /^\s*\$\{\s*[^:{}]+(?::([^{}]*))?\}\s*$/.exec(value ?? ''); return m ? m[1]?.trim() ?? null : /\$\{/.test(value ?? '') ? null : value; };
  const setting = (file, key) => settings(file).get(relaxed(key));

  /** "${api.prefix:/v1}/users" with the settings of the module; a value that is not there stays as {api.prefix}. */
  const filled = (text, file) => {
    let sure = true;
    const out = text.replace(/\$\{\s*([\w.-]+)\s*(?::([^{}]*))?\}/g, (all, key, preset) => { const v = setting(file, key) ?? preset; if (v === undefined || /\$\{/.test(v)) { sure = false; return `{${key}}`; } return v; });
    return { path: plain(out), known: sure };
  };

  /** Whether a type carries one of the annotations, itself or through a composed annotation of the project. */
  const carries = (annotations, wanted, file, depth = 0) => annotations.some(a => {
    if (wanted.test(a.name)) return true;
    const t = depth < 4 ? typeNamed(a.name, file) : null;
    return t?.kind === 'annotation' && carries(t.annotations, wanted, t.file, depth + 1);
  });

  /** A type and everything it inherits from, nearest first. */
  const lineage = (type, seen = new Set()) => {
    if (seen.has(type) || seen.size > 30) return [];
    seen.add(type);
    return [type, ...type.supers.flatMap(s => { const t = typeNamed(s.name, type.file); return t ? lineage(t, seen) : []; })];
  };

  return { names, moduleOf, perModule, settings, setting, anySetting, switchOf, filled, carries, lineage };
}

/** {id:[0-9]{3}} and {id : .+} -> {id}: a regular expression in a path variable. */
export function plain(text) {
  if (!/\{\s*[\w.-]+\s*[:}]/.test(text)) return text;
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const m = text.slice(i).match(/^\{\s*([\w.-]+)\s*[:}]/);
    if (!m) { out += text[i]; continue; }
    let depth = 0;
    let j = i;
    for (; j < text.length; j++) { if (text[j] === '\\') j++; else if (text[j] === '{') depth++; else if (text[j] === '}' && --depth === 0) break; }
    out += `{${m[1]}}`;
    i = j;
  }
  return out;
}


const inner = (text, tag) => [...text.matchAll(new RegExp(`<(?:\\w+:)?${tag}\\b[^>]*>([\\s\\S]*?)</(?:\\w+:)?${tag}>`, 'g'))].map(m => m[1].trim());

/**
 * The web.xml of a module:
 * { servlets: [{ name, cls, params, patterns }], filters: [{ cls, patterns, servlets }], constraints: [{ patterns, methods, omitted, roles }] }
 */
export function readWebXml(file) {
  const text = String(readText(file) ?? '').replace(/<!--[\s\S]*?-->/g, '');
  const one = (t, tag) => inner(t, tag)[0] || '';
  const params = (t) => new Map(inner(t, 'init-param').map(p => [one(p, 'param-name'), one(p, 'param-value')]));
  const maps = inner(text, 'servlet-mapping').map(m => ({ name: one(m, 'servlet-name'), patterns: inner(m, 'url-pattern') }));
  const filterMaps = inner(text, 'filter-mapping').map(m => ({ name: one(m, 'filter-name'), patterns: inner(m, 'url-pattern'), servlets: inner(m, 'servlet-name') }));
  const servlets = inner(text, 'servlet').map(s => { const name = one(s, 'servlet-name'); return { name, cls: one(s, 'servlet-class'), params: params(s), patterns: maps.filter(m => m.name === name).flatMap(m => m.patterns) }; });
  for (const m of maps) if (!servlets.some(s => s.name === m.name)) servlets.push({ name: m.name, cls: m.name, params: new Map(), patterns: m.patterns });
  const filters = inner(text, 'filter').flatMap(f => { const name = one(f, 'filter-name'); return filterMaps.filter(m => m.name === name).map(m => ({ cls: one(f, 'filter-class'), patterns: m.patterns, servlets: m.servlets })); });
  const constraints = inner(text, 'security-constraint').map(c => ({
    patterns: inner(c, 'url-pattern'),
    methods: inner(c, 'http-method'),
    omitted: inner(c, 'http-method-omission'),
    roles: /<(?:\w+:)?auth-constraint\b/.test(c)
  }));
  const context = new Map(inner(text, 'context-param').map(p => [one(p, 'param-name'), one(p, 'param-value')]));
  return { file, servlets, filters, constraints, context };
}

/** Whether a servlet pattern covers a path: /api/*, *.do, /exact or /. */
export function servletMatches(pattern, path) {
  if (pattern === '/*' || pattern === '/') return true;
  if (pattern.endsWith('/*')) return path === pattern.slice(0, -2) || path.startsWith(pattern.slice(0, -1));
  if (pattern.startsWith('*.')) return path.endsWith(pattern.slice(1));
  return path === pattern;
}
