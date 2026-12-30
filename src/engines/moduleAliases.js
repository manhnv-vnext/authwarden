import path from 'node:path';
import { readText } from '../utils/fileContext.js';

/**
 * Import specifiers that name a project file without "./": the "paths" and "baseUrl" of tsconfig.json,
 * and the packages of a monorepo by the name in their package.json.
 */

/** JSON with comments and trailing commas, as in tsconfig.json; null when it cannot be read. */
function parseJsonc(text) {
  if (!text) return null;
  const plain = text.replace(/"(?:\\.|[^"\\])*"|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, m => m[0] === '"' ? m : ' ');
  try {
    return JSON.parse(plain.replace(/"(?:\\.|[^"\\])*"|,(?=\s*[}\]])/g, m => m[0] === '"' ? m : ''));
  } catch {
    return null;
  }
}

const CONDITIONS = ['source', 'development', 'import', 'node', 'require', 'types', 'default'];

/** The file paths an "exports" target may name: a string, or the values of its conditions. */
function targetsOf(target) {
  if (typeof target === 'string') return [target];
  if (Array.isArray(target)) return target.flatMap(targetsOf);
  if (!target || typeof target !== 'object') return [];
  return CONDITIONS.filter(c => c in target).flatMap(c => targetsOf(target[c]));
}

export function createAliases(files) {
  const configs = new Map(); // directory -> { base, paths } of the nearest tsconfig.json, or null
  let packages = null;
  const unnamed = []; // package.json files without a name of their own

  const readConfig = (rel, depth = 0) => {
    const json = parseJsonc(readText(files.get(rel)));
    if (!json) return null;
    const dir = path.posix.dirname(rel);
    const options = json.compilerOptions || {};
    const base = options.baseUrl !== undefined ? path.posix.join(dir, options.baseUrl) : null;
    if (options.paths) return { base, paths: options.paths, root: base ?? dir };
    for (const parent of [].concat(json.extends || [])) {
      if (typeof parent !== 'string' || !parent.startsWith('.') || depth > 3) continue;
      const target = path.posix.join(dir, parent);
      const from = [target, `${target}.json`, `${target}/tsconfig.json`].find(t => files.has(t));
      const inherited = from ? readConfig(from, depth + 1) : null;
      if (inherited) return { ...inherited, base: base ?? inherited.base };
    }
    return base === null ? null : { base, paths: {}, root: base };
  };

  const configFor = (dir) => {
    if (configs.has(dir)) return configs.get(dir);
    const own = ['tsconfig.json', 'jsconfig.json'].map(n => path.posix.join(dir, n)).find(f => files.has(f));
    const found = (own && readConfig(own)) || (dir === '.' || dir === '/' ? null : configFor(path.posix.dirname(dir)));
    configs.set(dir, found);
    return found;
  };

  const packagesByName = () => {
    if (packages) return packages;
    packages = new Map();
    for (const [rel, file] of files) {
      if (path.posix.basename(rel) !== 'package.json' || rel.includes('node_modules/')) continue;
      const json = parseJsonc(readText(file));
      if (typeof json?.name === 'string' && !packages.has(json.name)) packages.set(json.name, { dir: path.posix.dirname(rel), json });
      else if (json && typeof json === 'object') unnamed.push({ json });
    }
    return packages;
  };

  let declared = null;
  /** Whether a package.json asks for this package; null when none does for `beside`, so that nothing can be said. */
  const isInstalled = (spec, beside) => {
    if (!declared) {
      declared = new Set();
      for (const { json } of [...packagesByName().values(), ...unnamed]) {
        for (const kind of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) for (const name of Object.keys(json[kind] || {})) declared.add(name);
      }
    }
    const nameOf = (s) => (s.match(/^(?:@[^/]+\/)?[^/]+/) || [''])[0];
    return declared.has(nameOf(beside)) ? declared.has(nameOf(spec)) : null;
  };

  /** Paths, without extension, that the specifier may name; the first that exists is the one meant. */
  const pathsOf = (dir, spec) => {
    const out = [];
    const config = configFor(dir);
    if (config) {
      const matches = Object.entries(config.paths).flatMap(([key, targets]) => {
        const star = key.indexOf('*');
        if (star === -1) return key === spec ? [{ length: Infinity, matched: '', targets }] : [];
        const tail = key.slice(star + 1);
        if (spec.length < key.length - 1 || !spec.startsWith(key.slice(0, star)) || !spec.endsWith(tail)) return [];
        return [{ length: star, matched: spec.slice(star, spec.length - tail.length), targets }];
      }).sort((a, b) => b.length - a.length);
      for (const { matched, targets } of matches) {
        for (const t of [].concat(targets)) if (typeof t === 'string') out.push(path.posix.join(config.root, t.replace('*', matched)));
      }
      if (config.base !== null && /^[\w@]/.test(spec)) out.push(path.posix.join(config.base, spec));
    }
    const name = (spec.match(/^(?:@[^/]+\/)?[^/]+/) || [])[0];
    const pkg = name ? packagesByName().get(name) : null;
    if (pkg) {
      const rest = spec.slice(name.length + 1);
      const { exports: exported, main, module, types } = pkg.json;
      const named = exported && typeof exported === 'object' && Object.keys(exported).some(k => k.startsWith('.'))
        ? Object.entries(exported).flatMap(([key, target]) => {
          const star = key.indexOf('*');
          const want = rest ? `./${rest}` : '.';
          if (star === -1) return key === want ? targetsOf(target) : [];
          const tail = key.slice(star + 1);
          return want.startsWith(key.slice(0, star)) && want.endsWith(tail) ? targetsOf(target).map(t => t.replace('*', want.slice(star, want.length - tail.length))) : [];
        })
        : rest ? [] : targetsOf(exported);
      const inPackage = rest ? [...named, rest, `src/${rest}`] : [...named, module, main, types, 'src/index', 'index'];
      // "main" often names the build output: dist/index.js is made from src/index.ts
      for (const t of inPackage) if (typeof t === 'string') out.push(...[t, t.replace(/^(?:\.\/)?(?:dist|build|lib)\//, 'src/')].map(x => path.posix.join(pkg.dir, x)));
    }
    return [...new Set(out)];
  };
  return { pathsOf, isInstalled };
}
