import path from 'path';
import { readText, getLines } from '../utils/fileContext.js';

/**
 * Dependency extraction shared by the offline CVE scanner and the OSV.dev lookup.
 * Reads manifests and lockfiles and returns concrete package versions.
 */

const NPM_LOCKFILES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock']);
const LOCKFILES = new Set([...NPM_LOCKFILES, 'packages.lock.json', 'composer.lock', 'poetry.lock']);

/** Manifest and lockfile names that carry dependency versions. */
export const DEPENDENCY_FILES = new Set([
  'package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock',
  'requirements.txt', 'poetry.lock', 'go.mod', 'composer.json', 'composer.lock',
  'packages.lock.json', 'directory.packages.props', 'pom.xml'
]);

const EXACT_VERSION = /^\d+(?:\.\d+)*(?:[-+.][0-9A-Za-z.-]+)?$/;

// Findings and inline ignores are keyed by line, so a dependency has to land on the line that
// declares it, not the first line that merely contains its name ("ip" in a description, "flask"
// in "flask-cors"). Parsers that walk lines record the line themselves; JSON formats look up the
// quoted key.

/** First index in an ascending array whose value is >= target. */
function lowerBoundIndex(sorted, target) {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (sorted[mid] < target) lo = mid + 1; else hi = mid;
  }
  return lo;
}

/** Line number of an offset, from the newline offsets collected once per file. */
function lineIndexer(content) {
  const breaks = [];
  for (let i = content.indexOf('\n'); i !== -1; i = content.indexOf('\n', i + 1)) breaks.push(i);
  return (offset) => lowerBoundIndex(breaks, offset) + 1;
}

/**
 * Every JSON key and the lines it appears on, built in one pass. A lockfile with thousands of
 * packages used to be searched line by line once per package (quadratic: seconds on monorepos).
 * Returns key -> [{ idx (0-based line), object (value opens an object) }] in line order.
 */
function jsonKeyIndex(lines) {
  const index = new Map();
  lines.forEach((line, idx) => {
    for (const m of line.matchAll(/"((?:[^"\\]|\\.)*)"\s*:(\s*\{)?/g)) {
      if (!index.has(m[1])) index.set(m[1], []);
      index.get(m[1]).push({ idx, object: Boolean(m[2]) });
    }
  });
  return index;
}

// A local directory replacement (./fork, ../x, /abs) has no registry version to look up
const LOCAL_GO_PATH = /^(?:\.{1,2}[\\/]|[\\/]|[A-Za-z]:[\\/])/;

/** Matches a `workspaces` entry of package.json: apps/*, packages/**, tools/cli. */
function workspaceGlob(pattern) {
  const source = pattern.replace(/^\.?\/+|\/+$/g, '').replace(/[.+^$()|[\]\\]/g, '\\$&')
    .replace(/\{([^{}]*)\}/g, (_, list) => `(?:${list.split(',').join('|')})`)
    .replace(/\*\*\/|\*\*|\*/g, (m) => (m === '**/' ? '(?:.*/)?' : m === '**' ? '.*' : '[^/]*'))
    .replace(/(?<!\()\?(?!:)/g, '[^/]');
  return new RegExp(`^${source}$`);
}

/** Folders that `workspaces` in the package.json next to a lockfile covers: (folder) => boolean. */
function declaredWorkspaces(lockFile, allFiles) {
  const dir = path.dirname(lockFile.path);
  const manifest = allFiles.find(f => f.name.toLowerCase() === 'package.json' && path.dirname(f.path) === dir);
  const declared = manifest ? JSON.parse(readText(manifest)).workspaces : null;
  const patterns = (Array.isArray(declared) ? declared : declared?.packages || []).filter(p => typeof p === 'string');
  const include = patterns.filter(p => !p.startsWith('!')).map(workspaceGlob);
  const exclude = patterns.filter(p => p.startsWith('!')).map(p => workspaceGlob(p.slice(1)));
  return (folder) => include.some(re => re.test(folder)) && !exclude.some(re => re.test(folder));
}

/** Folders whose dependencies a lockfile resolves besides its own: (folder relative to the lockfile) => boolean. */
function readWorkspaces(lockFile, allFiles) {
  const name = lockFile.name.toLowerCase();
  const content = readText(lockFile) || '';
  const folders = new Set();
  if (name === 'package-lock.json') {
    for (const key of Object.keys(JSON.parse(content).packages || {})) if (key && !/(?:^|\/)node_modules\//.test(key)) folders.add(key);
  } else if (name === 'yarn.lock') {
    if (!/^__metadata:/m.test(content)) return declaredWorkspaces(lockFile, allFiles); // v1 does not list them
    for (const m of content.matchAll(/^ {2}resolution: "[^"\n]*@workspace:([^"\n]+)"/gm)) folders.add(m[1]);
  } else {
    // pnpm: `  apps/web:` under importers    bun: `    "apps/web": {` under workspaces
    const [section, entry] = name === 'bun.lock'
      ? [/^ {2}"workspaces"\s*:/, /^ {4}"([^"]+)"\s*:\s*\{/]
      : [/^importers:/, /^ {2}['"]?([^\s'"][^'"]*?)['"]?:/];
    const sibling = name === 'bun.lock' ? /^ {2}\S/ : /^\S/;
    let inside = false;
    for (const line of getLines(lockFile)) {
      if (sibling.test(line)) inside = section.test(line);
      else if (inside && entry.test(line)) folders.add(line.match(entry)[1]);
    }
  }
  return (folder) => folders.has(folder);
}

const workspacesCache = new WeakMap();

/**
 * True when a lockfile resolves the dependencies of this package.json: one in the same folder, or
 * one further up that lists the folder as a workspace. A manifest that only sits below someone
 * else's lockfile (an example, a template) is not covered, and its ranges are still checked.
 */
function hasNpmLock(manifest, allFiles) {
  const dir = path.dirname(manifest.path);
  return allFiles.some(lock => {
    if (!NPM_LOCKFILES.has(lock.name.toLowerCase())) return false;
    const folder = path.relative(path.dirname(lock.path), dir).split(path.sep).join('/');
    if (folder === '') return true;
    if (folder.startsWith('..') || path.isAbsolute(folder)) return false;
    if (!workspacesCache.has(lock)) {
      let covers = () => false;
      try { covers = readWorkspaces(lock, allFiles); } catch { /* unreadable lockfile: it covers nothing */ }
      workspacesCache.set(lock, covers);
    }
    return workspacesCache.get(lock)(folder);
  });
}

/**
 * Dependencies with a concrete version declared in a manifest or lockfile.
 * Returns [{ ecosystem, name, version, line, declaredRange? }] using OSV ecosystem names.
 */
export function extractDependencies(file, allFiles = []) {
  const name = file.name.toLowerCase();
  const content = readText(file);
  if (content === null) return [];
  const deps = [];
  const lines = getLines(file);
  // "name": as a JSON key (optionally only where it opens an object), searched from a parent's line
  let keys = null;
  const keyLine = (key, from = 0, objectValue = false) => {
    keys ||= jsonKeyIndex(lines);
    const hits = (keys.get(key) || []).filter(h => !objectValue || h.object);
    if (hits.length === 0) return 1;
    let lo = 0;
    let hi = hits.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (hits[mid].idx < from) lo = mid + 1; else hi = mid;
    }
    return (hits[lo] || hits[0]).idx + 1;
  };
  // Line of the first `name = "x"` entry per package, indexed once per file
  let names = null;
  const nameLine = (regex, value) => {
    if (!names) {
      names = new Map();
      lines.forEach((line, idx) => {
        const m = line.match(regex);
        if (m && !names.has(m[1])) names.set(m[1], idx + 1);
      });
    }
    return names.get(value) || null;
  };
  let offsetLine = null;
  const lineAtOffset = (offset) => (offsetLine ||= lineIndexer(content))(offset);
  const add = (ecosystem, pkg, version, extra = {}, line) => {
    const v = String(version || '').trim().replace(/^v/, '');
    if (!pkg || !EXACT_VERSION.test(v)) return;
    deps.push({ ecosystem, name: pkg, version: v, line: line || keyLine(pkg), locked: LOCKFILES.has(name), ...extra });
  };
  // A manifest key is looked up from its section's line, so "test" in scripts is not taken for a dependency
  const sectionKeyLine = (manifest, sections, dep) => {
    const section = [...sections].reverse().find(sec => manifest[sec] && Object.hasOwn(manifest[sec], dep));
    return keyLine(dep, section ? keyLine(section, 0, true) : 0);
  };
  // "^1.2.3" / "~1.2" / ">=1.2.3 <2" -> lowest admissible version; an upper bound alone says nothing
  const lowerBound = (spec) => {
    const s = String(spec).trim();
    if (/^[<*xX]|\|\||^latest$|^[a-z]+:/i.test(s)) return null;
    return s.replace(/^[\^~>=\s]+/, '').split(/[\s,]/)[0];
  };

  try {
    if (name === 'package-lock.json') {
      const lock = JSON.parse(content);
      if (lock.packages) {
        for (const [pkgPath, info] of Object.entries(lock.packages)) {
          if (!pkgPath || !info || info.link) continue;
          add('npm', pkgPath.replace(/^.*node_modules\//, ''), info.version, {}, keyLine(pkgPath, 0, true));
        }
      } else if (lock.dependencies) {
        // v1 nests copies that could not be hoisted under their parent's own "dependencies"
        const walk = (tree, from) => {
          for (const [dep, info] of Object.entries(tree || {})) {
            if (!info || typeof info !== 'object') continue;
            const line = keyLine(dep, from, true);
            add('npm', dep, info.version, {}, line);
            if (info.dependencies && typeof info.dependencies === 'object') walk(info.dependencies, line);
          }
        };
        walk(lock.dependencies, 0);
      }
    } else if (name === 'package.json') {
      // The lockfile that covers the manifest is the source of truth; ranges are only a fallback
      if (!hasNpmLock(file, allFiles)) {
        const pkg = JSON.parse(content);
        for (const [dep, spec] of Object.entries({ ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) })) {
          if (typeof spec !== 'string') continue;
          add('npm', dep, lowerBound(spec), { declaredRange: spec }, sectionKeyLine(pkg, ['dependencies', 'devDependencies'], dep));
        }
      }
    } else if (name === 'packages.lock.json') {
      const lock = JSON.parse(content);
      for (const group of Object.values(lock.dependencies || {})) {
        for (const [dep, info] of Object.entries(group || {})) add('NuGet', dep, info?.resolved || info?.version);
      }
    } else if (name === 'composer.json') {
      const dir = path.dirname(file.path);
      const hasLock = allFiles.some(f => f.name.toLowerCase() === 'composer.lock' && path.dirname(f.path) === dir);
      if (!hasLock) {
        const comp = JSON.parse(content);
        for (const [dep, spec] of Object.entries({ ...(comp.require || {}), ...(comp['require-dev'] || {}) })) {
          if (typeof spec !== 'string' || !dep.includes('/')) continue;
          add('Packagist', dep, lowerBound(spec), { declaredRange: spec }, sectionKeyLine(comp, ['require', 'require-dev'], dep));
        }
      }
    } else if (name === 'composer.lock') {
      const lock = JSON.parse(content);
      for (const p of [...(lock.packages || []), ...(lock['packages-dev'] || [])]) {
        if (typeof p?.name !== 'string') continue;
        add('Packagist', p.name, p.version, {}, nameLine(/"name"\s*:\s*"([^"]+)"/, p.name));
      }
    } else if (name === 'yarn.lock') {
      // v1:    lodash@^4.17.15:            \n  version "4.17.15"
      // berry: "lodash@npm:^4.17.15":      \n  version: 4.17.15
      let current = null;
      let currentLine = 1;
      lines.forEach((line, idx) => {
        if (/^\S/.test(line) && line.trimEnd().endsWith(':') && !line.startsWith('#') && !line.startsWith('__metadata')) {
          const spec = line.split(',')[0].trim().replace(/:$/, '').replace(/^["']|["']$/g, '');
          const at = spec.lastIndexOf('@');
          current = at > 0 && !/@(?:workspace|patch|file|link|portal):/.test(spec) ? spec.slice(0, at) : null;
          const alias = spec.match(/@npm:((?:@[^/@]+\/)?[^/@]+)@/);
          if (current && alias) current = alias[1];
          currentLine = idx + 1;
        } else if (current) {
          const m = line.match(/^\s+version:?\s+"?([^"\s]+)"?/);
          if (m) {
            add('npm', current, m[1], {}, currentLine);
            current = null;
          }
        }
      });
    } else if (name === 'bun.lock') {
      // "lodash": ["lodash@4.17.15", "", {}, "sha512-..."],   nested copies: "parent/lodash": [...]
      const seen = new Set();
      lines.forEach((line, idx) => {
        const m = line.match(/^ {4}"[^"]+"\s*:\s*\["((?:@[^/@"]+\/)?[^/@"]+)@(\d[^"]*)"/);
        if (m && !seen.has(m[1] + '@' + m[2])) {
          seen.add(m[1] + '@' + m[2]);
          add('npm', m[1], m[2], {}, idx + 1);
        }
      });
    } else if (name === 'pnpm-lock.yaml') {
      // v5: /lodash/4.17.15:   v6: /lodash@4.17.15(peer@1):   v9: lodash@4.17.15: (also repeated under snapshots:)
      const seen = new Set();
      let inPackages = false;
      lines.forEach((line, idx) => {
        if (/^\S/.test(line)) {
          inPackages = /^packages:\s*$/.test(line);
          return;
        }
        if (!inPackages) return;
        const m = line.match(/^ {2}['"]?\/?((?:@[^/@\s'"]+\/)?[^/@\s'"]+)[@/](\d[^_(:'"\s]*)(?:_[^:'"\s]*)?(?:\([^)]*\))*['"]?:\s*$/);
        if (m && !seen.has(m[1] + '@' + m[2])) {
          seen.add(m[1] + '@' + m[2]);
          add('npm', m[1], m[2], {}, idx + 1);
        }
      });
    } else if (name === 'poetry.lock') {
      for (const block of content.split(/^\[\[package\]\]\s*$/m).slice(1)) {
        const pkg = (block.match(/^name\s*=\s*"([^"]+)"/m) || [])[1];
        const version = (block.match(/^version\s*=\s*"([^"]+)"/m) || [])[1];
        add('PyPI', pkg, version, {}, pkg && nameLine(/^name\s*=\s*"([^"]+)"/, pkg));
      }
    } else if (name === 'requirements.txt') {
      lines.forEach((line, idx) => {
        const m = line.split('#')[0].trim().match(/^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*==\s*([^\s;]+)/);
        if (m) add('PyPI', m[1], m[2], {}, idx + 1);
      });
    } else if (name === 'go.mod') {
      // Only require entries are dependencies: exclude/retract name versions the build refuses, and
      // the left side of a replace names what gets swapped out, so neither is ever compiled in.
      const required = [];
      const replaces = [];
      let block = null;
      lines.forEach((raw, idx) => {
        const line = raw.replace(/\/\/.*$/, '').trim();
        if (!line) return;
        let directive = block;
        let body = line;
        if (block) {
          if (line === ')') {
            block = null;
            return;
          }
        } else {
          const d = line.match(/^(require|exclude|replace|retract)(?:\s+|(?=\())(.*)$/);
          if (!d) return;
          directive = d[1];
          body = d[2].trim();
          if (body.startsWith('(')) {
            block = directive;
            body = body.slice(1).trim();
            if (!body) return;
          }
        }
        if (directive === 'require') {
          const m = body.match(/^(\S+)\s+(v\d\S*)/);
          if (m) required.push({ path: m[1], version: m[2], line: idx + 1 });
        } else if (directive === 'replace') {
          const m = body.match(/^(\S+)(?:\s+(v\S+))?\s*=>\s*(\S+)(?:\s+(v\S+))?/);
          if (m) replaces.push({ from: m[1], fromVersion: m[2], to: m[3], toVersion: m[4], line: idx + 1 });
        }
      });
      const goVersion = (v) => v.replace(/\+incompatible$/, '');
      for (const req of required) {
        // A versioned replace beats a blanket one for the same module, as in the go command
        const swap = replaces.find(r => r.from === req.path && r.fromVersion === req.version) ||
          replaces.find(r => r.from === req.path && !r.fromVersion);
        if (swap && swap.toVersion && !LOCAL_GO_PATH.test(swap.to)) add('Go', swap.to, goVersion(swap.toVersion), {}, swap.line);
        else add('Go', req.path, goVersion(req.version), {}, req.line);
      }
    } else if (name === 'pom.xml') {
      const props = new Map();
      const propsBlock = (content.match(/<properties>([\s\S]*?)<\/properties>/i) || [])[1] || '';
      for (const p of propsBlock.matchAll(/<([\w.-]+)>([^<]+)<\/\1>/g)) props.set(p[1], p[2].trim());
      for (const m of content.matchAll(/<dependency>([\s\S]*?)<\/dependency>/gi)) {
        const group = (m[1].match(/<groupId>([^<]+)<\/groupId>/i) || [])[1];
        const artifact = (m[1].match(/<artifactId>([^<]+)<\/artifactId>/i) || [])[1];
        let version = (m[1].match(/<version>([^<]+)<\/version>/i) || [])[1];
        const ref = version && version.trim().match(/^\$\{([\w.-]+)\}$/);
        if (ref) version = props.get(ref[1]);
        const at = Math.max(0, m[0].search(/<artifactId>/i));
        if (group && artifact) add('Maven', `${group.trim()}:${artifact.trim()}`, version, { importName: artifact.trim() }, lineAtOffset(m.index + at));
      }
    } else if (file.ext === '.csproj' || name === 'directory.packages.props') {
      for (const m of content.matchAll(/<(?:PackageReference|PackageVersion)\b[^>]*>/gi)) {
        const inc = (m[0].match(/\bInclude=["']([^"']+)["']/i) || [])[1];
        let ver = (m[0].match(/\bVersion=["']([^"']+)["']/i) || [])[1];
        if (!ver && !m[0].endsWith('/>')) {
          const rest = content.slice(m.index + m[0].length, m.index + m[0].length + 300).split(/<\/Package(?:Reference|Version)>/i)[0];
          ver = (rest.match(/<Version>([^<]+)<\/Version>/i) || [])[1];
        }
        add('NuGet', inc, ver, {}, lineAtOffset(m.index));
      }
    }
  } catch {
    // malformed manifest: nothing to query
  }

  return deps;
}
