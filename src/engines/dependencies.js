import path from 'path';
import { readText, getLines } from '../utils/fileContext.js';

/**
 * Dependency extraction shared by the offline CVE scanner and the OSV.dev lookup.
 * Reads manifests and lockfiles and returns concrete package versions.
 */

const NPM_LOCKFILES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml']);
const LOCKFILES = new Set([...NPM_LOCKFILES, 'packages.lock.json', 'composer.lock', 'poetry.lock']);

/** Manifest and lockfile names that carry dependency versions. */
export const DEPENDENCY_FILES = new Set([
  'package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml',
  'requirements.txt', 'poetry.lock', 'go.mod', 'composer.json', 'composer.lock',
  'packages.lock.json', 'directory.packages.props', 'pom.xml'
]);

const EXACT_VERSION = /^\d+(?:\.\d+)*(?:[-+.][0-9A-Za-z.-]+)?$/;

const escapeRe = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// Findings and inline ignores are keyed by line, so a dependency has to land on the line that
// declares it, not the first line that merely contains its name ("ip" in a description, "flask"
// in "flask-cors"). Parsers that walk lines record the line themselves; JSON formats look up the
// quoted key.
function lineMatching(lines, regex, from = 0) {
  for (let i = Math.max(0, from); i < lines.length; i++) if (regex.test(lines[i])) return i + 1;
  return null;
}

function lineAtOffset(content, offset) {
  let line = 1;
  for (let i = 0; i < offset && i < content.length; i++) if (content.charCodeAt(i) === 10) line++;
  return line;
}

// A local directory replacement (./fork, ../x, /abs) has no registry version to look up
const LOCAL_GO_PATH = /^(?:\.{1,2}[\\/]|[\\/]|[A-Za-z]:[\\/])/;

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
  const keyLine = (key, from = 0, objectValue = false) => {
    const re = new RegExp(`"${escapeRe(key)}"\\s*:${objectValue ? '\\s*\\{' : ''}`);
    return lineMatching(lines, re, from) || lineMatching(lines, re) || 1;
  };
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
      // A lockfile next to the manifest is the source of truth; ranges are only a fallback
      const dir = path.dirname(file.path);
      const hasLock = allFiles.some(f => NPM_LOCKFILES.has(f.name.toLowerCase()) && path.dirname(f.path) === dir);
      if (!hasLock) {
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
        add('Packagist', p.name, p.version, {}, lineMatching(lines, new RegExp(`"name"\\s*:\\s*"${escapeRe(p.name)}"`)));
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
        add('PyPI', pkg, version, {}, pkg && lineMatching(lines, new RegExp(`^name\\s*=\\s*"${escapeRe(pkg)}"`)));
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
        if (group && artifact) add('Maven', `${group.trim()}:${artifact.trim()}`, version, { importName: artifact.trim() }, lineAtOffset(content, m.index + at));
      }
    } else if (file.ext === '.csproj' || name === 'directory.packages.props') {
      for (const m of content.matchAll(/<(?:PackageReference|PackageVersion)\b[^>]*>/gi)) {
        const inc = (m[0].match(/\bInclude=["']([^"']+)["']/i) || [])[1];
        let ver = (m[0].match(/\bVersion=["']([^"']+)["']/i) || [])[1];
        if (!ver && !m[0].endsWith('/>')) {
          const rest = content.slice(m.index + m[0].length, m.index + m[0].length + 300).split(/<\/Package(?:Reference|Version)>/i)[0];
          ver = (rest.match(/<Version>([^<]+)<\/Version>/i) || [])[1];
        }
        add('NuGet', inc, ver, {}, lineAtOffset(content, m.index));
      }
    }
  } catch {
    // malformed manifest: nothing to query
  }

  return deps;
}
