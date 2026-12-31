import fs from 'fs';
import path from 'path';
import { runScan } from '../index.js';
import { loadConfig } from '../utils/config.js';
import { isTestSource, decode, isPacked, getCode, fileOfText } from '../utils/fileContext.js';
import { matchesPathPattern } from '../utils/fileWalker.js';
import { changedSince, createRefSnapshot, createStagedSnapshot } from '../utils/git.js';

/**
 * Scans the commit where the branch left `ref`, and what is there now: the working tree, or with `staged` the index.
 * The settings, the custom rules and .gitignore are those of the commit, unless `given` ({ config, dir }) names others:
 * a change cannot loosen the check it has to pass.
 *
 * Returns { before, after, commit, renamed, textsBefore, textsAfter, leftOut }, { nothing } when nothing is staged, or { error } when
 * the two cannot be compared. What the change has hidden from the scanner must not look like something that is gone.
 */
export async function compareWithRef(targetDir, ref, { staged = false, untrusted = false, given = null } = {}) {
  let now = null;
  let snapshot = null;
  try {
    if (staged) {
      now = createStagedSnapshot(targetDir, { deleted: true });
      if (!now) return { error: 'The staged files could not be read.' };
      if (!now.scanDir) return { nothing: true };
    }
    snapshot = createRefSnapshot(targetDir, ref);
    if (snapshot.error) return { error: `${snapshot.error}.` };

    const config = given?.config || (untrusted ? {} : loadConfig(snapshot.scanDir, { otherwise: snapshot.root }).config);
    const own = given?.config.rulesDir;
    const { changed, renamed, foreign } = changedSince(targetDir, snapshot.commit, { staged });
    const options = {
      untrusted, authIdentifiers: config.authIdentifiers || [], ignoreRules: config.ignoreRules || [],
      ignorePaths: config.ignorePaths || [], allowSecrets: config.allowSecrets || [],
      rulesDir: own ? path.resolve(targetDir, own) : untrusted ? null : path.resolve(snapshot.scanDir, config.rulesDir || 'rules'),
      rulesWithin: own ? null : snapshot.root,
      gitignoreFrom: snapshot.scanDir, lookInto: changed, foreign
    };
    const dir = now ? now.scanDir : targetDir;
    const before = await runScan(snapshot.scanDir, options);
    const after = await runScan(dir, options);

    const unread = after.unread.filter(e => !before.unread.includes(e));
    if (unread.length) return { error: `The routes of ${unread.join(', ')} could not be read any more. Please open an issue.` };
    const failed = after.stats.warnings.find(w => /^Custom rules /.test(w) && !before.stats.warnings.includes(w));
    if (failed) return { error: failed };
    const hidden = hiddenFiles(before, after, { was: snapshot.scanDir, now: dir, renamed, changed });
    if (hidden.length) return { error: `${hidden.join(', ')} had routes, and the scanner leaves it out now: it is a link, too large, packed, or in a directory for build output. What became of its routes is not known.` };

    const leftOut = await routesLeftOut(before, after, { was: snapshot.scanDir, now: dir, changed, options });
    const there = new Set(after.routes.map(r => `${r.method} ${r.path}`));
    const moved = before.routes.filter(r => r.auth === 'protected' && !there.has(`${r.method} ${r.path}`));
    const into = leftOut.filter(f => f.routes.some(r => moved.some(m => m.method === r.method && r.path.length > 1 && m.path.endsWith(r.path)))).map(f => f.file);
    if (into.length) return { error: `Routes that had a check are in ${into.join(', ')} now, which the scanner leaves out: it is packed, ignored, or in a directory for build output. Whether they still have it is not known.` };

    // The changed files that the scanner has read, before and after
    const texts = (scan, root) => new Map([...changed].filter(f => scan.seen.has(f)).map(f => [f, decode(fs.readFileSync(path.join(root, f)))]));
    return { before, after, commit: snapshot.commit, renamed, leftOut, textsBefore: texts(before, snapshot.scanDir), textsAfter: texts(after, dir) };
  } finally {
    snapshot?.cleanup?.();
    now?.cleanup();
  }
}

const isThere = (...at) => { try { return Boolean(fs.lstatSync(path.join(...at))); } catch { return false; } };

/** Files that had routes, are still there or were moved, and are not read any more. */
function hiddenFiles(before, after, { was, now, renamed, changed }) {
  const unseen = [...changed].filter(f => !after.seen.has(f) && !isThere(was, f) && isThere(now, f));
  const out = new Set();
  for (const old of new Set(before.routes.map(r => r.file))) {
    if (after.seen.has(old)) continue;
    // Too much of a small file may have changed for git to call it renamed
    const { name, ext } = path.parse(old);
    const file = isThere(now, old) ? old : renamed.get(old) || unseen.find(f => path.extname(f) === ext && path.basename(f).split('.')[0] === name.split('.')[0]);
    if (file && !after.seen.has(file) && isThere(now, file)) out.add(file);
  }
  return [...out];
}

const SOURCE = /\.(?:[cm]?[jt]sx?|py|php|rb|java|kt|cs|go|rs|exs?)$/;
const PACKED_ROUTE = /(?<![\w$])(?:app|fastify|server|\w*[rR]outer)\s*\.\s*(get|post|put|patch|delete|all)\s*\(\s*(['"`])(\/[^'"`]*)\2/g;

/**
 * Changed files that the scanner leaves out (build output, vendored code, what .gitignore names) and that have routes
 * they did not have before: [{ file, routes }]. The paths are those in the file: what is around it is not looked at.
 */
async function routesLeftOut(before, after, { was, now, changed, options }) {
  const isFile = (root, f) => { try { return fs.lstatSync(path.join(root, f)).isFile(); } catch { return false; } };
  const files = [...changed].filter(f => SOURCE.test(f) && !after.seen.has(f) && !isTestSource(f) && isFile(now, f) &&
    !options.ignorePaths.some(p => matchesPathPattern(f, p)));
  if (!files.length) return [];
  const routesIn = async (root) => {
    const exactly = files.filter(f => isFile(root, f) && fs.statSync(path.join(root, f)).size <= 4 * 1024 * 1024);
    const { routes } = await runScan(root, { untrusted: true, exactly, lookInto: new Set() });
    for (const f of exactly) {
      const file = fileOfText(f, decode(fs.readFileSync(path.join(root, f))));
      if (isPacked(file)) for (const m of getCode(file).matchAll(PACKED_ROUTE)) routes.push({ file: f, method: m[1] === 'all' ? 'ANY' : m[1].toUpperCase(), path: m[3] });
    }
    return routes;
  };
  const keyOf = (r) => `${r.file} ${r.method} ${r.path}`;
  const old = new Set((await routesIn(was)).map(keyOf));
  const fresh = (await routesIn(now)).filter(r => !old.has(keyOf(r)));
  return files.map(file => ({ file, routes: fresh.filter(r => r.file === file) })).filter(f => f.routes.length);
}
