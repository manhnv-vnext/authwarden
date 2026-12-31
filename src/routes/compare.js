import fs from 'fs';
import path from 'path';
import { runScan } from '../index.js';
import { loadConfig } from '../utils/config.js';
import { changedSince, createRefSnapshot, createStagedSnapshot } from '../utils/git.js';

/**
 * Scans the commit where the branch left `ref`, and what is there now: the working tree, or with `staged` the index.
 * The settings, the custom rules and .gitignore are those of the commit, unless `given` ({ config, dir }) names others:
 * a change cannot loosen the check it has to pass.
 *
 * Returns { before, after, commit, textsBefore, textsAfter }, { nothing } when nothing is staged, or { error } when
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

    // The changed files that the scanner has read, before and after
    const texts = (scan, root) => new Map([...changed].filter(f => scan.seen.has(f)).map(f => [f, fs.readFileSync(path.join(root, f), 'utf8')]));
    return { before, after, commit: snapshot.commit, textsBefore: texts(before, snapshot.scanDir), textsAfter: texts(after, dir) };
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
