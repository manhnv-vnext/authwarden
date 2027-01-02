import { execFileSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

/**
 * Shell-free Git inspection using execFileSync to prevent command injection.
 */

/**
 * The directory that holds `.git` (a file in a linked worktree or a submodule) for `dir`, or null.
 * Git must be started there and nowhere below: on its way up it also takes a directory that looks like a
 * repository itself (HEAD, objects, refs, config). Those are ordinary files, which a pull request can add
 * to packages/api, and their config names programs to run. Nobody can commit a `.git`.
 */
function repositoryOf(dir) {
  const start = fs.realpathSync(path.resolve(dir));
  for (let at = start; ; at = path.dirname(at)) {
    const own = path.join(at, '.git');
    try {
      if (fs.statSync(own).isFile() || fs.existsSync(path.join(own, 'HEAD'))) return at;
    } catch {
      // not here
    }
    if (path.dirname(at) === at) break;
  }
  // The caller has named the repository, so git does not look for one
  return process.env.GIT_DIR ? fs.realpathSync(run(start, ['rev-parse', '--show-toplevel']).trim()) : null;
}

/** Runs git for a directory, in the root of its repository: paths are relative to that. Throws outside one. */
function git(dir, args, options) {
  const root = repositoryOf(dir);
  if (!root) throw new Error('not inside a git repository');
  return run(root, args, options);
}

function run(cwd, args, options = {}) {
  // No program that a config names for watching files, and no wildcards in names of directories such as [id]
  return execFileSync('git', ['-c', 'core.fsmonitor=', '--literal-pathspecs', ...args], {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
    timeout: 30000,
    maxBuffer: 64 * 1024 * 1024,
    ...options
  });
}

/**
 * Absolute path of the directory git runs hooks from, or null outside a repository.
 * `rev-parse --git-path hooks` follows core.hooksPath and resolves linked worktrees (where
 * .git is a file) to the shared hooks directory.
 */
export function gitHooksDir(cwd) {
  try {
    const p = git(cwd, ['rev-parse', '--git-path', 'hooks']).trim();
    return p ? path.resolve(repositoryOf(cwd), p) : null;
  } catch {
    return null;
  }
}

export function getGitChangedFiles(repoDir, { stagedOnly = false } = {}) {
  try {
    const args = stagedOnly
      ? ['diff', '--cached', '--name-only', '-z', '--diff-filter=ACMR']
      : ['status', '--porcelain', '-z', '-uall'];
    const entries = git(repoDir, args).split('\0').filter(Boolean);
    if (stagedOnly) return entries;
    // porcelain -z: "XY path"; a rename is followed by its original path as a separate entry
    const files = [];
    for (let i = 0; i < entries.length; i++) {
      const status = entries[i].slice(0, 2);
      files.push(entries[i].slice(3));
      if (status.includes('R') || status.includes('C')) i++;
    }
    return files;
  } catch {
    return null; // Not a git repo or git not found
  }
}

/** Where a directory stands in its repository: { root, prefix }, with prefix '' or 'packages/api/'. Null outside one. */
export function placeOf(targetDir) {
  try {
    const root = repositoryOf(targetDir);
    const rel = root && path.relative(root, fs.realpathSync(path.resolve(targetDir))).split(path.sep).join('/');
    return root ? { root, prefix: rel ? `${rel}/` : '' } : null;
  } catch {
    return null;
  }
}

/**
 * Materialises the git index (what would be committed) into a temporary
 * directory, so a staged scan sees staged content rather than the working tree.
 *
 * Returns null outside a git repository. Otherwise:
 *   { scanDir, root, onlyFiles, cleanup }  - onlyFiles are staged paths relative to scanDir
 * With `deleted`, a change that only takes files away has a snapshot too, and onlyFiles names them.
 */
export function createStagedSnapshot(targetDir, { deleted = false } = {}) {
  const place = placeOf(targetDir);
  if (!place) return null;
  const { root, prefix } = place;
  let staged;
  try {
    staged = git(root, ['diff', '--cached', '--name-only', '--no-renames', '-z', ...(deleted ? [] : ['--diff-filter=ACMRT'])]).split('\0').filter(Boolean);
  } catch {
    return null;
  }

  const onlyFiles = staged.filter(p => p.startsWith(prefix)).map(p => p.slice(prefix.length));
  if (onlyFiles.length === 0) return { scanDir: null, onlyFiles, cleanup: () => {} };

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'authwarden-staged-'));
  const cleanup = () => {
    try {
      fs.rmSync(tmp, { recursive: true, force: true });
    } catch {
      // ignore cleanup error
    }
  };
  try {
    // The whole index is checked out so cross-file context (middleware, lockfiles) is present
    git(root, ['checkout-index', '-a', '-f', `--prefix=${tmp}${path.sep}`]);
    fs.mkdirSync(path.join(tmp, prefix), { recursive: true }); // all of it may be deleted
  } catch {
    cleanup();
    return null;
  }
  return { scanDir: path.join(tmp, prefix), root: tmp, onlyFiles, cleanup };
}

/**
 * Materialises a commit into a temporary directory, to compare it with the working tree.
 * The commit is where the branch left `ref`: what others have changed on `ref` since is not part of it.
 *
 * Returns { scanDir, commit, cleanup } or { error }.
 */
export function createRefSnapshot(targetDir, ref) {
  const place = placeOf(targetDir);
  if (!place) return { error: 'not inside a git repository' };
  const { root, prefix } = place;
  let commit;
  try {
    commit = git(root, ['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`]).trim();
  } catch {
    return { error: `there is no commit "${ref}" here. In CI, check out the full history (fetch-depth: 0)` };
  }
  try {
    commit = git(root, ['merge-base', commit, 'HEAD']).trim() || commit;
  } catch {
    // no common history, or a shallow clone: the commit itself
  }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'authwarden-ref-'));
  const cleanup = () => {
    try {
      fs.rmSync(tmp, { recursive: true, force: true });
    } catch {
      // ignore cleanup error
    }
  };
  const tree = path.join(tmp, 'tree');
  // An index of its own: the one of the repository is not touched
  const env = { ...process.env, GIT_INDEX_FILE: path.join(tmp, 'index'), GIT_WORK_TREE: tree };
  try {
    fs.mkdirSync(tree);
    // In one step: a clone made with --filter=blob:none then fetches the missing files together
    git(root, ['read-tree', '--reset', '-u', commit], { env, timeout: 300000 });
  } catch (err) {
    cleanup();
    return { error: `the files of "${ref}" could not be written: ${err.message}` };
  }
  const scanDir = path.join(tree, prefix);
  fs.mkdirSync(scanDir, { recursive: true }); // the directory may be new
  return { scanDir, root: tree, commit, cleanup };
}

/**
 * What differs below targetDir between a commit and the working tree (or the index), as paths relative to targetDir:
 *   changed   the files, untracked ones included
 *   renamed   old path -> new path
 *   foreign   what is no part of the change: submodules, and untracked files that git ignores (not of the index)
 */
export function changedSince(targetDir, commit, { staged = false } = {}) {
  const { root, prefix } = placeOf(targetDir);
  const below = prefix ? [prefix] : [];
  const list = (...args) => git(root, args).split('\0').filter(Boolean);
  const inside = (paths) => paths.filter(p => p.startsWith(prefix)).map(p => p.slice(prefix.length));
  const cached = staged ? ['--cached'] : [];
  const renamed = new Map();
  const moves = list('diff', ...cached, '--name-status', '-M', '--diff-filter=R', '-z', commit, '--');
  for (let i = 0; i + 2 < moves.length; i += 3) {
    const [from, to] = [moves[i + 1], moves[i + 2]];
    if (from.startsWith(prefix) && to.startsWith(prefix)) renamed.set(from.slice(prefix.length), to.slice(prefix.length));
  }
  return {
    changed: new Set(inside([
      ...list('diff', ...cached, '--name-only', '--no-renames', '-z', commit, '--', ...below),
      ...(staged ? [] : list('ls-files', '--others', '--exclude-standard', '-z', '--', ...below))
    ])),
    renamed,
    foreign: new Set(inside([
      ...list('ls-files', '--stage', '-z', '--', ...below).filter(l => l.startsWith('160000 ')).map(l => l.slice(l.indexOf('\t') + 1)),
      ...(staged ? [] : list('ls-files', '--others', '--ignored', '--exclude-standard', '--directory', '-z', '--', ...below))
    ]).map(p => p.replace(/\/$/, '')).filter(Boolean))
  };
}

/**
 * What `authwarden gate` compares with: { ref } (`uncommitted`: that is where HEAD is), { first } when nothing came before, or { error }. An error is better than a comparison
 * with the wrong commit, which would let a change through or block it for what others did.
 */
export function findGateBase(targetDir, asked = null, env = process.env) {
  const ask = (...args) => {
    try {
      return git(targetDir, args).trim();
    } catch {
      return null;
    }
  };
  const commitOf = (ref) => ref && ask('rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`);
  const head = commitOf('HEAD');
  if (!head) return ask('rev-parse', '--git-dir') === null ? { error: 'This is not a git repository.' } : { first: true };
  const history = 'Check out the full history (fetch-depth: 0 in actions/checkout, GIT_DEPTH: 0 in GitLab).';

  let event = {};
  try {
    event = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, 'utf8')) || {};
  } catch {
    // not on GitHub
  }
  let ref = asked;
  if (!ref && env.GITHUB_BASE_REF) ref = `origin/${env.GITHUB_BASE_REF}`;
  if (!ref && env.CI_MERGE_REQUEST_TARGET_BRANCH_NAME) ref = commitOf(env.CI_MERGE_REQUEST_DIFF_BASE_SHA) ? env.CI_MERGE_REQUEST_DIFF_BASE_SHA : `origin/${env.CI_MERGE_REQUEST_TARGET_BRANCH_NAME}`;
  if (ref && !commitOf(ref)) return { error: `There is no commit "${ref}" here. ${history}` };
  const request = !asked && Boolean(ref); // a pull or merge request
  if (!ref) {
    const told = [event.repository?.default_branch, env.CI_DEFAULT_BRANCH].filter(b => typeof b === 'string' && b);
    const usual = ['main', 'master', 'develop', 'trunk'];
    const remote = (b) => `origin/${b}`;
    if (told.length && !told.flatMap(b => [remote(b), b]).some(commitOf)) return { error: `The default branch "${told[0]}" is not here, so where this one began could not be told. ${history}` };
    ref = [...told.map(remote), 'origin/HEAD', ...usual.map(remote), ...told, ...usual].find(commitOf);
  }
  if (!ref) {
    const current = ask('symbolic-ref', '--short', '-q', 'HEAD');
    // git clone --single-branch: there are others, and one of them is what this one will be merged into
    const only = /^\+?refs\/heads\/([^*:]+):/.exec(ask('config', '--get', 'remote.origin.fetch') || '')?.[1];
    if (only) return { error: `This clone has only the branch "${only}", so where it began could not be told. Get the others with: git remote set-branches origin "*" && git fetch. Or name what to compare with, such as --base HEAD^ for the last commit.` };
    const others = (ask('for-each-ref', '--format=%(refname)', 'refs/heads', 'refs/remotes') || '').split('\n')
      .map(r => r.replace(/^refs\/(?:heads|remotes\/[^/]+)\//, '')).filter(r => r && r !== current);
    if (others.length) return { error: 'Which branch this one will be merged into could not be told. Name it with --base.' };
    ref = 'HEAD';
  }
  const fork = ask('merge-base', commitOf(ref), head);
  if (!fork) return { error: `"${ref}" and HEAD have no commit in common here. ${history}` };
  if (request && fork === head) return { error: `HEAD has nothing that "${ref}" does not have, so the change to judge is not checked out. With pull_request_target, check out the head of the pull request.` };
  if (asked || fork !== head) return { ref };

  // On the main branch itself: what was pushed last. In CI a changed or new file is only what an earlier step has left
  const pushed = env.CI_COMMIT_BEFORE_SHA || event.before;
  if (typeof pushed === 'string' && /^(?!0+$)[0-9a-f]{40,64}$/.test(pushed)) {
    if (commitOf(pushed) && ask('merge-base', pushed, head)) return { ref: pushed };
    return { error: `The commit before this push (${pushed.slice(0, 7)}) is not here. ${history} After a forced push, name a commit with --base.` };
  }
  // What is not committed yet, otherwise the last commit
  const isDirty = ask('status', '--porcelain', '-uall') !== '';
  if (isDirty && !pushed && env.GITHUB_ACTIONS !== 'true') return { ref, uncommitted: true };
  if (commitOf('HEAD^')) return { ref: 'HEAD^' };
  if (ask('rev-parse', '--is-shallow-repository') === 'true') return { error: `The commit before this one is not here. ${history}` };
  return isDirty ? { ref, uncommitted: true } : { first: true };
}
