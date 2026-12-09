import fs from 'fs';
import path from 'path';

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.next', 'vendor', '__pycache__', 'bin', 'obj']);

/**
 * True when a changed path (relative to the watched root) should trigger a re-scan.
 * Manifests and lockfiles count because SCA reads them; report output does not.
 */
export function isRelevantChange(rel, { outputFile } = {}) {
  const p = String(rel || '').replace(/\\/g, '/');
  if (!p) return false;
  const parts = p.split('/');
  if (parts.some(s => s === 'node_modules' || s === '.git')) return false;
  const base = parts[parts.length - 1];
  if (/\.(sarif|html)$/i.test(base)) return false;
  if (/^\.authwarden-baseline.*\.json$/i.test(base)) return false;
  if (outputFile && path.basename(outputFile) === base) return false;
  return true;
}

/**
 * Wraps an async task so that runs never overlap and no request is lost:
 * a call made while the task is running schedules exactly one more run after it.
 * The returned function resolves when the run it started (or joined) has finished.
 */
export function coalesceRuns(task) {
  let running = null;
  let rerun = false;
  const run = async () => {
    try {
      do {
        rerun = false;
        await task();
      } while (rerun);
    } finally {
      running = null;
    }
  };
  return () => {
    if (running) {
      rerun = true;
      return running;
    }
    running = run();
    return running;
  };
}

/**
 * Watches a directory tree and calls onChange(relativePath) for each change.
 * Uses recursive fs.watch where the platform supports it and falls back to one
 * watcher per directory otherwise (Linux before Node 19.1).
 */
export function watchTree(root, onChange, { forceFallback = false } = {}) {
  const abs = path.resolve(root);

  if (!forceFallback) {
    try {
      const w = fs.watch(abs, { recursive: true }, (_e, filename) => {
        if (filename) onChange(filename.toString());
      });
      return { mode: 'recursive', close: () => w.close() };
    } catch (err) {
      if (err.code !== 'ERR_FEATURE_UNAVAILABLE_ON_PLATFORM') throw err;
    }
  }

  const watchers = new Map();
  const add = (dir) => {
    if (watchers.has(dir)) return;
    let w;
    try {
      w = fs.watch(dir, (_e, filename) => {
        if (!filename) return;
        const full = path.join(dir, filename.toString());
        try {
          const st = fs.lstatSync(full);
          if (st.isDirectory() && !SKIP_DIRS.has(path.basename(full))) addTree(full);
        } catch { /* deleted */ }
        onChange(path.relative(abs, full));
      });
    } catch {
      return; // unreadable or vanished directory
    }
    w.on('error', () => { w.close(); watchers.delete(dir); });
    watchers.set(dir, w);
  };
  const addTree = (dir) => {
    add(dir);
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (e.isDirectory() && !e.isSymbolicLink() && !SKIP_DIRS.has(e.name)) addTree(path.join(dir, e.name));
    }
  };
  addTree(abs);
  return {
    mode: 'per-directory',
    close: () => { for (const w of watchers.values()) w.close(); watchers.clear(); }
  };
}
