import { getSkeleton, isTestSource } from '../../utils/fileContext.js';
import { closeOf, escapeRe, expressionEnd, relOf, startOfChain } from './jsSource.js';

/**
 * When a statement of a JavaScript / TypeScript file runs, for app.use(auth) and the routes after it:
 *
 *   if (process.env.AUTH) app.use(auth);              only sometimes
 *   function secure() { app.use(auth); }              when it is called, if it is
 *   connect().then(() => { app.use(auth); });         later than the routes that stand below
 *
 * runs(file, at, home) returns { places, only }:
 *   places  [{ scope, at }] from the inside out: the function it stands in and its offset there, then the place
 *           where that function is called, and so on. scope: offset of the function's body, -1 for the file itself
 *   only    [from, to] of the innermost block or function that may not run in time, or null
 * home: offset where the router comes from; what happens outside of that function is the same for all its routes.
 */

const LATER = /(?:^|\.)(?:then|catch|finally|on|once|addListener|setTimeout|setInterval|setImmediate|nextTick|queueMicrotask|connect|listen|subscribe|ready)$/;

/** For every opening bracket the one around it: parent(offset) -> offset of the bracket around that place, -1 for none. */
let last = { skel: null };
function bracketsOf(skel) {
  if (last.skel === skel) return last;
  const opens = [];
  const around = [];
  const stack = [];
  for (let i = 0; i < skel.length; i++) {
    const c = skel.charCodeAt(i);
    if (c === 40 || c === 91 || c === 123) { around.push(stack.length ? stack[stack.length - 1] : -1); opens.push(i); stack.push(opens.length - 1); }
    else if ((c === 41 || c === 93 || c === 125) && stack.length) stack.pop();
  }
  last = { skel, opens, around };
  return last;
}
function bracketAround(skel, at) {
  const { opens, around } = bracketsOf(skel);
  let lo = 0;
  let hi = opens.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (opens[mid] < at) lo = mid + 1; else hi = mid; }
  let k = lo - 1;
  while (k >= 0 && closeOf(skel, opens[k]) < at) k = around[k];
  return k < 0 ? -1 : opens[k];
}

/** Offset of the "(" that belongs to the ")" at `close`. */
function openOf(skel, close) {
  let depth = 0;
  for (let i = close; i >= 0; i--) {
    if (')]}'.includes(skel[i])) depth++;
    else if ('([{'.includes(skel[i]) && --depth === 0) return i;
  }
  return -1;
}
const before = (skel, at) => { let i = at - 1; while (i >= 0 && /\s/.test(skel[i])) i--; return i; };

/** app.use(auth), express().use(a).use(b): where the expression begins that has the name `use` at `at`. */
function calleeStart(skel, at) {
  let dot = before(skel, at);
  if (skel[dot] !== '.') return at;
  if (/[?!]/.test(skel[dot - 1])) dot--;
  const start = startOfChain(skel, dot);
  return start === -1 ? at : start;
}

/** Whether the statement or expression that begins at `at` runs only under a condition: if (x) HERE, x && HERE. */
function guarded(skel, at) {
  let i = before(skel, at);
  const word = skel.slice(Math.max(0, i - 8), i + 1);
  if (/(?<![\w$.])(?:await|void|return)$/.test(word)) i = before(skel, i - word.match(/\w+$/)[0].length + 1);
  if (/(?<![\w$.])else$/.test(skel.slice(Math.max(0, i - 8), i + 1))) return true;
  if (skel[i] === ')') return /(?<![\w$.])(?:if|while)\s*$/.test(skel.slice(Math.max(0, openOf(skel, i) - 10), Math.max(0, openOf(skel, i))));
  const two = skel.slice(i - 1, i + 1);
  if (two === '&&' || two === '||' || two === '??') return true;
  if (skel[i] === '?') return true;
  if (skel[i] !== ':') return false;
  // a ? b : HERE, and not { key: HERE } or case x: HERE
  const from = Math.max(bracketAround(skel, at) + 1, skel.lastIndexOf(';', i) + 1, i - 400);
  return /\?(?![.?:])/.test(skel.slice(from, i)) && !/(?:^|[;{}\s])(?:case\b[^?]*|default\s*)$/.test(skel.slice(from, i));
}

/** ...(enabled ? [{ provide: APP_GUARD, useClass: AuthGuard }] : []), if (enabled) app.useGlobalGuards(...) */
export function underCondition(skel, at) {
  for (let pos = calleeStart(skel, at), turn = 0; pos > -1 && turn < 12; turn++) {
    if (guarded(skel, pos)) return true;
    const open = bracketAround(skel, pos);
    if (open === -1) return false;
    if (skel[open] === '{') {
      const i = before(skel, open);
      if (skel[i] === ')' && /(?<![\w$.])(?:if|switch|catch)\s*$/.test(skel.slice(Math.max(0, openOf(skel, i) - 10), openOf(skel, i))) || /(?<![\w$.])else$/.test(skel.slice(Math.max(0, i - 8), i + 1))) return true;
      if (/[)>\w]/.test(skel[i])) return false; // a function, a class
    }
    pos = open;
  }
  return false;
}

export function createRuns(files) {
  const memo = new Map();
  const callsOf = new Map();

  /** What the "{" at `open` begins: a function { from, name, method, callee }, 'maybe' for a block under a condition, or null. */
  const blockAt = (skel, open) => {
    let i = before(skel, open);
    const word = skel.slice(Math.max(0, i - 9), i + 1);
    if (/(?<![\w$.])else$/.test(word)) return 'maybe';
    if (skel[i] === '>' && skel[i - 1] === '=') {
      const j = before(skel, i - 1);
      let from = skel[j] === ')' ? openOf(skel, j) : j - (/[\w$]*$/.exec(skel.slice(Math.max(0, j - 80), j + 1))[0].length - 1);
      if (skel[j] !== ')' && /:\s*[\w$.<>[\]| ]+$/.test(skel.slice(Math.max(0, j - 120), j + 1))) {
        const typed = /\)\s*:\s*[^(){};=]*$/.exec(skel.slice(Math.max(0, j - 160), j + 1));
        if (typed) from = openOf(skel, Math.max(0, j - 160) + typed.index);
      }
      const isAsync = /(?<![\w$.])async\s*$/.exec(skel.slice(Math.max(0, from - 12), from));
      return { from: isAsync ? from - isAsync[0].length : from };
    }
    if (skel[i] !== ')') {
      const typed = /\)\s*:\s*[^(){};=]*$/.exec(skel.slice(Math.max(0, i - 160), i + 1));
      if (!typed) return null;
      i = Math.max(0, i - 160) + typed.index;
    }
    const from = openOf(skel, i);
    const head = skel.slice(Math.max(0, from - 160), Math.max(0, from));
    if (/(?<![\w$.])(?:if|switch|catch)\s*$/.test(head)) return 'maybe';
    if (/(?<![\w$.])(?:for(?:\s+await)?|while|with)\s*$/.test(head)) return null;
    const named = /(?<![\w$.])(?:async\s+)?function\s*\*?\s*([\w$]*)\s*(?:<[^()]*>\s*)?$/.exec(head);
    if (named) return { from: from - named[0].length, name: named[1] || null };
    const method = /([#\w$]+)\s*(?:<[^()]*>\s*)?$/.exec(head);
    return method ? { from: from - method[0].length, name: method[1], method: true } : null;
  };

  /** Where a function of the file is called: offsets, or null when nobody calls it here. */
  const callsIn = (file, skel, name, method, fn) => {
    const key = `${relOf(file)}:${fn.from}`;
    if (!callsOf.has(key)) {
      const own = method ? '(?<![\\w$])this\\s*\\.\\s*' : '(?<![\\w$.])(?<!function\\s{1,3})(?<!function\\s{0,3}\\*\\s{0,3})';
      callsOf.set(key, [...skel.matchAll(new RegExp(`${own}${escapeRe(name)}\\s*(?:<[^()]*>\\s*)?\\(`, 'g'))].map(m => m.index).filter(at => !(fn.from <= at && at < fn.to)));
    }
    return callsOf.get(key);
  };
  const elsewhere = new Map();
  const calledElsewhere = (file, name) => {
    const key = `${relOf(file)} ${name}`;
    if (!elsewhere.has(key)) {
      const call = new RegExp(`(?<![\\w$])${escapeRe(name)}\\s*\\(`);
      elsewhere.set(key, files.some(f => f !== file && !isTestSource(f.relative) && call.test(getSkeleton(f) || '')));
    }
    return elsewhere.get(key);
  };

  const read = (file, at, home, depth) => {
    const skel = getSkeleton(file);
    const places = [];
    let only = null;
    let here = at; // position in the current function
    let pos = calleeStart(skel, at);
    for (let turn = 0; turn < 60; turn++) {
      // () => app.use(auth): a function without braces
      const arrow = before(skel, pos);
      const bare = skel[arrow] === '>' && skel[arrow - 1] === '=';
      if (!bare && !only && guarded(skel, pos)) only = [pos, Math.max(expressionEnd(skel, pos), at + 1)];
      const open = bare ? pos : bracketAround(skel, pos);
      if (open === -1) { places.push({ scope: -1, at: here }); break; }
      if (!bare && skel[open] !== '{') {
        // setup(app.use(auth)), and the name in front of the bracket
        pos = open - (/[\w$.\s]*$/.exec(skel.slice(Math.max(0, open - 120), open))[0].trimStart().length);
        if (pos > open || pos < 0) pos = open;
        continue;
      }
      const what = blockAt(skel, open);
      if (what === 'maybe') { only ||= [open, closeOf(skel, open)]; pos = open; pos = statementOf(skel, open); continue; }
      if (!what) { pos = statementOf(skel, open); continue; }
      const to = bare ? expressionEnd(skel, pos) - 1 : closeOf(skel, open);
      places.push({ scope: open, at: here });
      if (home !== undefined && what.from <= home && home < to) break; // the router is made in here
      if (what.method && what.name === 'constructor') break;
      const after = skel.slice(to + 1, to + 20);
      const outer = bracketAround(skel, what.from);
      if (/^\s*\)?\s*\(\s*/.test(after) && skel[outer] === '(' || /^\s*\(/.test(after)) { here = pos = skel[outer] === '(' && /^\s*\)/.test(after) ? outer : what.from; continue; } // (() => { ... })()
      let name = what.name;
      let method = what.method;
      if (!name) {
        const lead = skel.slice(Math.max(0, what.from - 200), what.from);
        const kept = /(?:\b(?:const|let|var)\s+|(\bthis\s*\.\s*)|(?<![\w$.]))([\w$]+)\s*(?::[^=;{}]+)?=\s*$/.exec(lead) || /(?:^|[;{}\n])\s*(?:(?:public|private|protected|readonly)\s+)*([\w$]+)()\s*=\s*$/.exec(lead);
        const given = /(?<![\w$.])(?:module\s*\.\s*)?exports\s*\.\s*([\w$]+)\s*=\s*$/.exec(lead);
        if (given) name = given[1];
        else if (kept) { name = kept[2] || kept[1]; method = Boolean(kept[1]); }
        else if (skel[outer] === '(') {
          const callee = /([\w$]+(?:\s*\??\.\s*[\w$]+)*|\)\s*\.\s*[\w$]+)\s*(?:<[^()]*>\s*)?$/.exec(skel.slice(Math.max(0, outer - 160), outer));
          if (callee && LATER.test(callee[1].replace(/[\s?)]/g, ''))) { only ||= [what.from, to]; }
          here = pos = callee ? outer - callee[0].length : outer;
          continue;
        } else break;
      }
      if (/^default$/.test(name)) break;
      const calls = callsIn(file, skel, name, method, { from: what.from, to });
      if (!calls.length) {
        if (!method && !calledElsewhere(file, name)) only ||= [what.from, to];
        break;
      }
      if (depth > 5) break;
      const all = calls.slice(0, 20).map(c => read(file, c, home, depth + 1));
      const sure = all.find(r => !r.only) || all[0];
      places.push(...sure.places);
      if (sure.only) only ||= sure.only;
      break;
    }
    return { places, only };
  };
  /** Where the statement with the block at `open` begins, near enough to see an `if` in front of it. */
  const statementOf = (skel, open) => {
    let i = before(skel, open);
    if (/(?<![\w$.])(?:try|do|else|finally)$/.test(skel.slice(Math.max(0, i - 8), i + 1))) return i - 2;
    if (skel[i] !== ')') return open;
    const from = openOf(skel, i);
    return from - (/[\w$]*\s*$/.exec(skel.slice(Math.max(0, from - 12), from))[0].length);
  };

  return (file, at, home) => {
    const key = `${relOf(file)}:${at}:${home ?? ''}`;
    if (!memo.has(key)) memo.set(key, read(file, at, home, 0));
    return memo.get(key);
  };
}

/** Whether what runs at `a` comes before what runs at `b`; null when their places have nothing in common. */
export function comesBefore(a, b) {
  for (const p of a.places) {
    for (const q of b.places) if (q.scope === p.scope) return p.at < q.at;
  }
  return null;
}
/** Whether something that may not run is certain for `route`, which stands in the same block. */
export const runsWith = (use, route) => !use.only || route.places.some(p => use.only[0] <= p.at && p.at < use.only[1]);
