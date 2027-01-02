import { balancedRange } from './fileContext.js';

/**
 * The branches of `if`, `else`, `switch` and `when` that hold a position, from the outside in: [[from, to], ...].
 * Something that stands in one only happens sometimes. With `returns`, what follows `if (off) { return; }` counts too.
 * Works on the skeleton of Java, Kotlin and C#; `floor` is where the code around the position begins.
 */
export function branchesAround(skel, floor, at, { returns = false, kotlin = false } = {}) {
  const out = [];
  const space = (i) => { while (/\s/.test(skel[i] || '')) i++; return i; };
  const re = /\b(?:if|else|switch|when)\b/g;
  re.lastIndex = floor;
  for (let m; (m = re.exec(skel)) && m.index < at;) {
    let from = space(m.index + m[0].length);
    if (m[0] !== 'else' && skel[from] === '(') from = space(balancedRange(skel, from, skel.length)[1] + 1);
    else if (m[0] === 'if' || m[0] === 'switch' || skel.startsWith('if', from)) continue;
    if (from > at) continue;
    const to = skel[from] === '{' ? balancedRange(skel, from, skel.length)[1] : endOfStatement(skel, from, kotlin);
    if (at < to) { out.push([from, to]); continue; }
    if (!returns || !/\breturn\b/.test(skel.slice(from, to))) continue;
    const end = blockEnd(skel, to + 1, at);
    if (end > at) out.push([to + 1, end]);
  }
  return out;
}

function endOfStatement(skel, from, kotlin) {
  let i = from;
  for (; i < skel.length; i++) {
    if ('([{'.includes(skel[i])) { i = balancedRange(skel, i, skel.length)[1]; continue; }
    if (skel[i] === ';' || ')]}'.includes(skel[i]) || (kotlin && skel[i] === '\n' && !/^\s*[.?]/.test(skel.slice(i, i + 80)))) break;
  }
  return i;
}
/** Where the block around `from` ends; a position in front of `at` means that `at` is outside of it. */
function blockEnd(skel, from, at) {
  let depth = 0;
  let i = from;
  for (; i < skel.length; i++) {
    if (skel[i] === '{') depth++;
    else if (skel[i] === '}' && !depth--) return i;
  }
  return Math.max(i, at + 1);
}
