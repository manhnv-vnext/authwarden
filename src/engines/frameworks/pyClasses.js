import { getSkeleton } from '../../utils/fileContext.js';
import { basesOf, pyArgs, pyNames } from './pySource.js';
import { pyTree } from './pyApps.js';

/** Classes and functions of Python files with their decorators, for frameworks that find views by them. */

const memo = new WeakMap();
/** [{ kind: 'def' | 'class', name, file, at, end, cls, decorators: [{ name, args, at }], body }], methods with `cls` */
export function pyDefs(file) {
  if (memo.has(file)) return memo.get(file);
  const skel = getSkeleton(file) || '';
  const out = [];
  const walk = (list, cls) => {
    let above = [];
    for (const s of list) {
      if (s.type === '@') {
        const m = /^@\s*([\w.]+)\s*(\()?/.exec(skel.slice(s.at, s.end));
        if (m) above.push({ name: m[1], at: s.at, end: s.end, args: m[2] ? pyArgs(skel, s.at + m[0].length - 1) : [] });
        continue;
      }
      if (s.type === 'def' || s.type === 'class') {
        const d = { kind: s.type, name: skel.slice(s.word, s.end).match(/^\s*(\w+)/)?.[1], file, at: s.def, end: s.end, cls, decorators: above, body: s.body };
        out.push(d);
        walk(s.body, s.type === 'class' ? d : null);
      } else if (s.body.length) walk(s.body, cls);
      above = [];
    }
  };
  walk(pyTree(file), null);
  memo.set(file, out);
  return out;
}

export function createPyClasses(files) {
  const names = pyNames(files);
  /** The class of a name in a file, or null. */
  const found = new WeakMap(); // file -> Map(name -> { cls, outside })
  const baseOf = (file, name) => {
    if (!found.has(file)) found.set(file, new Map());
    const known = found.get(file);
    if (!known.has(name)) {
      const hit = names.lookup(file, name);
      const cls = hit?.kind === 'class' ? pyDefs(hit.file).find(d => d.kind === 'class' && d.name === hit.name) || null : null;
      known.set(name, { cls, outside: hit?.spec ? `${hit.spec}.${hit.name}` : name });
    }
    return known.get(name);
  };
  const classNamed = (file, name) => baseOf(file, name).cls;
  /** A class and what it inherits from inside the project, nearest first; `outside` are the names of the others, with their module. */
  const lineage = (cls, seen = new Set()) => {
    if (!cls || seen.has(cls)) return { classes: [], outside: [] };
    seen.add(cls);
    const classes = [cls];
    const outside = [];
    for (const b of basesOf(getSkeleton(cls.file), cls.at)) {
      const up = baseOf(cls.file, b);
      if (up.cls) { const more = lineage(up.cls, seen); classes.push(...more.classes); outside.push(...more.outside); } else outside.push(up.outside);
    }
    return { classes, outside };
  };
  const methodsOf = (cls) => pyDefs(cls.file).filter(d => d.cls === cls && d.kind === 'def');
  /** `name = value` in the body of a class or of one it inherits: { file, from, to } */
  const attributeOf = (classes, name) => {
    for (const c of classes) for (const s of c.body) {
      const m = s.type === 'expr' && new RegExp(`^${name}\\s*(?::[^=\\n]*)?=(?!=)\\s*`).exec(getSkeleton(c.file).slice(s.at, s.end));
      if (m) return { file: c.file, from: s.at + m[0].length, to: s.end };
    }
    return null;
  };
  return { names, classNamed, lineage, methodsOf, attributeOf };
}
