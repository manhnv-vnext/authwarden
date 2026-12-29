import { getCode, getSkeleton, balancedRange } from '../utils/fileContext.js';
import { argumentFor, laterBindings, linesNaming, parametersOf, splitTopLevel, splitWord, statementEnd } from './fastapiScopes.js';

/**
 * What a guard was told when it was set up:
 *
 *   gate = Gate(allowed={Buyer, Seller})          class Gate:
 *                                                     def __init__(self, allowed): self.allowed = allowed
 *                                                     def __call__(self, caller=Depends(...)):
 *                                                         if is_anonymous(caller):
 *                                                             if Anonymous in self.allowed: return caller
 *                                                             raise Unauthorized()
 *
 * decide() answers `Anonymous in self.allowed` for this one object. It says true or false only when the
 * value is written out in the code and nothing changes it afterwards, and null in all other cases.
 */

const NAME = /^[A-Za-z_]\w*$/;
const COPY = /^(?:frozenset|set|tuple|list)\s*\(/;
const CHANGES = '\\s*(?:(?:[|&^+*-]|\\*\\*|<<)=|\\.\\s*(?:add|update|append|extend|insert|clear|remove|discard|pop|__\\w+__)\\b|\\[[^\\]]*\\]\\s*=(?!=))';
const MAX_DEPTH = 12;
const NOTHING = 'None';

export function createPyOptions(files, { lookup, functionAt, methodOf, around, inBrackets, keyOf }) {
  const pyFiles = files.filter(f => f.ext === '.py');
  const memo = new Map();

  /** True when some line changes what a name or attribute holds: KINDS.add(x), kinds |= more, gate.allowed = other. */
  const isChanged = (name, attribute, home) => {
    const key = `${attribute ? '.' : ''}${name}@${home.map(f => f.relative).join()}`;
    if (!memo.has(key)) {
      const changes = new RegExp(`(?<!\\w)${name}${CHANGES}`);
      const sets = new RegExp(`(\\w*)\\s*\\.\\s*${name}\\s*(?::[^=]*)?=(?!=)`, 'g');
      const setattr = new RegExp(`\\bsetattr\\s*\\([^()]*['"]${name}['"]`);
      memo.set(key, (attribute && pyFiles.some(file => getSkeleton(file).includes('setattr') && setattr.test(getCode(file)))) || pyFiles.some(file => linesNaming(file, name).some(({ text }) => {
        if (!text.includes(`.${name}`) && !home.includes(file)) return false;
        if (changes.test(text)) return true;
        // self.allowed = ... in the class itself is counted by its reader
        return attribute && [...text.matchAll(sets)].some(m => m[1] !== 'self');
      })));
    }
    return memo.get(key);
  };

  /** The name of the class that an expression stands for, or null. */
  const className = (file, text, at, frame) => {
    if (!/^[A-Za-z_][\w.]*$/.test(text)) return null;
    const defs = lookup(file, text, at, frame);
    return defs.length === 1 && defs[0]?.cls ? defs[0].cls.name : null;
  };

  /** The set of class names an expression holds, NOTHING for None, or null when that is not certain. */
  const valueOf = (file, text, at, frame, depth = 0) => {
    let expr = text.trim();
    if (!expr || depth > MAX_DEPTH) return null;
    if (expr === 'None') return NOTHING;
    const either = splitWord(expr, 'or');
    if (either.length > 1) {
      for (const [i, part] of either.entries()) {
        const value = valueOf(file, part, at, frame, depth + 1);
        if (value === null || i === either.length - 1 || (value !== NOTHING && value.size)) return value;
      }
    }
    const whole = (open) => balancedRange(expr, open)[1] === expr.length - 1;
    if (COPY.test(expr) && whole(expr.indexOf('('))) {
      const inner = expr.slice(expr.indexOf('(') + 1, -1).trim();
      return inner ? valueOf(file, inner, at, frame, depth + 1) : new Set();
    }
    if (/^[{[(]/.test(expr) && whole(0)) {
      const parts = splitTopLevel(expr.slice(1, -1));
      if (expr[0] === '(' && parts.length === 1 && !/,\s*\)$/.test(expr)) return valueOf(file, parts[0], at, frame, depth + 1);
      const names = parts.map(p => className(file, p, at, frame));
      return names.includes(null) ? null : new Set(names);
    }
    return NAME.test(expr) ? heldBy(file, expr, at, frame, depth + 1) : null;
  };

  /** What a variable or a parameter holds. */
  const heldBy = (file, name, at, frame, depth) => {
    const skeleton = getSkeleton(file);
    if (isChanged(name, false, [file])) return null;
    const scopes = [...(at === null ? [] : around(file, at)), null];
    for (const fn of scopes) {
      const range = fn ? fn.body : [0, skeleton.length];
      const own = (index) => (around(file, index)[0] || null) === fn && !inBrackets(file, index); // f(kinds=x) binds nothing
      const set = linesNaming(file, name).filter(l => l.start + l.text.length > range[0] && l.start < range[1])
        .map(l => ({ ...l, m: l.text.match(new RegExp(`^[ \\t]*${name}[ \\t]*(?::[^=]*)?=(?!=)[ \\t]*`)) }))
        .filter(l => l.m && own(l.start + l.m[0].length));
      const other = laterBindings(file, name).some(own) ||
        linesNaming(file, name).some(l => own(l.start) && new RegExp(`^\\s*(?:global|nonlocal|for|with|async|def|class|import|from)\\b[^\\n]*\\b${name}\\b|\\b${name}\\s*:=|,\\s*${name}\\s*(?:,[^=]*)?=(?!=)|^\\s*${name}\\s*,[^=]*=(?!=)`).test(l.text) && !/^\s*(?:async\s+)?def\b/.test(l.text));
      const parameters = fn ? parametersOf(skeleton, fn).filter(p => p.name !== 'self') : [];
      const isParameter = parameters.some(p => p.name === name);
      if (other || set.length + (isParameter ? 1 : 0) > 1) return null;
      if (set.length) {
        const from = set[0].start + set[0].m[0].length;
        return fn || /^\S/.test(set[0].text) ? valueOf(file, skeleton.slice(from, statementEnd(skeleton, from)), from, frame, depth) : null;
      }
      if (!isParameter) continue;
      let known = frame;
      while (known && known.fn !== keyOf(file, fn)) known = known.parent;
      const arg = known && argumentFor(parameters, name, known.args);
      if (!arg) return null;
      return 'text' in arg ? valueOf(known.file, arg.text, known.at, known.parent || null, depth) : valueOf(file, arg.fallback, fn.index, null, depth);
    }
    return null;
  };

  /** What `self.name` holds in an object: object = { file, index } of its class and { by } of the call that made it. */
  const attributeOf = (object, name) => {
    const init = methodOf(object.file, object.index, '__init__', null);
    const fn = init && functionAt(init.file, init.index);
    if (!fn) return null;
    const skeleton = getSkeleton(init.file);
    const sets = new RegExp(`\\bself\\s*\\.\\s*${name}[ \\t]*(?::[^=\\n]*)?=(?!=)[ \\t]*`, 'g');
    const homes = [...new Set([init.file, object.file])];
    const written = homes.flatMap(file => [...getSkeleton(file).matchAll(sets)].map(m => ({ file, at: m.index, from: m.index + m[0].length })));
    if (written.length !== 1 || isChanged(name, true, homes)) return null;
    const [{ file, at, from }] = written;
    // a statement of __init__ itself, not one inside an `if`
    const lineStart = skeleton.lastIndexOf('\n', at) + 1;
    if (file !== init.file || around(file, at)[0] !== fn || /\S/.test(skeleton.slice(lineStart, at))) return null;
    const first = skeleton.slice(fn.body[0]).match(/^[^\n]*\n(?:[ \t]*\n)*([ \t]*)/);
    if (!first || at - lineStart !== first[1].length) return null;
    const { by } = object;
    return valueOf(file, skeleton.slice(from, statementEnd(skeleton, from)), from, { fn: keyOf(file, fn), file: by.file, args: by.args, at: by.at, parent: by.frame });
  };

  /**
   * True or false for a condition like `Anonymous in self.allowed`, null when it is not certain.
   * from: { object, frame } of the definition whose body the condition is in.
   */
  const decide = (file, cond, at, from) => {
    const m = cond.trim().match(/^([A-Za-z_][\w.]*)\s+(not\s+)?in\s+(self\s*\.\s*)?([A-Za-z_]\w*)$/);
    if (!m || !from) return null;
    const asked = className(file, m[1], at, from.frame || null);
    if (!asked) return null;
    const value = m[3] ? (from.object ? attributeOf(from.object, m[4]) : null) : heldBy(file, m[4], at, from.frame || null, 0);
    if (value === null || value === NOTHING) return null;
    return value.has(asked) !== Boolean(m[2]);
  };

  return { decide };
}
