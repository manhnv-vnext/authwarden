import { getSkeleton, balancedRange, isTestSource } from '../utils/fileContext.js';

/**
 * Names that are not at module level. FastAPI apps built by functions pass their guards around:
 *
 *   def build_router(*, open_conn, admin_only):          app.include_router(
 *       router = APIRouter()                                 build_router(open_conn=db, admin_only=admin_only))
 *       @router.get("/users")
 *       def users(user=Depends(admin_only)): ...
 *
 * lookup() finds what such a name stands for: a def or variable of a function around it, or what
 * the callers of that function pass. A factory like Depends(feature("chat", admin_only)) stands
 * for the function it returns, with the arguments of this one call.
 */

const NAME = /^[A-Za-z_][\w.]*$/;
const WRAPPED = /^(?:[\w.]+\.)?(?:Annotated\s*\[|(?:Depends|Security)\s*\()/;
const CALL = /^([A-Za-z_][\w.]*)\s*\(/;
const MAX_FRAMES = 5;
const MAX_STEPS = 2000;
const MAX_LINE = 5000;
const NONE = { none: true };

const relOf = (file) => file.relative.replace(/\\/g, '/');

/** Splits at commas outside brackets. The input is a skeleton, so no comma sits in a string. */
export function splitTopLevel(text) {
  const parts = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === ',' && depth === 0) { parts.push(text.slice(from, i)); from = i + 1; }
  }
  parts.push(text.slice(from));
  return parts.map(p => p.trim()).filter(Boolean);
}

/** Splits an expression at a word (and, or) outside brackets. */
export function splitWord(text, word) {
  const parts = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i < text.length; i++) {
    if ('([{'.includes(text[i])) depth++;
    else if (')]}'.includes(text[i])) depth--;
    else if (depth === 0 && text.startsWith(word, i) && !/\w/.test(text[i - 1] || ' ') && !/\w/.test(text[i + word.length] || ' ')) {
      parts.push(text.slice(from, i));
      from = i + word.length;
      i = from - 1;
    }
  }
  parts.push(text.slice(from));
  return parts.map(p => p.trim());
}

/** End of the statement that starts at `from`: the first line end outside brackets. */
export function statementEnd(skeleton, from, limit = skeleton.length) {
  let depth = 0;
  for (let i = from; i < limit; i++) {
    const ch = skeleton[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === '\n' && depth <= 0 && skeleton[i - 1] !== '\\') return i;
  }
  return limit;
}

/** End of the lines after `from` that are indented deeper than `indent`. */
export function blockEnd(skeleton, from, indent, limit = skeleton.length) {
  let at = from;
  while (at < limit) {
    const next = skeleton.indexOf('\n', at);
    const end = next === -1 ? limit : Math.min(next, limit);
    const line = skeleton.slice(at, end);
    if (/^\s*[^\s)\]}]/.test(line) && line.match(/^[ \t]*/)[0].length <= indent) return at;
    at = end + 1;
  }
  return limit;
}

/** Every def of a file: { name, index, params: [open, close], body: [start, end] }, in source order. */
function functionsIn(skeleton) {
  const out = [];
  for (const m of skeleton.matchAll(/^([ \t]*)((?:async[ \t]+)?def[ \t]+(\w+)[ \t]*(?:\[[^\]]*\])?[ \t]*)\(/gm)) {
    const params = balancedRange(skeleton, m.index + m[0].length - 1);
    let colon = params[1] + 1;
    for (let depth = 0; colon < skeleton.length && !(skeleton[colon] === ':' && depth === 0); colon++) {
      if (skeleton[colon] === '[' || skeleton[colon] === '(') depth++;
      else if (skeleton[colon] === ']' || skeleton[colon] === ')') depth--;
    }
    const lineEnd = statementEnd(skeleton, colon);
    const oneLine = /\S/.test(skeleton.slice(colon + 1, lineEnd));
    out.push({
      name: m[3], async: /^async/.test(m[2]), index: m.index + m[1].length, params,
      body: [colon + 1, oneLine ? lineEnd : blockEnd(skeleton, lineEnd + 1, m[1].length)]
    });
  }
  return out;
}

/** Every class of a file, also inside functions: { name, index, bases, body: [start, end] }. */
function classesIn(skeleton) {
  return [...skeleton.matchAll(/^([ \t]*)class[ \t]+(\w+)[ \t]*(\()?/gm)].map(m => {
    const end = m.index + m[0].length;
    const args = m[3] ? balancedRange(skeleton, end - 1) : [end, end];
    const lineEnd = statementEnd(skeleton, args[1]);
    return {
      name: m[2], index: m.index + m[1].length, body: [lineEnd, blockEnd(skeleton, lineEnd + 1, m[1].length)],
      bases: m[3] ? splitTopLevel(skeleton.slice(args[0] + 1, args[1])).filter(b => !/^\w+\s*=/.test(b)).map(b => b.replace(/\[[\s\S]*$/, '')) : []
    };
  });
}

const namedIn = new WeakMap(); // file -> name -> offsets

/** Where a file mentions a name. */
function mentionsOf(file, name) {
  if (!namedIn.has(file)) {
    const index = new Map();
    for (const m of getSkeleton(file).matchAll(/[A-Za-z_]\w*/g)) {
      if (!index.has(m[0])) index.set(m[0], []);
      index.get(m[0]).push(m.index);
    }
    namedIn.set(file, index);
  }
  return namedIn.get(file).get(name) || [];
}

/** The lines of a file that mention a name: [{ start, text }]. */
export function linesNaming(file, name) {
  const skeleton = getSkeleton(file);
  const out = [];
  let end = -1;
  for (const at of mentionsOf(file, name)) {
    if (at < end) continue;
    const start = skeleton.lastIndexOf('\n', at) + 1;
    end = skeleton.indexOf('\n', at);
    if (end === -1) end = skeleton.length;
    out.push({ start, text: skeleton.slice(start, end) });
  }
  return out;
}

/**
 * Offsets where a name is bound but does not start the line: `if DEBUG: gate = anyone`,
 * `x = 1; gate = anyone`, `x = gate = anyone`. What they bind is not followed.
 */
export function laterBindings(file, name) {
  const skeleton = getSkeleton(file);
  return mentionsOf(file, name).filter(at => {
    if (!/^[ \t]*=(?!=)/.test(skeleton.slice(at + name.length, at + name.length + 20))) return false;
    let before = at - 1;
    while (skeleton[before] === ' ' || skeleton[before] === '\t') before--;
    if (!':;='.includes(skeleton[before] || ' ')) return false;
    const line = skeleton.slice(skeleton.lastIndexOf('\n', at) + 1, at);
    if (skeleton[before] === ':' && !/^\s*(?:if|elif|else|try|except|finally|for|while|with)\b/.test(line)) return false; // def f(user: User = None)
    let depth = 0;
    for (const ch of line) depth += '([{'.includes(ch) ? 1 : ')]}'.includes(ch) ? -1 : 0;
    return depth === 0; // f(a=1, gate=x) binds nothing
  });
}

/** Per offset, whether it is inside brackets: `name=value` there is an argument, not an assignment. */
function bracketsIn(skeleton) {
  const inside = new Uint8Array(skeleton.length + 1);
  for (let i = 0, depth = 0; i < skeleton.length; i++) {
    const ch = skeleton[i];
    if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    inside[i] = depth > 0 ? 1 : 0;
    if (ch === '(' || ch === '[' || ch === '{') depth++;
  }
  return inside;
}

/** The parameters of a def: [{ name, fallback, keywordOnly }], without *args and **kwargs. */
export function parametersOf(skeleton, fn) {
  const out = [];
  let keywordOnly = false;
  for (const part of splitTopLevel(skeleton.slice(fn.params[0] + 1, fn.params[1]))) {
    if (part.startsWith('*')) { keywordOnly = true; continue; }
    if (part === '/') continue;
    const m = part.match(/^(\w+)\s*(?::[^=]*)?(?:=([\s\S]*))?$/);
    if (m) out.push({ name: m[1], fallback: m[2]?.trim(), keywordOnly });
  }
  return out;
}

/**
 * What a call passes for a parameter: { text }, { fallback } when it leaves the parameter out,
 * or null when that cannot be seen (*args, **options).
 */
export function argumentFor(parameters, name, args) {
  const parts = splitTopLevel(args);
  const named = parts.map(p => p.match(/^(\w+)\s*=(?!=)\s*([\s\S]*)$/)).find(m => m?.[1] === name);
  if (named) return { text: named[2] };
  if (parts.some(p => p.startsWith('*'))) return null;
  const at = parameters.findIndex(p => p.name === name);
  const positional = parts.filter(p => !/^\w+\s*=(?!=)/.test(p));
  if (!parameters[at].keywordOnly && at < positional.length) return { text: positional[at] };
  return parameters[at].fallback === undefined ? null : { fallback: parameters[at].fallback };
}

/**
 * definitionsOf(file, name) finds what a module-level name is bound to; importsOf(file) lists the
 * `from x import y` names of a file, modulesOf(file) its `import x.y as z`; isAuthName(name) knows a guard by its name.
 */
export function createPyScopes(files, { definitionsOf, importsOf, modulesOf, isAuthName }) {
  const functions = new Map();
  const classes = new Map();
  const brackets = new Map();
  const found = new Map();
  const sites = new Map();
  const active = new Set();
  const looking = new Set();
  let nested = 0;
  let steps = 0;

  const functionsOf = (file) => {
    if (!functions.has(file)) functions.set(file, functionsIn(getSkeleton(file)));
    return functions.get(file);
  };
  const classesOf = (file) => {
    if (!classes.has(file)) classes.set(file, classesIn(getSkeleton(file)));
    return classes.get(file);
  };
  const inBrackets = (file, at) => {
    if (!brackets.has(file)) brackets.set(file, bracketsIn(getSkeleton(file)));
    return brackets.get(file)[at] === 1;
  };
  /** The functions around an offset, innermost first. */
  const around = (file, at) => functionsOf(file).filter(f => f.body[0] <= at && at < f.body[1]).reverse();
  const functionAt = (file, index) => functionsOf(file).find(f => f.index === index) || null;
  const keyOf = (file, fn) => `${relOf(file)}@${fn.index}`;

  /** The method a class has under a name, its own or the one of a base: a definition like that of a function, or null. */
  const methodOf = (file, index, name, frame, inherited = false, hops = 0) => {
    const cls = classesOf(file).find(c => c.index === index);
    if (!cls || hops > MAX_FRAMES) return null;
    const outside = around(file, cls.index)[0];
    const own = functionsOf(file).filter(f => f.name === name && cls.body[0] <= f.index && f.index < cls.body[1] && around(file, f.index)[0] === outside).pop();
    if (own && !inherited) return { file, params: getSkeleton(file).slice(own.params[0], own.params[1] + 1), index: own.index, at: own.index, frame };
    for (const base of cls.bases) {
      const defs = lookup(file, base, cls.index, frame);
      if (defs.length !== 1 || !defs[0]?.cls) return null; // a base that is not known may bring the method
      const found = methodOf(defs[0].file, defs[0].cls.index, name, defs[0].frame || null, false, hops + 1);
      if (found) return found;
    }
    return null;
  };
  /** The method that super().name() calls from the function at an offset. */
  const inheritedBy = (file, at, name) => {
    const cls = classesOf(file).filter(c => c.body[0] <= at && at < c.body[1]).pop();
    return cls ? methodOf(file, cls.index, name, null, true) : null;
  };

  /** The method that `self.name`, or `router.name` for `router = AuthRouter()`, stands for: a list like that of lookup(), or null. */
  const member = (file, dotted, at) => {
    const m = /^([A-Za-z_]\w*)\.([A-Za-z_]\w*)$/.exec(dotted);
    if (!m) return null;
    let owner = null;
    if (m[1] === 'self' || m[1] === 'cls') owner = { file, index: classesOf(file).filter(c => c.body[0] <= at && at < c.body[1]).pop()?.index };
    else {
      const [made, ...more] = lookup(file, m[1], at);
      const name = !more.length && /^Depends\(([A-Za-z_][\w.]*)\s*\(/.exec(made?.made || '');
      const [found, ...others] = name ? lookup(made.file, name[1], made.at ?? null) : [];
      if (found?.cls && !others.length) owner = { file: found.file, index: found.cls.index };
    }
    const method = owner?.index === undefined || !owner ? null : methodOf(owner.file, owner.index, m[2], null);
    return method && [method];
  };

  /** What an expression stands for when it is used as a dependency. [null] when that is not known. */
  const evaluate = (file, text, at, frame) => {
    if (nested === 0) steps = 0;
    if (++steps > MAX_STEPS) return [null]; // functions that hand each other on, many ways at each step
    nested++;
    try {
      return distinct(meaning(file, text, at, frame));
    } finally {
      nested--;
    }
  };
  const distinct = (defs) => {
    const seen = new Set();
    return defs.filter(d => {
      const key = d?.file ? `${relOf(d.file)}#${d.index ?? d.value ?? d.cls?.name ?? ''}@${d.at}<${d.frame?.id || ''}${d.object?.id || ''}` : JSON.stringify(d);
      return !seen.has(key) && seen.add(key);
    });
  };
  const meaning = (file, text, at, frame) => {
    const expr = text.trim();
    if (expr === 'None') return [NONE];
    const either = splitWord(expr, 'or');
    // a or b: b counts only when a can be None, and then None itself does not come out
    if (either.length > 1) return either.flatMap((part, i) => evaluate(file, part, at, frame).filter(d => d !== NONE || i === either.length - 1));
    if (WRAPPED.test(expr)) return [{ file, value: expr, at, frame }];
    const call = expr.match(CALL);
    if (call && balancedRange(expr, call[0].length - 1)[1] === expr.length - 1) return returnedBy(file, call[1], expr.slice(call[0].length, -1), at, frame);
    if (NAME.test(expr) && isAuthName(expr)) return [{ file, value: `Depends(${expr})`, at, frame }]; // the name says it
    const defs = NAME.test(expr) ? lookup(file, expr, at, frame) : [];
    return defs.length ? defs : [null];
  };

  /** What `name` is bound to by the function `fn` itself. */
  const boundIn = (file, fn, name, frame) => {
    const skeleton = getSkeleton(file);
    const own = (index) => around(file, index)[0] === fn;
    const out = functionsOf(file).filter(f => f.name === name && own(f.index)).map(f => ({ file, params: skeleton.slice(f.params[0], f.params[1] + 1), index: f.index, at: f.index, frame }));
    out.push(...classesOf(file).filter(c => c.name === name && own(c.index)).map(cls => ({ file, cls, at: cls.index, frame })));
    const lines = linesNaming(file, name).filter(l => l.start + l.text.length > fn.body[0] && l.start < fn.body[1]);
    const plain = new RegExp(`^[ \\t]*${name}[ \\t]*(?::[^=]*)?=(?!=)[ \\t]*`);
    // a, name = ... / (a, name) = ... / for name in ... / with x as name / name := ...
    const other = new RegExp(`^[ \\t]*(?:[\\w.*]+[ \\t]*,[ \\t]*)+${name}\\b[^=]*=(?!=)|^[ \\t]*${name}[ \\t]*,[^=]*=(?!=)|^[ \\t]*[(\\[][^=]*\\b${name}\\b[^=]*=(?!=)|\\bfor\\b.{0,200}\\b${name}\\b.{0,200}\\bin\\b|\\bas[ \\t]+${name}\\b|\\b${name}[ \\t]*:=`, 'g');
    for (const { start, text } of lines) {
      if (text.length > MAX_LINE) { out.push(null); continue; }
      const set = text.match(plain);
      const from = start + (set?.[0].length || 0);
      if (set && own(from) && !inBrackets(file, from)) out.push(...evaluate(file, skeleton.slice(from, statementEnd(skeleton, from)), from, frame));
      if (/^\s*(?:from|import)\b/.test(text)) continue;
      for (const m of text.matchAll(other)) {
        const at = start + m.index + m[0].length - 1;
        const binds = /:=$|\bas[ \t]+\w+$/.test(m[0]) || !inBrackets(file, at); // a comprehension keeps its names to itself
        if (own(at) && binds) out.push(null);
      }
    }
    if (laterBindings(file, name).some(at => own(at) && !inBrackets(file, at))) out.push(null);
    const parameters = parametersOf(skeleton, fn);
    if (parameters.some(p => p.name === name)) out.push(...passedFor(file, fn, parameters, name, frame));
    if (out.length && lines.some(l => /^\s*nonlocal\b/.test(l.text))) out.push(null); // changed by an inner function
    return out;
  };

  const bindsHere = (file, fn, name) => {
    const skeleton = getSkeleton(file);
    if (parametersOf(skeleton, fn).some(p => p.name === name)) return true;
    const binds = new RegExp(`^[ \\t]*${name}[ \\t]*(?::[^=]*)?=(?!=)|(?:,|\\bfor|\\bas|\\bclass|\\bdef|[(;:=])[ \\t]*${name}\\b(?![ \\t]*[.(])|^[ \\t]*${name}[ \\t]*,`);
    return linesNaming(file, name).some(l => l.start >= fn.body[0] && l.start < fn.body[1] && (l.text.length > MAX_LINE || (binds.test(l.text) && !inBrackets(file, l.start))) && !/^\s*(?:from|import)\b/.test(l.text));
  };

  /** What the callers of `fn` pass for one of its parameters. */
  const passedFor = (file, fn, parameters, name, frame) => {
    const unknown = { unknown: `${name}, a parameter of ${fn.name}()` };
    const guard = `${keyOf(file, fn)}#${name}`;
    if (active.has(guard)) return [unknown]; // the function calls itself
    active.add(guard);
    try {
      let known = frame;
      while (known && known.fn !== keyOf(file, fn)) known = known.parent;
      const { calls, open } = known ? { calls: [known], open: false } : callsOf(file, fn);
      const out = open || calls.length === 0 ? [unknown] : [];
      for (const c of calls) {
        const arg = argumentFor(parameters, name, c.args);
        const defs = !arg ? [null] : 'text' in arg ? evaluate(c.file, arg.text, c.at, c.parent || null) : evaluate(file, arg.fallback, fn.index, null);
        out.push(...defs.map(d => d || unknown));
      }
      return out;
    } finally {
      active.delete(guard);
    }
  };

  /**
   * The calls of a function outside tests: { calls: [{ file, args, at }], open }. open: it is also handed on
   * as a value, or used where the name cannot be followed, so there may be calls that are not seen.
   */
  const callsOf = (file, fn) => {
    const key = keyOf(file, fn);
    if (sites.has(key)) return sites.get(key);
    const result = { calls: [], open: false };
    sites.set(key, result);
    const isIt = (defs) => defs.some(d => d && d.index === fn.index && d.file === file);
    // from .orders import build_router as make_orders, also when another module imports make_orders from there
    const names = new Set([fn.name]);
    for (let size = 0; size !== names.size;) {
      size = names.size;
      for (const other of files) {
        if (other.ext !== '.py') continue;
        for (const i of importsOf(other)) if (names.has(i.name) && !names.has(i.local) && isIt(definitionsOf(other, i.local))) names.add(i.local);
      }
    }
    const stem = relOf(file).replace(/(?:\/__init__)?\.py$/, '').split('/').pop();
    for (const other of files) {
      if (other.ext !== '.py' || isTestSource(other.relative)) continue;
      const skeleton = getSkeleton(other);
      for (const local of names) {
        if (!skeleton.includes(local)) continue;
        for (const m of skeleton.matchAll(new RegExp(`(?<![\\w.])((?:\\w+[ \\t]*\\.[ \\t]*)*)${local}\\b`, 'g'))) {
          const end = m.index + m[0].length;
          const line = skeleton.slice(skeleton.lastIndexOf('\n', m.index) + 1, m.index);
          if (/\b(?:def|class)[ \t]+$/.test(line) || inImport(skeleton, m.index) || (!m[1] && /^\s*=(?!=)/.test(skeleton.slice(end, end + 20)))) continue;
          const dotted = m[0].replace(/\s+/g, '');
          if (!mayName(other, dotted, file)) continue;
          const defs = lookup(other, dotted, m.index, null);
          if (!isIt(defs)) {
            // an import that may be this module, but could not be resolved to one file
            if (defs.includes(null) && moduleOf(other, dotted) === stem) result.open = true;
            continue;
          }
          const open = skeleton.slice(end).match(/^[ \t]*\(/);
          if (!open) { result.open = true; continue; }
          const range = balancedRange(skeleton, end + open[0].length - 1);
          result.calls.push({ file: other, args: skeleton.slice(range[0] + 1, range[1]), at: m.index });
        }
      }
    }
    return result;
  };

  /** False when a name cannot lead to a function of `home`: db.get() with a db that is not imported. */
  const mayName = (file, dotted, home) => {
    const head = dotted.split('.').slice(0, -1).join('.');
    if (head) return modulesOf(file).has(head) || importsOf(file).some(i => i.local === head);
    return file === home || importsOf(file).some(i => i.local === dotted || i.name === '*');
  };

  /** Last part of the module a name comes from: orders for orders.build_router, o.build_router, build_router. */
  const moduleOf = (file, dotted) => {
    const head = dotted.split('.').slice(0, -1).join('.');
    const from = importsOf(file).find(i => i.local === (head || dotted));
    const module = head ? (from ? from.name : modulesOf(file).get(head) || head) : from?.module || '';
    return module.split('.').pop();
  };

  /** True when a function hands back Depends(...) wherever it returns: such a call can stand where Depends() can. */
  const returnsDepends = (file, callee, at, frame) => {
    const defs = lookup(file, callee, at, frame);
    return defs.length > 0 && defs.every(d => {
      const fn = d && d.index !== undefined ? functionAt(d.file, d.index) : null;
      if (!fn) return false;
      const body = getSkeleton(d.file).slice(...fn.body);
      const returns = [...body.matchAll(/\breturn\b[ \t]*([^\n]*)/g)].filter(m => around(d.file, fn.body[0] + m.index)[0] === fn);
      return returns.length > 0 && returns.every(m => /^(?:[\w.]+\.)?(?:Depends|Security)\s*\(/.test(m[1]));
    });
  };

  /**
   * The dependency that a call returns: feature("chat", admin_only) with `return dependency` in
   * feature(), or __call__ of the object when a class is called: Checker("chat").
   */
  const returnedBy = (file, callee, args, at, frame) => {
    let depth = 0;
    for (let f = frame; f; f = f.parent) depth++;
    if (depth >= MAX_FRAMES) return [null];
    const from = at ?? 0;
    const out = [];
    for (const d of lookup(file, callee, at, frame)) {
      if (d?.cls) {
        const call = methodOf(d.file, d.cls.index, '__call__', d.frame || null);
        // the object keeps what it was made with, see fastapiOptions.js
        const id = `(${args.replace(/\s+/g, ' ')})<${relOf(file)}@${from}<${frame?.id || ''}`;
        out.push(call && { ...call, object: { file: d.file, index: d.cls.index, by: { file, args, at: from, frame }, id } });
        continue;
      }
      const fn = d && d.index !== undefined ? functionAt(d.file, d.index) : null;
      if (!fn || fn.async) return [null];
      const skeleton = getSkeleton(d.file);
      const inner = { fn: keyOf(d.file, fn), file, args, at: from, parent: frame, id: `${keyOf(d.file, fn)}(${args.replace(/\s+/g, ' ')})<${relOf(file)}@${from}<${frame?.id || ''}` };
      const returns = [...skeleton.slice(...fn.body).matchAll(/\b(return|yield)\b[ \t]*/g)]
        .map(m => ({ word: m[1], from: fn.body[0] + m.index + m[0].length }))
        .filter(r => around(d.file, r.from - 1)[0] === fn);
      if (!returns.length || returns.some(r => r.word === 'yield')) return [null];
      for (const r of returns) out.push(...evaluate(d.file, skeleton.slice(r.from, statementEnd(skeleton, r.from)), r.from, inner));
    }
    return out.length ? out : [null];
  };

  /** Where a name is bound, seen from an offset: the function that binds it, or null for the module. */
  const lookup = (file, name, at = null, frame = null) => {
    const enclosing = at === null ? [] : around(file, at);
    if (!enclosing.length) return definitionsOf(file, name);
    const key = `${relOf(file)}#${name}@${enclosing[0].index}<${frame?.id || ''}`;
    if (found.has(key)) return found.get(key);
    if (looking.has(key)) return [null]; // view = wrap(view)
    looking.add(key);
    try { return lookAround(file, name, enclosing, frame, key); } finally { looking.delete(key); }
  };
  const lookAround = (file, name, enclosing, frame, key) => {
    const head = name.split('.')[0];
    let defs = null;
    for (const fn of enclosing) {
      if (!mentionsOf(file, head).some(i => fn.params[0] < i && i < fn.body[1])) continue;
      if (head !== name) {
        // db.get: an attribute of something local is never followed, so it is enough that db is bound here
        if (bindsHere(file, fn, head)) { defs = [null]; break; }
        continue;
      }
      const here = boundIn(file, fn, name, frame);
      if (here.length) { defs = here; break; }
    }
    defs = defs || definitionsOf(file, name);
    if (!active.size) found.set(key, defs); // inside a parameter that is being followed the answer may be partial
    return defs;
  };

  /** Names in the same function mean the same: what separates one place in a file from another. */
  const scopeKey = (file, at) => (at === null ? '' : around(file, at)[0]?.index ?? '');

  /** The body of the innermost function around an offset, or the whole file. */
  const scopeAt = (file, at) => around(file, at)[0]?.body || [0, Infinity];

  return { lookup, returnedBy, returnsDepends, functionAt, methodOf, inheritedBy, member, functionsOf, callsOf, around, inBrackets, keyOf, scopeKey, scopeAt };
}

/** True for a name inside an import statement, also one in brackets over several lines. */
function inImport(skeleton, index) {
  const start = skeleton.lastIndexOf('\n', index - 1) + 1;
  if (/^[ \t]*(?:from|import)\b/.test(skeleton.slice(start, index))) return true;
  const open = skeleton.lastIndexOf('(', index);
  if (open === -1 || skeleton.lastIndexOf(')', index) > open) return false;
  return /^[ \t]*from[ \t]+[\w.]+[ \t]+import[ \t]*$/.test(skeleton.slice(skeleton.lastIndexOf('\n', open) + 1, open));
}
