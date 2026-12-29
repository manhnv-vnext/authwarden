import { getSkeleton, balancedRange } from '../utils/fileContext.js';

/**
 * FastAPI code written as classes. Two kinds matter for auth:
 *
 *   @cbv(router)                                a class-based view: the annotated attributes of the
 *   class Orders(UserBase): ...                 class and its bases are dependencies of every route in it
 *
 *   class UserRouter(APIRouter):                a router that brings its own dependencies
 *       def __init__(self, **kwargs):
 *           super().__init__(dependencies=[Depends(get_current_user)], **kwargs)
 */

const ROUTER_BASES = new Set(['APIRouter', 'FastAPI']);
const MAX_BASES = 200;
// Bases from the standard library and pydantic that define no dependency
const PLAIN_BASES = new Set(['object', 'ABC', 'Generic', 'Protocol', 'BaseModel']);

const lineEndFrom = (text, index) => {
  const end = text.indexOf('\n', index);
  return end === -1 ? text.length : end;
};

/** End of the statement that starts at `index`: the first line end outside brackets. */
function statementEnd(skeleton, index, limit) {
  let depth = 0;
  for (let i = index; i < limit; i++) {
    const ch = skeleton[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === '\n' && depth <= 0) return i;
  }
  return limit;
}

/** Offset of the `=` that separates a target from its value, or -1. */
function assignmentIn(text) {
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === '=' && depth === 0) return i;
  }
  return -1;
}

/** Decorator lines directly above the class that starts at `index`. */
function decoratorsAbove(skeleton, index) {
  let start = index;
  let first = index;
  while (start > 0) {
    const prev = skeleton.lastIndexOf('\n', start - 2) + 1;
    const line = skeleton.slice(prev, start - 1);
    if (/^@/.test(line)) first = prev;
    else if (/^[^\s)\]}]/.test(line)) break;
    start = prev;
  }
  return skeleton.slice(first, index);
}

/** Every class at the left margin of a file: { name, index, bases, decorators, body: [start, end] }. */
export function pyClasses(skeleton) {
  const out = [];
  for (const m of skeleton.matchAll(/^class[ \t]+(\w+)/gm)) {
    let at = m.index + m[0].length;
    if (skeleton[at] === '[') at = balancedRange(skeleton, at)[1] + 1; // class Page[T]:
    let bases = [];
    if (skeleton[at] === '(') {
      const [open, close] = balancedRange(skeleton, at);
      bases = skeleton.slice(open + 1, close).replace(/\[[^\]]*\]/g, '').split(',').map(b => b.trim())
        .filter(b => b && !/^\w+\s*=/.test(b)); // metaclass=ABCMeta
      at = close + 1;
    }
    const next = /\n(?=[^\s)\]}])/g;
    next.lastIndex = at;
    const end = next.exec(skeleton)?.index ?? skeleton.length;
    out.push({ name: m[1], index: m.index, bases, decorators: decoratorsAbove(skeleton, m.index), body: [Math.min(lineEndFrom(skeleton, at), end), end] });
  }
  return out;
}

/** What a class body binds, by name: { annotation, value, params, def: [start, end] }. */
function membersOf(skeleton, cls) {
  const members = new Map();
  const [start, end] = cls.body;
  const indent = (skeleton.slice(start, end).match(/\n([ \t]+)\S/) || [])[1];
  if (!indent) return members;
  let at = start + 1;
  while (at < end) {
    const lineEnd = lineEndFrom(skeleton, at);
    const line = skeleton.slice(at, lineEnd);
    const own = line.startsWith(indent) && /\S/.test(line[indent.length] || ' ');
    const from = at + indent.length;
    const def = own && line.slice(indent.length).match(/^(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*(?=\()/);
    const name = own && !def && line.slice(indent.length).match(/^(\w+)[ \t]*(?=[:=](?!=))/);
    at = lineEnd + 1;
    if (def) {
      const [open, close] = balancedRange(skeleton, from + def[0].length);
      const next = new RegExp(`\\n(?=${indent}[^\\s)\\]}])`, 'g');
      next.lastIndex = close;
      members.set(def[1], { value: '', params: skeleton.slice(open, close + 1), def: [close + 1, Math.min(next.exec(skeleton)?.index ?? end, end)] });
      at = Math.max(at, lineEndFrom(skeleton, close) + 1);
    } else if (name) {
      const stop = statementEnd(skeleton, from, end);
      const text = skeleton.slice(from + name[0].length, stop);
      const eq = assignmentIn(text);
      const annotated = text[0] === ':';
      members.set(name[1], {
        annotation: annotated ? text.slice(1, eq === -1 ? undefined : eq).trim() : undefined,
        value: eq === -1 ? undefined : text.slice(eq + 1).trim()
      });
      at = Math.max(at, stop + 1);
    }
  }
  return members;
}

/**
 * definitionsOf(file, name) finds a class through imports; needsUser(file, text, kind) judges a dependency.
 */
export function createPyClasses({ definitionsOf, needsUser }) {
  const inFile = new Map();
  const memberMemo = new Map();
  const verdicts = new Map();

  const classesOf = (file) => {
    if (!inFile.has(file)) inFile.set(file, pyClasses(getSkeleton(file)));
    return inFile.get(file);
  };
  const members = (file, cls) => {
    if (!memberMemo.has(cls)) memberMemo.set(cls, membersOf(getSkeleton(file), cls));
    return memberMemo.get(cls);
  };
  const memo = (kind, cls, work) => {
    if (!verdicts.has(cls)) verdicts.set(cls, {});
    const known = verdicts.get(cls);
    if (!(kind in known)) known[kind] = work();
    return known[kind];
  };

  /**
   * The class and its bases in the order Python looks attributes up. A base that several classes
   * share comes after all of them. The list stops at a base that cannot be found: it may replace
   * any attribute of the ones after it.
   */
  const lookupOrder = (file, cls) => {
    const seen = [];
    const active = new Set();
    const walk = (f, c) => {
      if (active.has(c) || seen.length > MAX_BASES) return;
      active.add(c);
      seen.push({ file: f, cls: c });
      for (const base of c.bases) {
        const last = base.split('.').pop();
        if (PLAIN_BASES.has(last)) continue;
        const defs = definitionsOf(f, base);
        if (defs.length === 1 && defs[0]?.cls) walk(defs[0].file, defs[0].cls);
        else seen.push(ROUTER_BASES.has(last) ? { router: true } : { missing: true });
      }
      active.delete(c);
    };
    walk(file, cls);
    if (seen.length > MAX_BASES) return seen.slice(0, 1); // the order is not known
    const order = seen.filter((entry, i) => !entry.cls || !seen.slice(i + 1).some(later => later.cls === entry.cls));
    const missing = order.findIndex(entry => entry.missing);
    return missing === -1 ? order : order.slice(0, missing);
  };

  /** { name, file } of the dependency on a class-based view that needs a signed-in user, or null. */
  const classNeedsUser = (file, cls) => memo('view', cls, () => {
    const annotations = new Map();
    const values = new Map();
    for (const entry of lookupOrder(file, cls)) {
      if (!entry.cls) continue;
      for (const [name, member] of members(entry.file, entry.cls)) {
        if (member.annotation !== undefined && !annotations.has(name)) annotations.set(name, { ...entry, text: member.annotation });
        if (member.value !== undefined && !values.has(name)) values.set(name, { ...entry, text: member.value, params: member.params });
      }
    }
    const init = values.get('__init__');
    if (init?.params && needsUser(init.file, init.params, 'params')) return { name: `${init.cls.name}.__init__`, file: init.file };
    for (const [name, annotation] of annotations) {
      if (/^(?:[\w.]+\.)?ClassVar\b/.test(annotation.text)) continue;
      const source = values.get(name) || annotation;
      const text = values.has(name) ? `(value=${source.text})` : `(value: ${source.text})`;
      if (needsUser(source.file, text, 'params')) return { name: `${source.cls.name}.${name}`, file: source.file };
    }
    return null;
  });

  /** The same for the route at `index` of a file, when it belongs to a class-based view of `router`. */
  const viewNeedsUser = (file, index, router) => {
    const cls = classesOf(file).find(c => c.body[0] < index && index < c.body[1]);
    if (!cls || !new RegExp(`^@[\\w.]+\\s*\\(\\s*(?:router\\s*=\\s*)?${router}\\s*[,)]`, 'm').test(cls.decorators)) return null;
    const found = classNeedsUser(file, cls);
    return found && { name: found.name, file: found.file.relative.replace(/\\/g, '/') };
  };

  /** null when `name` is not a subclass of APIRouter, otherwise { guarded }: it always adds a dependency on the user. */
  const routerClass = (file, name) => {
    const defs = definitionsOf(file, name);
    if (defs.length !== 1 || !defs[0]?.cls) return null;
    const { file: at, cls } = defs[0];
    return memo('router', cls, () => {
      const order = lookupOrder(at, cls);
      if (!order.some(entry => entry.router)) return null;
      for (const entry of order) {
        const init = entry.cls && members(entry.file, entry.cls).get('__init__');
        if (!init) continue;
        const skeleton = getSkeleton(entry.file);
        const body = skeleton.slice(...init.def);
        const calls = [...body.matchAll(/^([ \t]*)(?:super\([^()]*\)|APIRouter|FastAPI)\.__init__\s*\(/gm)];
        const indent = (body.match(/\n([ \t]+)\S/) || [])[1];
        if (calls.length !== 1 || calls[0][1] !== indent) return { guarded: false }; // not called, or only in a branch
        const [open, close] = balancedRange(body, calls[0].index + calls[0][0].length - 1);
        const list = /\bdependencies\s*=\s*(\[)?/.exec(body.slice(open, close));
        if (!list) continue; // the next class gets the call without a list of its own
        const listAt = open + list.index + list[0].length - 1;
        return { guarded: Boolean(list[1] && needsUser(entry.file, body.slice(listAt, balancedRange(body, listAt)[1] + 1), 'list')) };
      }
      return { guarded: false };
    });
  };

  return { viewNeedsUser, routerClass };
}
