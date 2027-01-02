import { balancedRange, getCode, getSkeleton } from '../../utils/fileContext.js';

/**
 * Hooks and middlewares of Python applications that look at the path first:
 *
 *   if request.path in PUBLIC or request.method == "OPTIONS": return await handler(request)
 *   if request.path.startswith("/admin") and not request.user: raise Forbidden()
 *
 * For a route whose path is known these conditions are decided before the function is judged. What cannot be
 * decided stays as it is written, and then proves nothing.
 *
 *   const steps = createPySteps(deps, evaluate)
 *   steps.judge({ file, node, scope }, { view, requests, self, path, method }) -> { checked, doubt, idle }
 *     path   null when it is not known where the route ends up
 *     idle   true when nothing is left that could turn anybody away
 */

const REFUSES = /\b40[13]\b|\bHTTP_40[13]\w*|\w*(?:Unauthori[sz]ed|Forbidden|NotAuth\w*|PermissionDenied|AuthenticationFailed)\w*|\bredirect\s*\(|\bHTTP(?:Found|SeeOther|TemporaryRedirect)\b/i;
const PARAM = /\{[^}]*\}|<[^>]*>|(?<=\/):\w+\??|\*\w*/;

/** Whether a route path is, starts with or ends in a text: true, false, or null when a parameter decides. */
export function pathIs(path, how, value) {
  const first = path.search(PARAM);
  if (how === 'is') {
    if (first === -1) return path === value;
    const parts = path.split(new RegExp(PARAM.source, 'g')).map(p => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    return new RegExp(`^${parts.join('.+')}$`).test(value) ? null : false;
  }
  if (how === 'starts') {
    if (first === -1) return path.startsWith(value);
    const fixed = path.slice(0, first);
    return fixed.startsWith(value) ? true : value.startsWith(fixed) ? null : false;
  }
  if (first === -1) return path.endsWith(value);
  const tail = path.slice(path.lastIndexOf(path.match(new RegExp(PARAM.source, 'g')).pop())).replace(PARAM, '');
  return tail.endsWith(value) ? true : value.endsWith(tail) ? null : false;
}

/** The parts of a range between a word that stands outside of brackets. */
function between(skel, from, to, word) {
  const out = [];
  let start = from;
  for (let i = from; i < to; i++) {
    if ('([{'.includes(skel[i])) { i = balancedRange(skel, i, to)[1]; continue; }
    if (skel.startsWith(word, i) && !/\w/.test(skel[i - 1] || '') && !/\w/.test(skel[i + word.length] || '')) { out.push([start, i]); start = i + word.length; i = start - 1; }
  }
  out.push([start, to]);
  return out.map(([a, b]) => { while (a < b && /\s/.test(skel[a])) a++; while (b > a && /\s/.test(skel[b - 1])) b--; return [a, b]; });
}
const unwrap = (skel, [a, b]) => {
  while (skel[a] === '(' && balancedRange(skel, a, b)[1] === b - 1) { a++; b--; while (/\s/.test(skel[a])) a++; while (/\s/.test(skel[b - 1])) b--; }
  return [a, b];
};

export function createPySteps(deps, evaluate) {
  const memo = new Map();

  const judge = (fn, { view = null, requests = ['request'], self = null, path = null, method = null }) => {
    const { file, node } = fn;
    const skel = getSkeleton(file);
    const code = getCode(file);
    const env = new Map(self ? [['self', self], ['cls', self]] : []);
    const scope = { file, env, outer: fn.scope && fn.scope.env !== fn.scope.globals ? fn.scope : null, globals: fn.scope?.globals || new Map(), depth: 0, out: [] };
    const names = new Map(); // path = request.path, is_public = path in PUBLIC
    const req = requests.map(r => r.replace(/\./g, '\\.')).join('|');
    const PATH = new RegExp(`^(?:self\\.)?(?:${req})\\.(?:(?:rel_)?url\\.)?(?:path|raw_path|path_info|relative_uri)(?:\\.(?:rstrip|lower)\\([^()]*\\))?$|^(?:(?:${req})\\.)?scope\\s*\\[\\s*['"]path['"]\\s*\\]$`);
    const METHOD = new RegExp(`^(?:self\\.)?(?:${req})\\.method(?:\\.(?:upper|lower)\\(\\))?$`);
    const KIND = /^(?:\w+\.)?scope\s*\[\s*['"]type['"]\s*\]$/;
    const seen = [];

    /** What an expression stands for: 'path', 'method', 'type' of the connection, or null. */
    const subject = ([a, b]) => {
      const text = code.slice(a, b).trim();
      if (names.has(text)) { const n = names.get(text); return n.subject || null; }
      return PATH.test(text) ? 'path' : METHOD.test(text) ? 'method' : KIND.test(text) ? 'type' : null;
    };
    const listOf = ([a, b]) => {
      const v = evaluate(scope, a, b, 1);
      if (v?.k === 'str') return [v.v];
      if (v?.k !== 'list' || v.whole === false || !v.items.every(x => x?.k === 'str')) return null;
      return v.items.map(x => x.v);
    };
    const some = (answers) => (answers.includes(true) ? true : answers.includes(null) ? null : false);
    const not = (v) => (v === null ? null : !v);
    const compare = (what, how, values) => {
      if (!values) return null;
      if (what === 'path') return path === null ? null : some(values.map(v => pathIs(path, how, v)));
      const value = what === 'method' ? method : 'http';
      return value === null || value === 'ANY' || how !== 'is' ? null : values.some(v => v.toUpperCase() === value.toUpperCase());
    };
    /** true, false, or null for a condition that is about something else as well */
    const decide = (range, depth = 0) => {
      const [a, b] = unwrap(skel, range);
      if (depth > 8 || a >= b) return null;
      const ors = between(skel, a, b, 'or');
      if (ors.length > 1) return some(ors.map(r => decide(r, depth + 1)));
      const ands = between(skel, a, b, 'and');
      if (ands.length > 1) { const all = ands.map(r => decide(r, depth + 1)); return all.includes(false) ? false : all.includes(null) ? null : true; }
      if (/^not\b/.test(skel.slice(a, a + 4))) return not(decide([a + 3, b], depth + 1));
      const text = skel.slice(a, b);
      if (names.has(text)) { const n = names.get(text); return n.cond ? decide(n.cond, depth + 1) : null; }
      const start = /^([\s\S]+?)\.(startswith|endswith)\s*\(/.exec(text);
      if (start && balancedRange(skel, a + start[0].length - 1, b)[1] === b - 1) {
        const what = subject([a, a + start[1].length]);
        return what === 'path' ? compare(what, start[2] === 'startswith' ? 'starts' : 'ends', listOf([a + start[0].length, b - 1])) : null;
      }
      // any(request.path.startswith(p) for p in PUBLIC)
      const any = /^any\s*\(/.exec(text);
      if (any && balancedRange(skel, a + any[0].length - 1, b)[1] === b - 1) {
        const m = /^\(?\s*([\s\S]+?)\.(startswith|endswith)\s*\(\s*(\w+)\s*\)\s+for\s+(\w+)\s+in\s+([\s\S]+?)\)*$|^\(?\s*(\w+)\s*==\s*([\s\S]+?)\s+for\s+(\w+)\s+in\s+([\s\S]+?)\)*$/.exec(skel.slice(a + any[0].length, b - 1));
        if (!m) return null;
        const over = a + any[0].length + m[0].lastIndexOf(m[5] || m[9]);
        const listed = [over, over + (m[5] || m[9]).length];
        if (m[5]) return m[3] === m[4] && subject([a + any[0].length + m[0].indexOf(m[1]), a + any[0].length + m[0].indexOf(m[1]) + m[1].length]) === 'path' ? compare('path', m[2] === 'startswith' ? 'starts' : 'ends', listOf(listed)) : null;
        return null;
      }
      const inAt = between(skel, a, b, 'in');
      if (inAt.length === 2) {
        const negated = /\bnot$/.test(skel.slice(...inAt[0]));
        const what = subject([inAt[0][0], negated ? inAt[0][1] - 3 : inAt[0][1]]);
        const v = what && evaluate(scope, ...inAt[1], 1);
        const answer = what && v?.k === 'list' ? compare(what, 'is', listOf(inAt[1])) : null;
        return negated ? not(answer) : answer;
      }
      const eq = /^([^=!<>]+?)\s*(==|!=)\s*([^=!<>]+)$/.exec(text);
      if (eq) {
        const right = a + text.length - eq[3].length;
        const answer = (() => { const what = subject([a, a + eq[1].length]); return what ? compare(what, 'is', listOf([right, b])) : null; })();
        return eq[2] === '!=' ? not(answer) : answer;
      }
      return null;
    };
    /** The condition without what is decided: true, false, or the text that is left. */
    const rest = (range, depth = 0) => {
      const [a, b] = unwrap(skel, range);
      const whole = decide([a, b]);
      if (whole !== null || depth > 8) return whole ?? skel.slice(a, b);
      for (const [word, ends] of [['or', true], ['and', false]]) {
        const parts = between(skel, a, b, word);
        if (parts.length < 2) continue;
        const left = parts.map(r => rest(r, depth + 1)).filter(x => typeof x === 'string');
        return left.length ? left.map(x => (parts.length > 1 && /\bor\b/.test(x) ? `(${x})` : x)).join(` ${word} `) : ends;
      }
      return skel.slice(a, b);
    };
    const simple = (list) => {
      const out = [];
      for (let i = 0; i < list.length; i++) {
        const s = list[i];
        if (s.kw === '') {
          const set = /^(\w+)\s*(?::[^=]*)?=(?!=)\s*/.exec(s.text);
          if (set) {
            const at = [s.at + set[0].length, s.at + s.text.length];
            const what = subject(at);
            if (what) names.set(set[1], { subject: what });
            else if (decide(at) !== null) names.set(set[1], { cond: at });
            else names.delete(set[1]);
          }
          out.push(s);
          continue;
        }
        if (s.kw !== 'if') { out.push(s.block?.length ? { ...s, block: simple(s.block) } : s); continue; }
        const chain = [s];
        while (i + 1 < list.length && /^el(?:if|se)$/.test(list[i + 1].kw)) chain.push(list[++i]);
        const kept = [];
        for (const b of chain) {
          if (b.kw === 'else') { kept.push({ ...b, block: simple(b.block) }); break; }
          const at = skel.indexOf(b.head, b.at);
          const left = at === -1 ? b.head : rest([at, at + b.head.length]);
          seen.push(left === true ? 'T' : left === false ? 'F' : left.length);
          if (left === false) continue;
          if (left === true) { kept.push({ ...b, kw: 'else', head: '', text: 'else', block: simple(b.block) }); break; }
          kept.push({ ...b, head: left, text: `if ${left}`, block: simple(b.block) });
        }
        if (!kept.length) continue;
        if (kept[0].kw === 'else') { out.push(...kept[0].block); if (kept[0].block.some(x => /^(?:return|raise)\b/.test(x.text))) break; continue; }
        kept[0] = { ...kept[0], kw: 'if' };
        out.push(...kept);
      }
      return out;
    };
    let idle = false;
    const textOf = (list) => list.map(s => `${s.text}\n${s.block ? textOf(s.block) : ''}`).join('');
    let key = null;
    const verdict = deps.stepGuard(file, node.def, { view, requests, prepare: (list) => {
      const left = simple(list);
      idle = !REFUSES.test(textOf(left).replace(/\bHTTPException\b/g, ''));
      key = `${file.relative}:${node.at}:${view}:${seen.join()}`;
      return memo.has(key) ? null : left;
    } });
    if (key && memo.has(key)) return memo.get(key);
    const out = { checked: Boolean(verdict?.checked), doubt: Boolean(verdict?.doubt), idle };
    if (key) memo.set(key, out);
    return out;
  };
  return { judge };
}
