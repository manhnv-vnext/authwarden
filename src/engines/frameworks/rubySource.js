import { isTestSource, readText } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';

/**
 * Reads Ruby: a tokenizer, a parser that turns a file into nested expressions, and the classes of a
 * project, found the way Rails finds them (Api::V1::OrdersController is in api/v1/orders_controller.rb).
 *
 * In Ruby everything is an expression, so there is one kind of node: { k, at, ... }.
 *   nil true false self | str { v, parts } | sym { v } | num | re | arr { items } | hash { items }
 *   ivar gvar { name } | const { v } | call { obj, name, args, block, safe } | idx { obj, args }
 *   bin { op, l, r } | un { op, e } | assign { op, l, r } | if { cond, then, other } | case | loop
 *   begin { body, rescues, other, last } | def | class | module | return next break { e } | yield super
 * An argument is { e, key, splat, pass }: key for `only: :show`, pass for `&block`.
 */

const KEYWORDS = new Set(['alias', 'and', 'begin', 'break', 'case', 'class', 'def', 'defined?', 'do', 'else', 'elsif', 'end', 'ensure', 'false', 'for', 'if', 'in', 'module', 'next', 'nil', 'not', 'or', 'redo', 'rescue', 'retry', 'return', 'self', 'super', 'then', 'true', 'undef', 'unless', 'until', 'when', 'while', 'yield', '__FILE__', '__method__', '__dir__']);
const VALUE_WORDS = new Set(['end', 'self', 'true', 'false', 'nil', '__FILE__', '__method__', '__dir__']);
const OPS = /\*\*=|<=>|===|\.\.\.|<<=|>>=|&&=|\|\|=|&\.|\*\*|==|!=|>=|<=|&&|\|\||=~|!~|\.\.|::|\+=|-=|\*=|\/=|%=|\|=|&=|\^=|<<|>>|=>|->|[-+*/%=<>!&|^~?:,.()[\]{}]/y;
const CLOSER = { '(': ')', '[': ']', '{': '}', '<': '>' };
const LEADING_DOT = /(?:[ \t\r\n]|#[^\n]*\n)*(?:\.(?!\.)|&\.)/y;

/** Names that hold a value: `total /2` divides, `puts /2/` does not. */
function localsOf(src) {
  const out = new Set();
  for (const m of src.matchAll(/(?:^|[^.\w@$:])([a-z_]\w*)\s*(?:\|\||&&|<<|[-+*/|&])?=(?![=~>])/gm)) out.add(m[1]);
  for (const m of src.matchAll(/(?:\{|\bdo)\s*\|([^|\n]*)\||\bdef\s+[\w.]+[?!=]?[ (]([^)\n]*)|\brescue\b[^\n]*=>\s*(\w+)|\bfor\s+(\w+)\s+in\b/g)) for (const w of (m[1] || m[2] || m[3] || m[4] || '').matchAll(/[a-z_]\w*/g)) out.add(w[0]);
  return out;
}

export function tokenize(src, locals = localsOf(src), from = 0, nested = false) {
  const out = [];
  let i = from;
  let depth = 0;
  let ternary = 0;
  let space = false;
  let pending = []; // heredocs whose text starts on the next line
  const last = () => out[out.length - 1];
  const push = (t, v, at, more) => { out.push({ t, v, at, sp: space, ...more }); space = false; };
  const ends = (p) => Boolean(p) && (/^(?:num|str|sym|re|ivar|gvar|const|id|words)$/.test(p.t) || (p.t === 'op' && /^[)\]}]$/.test(p.v)) || (p.t === 'kw' && VALUE_WORDS.has(p.v)));
  /** `render :show`, `puts -1`, `link_to *args`: the start of an argument, not an operator */
  const starts = (p, next) => (!ends(p) && !(p?.t === 'op' && /^(?:\.|&\.)$/.test(p.v)) && !(p?.t === 'kw' && p.v === 'def')) || (p.t === 'id' && space && !/[\s=]/.test(next || ' ') && (!locals.has(p.v) || p.dot));

  /** Text up to `close`; i is behind the opening character. */
  const text = (open, close, interpolated) => {
    const parts = [];
    let s = '';
    let level = 0;
    while (i < src.length) {
      const c = src[i];
      if (c === '\\') {
        const n = src[i + 1];
        const code = interpolated && /^(?:x([\da-f]{1,2})|u([\da-f]{4})|u\{([\da-f]+)\})/i.exec(src.slice(i + 1, i + 12));
        if (code) { s += String.fromCodePoint(Math.min(parseInt(code[1] || code[2] || code[3], 16), 0x10ffff)); i += 1 + code[0].length; continue; }
        s += n === 'n' ? '\n' : n === 't' ? '\t' : interpolated || n === close || n === '\\' ? n ?? '' : `\\${n}`;
        i += 2;
        continue;
      }
      if (interpolated && c === '#' && src[i + 1] === '{') {
        const inner = tokenize(src, locals, i + 2, true);
        if (s) parts.push(s);
        s = '';
        parts.push(inner.tokens);
        i = inner.end + 1;
        continue;
      }
      if (c === close && level === 0) { i++; break; }
      if (open !== close && c === open) level++;
      if (open !== close && c === close) level--;
      s += c;
      i++;
    }
    if (!parts.length) return { v: s };
    if (s) parts.push(s);
    return { v: null, parts };
  };
  const heredocs = () => {
    for (const h of pending) {
      const end = new RegExp(`^[ \\t]*${h.tag}[ \\t]*\\r?$`, 'm');
      const rest = src.slice(i);
      const m = end.exec(rest);
      const body = m ? rest.slice(0, m.index) : rest;
      const stop = i + (m ? m.index + m[0].length : rest.length);
      if (h.raw || !body.includes('#{')) h.token.v = body;
      else {
        const parts = [];
        const until = i + body.length;
        let from2 = i;
        for (let at = src.indexOf('#{', i); at >= 0 && at < until; at = src.indexOf('#{', i)) {
          const inner = tokenize(src, locals, at + 2, true);
          parts.push(src.slice(from2, at), inner.tokens);
          from2 = i = inner.end + 1;
        }
        parts.push(src.slice(from2, until));
        h.token.v = null;
        h.token.parts = parts;
      }
      i = Math.min(stop + 1, src.length);
    }
    pending = [];
  };

  while (i < src.length) {
    const c = src[i];
    const at = i;
    if (c === ' ' || c === '\t' || c === '\r') { space = true; i++; continue; }
    if (c === '\\' && /^\\\r?\n/.test(src.slice(i, i + 3))) { space = true; i = src.indexOf('\n', i) + 1; continue; }
    if (c === '#') { while (i < src.length && src[i] !== '\n') i++; continue; }
    if (c === '\n') {
      i++;
      if (pending.length) heredocs();
      while (/^=begin\b/.test(src.slice(i, i + 7))) { const e = src.indexOf('\n=end', i); i = e < 0 ? src.length : e + 5; while (i < src.length && src[i] !== '\n') i++; i++; }
      if (/^__END__\r?(?:\n|$)/.test(src.slice(i, i + 9))) break;
      LEADING_DOT.lastIndex = i;
      if (!LEADING_DOT.test(src) && last()?.t !== 'nl') push('nl', '\n', at);
      space = true;
      continue;
    }
    if (c === ';') { i++; push('nl', ';', at); continue; }
    const p = last();
    const next = src[i + 1];
    if (/[A-Za-z_\u0080-\uffff]/.test(c)) {
      let j = i + 1;
      while (j < src.length && /[\w\u0080-\uffff]/.test(src[j])) j++;
      if (/[?!]/.test(src[j] || '') && (src[j + 1] !== '=' || /[=~>]/.test(src[j + 2] || ''))) j++;
      const w = src.slice(i, j);
      const dot = p?.t === 'op' && /^(?:\.|&\.)$/.test(p.v);
      const def = p?.t === 'kw' && p.v === 'def';
      i = j;
      if (src[j] === ':' && src[j + 1] !== ':' && !dot && !(ternary && /[\s]/.test(src[j + 1] || ' ') && p?.t === 'op' && p.v === '?')) { i++; push('label', w, at); continue; }
      if (KEYWORDS.has(w) && !dot && !(def && w !== 'self')) { push('kw', w, at); continue; }
      push(/[A-Z]/.test(w[0]) && !/[?!]$/.test(w) ? 'const' : 'id', w, at, dot || def ? { dot: true } : undefined);
      continue;
    }
    if (/\d/.test(c)) {
      const m = /^(?:0[xX][\da-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][-+]?\d+)?)[ri]*/.exec(src.slice(i, i + 80));
      i += m[0].length;
      push('num', Number(m[0].replace(/_|[ri]+$/g, '')), at);
      continue;
    }
    if (c === '@') { const m = /^@@?\w+/.exec(src.slice(i, i + 120)); if (m) { i += m[0].length; push('ivar', m[0], at); continue; } }
    if (c === '$') { const m = /^\$(?:\w+|-\w|.)/.exec(src.slice(i, i + 80)); if (m) { i += m[0].length; push('gvar', m[0], at); continue; } }
    if (c === '"' || c === "'" || c === '`') {
      i++;
      const s = text(c, c, c !== "'");
      if (c !== '`' && src[i] === ':' && src[i + 1] !== ':' && !(p?.t === 'op' && p.v === '?')) { i++; push('label', s.v ?? '', at, { parts: s.parts }); continue; }
      push('str', s.v, at, { parts: s.parts, shell: c === '`' });
      continue;
    }
    if (c === ':' && next !== ':' && !(ternary && ends(p))) {
      const m = /^:(?:[A-Za-z_\u0080-\uffff][\w\u0080-\uffff]*(?:[?!](?!=)|=(?![=~>]))?|@@?\w+|\$\w+|\[\]=?|<=>|===?|=~|!=|<<|>>|<=|>=|\*\*|[-+*/%<>!&|^~])/.exec(src.slice(i, i + 160));
      if (next === '"' || next === "'") { i += 2; const s = text(next, next, next === '"'); push('sym', s.v, at, { parts: s.parts }); continue; }
      if (m && (starts(p, next) || (space && (/^(?:id|const)$/.test(p.t) || out[out.length - 2]?.v === 'alias')))) { i += m[0].length; push('sym', m[0].slice(1), at); continue; }
    }
    if (c === '%' && starts(p, next)) {
      const m = /^%([wWiIqQrsx]?)([^\w\s])/.exec(src.slice(i, i + 3));
      if (m) {
        i += m[0].length;
        const s = text(m[2], CLOSER[m[2]] || m[2], !/[wiqs]/.test(m[1]));
        if (/[wWiI]/.test(m[1])) push('words', (s.v ?? '').split(/\s+/).filter(Boolean), at, { sym: /i/i.test(m[1]), unread: s.v === null });
        else if (m[1] === 'r') { while (/[a-z]/.test(src[i] || '')) i++; push('re', s.v, at); } else push(m[1] === 's' ? 'sym' : 'str', s.v, at, { parts: s.parts });
        continue;
      }
    }
    if (c === '/' && starts(p, next)) {
      i++;
      const s = text('/', '/', true);
      while (/[a-z]/.test(src[i] || '')) i++;
      push('re', s.v, at);
      continue;
    }
    if (c === '<' && next === '<') {
      const m = /^<<([~-]?)(["'`]?)([A-Za-z_]\w*)\2/.exec(src.slice(i, i + 80));
      if (m && !(p?.t === 'kw' && p.v === 'class') && (m[1] ? starts(p, 'x') || !ends(p) : /[A-Z]/.test(m[3][0]) && starts(p, src[i + 2]))) {
        i += m[0].length;
        push('str', '', at);
        pending.push({ tag: m[3], raw: m[2] === "'", token: last() });
        continue;
      }
    }
    if (c === '?' && !ends(p) && /^\?(?:\\.|[^\s\\])(?!\w)/.test(src.slice(i, i + 4))) { const n = next === '\\' ? 3 : 2; push('str', src.slice(i + 1, i + n), at); i += n; continue; }
    OPS.lastIndex = i;
    const m = OPS.exec(src);
    if (!m) { i++; continue; }
    const op = m[0];
    if (op === '{') depth++;
    if (op === '}') { if (nested && depth === 0) return { tokens: out, end: i }; depth--; }
    if (op === '?') ternary++;
    if (op === ':' && ternary) ternary--;
    i += op.length;
    push('op', op, at, { tight: !/\s/.test(src[i] || ' ') });
  }
  return nested ? { tokens: out, end: src.length } : out;
}

class Unread extends Error {}

const LEVELS = [['..', '...'], ['||'], ['&&'], ['<=>', '==', '===', '!=', '=~', '!~'], ['<', '<=', '>', '>='], ['|', '^'], ['&'], ['<<', '>>'], ['+', '-'], ['*', '/', '%'], ['**']];
const LEVEL = new Map(LEVELS.flatMap((ops, n) => ops.map(o => [o, n])));
const ASSIGN = /^(?:=|\+=|-=|\*=|\/=|%=|\|=|&=|\^=|<<=|>>=|&&=|\|\|=|\*\*=)$/;
const ARG_WORDS = new Set(['nil', 'true', 'false', 'self', 'not', 'defined?', 'case', 'super', 'yield', 'begin', '__FILE__', '__method__', '__dir__', 'def']);
const EOF = { t: 'eof', v: null, at: 0 };

class Parser {
  constructor(tokens, locals) { this.toks = tokens; this.locals = locals; this.i = 0; this.noDo = false; this.inArgs = 0; this.unread = 0; }
  get tk() { return this.toks[this.i] || EOF; }
  is(v) { const t = this.tk; return t.t === 'op' && t.v === v; }
  kw(v) { const t = this.tk; return t.t === 'kw' && t.v === v; }
  eat(v) { if (this.is(v)) { this.i++; return true; } return false; }
  eatKw(v) { if (this.kw(v)) { this.i++; return true; } return false; }
  need(v) { if (!this.eat(v)) throw new Unread(`${v} at ${this.tk.at}`); }
  needKw(v) { if (!this.eatKw(v)) throw new Unread(`${v} at ${this.tk.at}`); }
  nls() { while (this.tk.t === 'nl') this.i++; }

  /** Statements up to a word that ends the block */
  list(until) {
    const out = [];
    const { noDo, inArgs } = this;
    this.noDo = false;
    this.inArgs = 0;
    for (;;) {
      this.nls();
      const t = this.tk;
      if (t.t === 'eof' || (t.t === 'kw' && until.includes(t.v)) || (t.t === 'op' && /^[})\]]$/.test(t.v) && until.includes(t.v))) break;
      const from = this.i;
      try {
        out.push(this.statement());
        const n = this.tk;
        if (n.t !== 'nl' && n.t !== 'eof' && !(n.t === 'kw' && until.includes(n.v)) && !(n.t === 'op' && until.includes(n.v))) throw new Unread(`${n.v} at ${n.at}`);
      } catch (err) {
        if (!(err instanceof Unread)) throw err;
        this.unread++;
        this.why = this.why || err.message;
        this.i = Math.max(this.i, from + 1);
        while (this.tk.t !== 'nl' && this.tk.t !== 'eof') this.i++;
        out.push({ k: 'unread', at: t.at });
      }
    }
    this.noDo = noDo;
    this.inArgs = inArgs;
    return out;
  }

  statement() {
    let e = this.is('*') ? this.targets(null) : this.logic();
    if (this.is(',') && this.assignable(e)) e = this.targets(e);
    for (;;) {
      const t = this.tk;
      if (t.t !== 'kw') return e;
      if (/^(?:if|unless|while|until)$/.test(t.v)) while (this.toks[this.i + 1]?.t === 'nl') this.i++;
      if (t.v === 'if') { this.i++; e = { k: 'if', at: e.at, cond: this.logic(), then: [e], other: null }; } else if (t.v === 'unless') { this.i++; e = { k: 'if', at: e.at, cond: this.logic(), then: [], other: [e] }; } else if (t.v === 'while' || t.v === 'until') { this.i++; e = { k: 'loop', at: e.at, head: this.logic(), body: [e] }; } else if (t.v === 'rescue') { this.i++; e = { k: 'begin', at: e.at, body: [e], rescues: [{ types: [], body: [this.logic()] }], other: null, last: [] }; } else return e;
    }
  }
  /** a, (b, *c) = list */
  targets(first) {
    const items = first ? [first] : [];
    const one = () => {
      if (this.eat('*')) return this.is(',') || this.is('=') || this.is(')') ? { k: 'nil', at: this.tk.at } : this.postfix();
      if (this.eat('(')) { const inner = [one()]; while (this.eat(',')) inner.push(one()); this.need(')'); return { k: 'mlhs', items: inner, at: this.tk.at }; }
      return this.postfix();
    };
    if (!first) items.push(one());
    while (this.eat(',')) { this.nls(); if (this.is('=')) break; items.push(one()); }
    if (!this.eat('=')) throw new Unread(`list at ${this.tk.at}`);
    this.nls();
    return { k: 'assign', op: '=', at: items[0].at, l: { k: 'mlhs', items }, r: this.values() };
  }
  /** What stands behind `=` or `return`: one value, or several that make an array */
  values() {
    const one = () => (this.eat('*') ? { k: 'splat', at: this.tk.at, e: this.expr() } : this.expr());
    const e = one();
    if (!this.is(',') || this.inArgs) return e;
    const items = [e];
    while (this.eat(',')) { this.nls(); items.push(one()); }
    return { k: 'arr', at: e.at, items };
  }
  assignable(e) { return /^(?:ivar|gvar|idx)$/.test(e.k) || (e.k === 'const') || (e.k === 'call' && !e.args.length && !e.block && !e.paren); }
  logic() {
    let l = this.eatKw('not') ? { k: 'un', op: '!', at: this.tk.at, e: this.expr() } : this.expr();
    while (this.kw('and') || this.kw('or')) {
      const op = this.tk.v === 'and' ? '&&' : '||';
      this.i++;
      this.nls();
      l = { k: 'bin', op, at: l.at, l, r: this.eatKw('not') ? { k: 'un', op: '!', at: this.tk.at, e: this.expr() } : this.expr() };
    }
    // order => { id: }   order in { id: }
    if ((this.is('=>') || this.kw('in')) && !this.inArgs) { this.i++; this.pattern(); }
    return l;
  }
  expr() {
    const l = this.ternary();
    return this.tk.t === 'op' && ASSIGN.test(this.tk.v) && this.assignable(l) ? this.assigned(l) : l;
  }
  assigned(l) {
    const op = this.tk.v;
    this.i++;
    this.nls();
    if (l.k === 'call' && !l.obj) this.locals.add(l.name);
    return { k: 'assign', op, at: l.at, l, r: this.values() };
  }
  ternary() {
    const c = this.binary(0);
    if (!this.is('?')) return c;
    this.i++;
    this.nls();
    let a;
    if (this.tk.t === 'label') { const t = this.tk; this.i++; a = t.parts || /[^\w?!]/.test(t.v) ? { k: 'str', v: t.v, at: t.at } : /^[A-Z]/.test(t.v) ? { k: 'const', v: t.v, at: t.at } : { k: 'call', obj: null, name: t.v, args: [], at: t.at }; } else { a = this.expr(); this.nls(); this.need(':'); }
    this.nls();
    return { k: 'if', at: c.at, cond: c, then: [a], other: [this.expr()] };
  }
  binary(level) {
    let l;
    if (level === 0 && (this.is('..') || this.is('...'))) { const { at } = this.tk; this.i++; return { k: 'range', at, l: null, r: this.binary(1) }; }
    if (level >= LEVELS.length) return this.unary();
    l = this.binary(level + 1);
    for (;;) {
      const t = this.tk;
      if (t.t !== 'op' || LEVEL.get(t.v) !== level) return l;
      this.i++;
      if (level === 0) {
        const n = this.tk;
        if (n.t === 'nl' || n.t === 'eof' || (n.t === 'op' && /^[)\]},:]$/.test(n.v)) || (n.t === 'kw' && n.v === 'then')) return { k: 'range', at: l.at, l, r: null };
        l = { k: 'range', at: l.at, l, r: this.binary(1) };
        continue;
      }
      this.nls();
      const r = this.kw('return') || this.kw('raise') || this.kw('next') || this.kw('break') ? this.primary() : this.kw('not') ? this.logic() : level === 10 ? this.binary(level) : this.binary(level + 1);
      l = { k: 'bin', op: t.v, at: l.at, l, r };
      // a || b = c
      if (this.tk.t === 'op' && ASSIGN.test(this.tk.v) && this.assignable(r)) l.r = this.assigned(r);
    }
  }
  unary() {
    const t = this.tk;
    if (t.t === 'op' && /^(?:!|-|\+|~|&)$/.test(t.v)) { this.i++; const e = this.unary(); return { k: 'un', op: t.v, at: t.at, e: this.tk.t === 'op' && ASSIGN.test(this.tk.v) && this.assignable(e) ? this.assigned(e) : e }; }
    if (t.t === 'op' && (t.v === '*' || t.v === '**')) { this.i++; return { k: 'splat', at: t.at, e: this.unary() }; }
    if (t.t === 'kw' && t.v === 'defined?') { this.i++; return { k: 'defined', at: t.at, e: this.unary() }; }
    return this.postfix();
  }
  postfix() {
    let e = this.primary();
    for (;;) {
      const t = this.tk;
      if (t.t !== 'op') return e;
      if (t.v === '.' || t.v === '&.') {
        this.i++;
        this.nls();
        const n = this.tk;
        if (this.is('(')) { e = this.call({ k: 'call', obj: e, name: 'call', args: [], at: t.at }); continue; }
        if (n.t !== 'id' && n.t !== 'const' && n.t !== 'kw' && n.t !== 'op' && n.t !== 'label') throw new Unread(`. at ${n.at}`);
        this.i++;
        if (n.v === '[' && this.eat(']')) { e = this.call({ k: 'call', obj: e, name: '[]', args: [], at: n.at, safe: t.v === '&.' }); continue; }
        if (n.t === 'label') { // cond ? a.b: c
          this.i--;
          this.toks[this.i] = { t: 'op', v: ':', at: n.at, sp: false };
          e = { k: 'call', obj: e, name: n.v, args: [], at: n.at, safe: t.v === '&.' };
          continue;
        }
        e = this.call({ k: 'call', obj: e, name: n.v, args: [], at: n.at, safe: t.v === '&.' });
        continue;
      }
      if (t.v === '::' && !(t.sp && t.tight && !/^const$/.test(e.k))) {
        this.i++;
        const n = this.tk;
        this.i++;
        if (n.t === 'const' && !(this.is('(') && !this.tk.sp)) e = e.k === 'const' ? { k: 'const', v: `${e.v}::${n.v}`, top: e.top, at: e.at } : { k: 'const', v: n.v, of: e, at: e.at };
        else if (n.t === 'id' || n.t === 'const') e = this.call({ k: 'call', obj: e, name: n.v, args: [], at: n.at });
        else throw new Unread(`:: at ${n.at}`);
        continue;
      }
      if (t.v === '[' && (!t.sp || (e.k === 'call' && e.args.length === 0 && this.locals.has(e.name) && !e.obj))) {
        this.i++;
        e = { k: 'idx', obj: e, args: this.args(']'), at: e.at };
        continue;
      }
      return e;
    }
  }
  /** The arguments and the block of a call whose name has been read */
  call(node) {
    if (this.is('(') && !this.tk.sp) { this.i++; node.args = this.args(')'); node.paren = true; } else if (this.startsArgument(node)) node.args = this.args(null);
    return this.block(node);
  }
  block(node) {
    if (this.is('{')) {
      this.i++;
      const params = this.blockParams();
      node.block = { k: 'lambda', at: this.tk.at, params, body: this.list(['}']) };
      this.need('}');
    } else if (this.kw('do') && !this.noDo) {
      const { at } = this.tk;
      this.i++;
      const params = this.blockParams();
      node.block = { k: 'lambda', at, params, body: this.guarded() };
    }
    return node;
  }
  startsArgument(node) {
    const t = this.tk;
    if (!t.sp) return false;
    const local = !node.obj && this.locals.has(node.name) && node.name !== 'p';
    if (t.t === 'kw') return ARG_WORDS.has(t.v) && !(local && t.v !== 'not');
    if (t.t !== 'op') return t.t !== 'nl' && t.t !== 'eof'; // a value is never followed by another one
    if (local) return false;
    if (t.v === '->' || t.v === '[' || t.v === '(') return true;
    if (t.v === '!') return true;
    return /^(?:-|\*|\*\*|&|::|~|\.\.\.?)$/.test(t.v) && t.tight;
  }
  args(close) {
    const out = [];
    const { noDo } = this;
    this.noDo = !close;
    this.inArgs++;
    const over = () => (close ? this.is(close) : false);
    for (;;) {
      if (close) this.nls();
      if (over()) break;
      const t = this.tk;
      if (t.t === 'eof') break;
      if (t.t === 'op' && t.v === '&') { this.i++; out.push({ pass: true, e: this.is(')') || this.is(',') || /^(?:nl|eof)$/.test(this.tk.t) ? { k: 'nil', at: t.at } : this.ternary() }); } else if (t.t === 'op' && (t.v === '*' || t.v === '**')) { this.i++; out.push({ splat: t.v, e: this.is(')') || this.is(',') || this.is(']') || /^(?:nl|eof)$/.test(this.tk.t) ? { k: 'nil', at: t.at } : this.ternary() }); } else if (t.t === 'op' && t.v === '...' && this.toks[this.i + 1]?.v === ')') { this.i++; out.push({ splat: '...', e: { k: 'nil', at: t.at } }); } else if (t.t === 'label') {
        this.i++;
        let n = this.i;
        while (this.toks[n]?.t === 'nl') n++;
        const after = this.toks[n];
        if (this.is(',') || this.is(')') || this.is(']') || this.is('}') || (after?.t === 'kw' && /^(?:end|else|elsif|when|rescue|ensure)$/.test(after.v)) || (close && this.tk.t === 'nl' && this.toks[this.i + 1]?.v === close)) out.push({ key: t.v, e: { k: 'call', obj: null, name: t.v, args: [], at: t.at } });
        else { this.nls(); out.push({ key: t.v, at: t.at, e: this.kw('not') ? this.logic() : this.expr() }); }
      } else {
        const e = close === ')' ? this.inParens() : this.expr();
        if (this.eat('=>')) { this.nls(); out.push({ key: e.k === 'sym' || e.k === 'str' ? e.v : null, keyE: e, at: e.at, e: this.expr() }); } else out.push({ e });
      }
      if (close) this.nls();
      if (!this.eat(',')) break;
      this.nls();
    }
    if (close) this.need(close);
    this.inArgs--;
    this.noDo = noDo;
    return out;
  }
  /** foo(x if y) is not Ruby, foo((a; b)) and foo(not x) are */
  inParens() { return this.kw('not') ? this.logic() : this.expr(); }
  blockParams() {
    if (this.eat('||')) return [];
    if (!this.eat('|')) return null;
    const out = this.params('|');
    this.need('|');
    return out;
  }
  params(close) {
    const out = [];
    const done = () => (close === 'nl' ? this.tk.t === 'nl' || this.tk.t === 'eof' : this.is(close));
    while (!done()) {
      if (close !== 'nl') this.nls();
      if (done()) break;
      const t = this.tk;
      this.i++;
      if (t.t === 'nl') { while (!done() && this.tk.t !== 'eof') this.i++; break; } // |a; b|
      if (t.t === 'op' && /^(?:\*|\*\*|&)$/.test(t.v)) { const n = this.tk; if (n.t === 'id') { this.i++; out.push({ name: n.v, splat: t.v }); } else { if (n.t === 'kw' && n.v === 'nil') this.i++; out.push({ name: t.v, splat: t.v }); } } else if (t.t === 'op' && t.v === '...') out.push({ name: '...', splat: '...' }); else if (t.t === 'op' && t.v === '(') {
        const items = this.params(')');
        this.need(')');
        out.push({ name: null, items });
      } else if (t.t === 'label') {
        const bare = this.is(',') || done() || this.tk.t === 'nl';
        out.push({ name: t.v, key: true, value: bare ? null : this.ternaryIn(close) });
      } else if (t.t === 'id' || t.t === 'const' || t.t === 'kw') out.push({ name: t.v, value: this.eat('=') ? this.ternaryIn(close) : null });
      else throw new Unread(`parameter at ${t.at}`);
      if (!this.eat(',')) { if (close !== 'nl') this.nls(); if (!done()) { if (close === '|' ) { while (!done() && this.tk.t !== 'eof') this.i++; break; } throw new Unread(`parameters at ${this.tk.at}`); } }
      else this.nls();
    }
    for (const p of out) if (p.name) this.locals.add(p.name);
    return out;
  }
  /** A default value; in |a, b = 1| the bar ends it */
  ternaryIn(close) { return close === '|' ? this.binary(6) : this.ternary(); }

  /** Statements with rescue/else/ensure, up to and including `end` */
  guarded(word = null) {
    const body = this.list(['rescue', 'else', 'ensure', 'end']);
    const rescues = [];
    const { at } = this.tk;
    while (this.eatKw('rescue')) {
      const types = [];
      let name = null;
      while (this.tk.t !== 'nl' && !this.kw('then') && !this.is('=>') && this.tk.t !== 'eof') { types.push(this.eat('*') ? { k: 'splat', e: this.ternary() } : this.ternary()); if (!this.eat(',')) break; this.nls(); }
      if (this.eat('=>')) name = this.postfix();
      this.eatKw('then');
      rescues.push({ types, name, body: this.list(['rescue', 'else', 'ensure', 'end']) });
    }
    const other = this.eatKw('else') ? this.list(['ensure', 'end']) : null;
    const last = this.eatKw('ensure') ? this.list(['end']) : [];
    this.needKw('end');
    return rescues.length || last.length || word === 'begin' ? [{ k: 'begin', at: body[0]?.at ?? at, body, rescues, other, last }] : body;
  }

  /** { status: 200, id: Integer => id }: what is matched is not followed */
  pattern() {
    let depth = 0;
    while (this.tk.t !== 'eof') {
      const t = this.tk;
      if (depth === 0 && (t.t === 'nl' || (t.t === 'kw' && /^(?:then|if|unless|and|or)$/.test(t.v)))) return;
      if (t.t === 'op' && /^[([{]$/.test(t.v)) depth++;
      if (t.t === 'op' && /^[)\]}]$/.test(t.v)) { if (depth === 0) return; depth--; }
      if (t.t === 'id') this.locals.add(t.v);
      this.i++;
    }
  }
  then() { this.eatKw('then'); }

  ifRest(at) {
    const cond = this.condition();
    this.nls();
    this.then();
    const then = this.list(['elsif', 'else', 'end']);
    if (this.kw('elsif')) { const e = this.tk.at; this.i++; return { k: 'if', at, cond, then, other: [this.ifRest(e)] }; }
    const other = this.eatKw('else') ? this.list(['end']) : null;
    this.needKw('end');
    return { k: 'if', at, cond, then, other };
  }
  condition(noDo = false) {
    const saved = [this.noDo, this.inArgs];
    this.noDo = noDo;
    this.inArgs = 0;
    const e = this.logic();
    [this.noDo, this.inArgs] = saved;
    return e;
  }

  strings(t) {
    const parts = [];
    const add = (x) => { if (x.parts) for (const p of x.parts) parts.push(typeof p === 'string' ? p : this.inner(p)); else parts.push(x.v); };
    add(t);
    while (this.tk.t === 'str' && t.t === 'str') { add(this.tk); this.i++; }
    const plain = parts.every(p => typeof p === 'string');
    return { v: plain ? parts.join('') : null, parts: plain ? null : parts };
  }
  /** The code in "#{...}" */
  inner(tokens) {
    const p = new Parser(tokens, this.locals);
    const body = p.list([]);
    this.unread += p.unread;
    return body.length === 1 ? body[0] : { k: 'seq', at: tokens[0]?.at ?? 0, body };
  }

  primary() {
    const t = this.tk;
    const { at } = t;
    this.i++;
    switch (t.t) {
      case 'num': return { k: 'num', v: t.v, at };
      case 'str': return { k: 'str', at, ...this.strings(t) };
      case 'sym': return { k: 'sym', at, ...(t.parts ? this.strings(t) : { v: t.v }) };
      case 're': return { k: 're', v: t.v, at };
      case 'words': return { k: 'arr', at, items: t.v.map(v => ({ k: t.sym ? 'sym' : 'str', v, at })), unread: t.unread };
      case 'ivar': return { k: 'ivar', name: t.v, at };
      case 'gvar': return { k: 'gvar', name: t.v, at };
      case 'const': {
        if ((this.is('(') && !this.tk.sp) || (this.tk.sp && /^(?:str|sym)$/.test(this.tk.t))) return this.call({ k: 'call', obj: null, name: t.v, args: [], at });
        return { k: 'const', v: t.v, at };
      }
      case 'id': {
        const node = this.call({ k: 'call', obj: null, name: t.v, args: [], at });
        if ((t.v === 'lambda' || t.v === 'proc') && node.block) return node.block;
        return node;
      }
      case 'op': return this.symbol(t);
      case 'kw': return this.word(t);
      default: this.i--; throw new Unread(`${t.v} at ${at}`);
    }
  }
  symbol(t) {
    const { at } = t;
    switch (t.v) {
      case '(': {
        const from = this.i;
        const { unread } = this;
        const body = this.list([')']);
        // (a, b), c = list
        if (this.unread > unread && !this.inArgs) { this.unread = unread; this.i = from - 1; return this.targets(null); }
        this.need(')');
        return body.length === 1 ? { ...body[0], parens: true } : { k: 'seq', body, at };
      }
      case '[': return { k: 'arr', at, items: this.args(']').map(a => (a.splat ? { k: 'splat', e: a.e, at } : a.key !== undefined ? { k: 'hash', at, items: [a] } : a.e)) };
      case '{': return { k: 'hash', at, items: this.args('}') };
      case '->': {
        let params = [];
        if (this.eat('(')) { params = this.params(')'); this.need(')'); } else if (this.tk.t === 'id' || this.is('*') || this.is('&') || this.is('**') || this.tk.t === 'label') {
          do {
            const splat = this.eat('*') ? '*' : this.eat('**') ? '**' : this.eat('&') ? '&' : null;
            const n = this.tk;
            this.i++;
            params.push({ name: n.v, splat, key: n.t === 'label', value: this.eat('=') ? this.binary(1) : null });
            this.locals.add(n.v);
          } while (this.eat(','));
        }
        if (this.eat('{')) { const body = this.list(['}']); this.need('}'); return { k: 'lambda', at, params, body, arrow: true }; }
        this.needKw('do');
        return { k: 'lambda', at, params, body: this.guarded(), arrow: true };
      }
      case '::': { const n = this.tk; this.i++; if (n.t !== 'const') throw new Unread(`:: at ${at}`); return { k: 'const', v: n.v, top: true, at }; }
      default: this.i--; throw new Unread(`${t.v} at ${at}`);
    }
  }
  word(t) {
    const { at } = t;
    const bare = () => { const n = this.tk; return n.t === 'nl' || n.t === 'eof' || (n.t === 'op' && /^[)\]},:]$/.test(n.v)) || (n.t === 'kw' && /^(?:if|unless|while|until|end|and|or|rescue|then|else|do)$/.test(n.v)); };
    switch (t.v) {
      case 'nil': case 'true': case 'false': case 'self': return { k: t.v, at };
      case '__FILE__': case '__method__': case '__dir__': return { k: 'str', v: null, parts: [], at };
      case 'if': return this.ifRest(at);
      case 'unless': {
        const cond = this.condition();
        this.nls();
        this.then();
        const other = this.list(['else', 'end']);
        const then = this.eatKw('else') ? this.list(['end']) : [];
        this.needKw('end');
        return { k: 'if', at, cond, then, other };
      }
      case 'while': case 'until': { const head = this.condition(true); this.eatKw('do'); const body = this.list(['end']); this.needKw('end'); return { k: 'loop', at, head, body }; }
      case 'for': {
        const as = [this.postfix()];
        while (this.eat(',')) as.push(this.postfix());
        this.needKw('in');
        const head = this.condition(true);
        this.eatKw('do');
        const body = this.list(['end']);
        this.needKw('end');
        return { k: 'loop', at, head, as, body };
      }
      case 'case': {
        const e = this.tk.t === 'nl' ? null : this.condition();
        this.nls();
        const whens = [];
        for (;;) {
          if (this.eatKw('when')) {
            const conds = [];
            do { this.nls(); conds.push(this.eat('*') ? { k: 'splat', e: this.ternary(), at } : this.ternary()); } while (this.eat(','));
            this.nls();
            this.then();
            whens.push({ conds, body: this.list(['when', 'in', 'else', 'end']) });
          } else if (this.eatKw('in')) {
            this.pattern();
            if (this.kw('if') || this.kw('unless')) { this.i++; this.condition(); }
            this.nls();
            this.then();
            whens.push({ conds: null, body: this.list(['when', 'in', 'else', 'end']) });
          } else break;
        }
        const other = this.eatKw('else') ? this.list(['end']) : null;
        this.needKw('end');
        return { k: 'case', at, e, whens, other };
      }
      case 'begin': return this.guarded('begin')[0];
      case 'def': return this.definition(at);
      case 'class': {
        if (this.eat('<<')) { this.expr(); return { k: 'sclass', at, body: this.guarded() }; }
        const name = this.postfix();
        const parent = this.eat('<') ? this.expr() : null;
        return { k: 'class', at, name: name.v, top: name.top, parent, body: this.guarded() };
      }
      case 'module': { const name = this.postfix(); return { k: 'module', at, name: name.v, top: name.top, body: this.guarded() }; }
      case 'return': case 'next': case 'break': return { k: t.v, at, e: bare() ? null : this.values() };
      case 'redo': case 'retry': return { k: 'break', at, e: null };
      case 'yield': case 'super': {
        const node = this.call({ k: 'call', obj: null, name: t.v, args: [], at });
        return { ...node, k: t.v };
      }
      case 'not': return { k: 'un', op: '!', at, e: this.expr() };
      case 'alias': { const one = () => { const n = this.tk; this.i++; if (n.v === '[') this.eat(']'); return n.v; }; const name = one(); return { k: 'alias', at, name, of: one() }; }
      case 'undef': { while (this.tk.t !== 'nl' && this.tk.t !== 'eof') this.i++; return { k: 'nil', at }; }
      default: this.i--; throw new Unread(`${t.v} at ${at}`);
    }
  }
  definition(at) {
    let own = false;
    let t = this.tk;
    this.i++;
    if (this.is('.') ) { own = true; this.i++; t = this.tk; this.i++; }
    let name = String(t.v);
    if (t.t === 'op') { while (this.tk.t === 'op' && !this.tk.sp && !this.is('(')) { name += this.tk.v; this.i++; } if (this.is('@')) this.i++; } else if (t.t === 'label') name = t.v;
    else if (this.is('=') && !this.tk.sp && (this.toks[this.i + 1]?.v === '(' || this.toks[this.i + 1]?.t === 'id') && !this.toks[this.i + 1]?.sp) { name += '='; this.i++; }
    let params = [];
    if (this.eat('(')) { params = this.params(')'); this.need(')'); } else if (this.tk.t !== 'nl' && !this.is('=')) params = this.params('nl');
    const body = this.eat('=') ? (this.nls(), [this.statement()]) : this.guarded();
    return { k: 'def', at, name, own, params, body, end: this.toks[this.i - 1]?.at ?? at };
  }
}

export function parseRuby(src) {
  const locals = localsOf(src);
  const p = new Parser(tokenize(src, locals), locals);
  const body = p.list([]);
  return { body, unread: p.unread, why: p.why };
}

/** 'Api::V1::OAuthController', 'api/v1/oauth_controller': the same thing for the autoloader */
const keyOf = (name) => name.replace(/::/g, '/').replace(/_/g, '').toLowerCase();

/**
 * The classes and modules of a project. A class is
 *   { full, name, kind, file, parent, scopes, body, methods, own, consts, calls }
 * methods and own (class methods) map a name to { name, params, body, cls }; calls are the macros of the
 * class body in order, { e, conds }: before_action, include, ...
 */
export function rubyProject(files) {
  const rb = files.filter(f => /^\.r[bu]$/.test(f.ext) && !isTestSource(relOf(f)) && !/(?:^|\/)(?:spec|test|db\/(?:migrate|post_migrate|fixtures))\//.test(relOf(f)));
  const byBase = new Map();
  for (const f of rb) {
    const key = keyOf(relOf(f).replace(/\.rb$/, ''));
    const base = key.split('/').pop();
    if (!byBase.has(base)) byBase.set(base, []);
    byBase.get(base).push({ file: f, key: `/${key}` });
  }
  const opened = new Map();
  const open = (file) => {
    let o = opened.get(file);
    if (!o) {
      o = { ...parseRuby(readText(file)), file, classes: [] };
      opened.set(file, o);
      collect(o.body, [], o);
    }
    return o;
  };
  const collect = (body, scopes, o) => {
    for (const n of body) {
      if (n.k === 'if') { collect(n.then, scopes, o); collect(n.other || [], scopes, o); }
      if (n.k !== 'class' && n.k !== 'module') continue;
      const outer = scopes[scopes.length - 1];
      const full = n.top || !outer ? n.name : `${outer.full}::${n.name}`;
      if (!full) continue;
      const cls = { full, name: full.split('::').pop(), kind: n.k, file: o.file, at: n.at, parent: n.parent || null, scopes: scopes.map(s => s.full).concat(full), body: n.body, methods: new Map(), own: new Map(), consts: new Map(), calls: [] };
      members(n.body, cls, [], false);
      o.classes.push(cls);
      collect(n.body, [...scopes, cls], o);
    }
  };
  /** conds: the ifs around it in the class body, [condition, held] */
  const members = (body, cls, conds, own) => {
    for (const n of body) {
      if (n.k === 'def') (n.own || own ? cls.own : cls.methods).set(n.name, { name: n.name, params: n.params, body: n.body, at: n.at, end: n.end, cls });
      else if (n.k === 'sclass') members(n.body, cls, conds, true);
      else if (n.k === 'module' && n.name === 'ClassMethods') members(n.body, cls, conds, true);
      else if (n.k === 'alias') { const m = cls.methods.get(n.of); if (m) cls.methods.set(n.name, m); } else if (n.k === 'assign' && n.l.k === 'const') cls.consts.set(n.l.v, n.r);
      else if (n.k === 'if') { members(n.then, cls, [...conds, [n.cond, true]], own); members(n.other || [], cls, [...conds, [n.cond, false]], own); } else if (n.k === 'assign' && n.l.k === 'call' && n.l.obj?.k === 'self') cls.calls.push({ e: n, conds }); else if (n.k === 'call') {
        const [first, second] = n.args;
        if (n.name === 'define_method' && first?.e.v && n.block) cls.methods.set(first.e.v, { name: first.e.v, params: n.block.params || [], body: n.block.body, at: n.at, cls });
        else if (n.name === 'alias_method' && first?.e.v && cls.methods.has(second?.e.v)) cls.methods.set(first.e.v, cls.methods.get(second.e.v));
        else if (n.name === 'class_methods' && n.block) members(n.block.body, cls, conds, true);
        else {
          for (const a of n.args) if (a.e.k === 'def') members([a.e], cls, conds, own); // private def find_order
          cls.calls.push({ e: n, conds });
        }
      }
    }
  };

  /** Files by the class they define, for classes that are not where the autoloader would look */
  let named = null;
  const byName = (last) => {
    if (!named) {
      named = new Map();
      for (const f of rb) for (const m of readText(f).matchAll(/^[ \t]*(?:class|module)[ \t]+(?:::)?([\w:]+)/gm)) {
        const n = m[1].split('::').pop();
        if (!named.has(n)) named.set(n, new Set());
        named.get(n).add(f);
      }
    }
    return [...(named.get(last) || [])];
  };
  /** Every class whose own name matches */
  const classesNamed = (re) => { byName(''); return [...named].filter(([n]) => re.test(n)).flatMap(([n, fs]) => [...fs].flatMap(f => open(f).classes.filter(c => c.kind === 'class' && c.full.split('::').pop() === n))); };
  const near = (a, b) => { const x = relOf(a).split('/'); const y = relOf(b).split('/'); let n = 0; while (n < x.length && x[n] === y[n]) n++; return n; };
  const found = new Map();
  /** Every definition of a class or module, the one nearest to `file` first */
  const definitions = (full) => {
    if (!found.has(full)) {
      const key = `/${keyOf(full)}`;
      const last = full.split('::').pop();
      const pick = (list) => list.flatMap(f => open(f).classes.filter(c => c.full === full));
      const here = pick((byBase.get(keyOf(last)) || []).filter(x => x.key.endsWith(key)).map(x => x.file));
      found.set(full, here.length ? here : pick(byName(last)));
    }
    return found.get(full);
  };
  const classAt = (full, file) => {
    const all = definitions(full);
    return all.length > 1 && file ? all.map(c => [near(c.file, file), c]).sort((a, b) => b[0] - a[0])[0][1] : all[0] || null;
  };
  /** A constant as seen from inside a class: Api::V1::Base, Api::Base, Base */
  const classOf = (name, scopes, file) => {
    if (!name) return null;
    for (let n = (scopes || []).length - 1; n >= 0; n--) { const c = classAt(`${scopes[n]}::${name}`, file); if (c) return c; }
    return classAt(name, file);
  };
  /** The class of a path as Rails writes it: 'api/v1/orders_controller' */
  const classAtPath = (path, file) => {
    const key = keyOf(path);
    const all = (byBase.get(key.split('/').pop()) || []).filter(x => x.key.endsWith(`/${key}`)).flatMap(x => open(x.file).classes.filter(c => keyOf(c.full) === key));
    if (all.length > 1 && file) return all.map(c => [near(c.file, file), c]).sort((a, b) => b[0] - a[0])[0][1];
    return all[0] || classAt(path.split('/').map(s => s.replace(/(?:^|_)([a-z0-9])/g, (_, c) => c.toUpperCase())).join('::'), file);
  };
  return { files: rb, open, classOf, classesNamed, classAt, classAtPath, keyOf };
}
