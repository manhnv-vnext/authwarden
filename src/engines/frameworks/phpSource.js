import { readText } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';

/**
 * Reads PHP: a small parser for the expressions and statements that routes, middleware and controllers
 * are made of, and an index of the classes and functions of a project. What it cannot read becomes a node
 * of kind 'other', so that one unusual line does not hide the rest of a file.
 *
 * Every node has `at`, its offset in the file. Expressions (k):
 *   var name | str v (null when it has parts that cannot be told) | num v | name v | arr items | new cls args
 *   call fn args | mcall obj name args safe | scall cls name args | prop obj name safe | sprop cls name
 *   const cls name | idx obj i | bin op l r | un op e | assign op l r | tern c a b | match e arms
 *   fn params body (a list of statements; an arrow function returns its expression) | throw e | include e | other
 * Statements (s): expr e | if cond then other | loop body | try body catches last | switch e cases
 *   | return e | block body | other
 */

const OPERATORS = ['<<<', '<=>', '**=', '...', '<<=', '>>=', '===', '!==', '??=', '?->', '&&', '||', '??', '::', '->', '=>', '==', '!=', '<>', '<=', '>=', '++', '--', '+=', '-=', '*=', '/=', '.=', '%=', '&=', '|=', '^=', '<<', '>>', '**', '#['];

export function tokenize(text) {
  const out = [];
  const n = text.length;
  let i = text.indexOf('<?php');
  if (i === -1) return out;
  i += 5;
  while (i < n) {
    const ch = text[i];
    if (/\s/.test(ch)) { i++; continue; }
    if (ch === '?' && text[i + 1] === '>') { // HTML until the next <?php
      out.push({ t: 'op', v: ';', at: i });
      const next = text.slice(i).search(/<\?(?:php|=)/);
      if (next === -1) break;
      i += next + (text.startsWith('<?=', i + next) ? 3 : 5);
      continue;
    }
    if ((ch === '/' && text[i + 1] === '/') || (ch === '#' && text[i + 1] !== '[')) { const e = text.indexOf('\n', i); i = e === -1 ? n : e; continue; }
    if (ch === '/' && text[i + 1] === '*') { const e = text.indexOf('*/', i + 2); i = e === -1 ? n : e + 2; continue; }
    if (ch === "'" || ch === '"') {
      let j = i + 1;
      while (j < n && text[j] !== ch) j += text[j] === '\\' ? 2 : 1;
      out.push({ t: 'str', v: text.slice(i + 1, j).replace(/\\(['"\\$])/g, '$1'), parts: ch === '"' && /(?<!\\)(?:\$\w|\{\$)/.test(text.slice(i, j)), at: i });
      i = j + 1;
      continue;
    }
    const doc = ch === '<' && /^<<<[ \t]*(['"]?)(\w+)\1\r?\n/.exec(text.slice(i, i + 80));
    if (doc) {
      const end = new RegExp(`^[ \\t]*${doc[2]}\\b`, 'm').exec(text.slice(i + doc[0].length));
      const stop = end ? i + doc[0].length + end.index : n;
      out.push({ t: 'str', v: text.slice(i + doc[0].length, stop), parts: true, at: i });
      i = end ? stop + end[0].length : n;
      continue;
    }
    let m = /^\$\w+/.exec(text.slice(i, i + 80));
    if (m) { out.push({ t: 'var', v: m[0].slice(1), at: i }); i += m[0].length; continue; }
    if (/[A-Za-z_\\]/.test(ch)) { m = /^\\?[A-Za-z_\u0080-\uffff][\w\u0080-\uffff]*(?:\\[\w\u0080-\uffff]+)*/.exec(text.slice(i, i + 300)); if (m) { out.push({ t: 'name', v: m[0], at: i }); i += m[0].length; continue; } }
    if (/\d/.test(ch)) { m = /^0[xob][\da-f_]+|^[\d_]*\.?[\d_]*(?:e[+-]?\d+)?/i.exec(text.slice(i, i + 60)); out.push({ t: 'num', v: m[0], at: i }); i += m[0].length; continue; }
    const op = OPERATORS.find(o => text.startsWith(o, i)) || ch;
    out.push({ t: 'op', v: op, at: i });
    i += op.length;
  }
  return out;
}

const POWER = { or: 1, xor: 2, and: 3, '=': 4, '?': 5, '??': 6, '||': 7, '&&': 8, '|': 9, '^': 10, '&': 11, '==': 12, '!=': 12, '===': 12, '!==': 12, '<>': 12, '<=>': 12, '<': 13, '>': 13, '<=': 13, '>=': 13, '<<': 14, '>>': 14, '+': 15, '-': 15, '.': 15, '*': 16, '/': 16, '%': 16, instanceof: 18, '**': 19 };
const ASSIGNS = new Set(['=', '+=', '-=', '*=', '/=', '.=', '%=', '&=', '|=', '^=', '??=', '**=', '<<=', '>>=']);
const CASTS = /^(?:int|integer|bool|boolean|float|double|string|array|object)$/i;
const MODIFIERS = /^(?:public|protected|private|static|final|abstract|readonly|var)$/i;

const DEEPEST = 300;

class Reader {
  constructor(tokens) { this.toks = tokens; this.i = 0; this.nested = 0; }
  get tok() { return this.toks[this.i]; }
  is(v, k = 0) { const t = this.toks[this.i + k]; return Boolean(t) && t.t !== 'str' && t.t !== 'var' && (t.t === 'name' ? t.v.toLowerCase() === v : t.v === v); }
  eat(v) { if (!this.is(v)) return false; this.i++; return true; }
  need(v) { if (!this.eat(v)) throw new SyntaxError(`expected ${v}`); }
  /** Moves past the bracket pair that opens here. */
  skipPair() {
    let depth = 0;
    for (; this.tok; this.i++) {
      if (this.tok.t !== 'op') continue;
      if (/^(?:\(|\[|\{|#\[)$/.test(this.tok.v)) depth++;
      else if (/^[)\]}]$/.test(this.tok.v) && --depth <= 0) { this.i++; return; }
    }
  }
  /** After something that could not be read: on to the end of the statement. */
  recover() {
    while (this.tok && !this.is(';') && !this.is('}')) { if (this.is('(') || this.is('[') || this.is('{') || this.is('#[')) { const body = this.is('{'); this.skipPair(); if (body) return; } else this.i++; }
    this.eat(';');
  }

  // ── expressions ──
  expr(min = 0) {
    // Whoever follows the tree goes as deep as it is: what nobody writes by hand counts as not readable
    if (this.nested > DEEPEST) throw new SyntaxError('nested too deeply');
    this.nested++;
    try { return this.operators(min); } finally { this.nested--; }
  }
  operators(min) {
    let left = this.unary();
    for (let links = 0; ; links++) {
      if (links > DEEPEST) throw new SyntaxError('too long');
      const t = this.tok;
      if (!t || t.t === 'str' || t.t === 'var' || t.t === 'num') return left;
      const op = t.t === 'name' ? t.v.toLowerCase() : t.v;
      if (ASSIGNS.has(op)) {
        this.i++;
        this.eat('&');
        left = { k: 'assign', op, l: left, r: this.expr(4), at: left.at };
        continue;
      }
      const power = POWER[op];
      if (!power || power <= min) return left;
      this.i++;
      if (op === '?') {
        if (this.eat(':')) { left = { k: 'tern', c: left, a: null, b: this.expr(5), at: left.at }; continue; }
        const a = this.expr();
        this.need(':');
        left = { k: 'tern', c: left, a, b: this.expr(5), at: left.at };
        continue;
      }
      if (op === 'instanceof') { const cls = this.tok?.t === 'name' ? { k: 'name', v: this.toks[this.i++].v, at: t.at } : this.unary(); left = { k: 'bin', op, l: left, r: cls, at: left.at }; continue; }
      left = { k: 'bin', op, l: left, r: this.expr(op === '??' || op === '**' ? power - 1 : power), at: left.at };
    }
  }

  unary() {
    const t = this.tok;
    if (!t) throw new SyntaxError('end of file');
    if (t.t === 'op') {
      if (t.v === '!') { this.i++; return { k: 'un', op: '!', e: this.expr(16), at: t.at }; }
      if (t.v === '(' && this.toks[this.i + 1]?.t === 'name' && CASTS.test(this.toks[this.i + 1].v) && this.is(')', 2)) { const to = this.toks[this.i + 1].v; this.i += 3; return { k: 'un', op: 'cast', to, e: this.unary(), at: t.at }; }
      if (/^(?:[-+@~&]|\+\+|--|\.\.\.)$/.test(t.v)) { this.i++; return { k: 'un', op: t.v, e: this.unary(), at: t.at }; }
    }
    return this.postfix(this.primary());
  }

  primary() {
    const t = this.tok;
    if (t.t === 'var') { this.i++; return { k: 'var', name: t.v, at: t.at }; }
    if (t.t === 'num') { this.i++; return { k: 'num', v: Number(t.v.replace(/_/g, '')), at: t.at }; }
    if (t.t === 'str') { this.i++; return { k: 'str', v: t.parts ? null : t.v, raw: t.v, at: t.at }; }
    if (t.t === 'op') {
      if (t.v === '(') { this.i++; const e = this.expr(); this.need(')'); return e; }
      if (t.v === '[') return this.list('[', ']');
      if (t.v === '$') { this.i++; if (this.is('{')) this.skipPair(); else this.i++; return { k: 'other', at: t.at }; }
      if (t.v === '#[') { this.skipPair(); return this.primary(); }
      throw new SyntaxError(`unexpected ${t.v}`);
    }
    const word = t.v.toLowerCase();
    if (word === 'array' && this.is('(', 1)) { this.i++; return this.list('(', ')'); }
    if (word === 'list' && this.is('(', 1)) { this.i++; return this.list('(', ')'); }
    if ((word === 'function' || word === 'fn' || (word === 'static' && /^(?:function|fn)$/i.test(this.toks[this.i + 1]?.v || '')))) return this.closure();
    if (word === 'new') return this.creation();
    if (word === 'match' && this.is('(', 1)) return this.matching();
    if (word === 'throw') { this.i++; return { k: 'throw', e: this.expr(), at: t.at }; }
    if (word === 'clone' || word === 'print' || word === 'yield') {
      this.i++;
      this.eat('from');
      let e = /^[;),\]]$/.test(this.tok?.v) ? { k: 'other', at: t.at } : this.expr();
      if (word === 'yield' && this.eat('=>')) e = this.expr();
      return { k: 'un', op: word, e, at: t.at };
    }
    if (/^(?:require|include)(?:_once)?$/.test(word)) { this.i++; return { k: 'include', e: this.expr(), at: t.at }; }
    if (word === 'exit' || word === 'die') { this.i++; if (this.is('(')) this.skipPair(); return { k: 'throw', e: { k: 'other', at: t.at }, at: t.at }; }
    this.i++;
    return { k: 'name', v: t.v, at: t.at };
  }

  postfix(e) {
    for (;;) {
      const t = this.tok;
      if (!t || t.t !== 'op') return e;
      if (t.v === '->' || t.v === '?->') {
        this.i++;
        const m = this.tok;
        let name = null;
        if (m?.t === 'name') { name = m.v; this.i++; } else if (m?.t === 'var') this.i++; else if (this.is('{')) this.skipPair(); else throw new SyntaxError('member');
        if (this.is('(')) e = { k: 'mcall', obj: e, name, args: this.args(), safe: t.v === '?->', at: e.at, on: m.at };
        else e = { k: 'prop', obj: e, name, safe: t.v === '?->', at: e.at, on: m.at };
      } else if (t.v === '::') {
        this.i++;
        const m = this.tok;
        if (m?.t === 'var') { this.i++; e = { k: 'sprop', cls: e, name: m.v, at: e.at }; if (this.is('(')) e = { k: 'call', fn: e, args: this.args(), at: e.at }; }
        else if (m?.t === 'name') { this.i++; e = this.is('(') ? { k: 'scall', cls: e, name: m.v, args: this.args(), at: e.at, on: m.at } : { k: 'const', cls: e, name: m.v, at: e.at }; }
        else if (this.is('{')) { this.skipPair(); e = { k: 'other', at: e.at }; } else throw new SyntaxError('member');
      } else if (t.v === '[') {
        this.i++;
        const i = this.is(']') ? null : this.expr();
        this.need(']');
        e = { k: 'idx', obj: e, i, at: e.at };
      } else if (t.v === '(') e = { k: 'call', fn: e, args: this.args(), at: e.at };
      else if (t.v === '++' || t.v === '--') this.i++;
      else return e;
    }
  }

  args() {
    const out = [];
    this.need('(');
    while (!this.eat(')')) {
      const t = this.tok;
      if (this.is('...') && this.is(')', 1)) { this.i++; out.first = true; continue; } // foo(...)
      const name = t?.t === 'name' && this.is(':', 1) && !this.is('::', 1) ? t.v : null;
      if (name) this.i += 2;
      const spread = this.eat('...');
      out.push({ name, spread, e: this.expr() });
      if (!this.is(')')) this.need(',');
    }
    return out;
  }

  list(open, close) {
    const at = this.tok.at;
    this.need(open);
    const items = [];
    while (!this.eat(close)) {
      if (this.eat(',')) continue;
      const spread = this.eat('...');
      this.eat('&');
      let value = this.expr();
      let key = null;
      if (this.eat('=>')) { key = value; this.eat('&'); value = this.expr(); }
      items.push({ key, value, spread });
      if (!this.is(close)) this.need(',');
    }
    return { k: 'arr', items, at };
  }

  params() {
    const out = [];
    this.need('(');
    while (!this.eat(')')) {
      const p = { name: null, type: '', nullable: false, value: null, promoted: false, attributes: [] };
      while (this.tok && !(this.tok.t === 'var')) {
        if (this.is('#[')) { p.attributes.push(...this.attributes()); continue; }
        if (this.tok.t === 'name' && MODIFIERS.test(this.tok.v)) p.promoted = true;
        else if (this.tok.v === '?') p.nullable = true;
        else if (this.is(')')) return out;
        else if (this.tok.v !== '&' && this.tok.v !== '...') { p.type += this.tok.v; if (this.is('null')) p.nullable = true; }
        this.i++;
      }
      p.name = this.toks[this.i++]?.v;
      if (this.eat('=')) { p.value = this.expr(); if (p.value.k === 'name' && /^null$/i.test(p.value.v)) p.nullable = true; }
      if (this.is('{')) this.skipPair(); // property hooks
      out.push(p);
      if (!this.is(')')) this.need(',');
    }
    return out;
  }

  /** ": ?Response" after a parameter list */
  result() {
    let type = '';
    if (this.eat(':')) while (this.tok && !this.is('{') && !this.is(';') && !this.is('=>')) type += this.toks[this.i++].v;
    return type;
  }

  closure() {
    const at = this.tok.at;
    this.eat('static');
    const arrow = this.is('fn');
    this.i++;
    this.eat('&');
    const params = this.params();
    if (this.eat('use')) this.skipPair();
    this.result();
    if (arrow) { this.need('=>'); const from = this.tok?.at; const e = this.expr(4 - 1); return { k: 'fn', params, body: [{ s: 'return', e, at: from }], arrow, at }; }
    return { k: 'fn', params, body: this.block(), at };
  }

  creation() {
    const at = this.tok.at;
    this.i++;
    while (this.is('#[')) this.skipPair();
    if (this.is('class') || this.is('readonly')) { while (!this.is('class')) this.i++; this.i++; if (this.is('(')) this.skipPair(); while (this.tok && !this.is('{')) this.i++; this.skipPair(); return { k: 'new', cls: null, args: [], at }; }
    let cls;
    if (this.tok?.t === 'name') cls = { k: 'name', v: this.toks[this.i++].v, at };
    else if (this.is('(')) { this.i++; cls = this.expr(); this.need(')'); } else { cls = { k: 'other', at }; this.i++; while (this.is('->') || this.is('::')) this.i += 2; }
    return { k: 'new', cls, args: this.is('(') ? this.args() : [], at };
  }

  matching() {
    const at = this.tok.at;
    this.i++;
    this.need('(');
    const e = this.expr();
    this.need(')');
    this.need('{');
    const arms = [];
    while (!this.eat('}')) {
      const conds = [];
      if (this.is('default') && this.is('=>', 1)) this.i++;
      else while (!this.is('=>')) { conds.push(this.expr()); if (!this.eat(',')) break; }
      this.need('=>');
      arms.push({ conds, e: this.expr() });
      if (!this.is('}')) this.need(',');
    }
    return { k: 'match', e, arms, at };
  }

  // ── statements ──
  block() {
    this.need('{');
    const out = [];
    while (this.tok && !this.eat('}')) out.push(this.statement());
    return out;
  }
  /** A statement as a list, or "if (...): ... endif;" */
  body(...ends) {
    if (this.is('{')) return this.block();
    if (this.eat(':')) { const out = []; while (this.tok && !ends.some(e => this.is(e))) out.push(this.statement()); return out; }
    return [this.statement()];
  }

  statement() {
    if (!this.tok) return { s: 'other', at: this.toks[this.toks.length - 1]?.at ?? 0, unread: true }; // the file ends here
    const start = this.i;
    const at = this.tok.at;
    this.nested++;
    try { if (this.nested > DEEPEST) throw new SyntaxError('nested too deeply'); return { ...this.reading(), at }; } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
      if (this.i === start) this.i++;
      this.recover();
      return { s: 'other', at, unread: true };
    } finally { this.nested--; }
  }

  reading() {
    const t = this.tok;
    if (t.t === 'op') {
      if (t.v === '{') return { s: 'block', body: this.block() };
      if (t.v === ';') { this.i++; return { s: 'other' }; }
      if (t.v === '#[') { this.skipPair(); return this.reading(); }
    }
    const word = t.t === 'name' ? t.v.toLowerCase() : null;
    if (word === 'if') return this.branch();
    if (word === 'while' && this.is('(', 1)) { this.i++; this.need('('); const cond = this.expr(); this.need(')'); const body = this.body('endwhile'); this.eat('endwhile'); return { s: 'loop', body, head: [cond] }; }
    if ((word === 'foreach' || word === 'for') && this.is('(', 1)) {
      this.i++;
      let over = null;
      let as = null;
      let key = null;
      if (word === 'foreach') { this.need('('); over = this.expr(); this.need('as'); this.eat('&'); as = this.expr(); if (this.eat('=>')) { this.eat('&'); key = as; as = this.expr(); } this.need(')'); } else this.skipPair();
      const body = this.body(`end${word}`);
      this.eat(`end${word}`);
      return { s: 'loop', body, head: over ? [over] : [], as, key };
    }
    if (word === 'do') { this.i++; const body = this.body(); this.eat('while'); this.skipPair(); this.eat(';'); return { s: 'block', body }; }
    if (word === 'switch' && this.is('(', 1)) {
      this.i++;
      this.need('(');
      const e = this.expr();
      this.need(')');
      const alt = !this.eat('{') && this.eat(':');
      const cases = [];
      while (this.tok && !this.eat(alt ? 'endswitch' : '}')) {
        let on = null;
        if (this.eat('default')) { if (!this.eat(':')) this.eat(';'); } else { this.need('case'); on = this.expr(); if (!this.eat(':')) this.eat(';'); }
        const body = [];
        while (this.tok && !this.is('case') && !this.is('default') && !this.is('}') && !this.is('endswitch')) body.push(this.statement());
        cases.push({ on, body });
      }
      return { s: 'switch', e, cases };
    }
    if (word === 'try') {
      this.i++;
      const body = this.block();
      const catches = [];
      while (this.eat('catch')) { this.need('('); let type = ''; while (this.tok && !this.is(')')) type += this.tok.t === 'var' ? (this.i++, '') : this.toks[this.i++].v; this.need(')'); catches.push({ type, body: this.block() }); }
      const last = this.eat('finally') ? this.block() : [];
      return { s: 'try', body, catches, last };
    }
    if (word === 'return') { this.i++; const e = this.is(';') || !this.tok ? null : this.expr(); this.eat(';'); return { s: 'return', e }; }
    if (word === 'break' || word === 'continue') { this.i++; if (this.tok?.t === 'num') this.i++; this.eat(';'); return { s: word }; }
    if (word === 'unset' && this.is('(', 1)) { this.i++; const args = this.args(); this.eat(';'); return { s: 'unset', args }; }
    if (/^(?:echo|global|unset|const|goto|use|namespace|declare)$/.test(word || '') || (word === 'static' && this.toks[this.i + 1]?.t === 'var')) {
      this.i++;
      while (this.tok && !this.is(';') && !this.is('{')) { if (this.is('(') || this.is('[')) this.skipPair(); else this.i++; }
      if (word === 'use' && this.is('{')) this.skipPair();
      if (word === 'namespace' && this.is('{')) return { s: 'block', body: this.block() };
      this.eat(';');
      return { s: 'other' };
    }
    if ((word === 'function' && this.toks[this.i + 1]?.t === 'name') || /^(?:abstract|final|class|interface|trait|enum|readonly)$/.test(word || '') && this.toks[this.i + 1]?.t === 'name') {
      while (this.tok && !this.is('{') && !this.is(';')) { if (this.is('(')) this.skipPair(); else this.i++; }
      if (this.is('{')) this.skipPair();
      return { s: 'other' };
    }
    const e = this.expr();
    if (this.tok && !this.is('}')) this.need(';');
    return { s: 'expr', e };
  }

  branch() {
    this.i++;
    this.need('(');
    const cond = this.expr();
    this.need(')');
    const alt = this.is(':');
    const then = this.body('elseif', 'else', 'endif');
    let other = null;
    const at = this.tok?.at;
    if (this.is('elseif')) other = [{ ...this.branch(), at }];
    else if (this.is('else') && this.is('if', 1) && !alt) { this.i++; other = [{ ...this.branch(), at }]; } else if (this.eat('else')) other = this.body('endif');
    if (alt && this.eat('endif')) this.eat(';');
    return { s: 'if', cond, then, other };
  }

  /** #[A('x'), B(only: ['y'])] before a class or a method */
  attributes() {
    const out = [];
    while (this.eat('#[')) while (this.tok && !this.eat(']')) {
      if (this.eat(',')) continue;
      const t = this.toks[this.i++];
      out.push({ name: t.v, args: this.is('(') ? this.args() : [], at: t.at });
    }
    return out;
  }
}

const quietly = (work, otherwise) => { try { return work(); } catch (err) { if (err instanceof SyntaxError) return otherwise; throw err; } };

/** The members of the class whose "{" is the current token. */
function members(r) {
  const cls = { methods: new Map(), props: new Map(), traits: [], consts: new Map() };
  r.need('{');
  while (r.tok && !r.eat('}')) {
    const start = r.i;
    const attributes = quietly(() => r.attributes(), []);
    const words = new Set();
    while (r.tok?.t === 'name' && MODIFIERS.test(r.tok.v)) words.add(r.toks[r.i++].v.toLowerCase());
    if (r.eat('use')) {
      while (r.tok && !r.is(';') && !r.is('{')) { if (r.tok.t === 'name') cls.traits.push(r.tok.v); r.i++; }
      if (r.is('{')) r.skipPair(); else r.eat(';');
    } else if (r.eat('function')) {
      r.eat('&');
      const t = r.toks[r.i++];
      const params = quietly(() => r.params(), null);
      if (!params) { while (r.tok && !r.is('{') && !r.is(';')) r.i++; }
      const result = params ? r.result() : '';
      const method = { name: t.v, at: t.at, params: params || [], result, attributes, open: words.size === 0 || words.has('public'), static: words.has('static'), from: r.i, body: null };
      if (r.is('{')) r.skipPair(); else { r.eat(';'); method.abstract = true; }
      cls.methods.set(t.v.toLowerCase(), method);
    } else if (r.is('const') || r.is('case')) {
      r.i++;
      while (r.tok && !r.is('=', 1) && !r.is(';')) r.i++;
      if (r.is(';')) { r.i++; continue; }
      const name = r.toks[r.i++].v;
      r.eat('=');
      cls.consts.set(name, quietly(() => r.expr(), null));
      r.recover();
    } else {
      let type = '';
      while (r.tok && r.tok.t !== 'var' && !r.is(';') && !r.is('}')) type += r.toks[r.i++].v;
      if (r.tok?.t === 'var') {
        const name = r.toks[r.i++].v;
        cls.props.set(name, { type: type.replace(/^\?/, ''), value: r.eat('=') ? quietly(() => r.expr(), null) : null });
        if (r.is('{')) r.skipPair(); else r.recover();
      } else if (r.i === start) r.i++;
    }
  }
  return cls;
}

/** The PHP files of a project: what names stand for, classes and functions. */
export function phpProject(files) {
  const own = files.filter(f => /\.php$/i.test(relOf(f)) && !/(?:^|\/)(?:vendor|node_modules|storage|lang|migrations|seeders|factories|stubs)\//.test(relOf(f)) && !/\.blade\.php$/.test(relOf(f)));
  const opened = new Map();
  const classes = new Map(); // short name in lower case -> [{ file, name, full, ... }]
  const functions = new Map();

  const open = (file) => {
    if (opened.has(file)) return opened.get(file);
    const text = readText(file) || '';
    const info = { text, namespace: /^[ \t]*(?:<\?php\s+)?namespace[ \t]+([\w\\]+)/m.exec(text)?.[1] || '', uses: new Map(), tokens: null };
    for (const m of text.matchAll(/^use[ \t]+(?!function\b|const\b)\\?([\w\\]+?)(?:\\?\{([^}]*)\})?(?:[ \t]+as[ \t]+(\w+))?[ \t]*;/gm)) {
      const add = (full, alias) => info.uses.set((alias || full.split('\\').pop()).toLowerCase(), full);
      if (m[2]) for (const part of m[2].split(',')) { const [name, alias] = part.trim().split(/\s+as\s+/); if (name) add(`${m[1].replace(/\\$/, '')}\\${name}`, alias); } else add(m[1], m[3]);
    }
    opened.set(file, info);
    return info;
  };
  const tokensOf = (file) => { const info = open(file); return (info.tokens = info.tokens || tokenize(info.text)); };

  for (const file of own) {
    const text = readText(file) || '';
    for (const m of text.matchAll(/^[ \t]*(?:(?:abstract|final|readonly)[ \t]+)*(class|trait|interface|enum)[ \t]+(\w+)/gm)) {
      const key = m[2].toLowerCase();
      if (!classes.has(key)) classes.set(key, []);
      const { namespace } = open(file);
      classes.get(key).push({ file, kind: m[1], name: m[2], at: m.index + m[0].length - m[2].length, full: namespace ? `${namespace}\\${m[2]}` : m[2] });
    }
    // beside a class only what stands at the very left is a function of its own
    const mixed = /^[ \t]*(?:abstract |final )?(?:class|trait|interface|enum) /m.test(text);
    for (const m of text.matchAll(mixed ? /^function[ \t]+&?(\w+)[ \t]*\(/gm : /^[ \t]*function[ \t]+&?(\w+)[ \t]*\(/gm)) {
      const key = m[1].toLowerCase();
      if (!functions.has(key)) functions.set(key, []);
      functions.get(key).push({ file, name: m[1], at: m.index });
    }
  }

  /** The full name a name in a file stands for. */
  const resolve = (file, name) => {
    if (name[0] === '\\') return name.slice(1);
    const { uses, namespace } = open(file);
    const [first, ...rest] = name.split('\\');
    const used = uses.get(first.toLowerCase());
    if (used) return [used, ...rest].join('\\');
    return namespace ? `${namespace}\\${name}` : name;
  };
  const shared = (a, b) => { let i = 0; while (i < a.length && a[i] === b[i]) i++; return i; };
  const nearest = (list, file) => list.length < 2 ? list[0] || null : [...list].sort((a, b) => shared(relOf(b.file), relOf(file)) - shared(relOf(a.file), relOf(file)))[0];

  /** The class of that full name, with its members; null when it is not in the project. */
  const classOf = (full, near = null) => {
    if (!full) return null;
    const all = (classes.get(full.split('\\').pop().toLowerCase()) || []).filter(c => c.full.toLowerCase() === full.toLowerCase());
    const cls = near ? nearest(all, near) : all[0];
    if (!cls) return null;
    if (cls.methods) return cls;
    const toks = tokensOf(cls.file);
    const r = new Reader(toks);
    r.i = toks.findIndex(t => t.at === cls.at);
    // the attributes stand before "final class"
    let first = r.i - 1;
    while (first > 0 && toks[first - 1].t === 'name') first--;
    cls.attributes = [];
    while (toks[first - 1]?.v === ']') {
      let depth = 0;
      let k = first - 1;
      for (; k >= 0; k--) { if (toks[k].t !== 'op') continue; if (toks[k].v === ']') depth++; else if ((toks[k].v === '[' || toks[k].v === '#[') && --depth === 0) break; }
      if (toks[k]?.v !== '#[') break;
      const a = new Reader(toks);
      a.i = k;
      cls.attributes.unshift(...quietly(() => a.attributes(), []));
      first = k;
    }
    r.i++;
    cls.parent = null;
    cls.interfaces = [];
    let list = null;
    while (r.tok && !r.is('{')) {
      if (r.is('extends')) list = 'parent';
      else if (r.is('implements')) list = 'interfaces';
      else if (r.tok.t === 'name' && list === 'parent') cls.parent = resolve(cls.file, r.tok.v);
      else if (r.tok.t === 'name' && list) cls.interfaces.push(resolve(cls.file, r.tok.v));
      r.i++;
    }
    Object.assign(cls, r.tok ? members(r) : { methods: new Map(), props: new Map(), traits: [], consts: new Map() });
    cls.traits = cls.traits.map(t => resolve(cls.file, t));
    for (const p of cls.methods.get('__construct')?.params || []) if (p.promoted) cls.props.set(p.name, { type: p.type, value: null });
    // public function __construct(Auth $auth) { $this->auth = $auth; }
    const made = cls.methods.get('__construct');
    if (made) for (const { e } of bodyOf(cls.file, made)) {
      if (e?.k !== 'assign' || e.l.k !== 'prop' || e.l.obj.name !== 'this' || e.r.k !== 'var') continue;
      const from = made.params.find(p => p.name === e.r.name);
      const prop = cls.props.get(e.l.name);
      if (from?.type && !prop?.type) cls.props.set(e.l.name, { type: from.type, value: null });
    }
    return cls;
  };

  const bodyOf = (file, method) => {
    if (method.body || method.abstract) return method.body || [];
    const r = new Reader(tokensOf(file));
    r.i = method.from;
    method.body = quietly(() => r.block(), []);
    return method.body;
  };

  /** { cls, method } for a method of a class, its traits or its parents; { outside } names the parent that is not in the project. */
  const methodOf = (cls, name, depth = 0) => {
    if (!cls || depth > 8) return { outside: null };
    const method = cls.methods.get(name.toLowerCase());
    if (method && !method.abstract) return { cls, method };
    for (const t of cls.traits) { const found = methodOf(classOf(t, cls.file), name, depth + 1); if (found.method) return found; }
    if (!cls.parent) return { outside: null };
    const parent = classOf(cls.parent, cls.file);
    return parent ? methodOf(parent, name, depth + 1) : { outside: cls.parent };
  };
  const propOf = (cls, name, depth = 0) => {
    if (!cls || depth > 8) return null;
    if (cls.props.has(name)) return { cls, ...cls.props.get(name) };
    for (const t of [...cls.traits, cls.parent]) { const found = t && propOf(classOf(t, cls.file), name, depth + 1); if (found) return found; }
    return null;
  };
  const isA = (cls, pattern, depth = 0) => Boolean(cls) && depth < 9 && (pattern.test(cls.full) || (cls.interfaces || []).some(i => pattern.test(i)) || (cls.parent ? pattern.test(cls.parent) || isA(classOf(cls.parent, cls.file), pattern, depth + 1) : false));

  const functionOf = (name, file) => {
    const fn = nearest(functions.get(name.split('\\').pop().toLowerCase()) || [], file);
    if (!fn) return null;
    if (!fn.params) {
      const r = new Reader(tokensOf(fn.file));
      r.i = r.toks.findIndex(t => t.at >= fn.at && t.v.toLowerCase?.() === 'function') + 1;
      r.eat('&');
      r.i++;
      fn.params = quietly(() => r.params(), []);
      fn.result = r.result();
      fn.from = r.i;
    }
    return fn;
  };

  /** The statements of a file, outside classes and functions. */
  const statements = (file) => {
    const info = open(file);
    if (!info.statements) {
      const r = new Reader(tokensOf(file));
      info.statements = [];
      while (r.tok) info.statements.push(r.statement());
    }
    return info.statements;
  };
  /** The expression that starts at an offset, e.g. a call found by its text */
  const expressionAt = (file, at) => {
    const r = new Reader(tokensOf(file));
    r.i = r.toks.findIndex(t => t.at >= at);
    return r.tok ? quietly(() => r.expr(), null) : null;
  };
  return { files: own, expressionAt, open, resolve, classOf, methodOf, propOf, isA, functionOf, bodyOf, statements, classes, functions };
}

/** Name of the class in Foo::class, in full. */
export const classNameIn = (php, file, e) => e?.k === 'const' && e.name === 'class' && e.cls.k === 'name' ? php.resolve(file, e.cls.v) : null;
/** 'x' given as an argument by position or by name */
export const argAt = (args, n, name = null) => (args.find(a => name && a.name === name) || (args[n] && !args[n].name ? args[n] : null))?.e || null;
