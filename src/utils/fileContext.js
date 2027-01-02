import fs from 'fs';

/**
 * Shared per-file context: every engine reads a file through here so the
 * content is loaded, split and masked once per scan instead of once per engine.
 *
 * Three aligned views of a file are available (same length, same line breaks):
 *   content  - the raw text
 *   code     - comments replaced by spaces
 *   skeleton - comments and the *contents* of string / template / regex literals
 *              replaced by spaces (quotes and structure kept)
 * Because offsets line up, a position found in one view can be read in another.
 */

const textCache = new WeakMap();
const linesCache = new WeakMap();
const maskCache = new WeakMap();
const codeLinesCache = new WeakMap();
const skeletonLinesCache = new WeakMap();

/** Returns file content, or null when unreadable. Cached per file object. */
/** UTF-8, or UTF-16 as Visual Studio may save it, which has a mark in front. */
export function decode(bytes) {
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return bytes.toString('utf16le', 2);
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return Buffer.from(bytes.subarray(2, bytes.length - bytes.length % 2)).swap16().toString('utf16le');
  return bytes.toString('utf8');
}

export function readText(file) {
  if (textCache.has(file)) return textCache.get(file);
  let content = null;
  try {
    content = decode(fs.readFileSync(file.path));
  } catch {
    content = null;
  }
  textCache.set(file, content);
  return content;
}

/** A file whose text is at hand and that is not on the disk (any more). */
export function fileOfText(rel, text) {
  const name = rel.split('/').pop();
  const file = { path: rel, relative: rel, name, ext: (/\.[^.]*$/.exec(name) || [''])[0].toLowerCase() };
  textCache.set(file, text);
  return file;
}

export function getLines(file) {
  if (linesCache.has(file)) return linesCache.get(file);
  const content = readText(file);
  const lines = content === null ? [] : content.split('\n');
  linesCache.set(file, lines);
  return lines;
}

function getMasked(file) {
  if (maskCache.has(file)) return maskCache.get(file);
  const content = readText(file);
  const masked = content === null ? { code: '', skeleton: '' } : denoEnv(maskSource(content, file.ext));
  maskCache.set(file, masked);
  return masked;
}

/** Deno.env.get('CRON_SECRET')! reads as process.env.CRON_SECRET, at the same length. */
function denoEnv({ code, skeleton }) {
  if (!code.includes('Deno.env.get(')) return { code, skeleton };
  for (const m of [...code.matchAll(/(?<![\w$.])Deno\.env\.get\(\s*(['"`])(\w+)\1\s*\)!?/g)]) {
    const said = `process.env.${m[2]}`.padEnd(m[0].length);
    [code, skeleton] = [code, skeleton].map(t => t.slice(0, m.index) + said + t.slice(m.index + m[0].length));
  }
  return { code, skeleton };
}

const wordsIn = new WeakMap(); // file -> its words
const wordsOf = new WeakMap(); // list of files -> Map(word -> [file])
/** The files of a list whose code has a word in it, strings and comments left out; in the order of the list. */
export function filesWithWord(files, word) {
  if (!wordsOf.has(files)) {
    const index = new Map();
    for (const file of files) {
      if (!wordsIn.has(file)) wordsIn.set(file, new Set((getSkeleton(file) || '').match(/[\w$]+/g)));
      for (const w of wordsIn.get(file)) { const list = index.get(w); if (list) list.push(file); else index.set(w, [file]); }
    }
    wordsOf.set(files, index);
  }
  return wordsOf.get(files).get(word.replace(/^#/, '')) || [];
}

const compiled = new Map();
/** new RegExp(source, flags), made once: V8 drops compiled expressions when thousands of new ones are made. */
export function regexOf(source, flags = '') {
  const key = `${flags}/${source}`;
  let re = compiled.get(key);
  if (!re) {
    if (compiled.size > 5000) compiled.clear();
    compiled.set(key, re = new RegExp(source, flags));
  }
  re.lastIndex = 0;
  return re;
}

/** The same file with its code and skeleton changed by `edit(text)`, which must keep the length: to read a piece of it as something else. */
export function withText(file, edit) {
  const made = { ...file };
  textCache.set(made, readText(file));
  const { code, skeleton } = getMasked(file);
  maskCache.set(made, { code: edit(code), skeleton: edit(skeleton) });
  return made;
}

/**
 * The same file with pieces replaced: [[from, to, text], ...], in any length, by their place in the skeleton.
 * Code and skeleton stay in step, which withText() cannot promise for an edit that changes the length.
 */
export function withPieces(file, pieces) {
  const sorted = [...pieces].sort((a, b) => a[0] - b[0]);
  return withText(file, (t) => {
    let out = '';
    let at = 0;
    for (const [from, to, text] of sorted) if (from >= at) { out += t.slice(at, from) + text; at = to; }
    return out + t.slice(at);
  });
}

/** Source with comments blanked. Same length as the raw content. */
export function getCode(file) {
  return getMasked(file).code;
}

/** Source with comments and literal contents blanked. Same length as the raw content. */
export function getSkeleton(file) {
  return getMasked(file).skeleton;
}

/** Lines with comments removed (string literals preserved). Cached per file object. */
export function getCodeLines(file) {
  if (!codeLinesCache.has(file)) codeLinesCache.set(file, getCode(file).split('\n'));
  return codeLinesCache.get(file);
}

/** Lines with comments and literal contents removed. Cached per file object. */
export function getSkeletonLines(file) {
  if (!skeletonLinesCache.has(file)) skeletonLinesCache.set(file, getSkeleton(file).split('\n'));
  return skeletonLinesCache.get(file);
}

const TEST_SEGMENT = /(?:^|\/)(?:[^/]*[._-])?(?:tests?|__tests__|__mocks__|testdata|load_?test(?:ing)?)\//i;
// oauth_test.py may well be part of the application; Go never builds a *_test.go file into it
const TEST_FILE = /_test\.go$|(?:^|\/)conftest\.py$/i;

/** True when a path sits inside a test directory (segment match, not substring). */
export function isTestPath(relPath) {
  return TEST_SEGMENT.test((relPath || '').replace(/\\/g, '/'));
}

// e2e/ next to the source (e2e/, apps/web/e2e/), not a feature called e2e inside it (src/e2e/)
const E2E_DIR = /^(?:(?!(?:src|app|lib|server|pages|routes|api)\/)[^/]+\/){0,2}e2e\//i;

/**
 * True for a test directory or a *.spec.ts / *.test.js file. Its routes are not the application's.
 * Next.js serves every file under pages/api, whatever its name.
 */
export function isTestSource(relPath) {
  const p = (relPath || '').replace(/\\/g, '/');
  return isTestPath(p) || E2E_DIR.test(p) || TEST_FILE.test(p) || (/\.(?:spec|test)\.[cm]?[jt]sx?$/i.test(p) && !/(?:^|\/)pages\/api\//.test(p));
}

const bundledMemo = new WeakMap();
// webpack.config.js, vite.config.ts, setupProxy.js: a development server with made-up answers, on nobody's machine but the author's
const BUILD_CONFIG = /^(?:(?:webpack|rspack|rsbuild|rollup|vite|vitest|craco|vue|snowpack)[\w.-]*\.(?:config|conf|dev|common|prod)(?:\.[\w-]+)*|gulpfile(?:\.babel)?|gruntfile|setupProxy)\.[cm]?[jt]s$/i;
// A logo in base64, a licence in a comment, a table of numbers: long lines, but not the output of a bundler
const LONG_DATA = /"[^"\\\n]{300,}"|'[^'\\\n]{300,}'|`[^`\\]{300,}`|^[ \t]*(?:\/\/|\/?\*)[^\n]{300,}|[-+\d.,eE[\] \t]{300,}/gm;
const withoutData = (text) => /[^\n]{1000}/.test(text) ? text.replace(LONG_DATA, '') : text;
/** swagger-ui.bundle.js, scalar.standalone.js: a library in one file, with lines nobody wrote by hand. */
export function isBundled(file) {
  if (BUILD_CONFIG.test(file.name || '')) return true;
  if (!/^\.[cm]?js$/.test(file.ext || '')) return false;
  if (!bundledMemo.has(file)) {
    const own = readText(file) || '';
    const text = own.length > 100000 ? withoutData(own) : '';
    const lines = text.length > 100000 ? text.split('\n') : [];
    // Some keep long templates and licences on lines of their own next to the packed code
    const packed = lines.reduce((sum, line) => sum + (line.length > 1000 ? line.length : 0), 0);
    bundledMemo.set(file, lines.length > 0 && (text.length / lines.length > 400 || packed > text.length / 10));
  }
  return bundledMemo.get(file);
}

const packedMemo = new WeakMap();
/** The output of a bundler, also a small one: a library or a web page in it may well call something `app.get`. */
export function isPacked(file) {
  if (!JS_EXTS.has(file.ext)) return false;
  if (isBundled(file) || /\.(?:min|bundle|chunk)\.[cm]?js$/.test(file.name || '')) return true;
  if (!packedMemo.has(file)) {
    const code = getCode(file) || '';
    const text = code.length > 50_000 ? withoutData(code) : '';
    packedMemo.set(file, text.length > 50_000 && text.length / text.split('\n').length > 500);
  }
  return packedMemo.get(file);
}

/** A file left out as the output of a bundler that has routes on lines somebody may have written. */
export function hidesRoutes(file) {
  if (BUILD_CONFIG.test(file.name || '') || !isPacked(file)) return false;
  return (readText(file) || '').split('\n').some(l => l.length < 300 && /^\s*(?:app|router|server|fastify)\s*\.\s*(?:get|post|put|patch|delete|all)\s*\(\s*['"`]\//.test(l));
}

const HASH_COMMENT_EXTS = new Set(['.py', '.rb', '.sh', '.yml', '.yaml', '.tf', '.php', '.ex', '.exs']);
const SLASH_COMMENT_EXTS = new Set([
  '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts', '.cs', '.java', '.go', '.php', '.dart', '.kt', '.swift', '.rs'
]);
const JS_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts']);

// A "/" after one of these starts a regex literal rather than a division
// ('=>' is an arrow: `l => /re/.test(l)` returns a regex, it does not divide)
const REGEX_PRECEDERS = new Set(['', '(', ',', '=', '=>', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%', '~', '^']);
const REGEX_KEYWORDS = new Set(['return', 'typeof', 'case', 'in', 'of', 'void', 'delete', 'throw', 'new', 'do', 'else', 'yield', 'await']);

/**
 * Produces the `code` and `skeleton` views of a source text.
 * Understands line / block comments, quoted strings, JS template literals
 * (including `${}` expressions), JS regex literals, Python triple-quoted
 * strings, C# verbatim strings and Go raw (backtick) strings. Unterminated single-line strings end at the
 * line break, so prose such as JSX text with an apostrophe cannot swallow the file.
 */
export function maskSource(content, ext = '.js') {
  const e = (ext || '').toLowerCase();
  const slash = SLASH_COMMENT_EXTS.has(e);
  const hash = HASH_COMMENT_EXTS.has(e);
  const jsLike = JS_EXTS.has(e);
  const python = e === '.py';
  const csharp = e === '.cs';
  const rawTriple = csharp || e === '.java' || e === '.kt';
  const go = e === '.go';
  const rust = e === '.rs';
  const elixir = e === '.ex' || e === '.exs';

  const n = content.length;
  // Ranges to blank in each view, in the order of the text
  const code = [];
  const skel = [];
  const blank = (ranges, from, to) => { if (to > from) ranges.push(from, Math.min(to, n)); };
  // Outside of JS nothing between two of these matters
  const special = jsLike ? null : rust ? /["'/r]/g : elixir ? /["'#?~]/g : /["'`/#]/g;

  // Context stack: 'code' frames track brace depth so a template's ${ } can be closed
  const stack = [{ type: 'code', depth: 0 }];
  let lastSig = '';
  let lastWord = '';
  let i = 0;

  while (i < n) {
    if (special) {
      special.lastIndex = i;
      const found = special.exec(content);
      if (!found) break;
      i = found.index;
    }
    const ctx = stack[stack.length - 1];
    const ch = content[i];
    const next = content[i + 1];

    if (ctx.type === 'template') {
      if (ch === '\\') { blank(skel, i, i + 2); i += 2; continue; }
      if (ch === '`') { stack.pop(); lastSig = '`'; i++; continue; }
      if (ch === '$' && next === '{') { stack.push({ type: 'code', depth: 0 }); lastSig = '{'; i += 2; continue; }
      blank(skel, i, i + 1);
      i++;
      continue;
    }

    // ---- comments ----
    if (slash && ch === '/' && next === '/') {
      const prev = content[i - 1];
      // In code (outside strings) "x://" is a comment, not a URL; only PHP mixes in raw HTML text
      const isUrl = e === '.php' && prev === ':' && /[A-Za-z]/.test(content[i - 2] || '');
      if (!isUrl) {
        let end = content.indexOf('\n', i);
        if (end === -1) end = n;
        blank(code, i, end);
        blank(skel, i, end);
        i = end;
        continue;
      }
    }
    if (slash && ch === '/' && next === '*') {
      let end = content.indexOf('*/', i + 2);
      end = end === -1 ? n : end + 2;
      blank(code, i, end);
      blank(skel, i, end);
      i = end;
      continue;
    }
    if (hash && ch === '#' && !(e === '.php' && next === '[')) {
      let end = content.indexOf('\n', i);
      if (end === -1) end = n;
      blank(code, i, end);
      blank(skel, i, end);
      i = end;
      continue;
    }

    // ---- strings ----
    // Rust: 'a is a lifetime, 'x' a character; r#"..."# has no escapes; "..." may span lines
    if (rust && ch === "'" && !/^'(?:[^'\\]|\\(?:u\{[^}]*\}|x[0-9a-fA-F]{2}|.))'/su.test(content.slice(i, i + 14))) { lastSig = ch; i++; continue; }
    if (rust && ch === 'r' && /[#"]/.test(next || '') && !/\w/.test(content[i - 1] === 'b' ? content[i - 2] || '' : content[i - 1] || '')) {
      const m = /^r(#*)"/.exec(content.slice(i, i + 20));
      if (m) {
        const close = content.indexOf('"' + m[1], i + m[0].length);
        blank(skel, i + m[0].length, close === -1 ? n : close);
        i = close === -1 ? n : close + 1 + m[1].length;
        lastSig = '"';
        continue;
      }
    }
    // Elixir: ?" is a character, ~r/.../ and ~w(...) are sigils
    if (elixir && ch === '?' && /["'#]/.test(next || '') && !/\w/.test(content[i - 1] || '')) { blank(skel, i + 1, i + 2); i += 2; continue; }
    if (elixir && ch === '~' && /^~[a-zA-Z]+[/|([{<]/.test(content.slice(i, i + 12))) {
      let j = i + 1;
      while (/[a-zA-Z]/.test(content[j])) j++;
      const end = { '(': ')', '[': ']', '{': '}', '<': '>' }[content[j]] || content[j];
      const from = j + 1;
      for (j = from; j < n && content[j] !== end; j++) if (content[j] === '\\') j++;
      blank(skel, from, j);
      i = j + 1;
      lastSig = '"';
      continue;
    }
    if ((rust && ch === '"') || (elixir && ch === '"' && !(next === '"' && content[i + 2] === '"'))) {
      let j = i + 1;
      while (j < n && content[j] !== '"') {
        if (content[j] === '\\') j++;
        else if (elixir && content[j] === '#' && content[j + 1] === '{') {
          // "#{f("x")}" has quotes of its own
          for (let depth = 0; j < n; j++) if (content[j] === '{') depth++; else if (content[j] === '}' && --depth === 0) break;
        }
        j++;
      }
      blank(skel, i + 1, j);
      i = j + 1;
      lastSig = ch;
      continue;
    }
    if ((python || elixir) && (ch === '"' || ch === "'") && next === ch && content[i + 2] === ch) {
      const close = content.indexOf(ch.repeat(3), i + 3);
      const end = close === -1 ? n : close;
      blank(skel, i + 3, end);
      i = close === -1 ? n : close + 3;
      lastSig = ch;
      continue;
    }
    // C# 11 raw strings and Java / Kotlin text blocks: """ ... """ (C# allows longer quote runs)
    if (rawTriple && ch === '"' && next === '"' && content[i + 2] === '"') {
      let q = 3;
      while (csharp && content[i + q] === '"') q++;
      const fence = '"'.repeat(q);
      const close = content.indexOf(fence, i + q);
      const end = close === -1 ? n : close;
      blank(skel, i + q, end);
      i = close === -1 ? n : close + q;
      lastSig = '"';
      continue;
    }
    if (csharp && ch === '"' && content[i - 1] === '@') {
      let j = i + 1;
      while (j < n) {
        if (content[j] === '"') {
          if (content[j + 1] === '"') { j += 2; continue; }
          break;
        }
        j++;
      }
      blank(skel, i + 1, j);
      i = j + 1;
      lastSig = '"';
      continue;
    }
    if (ch === '"' || ch === "'") {
      let j = i + 1;
      while (j < n && content[j] !== ch && content[j] !== '\n') {
        if (content[j] === '\\') j++;
        j++;
      }
      blank(skel, i + 1, Math.min(j, n));
      i = content[j] === ch ? j + 1 : j;
      lastSig = ch;
      continue;
    }
    // Go raw strings: `...` may span lines and has no escapes or interpolation, so a
    // regexp such as `^/assets/*` must not be read as the start of a block comment
    if (go && ch === '`') {
      const close = content.indexOf('`', i + 1);
      if (close !== -1) {
        blank(skel, i + 1, close);
        i = close + 1;
        lastSig = '`';
        continue;
      }
    }
    if (jsLike && ch === '`') {
      stack.push({ type: 'template' });
      i++;
      continue;
    }

    // ---- JS regex literals ----
    if (jsLike && ch === '/' && (REGEX_PRECEDERS.has(lastSig) || REGEX_KEYWORDS.has(lastWord))) {
      let j = i + 1;
      let inClass = false;
      let closed = false;
      while (j < n && content[j] !== '\n') {
        const c = content[j];
        if (c === '\\') { j += 2; continue; }
        if (c === '[') inClass = true;
        else if (c === ']') inClass = false;
        else if (c === '/' && !inClass) { closed = true; break; }
        j++;
      }
      if (closed) {
        blank(skel, i + 1, j);
        i = j + 1;
        lastSig = '/';
        lastWord = '';
        continue;
      }
    }

    // ---- plain code ----
    if (special) { i++; continue; }
    if (isWordCode(content.charCodeAt(i))) {
      let j = i + 1;
      while (j < n && isWordCode(content.charCodeAt(j))) j++;
      lastWord = content.slice(i, j);
      lastSig = content[j - 1];
      i = j;
      continue;
    }
    if (ch === '{') ctx.depth++;
    else if (ch === '}') {
      if (ctx.depth === 0 && stack.length > 1) {
        stack.pop(); // end of a template ${ } expression
        i++;
        continue;
      }
      ctx.depth--;
    }

    if (/\s/.test(ch)) {
      // whitespace does not change what precedes a possible regex
    } else {
      lastSig = ch === '>' && content[i - 1] === '=' ? '=>' : ch;
      lastWord = '';
    }
    i++;
  }

  const views = { code: blanked(content, code), skeleton: blanked(content, skel) };
  return python ? withoutTypeParams(views) : views;
}

const isWordCode = (c) => (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 95 || c === 36;

/** The text with the ranges [from, to, from, to, ...] replaced by spaces; line breaks stay. */
function blanked(content, ranges) {
  let out = '';
  let last = 0;
  for (let k = 0; k < ranges.length; k += 2) {
    out += content.slice(last, ranges[k]) + content.slice(ranges[k], ranges[k + 1]).replace(/[^\n\r]/g, ' ');
    last = ranges[k + 1];
  }
  return out + content.slice(last);
}

/** Python 3.12: def guard[**P, R](view): reads like def guard(view). */
function withoutTypeParams({ code, skeleton }) {
  const ranges = [];
  for (const m of skeleton.matchAll(/^[ \t]*(?:(?:async[ \t]+)?def|class)[ \t]+\w+(?=\[)/gm)) {
    const [open, close] = balancedRange(skeleton, m.index + m[0].length);
    ranges.push(open, close + 1);
  }
  return ranges.length ? { code: blanked(code, ranges), skeleton: blanked(skeleton, ranges) } : { code, skeleton };
}

/** [start, end] of the bracket pair opening at openIdx, on a skeleton string. end is the closing bracket. */
export function balancedRange(skeleton, openIdx, limit = 20000) {
  const open = skeleton[openIdx];
  const close = open === '(' ? ')' : open === '{' ? '}' : ']';
  let depth = 0;
  const max = Math.min(skeleton.length, openIdx + limit);
  for (let i = openIdx; i < max; i++) {
    if (skeleton[i] === open) depth++;
    else if (skeleton[i] === close && --depth === 0) return [openIdx, i];
  }
  return [openIdx, max - 1];
}

/** [open, close] of every {...} block in a skeleton, for scope checks. */
export function braceBlocks(skeleton) {
  const blocks = [];
  const stack = [];
  for (let i = 0; i < skeleton.length; i++) {
    if (skeleton[i] === '{') stack.push(i);
    else if (skeleton[i] === '}' && stack.length) blocks.push([stack.pop(), i]);
  }
  return blocks;
}

/** Innermost block containing an index: [open, close], or the whole file. */
export function enclosingBlock(blocks, index, length) {
  let best = [-1, length];
  for (const [o, c] of blocks) if (o < index && index < c && o > best[0]) best = [o, c];
  return best;
}

let lineIndexText = null;
let lineIndexStarts = null;

/**
 * 1-based line number of a character offset. Keeps the line-start index of the
 * last text it was asked about, so many lookups in one file cost O(log n) each.
 */
export function lineAt(text, index) {
  if (text !== lineIndexText) {
    const starts = [0];
    for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
    lineIndexText = text;
    lineIndexStarts = starts;
  }
  let lo = 0;
  let hi = lineIndexStarts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (lineIndexStarts[mid] <= index) lo = mid; else hi = mid - 1;
  }
  return lo + 1;
}

/**
 * Line-array form of the `code` view, kept for callers that work on lines.
 */
export function maskComments(lines, ext = '.js') {
  return maskSource(lines.join('\n'), ext).code.split('\n');
}

/**
 * Index of the `{` that opens the body of a function whose parameter list closes at `close`,
 * or -1 when none follows within `limit` characters. A TypeScript return annotation may sit in
 * between, `(req): Promise<{ ok: boolean }> {`, and its object-type braces are not the body:
 * a `{` at depth 0 opens the body only once a type has been read (not right after `:`, `|`,
 * `&`, `,`, `(`, `<` or a function-type `=>`). For an arrow function the body follows the `=>`.
 */
export function bodyBraceAfter(skeleton, close, { arrow = false, limit = 300 } = {}) {
  const max = Math.min(skeleton.length, close + 1 + limit);
  let i = close + 1;
  while (i < max && /\s/.test(skeleton[i])) i++;
  if (skeleton[i] !== ':') {
    const b = skeleton.indexOf('{', close);
    return b !== -1 && b - close <= limit ? b : -1;
  }
  let depth = 0;
  let last = ':';
  for (i++; i < max; i++) {
    const ch = skeleton[i];
    if (/\s/.test(ch)) continue;
    if (ch === '=' && skeleton[i + 1] === '>') {
      if (arrow && depth === 0) {
        const b = skeleton.indexOf('{', i);
        return b !== -1 && b < max ? b : -1;
      }
      i++;
      last = '=';
      continue;
    }
    if (ch === '{' && depth === 0 && !arrow && !/[:|&,(<=?]/.test(last)) return i;
    if (ch === '{' || ch === '(' || ch === '[' || ch === '<') depth++;
    else if (ch === '}' || ch === ')' || ch === ']' || ch === '>') depth--;
    last = ch;
  }
  return -1;
}
