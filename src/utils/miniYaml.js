/**
 * The YAML of configuration files: block and flow collections, quoted and plain scalars, comments, block
 * scalars without their empty lines, anchors with their aliases, and merge keys. What cannot be read throws.
 */
const MAX_REPEATED = 100_000; // values that aliases may stand for in one file: a few lines can stand for billions

export function parseYaml(text) {
  const rows = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = withoutComment(raw);
    if (!line.trim() || /^(?:---|\.\.\.)\s*$/.test(line)) continue;
    rows.push({ indent: line.match(/^ */)[0].length, text: line.trim(), raw });
  }
  let at = 0;
  const anchors = new Map(); // name -> { value, size }
  let size = 0; // values read so far, those behind aliases included
  let repeated = 0;
  /** &name and !tag in front of a value: { rest, keep }, where keep(value) remembers the value under its name */
  const properties = (s) => {
    let name = null;
    for (let m; (m = /^(?:&([^\s,[\]{}]+)|![^\s,[\]{}]*)(?:\s+|$)/.exec(s)); s = s.slice(m[0].length)) name = m[1] || name;
    const from = size;
    return { rest: s, keep: (value) => { if (name) anchors.set(name, { value, size: size - from + 1 }); return value; } };
  };
  const alias = (name) => {
    const known = anchors.get(name);
    if (!known) throw new SyntaxError(`no anchor for *${name}`);
    size += known.size;
    if ((repeated += known.size) > MAX_REPEATED) throw new SyntaxError('aliases that stand for too much');
    return known.value;
  };
  /** out[key] = value; what `<<` brings gives way to the keys that are written out */
  const put = (out, written, key, value) => {
    if (key === '__proto__') throw new SyntaxError('a key that cannot be kept');
    if (key !== '<<') { out[key] = value; written.add(key); return; }
    const merged = new Set();
    for (const source of Array.isArray(value) ? value : [value]) {
      if (!source || typeof source !== 'object' || Array.isArray(source)) throw new SyntaxError('<< without a map');
      for (const [k, v] of Object.entries(source)) if (!written.has(k) && !merged.has(k)) { out[k] = v; merged.add(k); }
    }
  };
  const scalar = (s) => {
    s = s.trim();
    size++;
    const name = /^\*([^\s,[\]{}]+)$/.exec(s);
    if (name) return alias(name[1]);
    if (s === '' || s === '~' || s === 'null') return null;
    if (/^[[{]/.test(s)) return flow(s);
    if (/^'(?:[^']|'')*'$/.test(s)) return s.slice(1, -1).replace(/''/g, "'");
    if (/^"(?:[^"\\]|\\.)*"$/.test(s)) return s.slice(1, -1).replace(/\\(.)/g, '$1');
    if (s === 'true' || s === 'false') return s === 'true';
    return s;
  };
  // { path: ^/admin, roles: [A, B] }
  const flow = (s) => {
    let i = 0;
    const space = () => { while (/\s/.test(s[i] || '')) i++; };
    const word = (stops) => {
      space();
      if (s[i] === "'" || s[i] === '"') {
        const q = s[i];
        let j = i + 1;
        while (j < s.length && (s[j] !== q || (q === "'" && s[j + 1] === "'"))) j += s[j] === '\\' && q === '"' ? 2 : s[j] === "'" && q === "'" ? 2 : 1;
        const v = scalar(s.slice(i, j + 1));
        i = j + 1;
        space();
        return v;
      }
      const from = i;
      while (i < s.length && !stops(s[i], s[i + 1])) i++;
      return scalar(s.slice(from, i));
    };
    const item = () => {
      space();
      const { rest, keep } = /[&!]/.test(s[i] || '') ? properties(s.slice(i, i + 200)) : { rest: null, keep: (v) => v };
      if (rest !== null) i = Math.min(s.length, i + 200) - rest.length;
      return keep(s[i] === '{' || s[i] === '[' ? collection() : word(c => c === ',' || c === ']' || c === '}'));
    };
    const collection = () => {
      const map = s[i++] === '{';
      const out = map ? {} : [];
      const written = new Set();
      size++;
      for (;;) {
        space();
        if (i >= s.length) throw new SyntaxError('an open bracket');
        if (s[i] === (map ? '}' : ']')) { i++; space(); return out; }
        if (s[i] === ',') { i++; continue; }
        if (!map) { out.push(item()); continue; }
        const key = word((c, n) => c === ',' || c === '}' || (c === ':' && (!n || /[\s[{]/.test(n))));
        if (s[i] === ':') { i++; put(out, written, String(key), item()); } else put(out, written, String(key), null);
      }
    };
    return collection();
  };
  const KEY = /^((?:'[^']*'|"[^"]*")\s*|[^\s'"[{&*!|>#][^:]*(?::[^\s:][^:]*)*):(?:\s+(.*))?$/;
  const block = (indent) => rows[at].text.startsWith('- ') || rows[at].text === '-' ? list(indent) : map(indent);
  const valueAfter = (rest, indent) => {
    const { rest: own, keep } = properties(rest || '');
    if (/^[|>]/.test(own)) {
      const lines = [];
      const from = rows[at]?.indent;
      while (at < rows.length && rows[at].indent > indent) lines.push(rows[at++].raw.slice(from));
      return keep(lines.join(own[0] === '|' ? '\n' : ' ') || null);
    }
    if (/^[[{]/.test(own)) {
      // a flow collection may go on over the next lines
      const parts = [own];
      const closed = brackets();
      for (let done = closed(own); !done && at < rows.length;) { parts.push(rows[at].text); done = closed(rows[at++].text); }
      return keep(scalar(parts.join(' ')));
    }
    if (own) return keep(scalar(own));
    if (at < rows.length && (rows[at].indent > indent || (rows[at].indent === indent && /^-(?:\s|$)/.test(rows[at].text)))) return keep(block(rows[at].indent));
    return keep(null);
  };
  const map = (indent) => {
    const out = {};
    const written = new Set();
    size++;
    while (at < rows.length && rows[at].indent === indent && !/^-(?:\s|$)/.test(rows[at].text)) {
      const m = KEY.exec(rows[at].text);
      if (!m) throw new SyntaxError(`not a key: ${rows[at].text}`);
      at++;
      put(out, written, String(scalar(m[1])), valueAfter(m[2], indent));
    }
    if (at < rows.length && rows[at].indent > indent) throw new SyntaxError('an indent that belongs to nothing');
    return out;
  };
  const list = (indent) => {
    const out = [];
    while (at < rows.length && rows[at].indent === indent && /^-(?:\s|$)/.test(rows[at].text)) {
      const rest = rows[at].text.slice(1).trim();
      const inner = indent + rows[at].text.length - rest.length;
      if (rest && !/^[[{'"]/.test(rest) && KEY.test(rest)) {
        rows[at] = { indent: inner, text: rest };
        out.push(map(inner));
      } else { at++; out.push(valueAfter(rest, indent)); }
    }
    return out;
  };
  if (!rows.length) return {};
  const out = block(rows[0].indent);
  if (at < rows.length) throw new SyntaxError(`could not read: ${rows[at].text}`);
  return out;
}

/** Takes a text piece by piece, and says after each whether all brackets are closed. */
function brackets() {
  let depth = 0;
  let quote = null;
  return (s) => {
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (quote) { if (c === '\\' && quote === '"') i++; else if (c === quote) quote = null; }
      else if (c === '"' || (c === "'" && !/\w/.test(s[i - 1] || ''))) quote = c;
      else if (c === '[' || c === '{') depth++;
      else if (c === ']' || c === '}') depth--;
    }
    return !quote && depth <= 0;
  };
}

function withoutComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) { if (c === '\\' && quote === '"') i++; else if (c === quote) quote = null; }
    else if ((c === '"' || c === "'") && /[\s[{,:(]|^$/.test(line[i - 1] || '')) quote = c;
    else if (c === '#' && (i === 0 || /\s/.test(line[i - 1]))) return line.slice(0, i).trimEnd();
  }
  return line.trimEnd();
}
