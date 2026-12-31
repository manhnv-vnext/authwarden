/**
 * The YAML of configuration files: block and flow collections, quoted and plain scalars, comments, block
 * scalars without their empty lines. No anchors. What cannot be read throws a SyntaxError.
 */
export function parseYaml(text) {
  const rows = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = withoutComment(raw);
    if (!line.trim() || /^(?:---|\.\.\.)\s*$/.test(line)) continue;
    rows.push({ indent: line.match(/^ */)[0].length, text: line.trim(), raw });
  }
  let at = 0;
  const scalar = (s) => {
    s = s.trim();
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
    const item = () => { space(); return s[i] === '{' || s[i] === '[' ? collection() : word(c => c === ',' || c === ']' || c === '}'); };
    const collection = () => {
      const map = s[i++] === '{';
      const out = map ? {} : [];
      for (;;) {
        space();
        if (i >= s.length) throw new SyntaxError('an open bracket');
        if (s[i] === (map ? '}' : ']')) { i++; space(); return out; }
        if (s[i] === ',') { i++; continue; }
        if (!map) { out.push(item()); continue; }
        const key = word((c, n) => c === ',' || c === '}' || (c === ':' && (!n || /[\s[{]/.test(n))));
        if (s[i] === ':') { i++; out[key] = item(); } else out[key] = null;
      }
    };
    return collection();
  };
  const KEY = /^((?:'[^']*'|"[^"]*"|[^\s'"[{&*!|>#][^:]*?(?::[^\s:][^:]*?)*))\s*:(?:\s+(.*))?$/;
  const block = (indent) => rows[at].text.startsWith('- ') || rows[at].text === '-' ? list(indent) : map(indent);
  const valueAfter = (rest, indent) => {
    if (rest !== undefined && rest !== '') {
      if (/^[|>]/.test(rest)) {
        const lines = [];
        const from = rows[at]?.indent;
        while (at < rows.length && rows[at].indent > indent) lines.push(rows[at++].raw.slice(from));
        return lines.join(rest[0] === '|' ? '\n' : ' ') || null;
      }
      rest = rest.replace(/^[&!][\w./-]+\s*/, '');
      // a flow collection may go on over the next lines
      while (/^[[{]/.test(rest) && !closed(rest) && at < rows.length) rest += ' ' + rows[at++].text;
      if (rest) return scalar(rest);
    }
    if (at < rows.length && (rows[at].indent > indent || (rows[at].indent === indent && /^-(?:\s|$)/.test(rows[at].text)))) return block(rows[at].indent);
    return null;
  };
  const map = (indent) => {
    const out = {};
    while (at < rows.length && rows[at].indent === indent && !/^-(?:\s|$)/.test(rows[at].text)) {
      const m = KEY.exec(rows[at].text);
      if (!m) throw new SyntaxError(`not a key: ${rows[at].text}`);
      at++;
      out[String(scalar(m[1]))] = valueAfter(m[2], indent);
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

function closed(s) {
  let depth = 0;
  for (const part of s.replace(/'(?:[^']|'')*'|"(?:[^"\\]|\\.)*"/g, '')) depth += '[{'.includes(part) ? 1 : ']}'.includes(part) ? -1 : 0;
  return depth <= 0;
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
