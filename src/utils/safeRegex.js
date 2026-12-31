/**
 * Regular expressions that come from the scanned project. JavaScript goes back over a text when a pattern does not
 * fit, and for '(a+)+$' the number of ways doubles with every letter: one line in a configuration file could keep
 * the scanner busy for hours. A pattern is only run when the ways to try are few; otherwise nobody can say.
 */
const MOST_WAYS = 1e8;
const LONGEST = 1000;

/**
 * safeRegex('^/admin', 'i').test('/x') is true, false, or null when the pattern cannot be read or could take too long.
 */
export function safeRegex(source, flags = '') {
  let re = null;
  let cost = null;
  try {
    if (source.length <= LONGEST) { cost = costOf(source, flags); re = cost && new RegExp(source, flags); }
  } catch { re = null; }
  const few = (text) => re && 2 ** cost.maybe * Math.max(text.length, 2) ** cost.loops <= MOST_WAYS;
  return { test: (text) => (few(text) ? re.test(text) : null), exec: (text) => (few(text) ? re.exec(text) : null) };
}

/** 'shop*' as in fnmatch(): each part is looked for once, so that any number of stars is fine */
export function matchesStars(pattern, text) {
  const parts = pattern.split('*');
  if (parts.length === 1) return pattern === text;
  const last = parts.pop();
  const first = parts.shift();
  if (!text.startsWith(first)) return false;
  let at = first.length;
  for (const p of parts) { const found = text.indexOf(p, at); if (found < 0) return false; at = found + p.length; }
  return text.length - last.length >= at && text.endsWith(last);
}

/**
 * How many ways there are to try: { loops, maybe } stands for length ** loops * 2 ** maybe. Null when a part that can
 * fit in several ways is repeated.
 */
function costOf(source, flags) {
  let i = 0;
  let unsafe = false;
  const atom = () => {
    const from = i;
    if (source[i] === '\\') {
      i += /^\\(?:x[\da-f]{2}|u[\da-f]{4}|c[a-z])/i.exec(source.slice(i, i + 6))?.[0].length || (/^\\[pPk][{<]/.test(source.slice(i, i + 3)) ? source.slice(i).search(/[}>]/) + 1 : 2);
      return { one: source.slice(from, i), loops: 0, maybe: 0, starts: [] };
    }
    if (source[i] === '[') {
      i++;
      if (source[i] === '^') i++;
      while (i < source.length && source[i] !== ']') i += source[i] === '\\' ? 2 : 1;
      i++;
      return { one: source.slice(from, i), loops: 0, maybe: 0 };
    }
    if (source[i] === '(') {
      i += /^\((?:\?(?:[:=!]|<[=!]|<\w+>))?/.exec(source.slice(i, i + 80))[0].length;
      const inner = either();
      i++;
      return { ...inner, group: true };
    }
    i++;
    return { one: source[from], loops: 0, maybe: 0 };
  };
  /** Each part of a sequence with its quantifier */
  const sequence = () => {
    const out = { loops: 0, maybe: 0, parts: [] };
    while (i < source.length && source[i] !== '|' && source[i] !== ')') {
      const a = atom();
      const m = /^(?:[*+?]|\{(\d+)(,?)(\d*)\})\??/.exec(source.slice(i, i + 20));
      if (m) i += m[0].length;
      const most = !m ? 1 : m[0][0] === '?' ? 1 : m[1] === undefined ? Infinity : m[2] ? Number(m[3] || Infinity) : Number(m[1]);
      const varies = Boolean(m) && m[0][0] !== '?' && (m[1] === undefined || Boolean(m[2]));
      if (most > LONGEST && most !== Infinity) unsafe = true;
      if (most > 1 && a.group && (a.loops || a.maybe || a.ways > 1) && !separated(a)) unsafe = true;
      out.loops += a.loops + (varies ? 1 : 0);
      out.maybe += a.maybe + (m?.[0][0] === '?' ? 1 : 0);
      out.parts.push({ ...a, fixed: !m });
    }
    return out;
  };
  const either = () => {
    const all = [sequence()];
    while (source[i] === '|') { i++; all.push(sequence()); }
    return { loops: Math.max(...all.map(a => a.loops)), maybe: Math.max(...all.map(a => a.maybe)) + (all.length > 1 ? 1 : 0), ways: all.length, all };
  };
  /** (?:-[a-z0-9]+)*: every turn starts with a character that stands nowhere else in it; (?:a|b)*: with another one each */
  const separated = (a) => {
    const starts = a.all.map(s => s.parts[0]);
    if (!starts.every(p => p?.fixed && /^(?:[^\\[\].^$]|\\[^\w])$/.test(p.one || ''))) return false;
    const chars = starts.map(p => p.one.slice(-1));
    if (new Set(chars.map(c => c.toLowerCase())).size < chars.length) return false;
    return a.all.every(s => s.parts.slice(1).every(p => p.one && chars.every(c => !new RegExp(`^${p.one}$`, flags).test(c))));
  };
  const whole = either();
  if (unsafe || i < source.length) return null;
  // Without ^ it is tried from every letter
  return { loops: whole.loops + (whole.all.every(s => s.parts[0]?.one === '^') ? 0 : 1), maybe: whole.maybe };
}
