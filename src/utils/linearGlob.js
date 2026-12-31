/**
 * Matching of patterns out of a scanned project, in at most pattern x text steps: a regular expression with many ".*"
 * could make the scan hang. A token is a character, or a run: { slash: may hold "/", empty: may be empty }.
 */
const ANY = { slash: true, empty: true };
const SEGMENT = { slash: false, empty: false };

function fits(tokens, text) {
  let row = new Uint8Array(text.length + 1);
  row[0] = 1;
  for (const t of tokens) {
    const next = new Uint8Array(text.length + 1);
    if (typeof t === 'string') { for (let j = 0; j < text.length; j++) if (row[j] && text[j] === t) next[j + 1] = 1; } else {
      for (let j = 0, on = 0; j <= text.length; j++) {
        // `on`: the run may have begun and reached this place
        if (j) on = (on || row[j - 1]) && (t.slash || text[j - 1] !== '/') ? 1 : 0;
        next[j] = on || (t.empty && row[j]) ? 1 : 0;
      }
    }
    row = next;
  }
  return row[text.length] === 1;
}

/** "/staff/*" and "/staff/{id}/x": a star is any text, a parameter is one segment. */
export const globMatches = (pattern, text) => fits((pattern.match(/\*+|\{[^{}]*\}|[\s\S]/g) || []).map(p => (p[0] === '*' ? ANY : p.length > 1 && p[0] === '{' ? SEGMENT : p)), text);

/** A regular expression of literal text, ".*", ".+" and "[^/]+" against a whole text; null for any other one. */
export function plainRegexMatches(regex, text) {
  const parts = regex.replace(/^\^/, '').replace(/(?<!\\)\$$/, '').match(/\.[*+]|\[\^\/\][*+]|\\[^\w\s]|[^\\.*+?()[\]{}|^$](?![*+?{])|[\s\S]/g) || [];
  const tokens = parts.map(p => (p[0] === '.' && p.length > 1 ? { slash: true, empty: p[1] === '*' } : p[0] === '[' && p.length > 1 ? { slash: false, empty: p[4] === '*' } : p[0] === '\\' && p.length > 1 ? p[1] : /^[^\\.*+?()[\]{}|^$]$/.test(p) ? p : null));
  return tokens.includes(null) ? null : fits(tokens, text);
}
