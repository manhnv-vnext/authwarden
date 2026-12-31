/**
 * What an expression of @PreAuthorize or .access("...") asks of a caller who is not signed in:
 * beanSays(bean, method, args) tells it for @bean.method(...).
 * 'auth' when it refuses them, 'permit' when it lets them in, null when that cannot be said.
 */
export function spelSays(text, beanSays = null) {
  const t = unwrapped(text);
  const either = parts(t, /^(?:\|\||or\b)/i);
  if (either.length > 1) { const all = either.map(x => spelSays(x, beanSays)); return all.includes('permit') ? 'permit' : all.includes(null) ? null : 'auth'; }
  const both = parts(t, /^(?:&&|and\b)/i);
  if (both.length > 1) { const all = both.map(x => spelSays(x, beanSays)); return all.includes('auth') ? 'auth' : all.includes(null) ? null : 'permit'; }
  const no = /^(?:!(?!=)|not\b)\s*/i.exec(t);
  if (no) {
    // Whoever is not signed in is not an administrator either
    const inner = unwrapped(t.slice(no[0].length));
    return /^(?:isAnonymous|permitAll|hasAnyRole\(.*ANONYMOUS)/.test(inner) ? 'auth' : /^(?:is(?:Fully)?Authenticated|has\w+)\b/.test(inner) ? 'permit' : null;
  }
  if (/^(?:permitAll|isAnonymous)\b|^true$/i.test(t)) return 'permit';
  if (/^(?:denyAll\b|false$)/i.test(t)) return 'auth';
  if (/^has\w*\s*\(/.test(t) && /ANONYMOUS/.test(t)) return 'permit';
  if (/^hasIpAddress\b/.test(t)) return null;
  const bean = beanSays && /^@(\w+)\s*\.\s*(\w+)\s*\(([\s\S]*)\)$/.exec(t);
  if (bean) return beanSays(bean[1], bean[2], bean[3]);
  // hasRole('X'), isAuthenticated(), and calls that do the check: @perms.has('x'), #oauth2.hasScope('x')
  if (/^(?:is(?:Fully)?Authenticated|isRememberMe)\b|^(?:#oauth2\s*\.|@|(?:[a-z]\w*\s*\.\s*)*[a-z]\w*\s*\()/.test(t)) return 'auth';
  return /\b(?:authentication|principal)\b/.test(t) && !/\bnull\b/.test(t) ? 'auth' : null;
}

function unwrapped(text) {
  let t = text.trim();
  while (t[0] === '(' && closing(t, 0) === t.length - 1) t = t.slice(1, -1).trim();
  return t;
}
function closing(t, open) {
  for (let i = open, depth = 0; i < t.length; i++) { if (t[i] === '\'') { i = t.indexOf('\'', i + 1); if (i < 0) break; } else if (t[i] === '(') depth++; else if (t[i] === ')' && !--depth) return i; }
  return -1;
}
/** The parts between the operators outside of brackets and quotes. */
function parts(t, operator) {
  const out = [];
  let start = 0;
  for (let i = 0; i < t.length; i++) {
    if (t[i] === '\'') { i = t.indexOf('\'', i + 1); if (i < 0) break; continue; }
    if (t[i] === '(') { i = closing(t, i); if (i < 0) break; continue; }
    const m = (/\W/.test(t[i]) || /[\s)]/.test(t[i - 1] || '')) && operator.exec(t.slice(i, i + 4));
    if (m) { out.push(t.slice(start, i)); i += m[0].length - 1; start = i + 1; }
  }
  return [...out, t.slice(start)];
}
