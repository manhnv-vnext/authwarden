import { balancedRange, getCode, getSkeleton } from '../utils/fileContext.js';
import { branchesAround } from '../utils/branches.js';
import { endOfExpression } from './frameworks/csSource.js';

/**
 * Authorization policies of ASP.NET Core that let everybody in: RequireAssertion(_ => true), or an assertion that
 * does not look at the user. Any other policy, and any that cannot be read, is taken to ask for a login.
 */
const ASKS = /\bRequire(?:AuthenticatedUser|Role|Claim|UserName)\b|\bRequirements\b/;
export function letsAnyoneIn(skel) {
  if (ASKS.test(skel)) return false;
  const all = [...skel.matchAll(/\bRequireAssertion\s*\(/g)].map(m => { const open = m.index + m[0].length - 1; return skel.slice(open + 1, balancedRange(skel, open, skel.length)[1]); });
  return all.length > 0 && all.every(x => /=>/.test(x) && !/\bUser\b|\w\s*\(\s*\w+\s*\)/.test(x));
}

/** The policies written in some files: { default, named: Map(name -> bool) }, true for one that lets everybody in. */
export function policiesOf(files) {
  const named = new Map();
  let byDefault = false;
  for (const f of files) {
    const skel = f.ext === '.cs' && getSkeleton(f);
    if (!skel || !/\bRequireAssertion\b/.test(skel)) continue;
    for (const m of skel.matchAll(/\bAdd(?:Fallback|Default)?Policy(?:Builder)?\s*\(/g)) {
      const open = m.index + m[0].length - 1;
      const close = balancedRange(skel, open, skel.length)[1];
      const name = /^\s*"([^"]*)"/.exec(getCode(f).slice(open + 1, close))?.[1] ?? /^\s*([\w.]+)\s*,/.exec(skel.slice(open + 1, close))?.[1];
      if (name) named.set(name, named.get(name) || letsAnyoneIn(skel.slice(open, close)));
    }
    for (const m of skel.matchAll(/\bDefaultPolicy\s*=(?!=)|\bSetDefaultPolicy\s*\(/g)) byDefault ||= letsAnyoneIn(skel.slice(m.index, endOfExpression(skel, m.index + m[0].length)));
  }
  return { default: byDefault, named };
}

/**
 * Whether the arguments of [Authorize(...)], RequireAuthorization(...) or new AuthorizeFilter(...) name only such
 * policies. A role asks for a login whatever the policy says.
 */
export function openByPolicy(policies, file, args) {
  const skel = args ? getSkeleton(file).slice(...args) : '';
  if (!skel.trim()) return policies.default;
  if (/\bRoles\s*=/.test(skel)) return false;
  if (/\bRequireAssertion\b/.test(skel)) return letsAnyoneIn(skel);
  const code = getCode(file).slice(...args);
  const variable = /^\s*([a-z_]\w*)\s*$/.exec(skel);
  if (variable && !policies.named.has(variable[1])) {
    const whole = getSkeleton(file);
    const set = [...whole.slice(0, args[0]).matchAll(new RegExp(`\\b${variable[1]}\\s*=(?!=)`, 'g'))].pop();
    return Boolean(set) && letsAnyoneIn(whole.slice(set.index, endOfExpression(whole, set.index + set[0].length)));
  }
  const names = [...code.matchAll(/"([^"]*)"/g)].map(m => m[1]).concat([...skel.matchAll(/(?<![\w.])([A-Za-z_][\w.]*)(?!\s*[=(\w.])/g)].map(m => m[1]));
  const known = names.filter(n => policies.named.has(n));
  if (!known.length) return /\bAuthenticationSchemes\s*=/.test(skel) && !/\bPolicy\s*=/.test(skel) ? policies.default : false;
  return known.every(n => policies.named.get(n));
}

const FALLBACK = /\bFallbackPolicy\s*=(?!=)[^;]*?RequireAuthenticatedUser|\bFallbackPolicy\s*=\s*\w+\.DefaultPolicy\b|\bSetFallbackPolicy\s*\([^;]*?RequireAuthenticatedUser/g;
const CONTROLLERS = /MapControllers\s*\(\s*\)\s*\.RequireAuthorization\s*\(|\bfilters\s*\.\s*Add\s*(?:<\s*AuthorizeFilter\s*>\s*\(|\(\s*new\s+(?:[\w.]+\.)?Authorize(?:Filter|Attribute)\b\s*\(?)/gi;

/** What a file says about every endpoint: { fallback, controllers } true, 'sometimes' or 'open', or null. */
export function globalPolicies(file, policies) {
  const skel = getSkeleton(file);
  const worth = [null, 'open', 'sometimes', true];
  const best = (re, open) => [...skel.matchAll(re)].map(m => (branchesAround(skel, 0, m.index).length || /\?(?![?.;\])>])/.test(m[0]) ? 'sometimes' : open(m) ? 'open' : true)).sort((a, b) => worth.indexOf(b) - worth.indexOf(a))[0] || null;
  return {
    fallback: best(FALLBACK, (m) => /\.DefaultPolicy$/.test(m[0]) && policies().default),
    controllers: best(CONTROLLERS, (m) => { const at = m.index + m[0].length - 1; return openByPolicy(policies(), file, skel[at] === '(' && !/filters\s*\.\s*Add\s*\($/i.test(m[0]) ? [at + 1, balancedRange(skel, at, skel.length)[1]] : null); })
  };
}
