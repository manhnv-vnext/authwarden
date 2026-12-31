import { hollowGuards } from './hollowGuards.js';
import { balancedRange, lineAt } from '../utils/fileContext.js';
import { bodyEnforces, swallowingTries } from './authContext.js';
import { helperAuth, firstWrite } from './helperAuth.js';

/** if (req.user) {, if (session?.user) {, if (await getUser()) is not read: only names that hold the caller or a credential. */
const IF_SIGNED_IN = /(?<![\w$.])(?<!\belse\s+)if\s*\(\s*(?:!!\s*)?(?:[\w$]+\s*\??\.\s*)*(?:(?:current|auth|logged_?in|session)?_?(?:user|session|viewer|account|member)(?:_?id)?|(?:access|auth|bearer|session|id)?_?token|auth_?header|authorization|is_?(?:authenticated|logged_?in|signed_?in)(?:\s*\(\s*\))?)\s*\)\s*(?=\{)/gi;

/**
 * if (req.user) { if (!req.user.isAdmin) return res.status(403).end(); } goOn();
 * What is refused in there is refused to people who have signed in; everybody else goes past it. Such a branch is
 * emptied, same length, up to its last `return`, so that a refusal that follows it still counts.
 */
function withoutSignedIn(skel) {
  let out = skel;
  for (const m of skel.matchAll(IF_SIGNED_IN)) {
    const open = m.index + m[0].length;
    const close = balancedRange(skel, open, skel.length)[1];
    if (close <= open || !/\bif\s*\(/.test(skel.slice(open, close))) continue;
    let depth = 0;
    let last = 0;
    for (let i = open + 1; i < close; i++) if ('({['.includes(skel[i])) depth++; else if (')}]'.includes(skel[i])) depth--; else if (!depth && /^\breturn\b/.test(skel.slice(i, i + 7)) && !/[\w$.]/.test(skel[i - 1]) && !/\bif\s*\([^;{}]*\)\s*$/.test(skel.slice(open, i))) last = i;
    const inner = skel.slice(open + 1, close).replace(/[^\n]/g, ' ');
    const at = last ? last - open - 1 : 0;
    out = out.slice(0, open + 1) + (last ? `${inner.slice(0, at)}return${inner.slice(at + 6)}` : inner) + out.slice(close);
  }
  return out;
}

/**
 * Judges the body of a JavaScript / TypeScript handler or middleware: does it turn every caller
 * away that it cannot identify, before it does any work?
 *
 * Returns (skel, text, start, options) => verdict, where `start` is the offset of the body in the file
 * and `skel` / `text` are the same slice of the skeleton and code views. In the verdict:
 *   checked   the body enforces auth
 *   helper    the check sits in a function the body calls; names it for the evidence
 *   late      the body has a check, but only after a database write; line of that write
 *   doubt     why the check does not cover every anonymous caller (route state 'unknown')
 *   floating  a check that is called without await
 * `follow: false` leaves out the functions the body calls (languages other than JavaScript).
 */
export function createBodyJudge(file, code, project, extraAuth, { follow = true } = {}) {
  const helpers = follow ? helperAuth(project, extraAuth) : null;
  return (skel, text, start, options = {}) => {
    const verdict = { checked: false, helper: null, late: null, doubt: null, floating: null };
    let helper = null;
    const judge = (part, more = {}) => {
      helper = null;
      if (bodyEnforces(part, text, extraAuth, { ...options, ...more })) return true;
      helper = helpers ? helpers.check(file, part, text, more) : null;
      return Boolean(helper);
    };
    if (!judge(skel)) {
      const some = helpers ? helpers.maybe(file, skel, text) : null;
      if (some) verdict.doubt = `${some} checks the caller, but not provably on every path; if it does, list its name under "authIdentifiers"`;
      return verdict;
    }
    if (helpers) {
      const others = withoutSignedIn(skel);
      if (others !== skel) {
        if (!judge(others)) return verdict;
        // What is left refuses everybody who has not signed in; a token still has to be looked at in its branch
        const byToken = [...skel.matchAll(IF_SIGNED_IN)].some(m => /token|header|authorization/i.test(m[0]));
        if (!byToken && !firstWrite(others.slice(0, others.search(/\breturn\b|\bthrow\b/))) && !helpers.weakness(file, others, text, options, others.length)) return { ...verdict, checked: true, helper };
        judge(skel);
      }
    }
    const write = helpers ? firstWrite(skel) : null;
    // await db.post.create(...); await requireUser(): the row is there before anyone is turned away
    if (write && !judge(skel.slice(0, write.end), { swallowed: swallowingTries(skel) })) {
      verdict.late = lineAt(code, start + write.start);
      return verdict;
    }
    const weak = helpers ? helpers.weakness(file, skel, text, { ...options, ...(write ? { swallowed: swallowingTries(skel) } : {}) }, write ? write.end : skel.length) : null;
    const promised = !weak && helpers ? hollowGuards(project).promise(file, skel, start) : null;
    if (promised) return { ...verdict, doubt: `it tests the promise of ${promised}, which is not awaited` };
    if (!weak) return { ...verdict, checked: true, helper };
    const line = () => lineAt(code, start + weak.at);
    if (weak.kind === 'floating') verdict.floating = weak.name;
    else if (weak.kind === 'condition') verdict.doubt = `the auth check on line ${line()} applies only under a further condition`;
    else if (weak.kind === 'unset') verdict.doubt = `the comparison on line ${line()} ${weak.text ? 'accepts "Bearer undefined"' : 'lets a request without a credential through'} while the secret is not set`;
    else verdict.doubt = `the database write on line ${line()} runs in a catch or finally block, also when the auth check has failed`;
    return verdict;
  };
}
