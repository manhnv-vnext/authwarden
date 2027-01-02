import { hollowGuards } from './hollowGuards.js';
import { lineAt } from '../utils/fileContext.js';
import { IF_SIGNED_IN, bodyEnforces, swallowingTries, withoutSignedIn } from './authContext.js';
import { helperAuth, firstWrite } from './helperAuth.js';
import { wayAround } from './jsFlow.js';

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
 *   demands   it asks for a credential that somebody else has to verify: a doubt, when nothing better is found
 * `follow: false` leaves out the functions the body calls (languages other than JavaScript).
 */
export function createBodyJudge(file, code, project, extraAuth, { follow = true } = {}) {
  const helpers = follow ? helperAuth(project, extraAuth) : null;
  const judgeBody = (skel, text, start, options = {}) => {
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
      else if (helpers) verdict.demands = helpers.demands(file, skel, text);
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
    // try { await requireUser(); await db.post.create(...) } catch (e) { log(e) }: the error skips the write as well
    const swallowed = write ? swallowingTries(skel).filter(([o, c]) => !(o < write.start && write.start < c)) : null;
    // await db.post.create(...); await requireUser(): the row is there before anyone is turned away
    if (write && !judge(skel.slice(0, write.end), { swallowed })) {
      verdict.late = lineAt(code, start + write.start);
      return verdict;
    }
    const weak = helpers ? helpers.weakness(file, skel, text, { ...options, ...(write ? { swallowed } : {}) }, write ? write.end : skel.length) : null;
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
  if (!follow || !project) return judgeBody;
  return (skel, text, start, options = {}) => {
    const verdict = judgeBody(skel, text, start, options);
    if (!verdict.checked || options.flow === false) return verdict;
    // A check is there: is there a way around it?
    const around = wayAround({ file, skel, code: text, base: start, goal: options.flow || 'work', project, callers: options.identities, trusted: trustedName(verdict.helper) });
    if (!around?.why) return verdict;
    return { ...verdict, checked: false, helper: null, doubt: `line ${lineAt(code, around.at)} ${around.why} without a caller being known` };
  };
}

export const trustedName = (helper) => new Set(helper ? [helper.replace(/\(.*$/, '')] : []);
