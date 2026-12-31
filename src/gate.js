import fs from 'fs';
import path from 'path';
import { isPublicByDesign } from './engines/apiAuthScanner.js';
import { diffRoutes, lostRequirements } from './routes/diff.js';
import { compareWithRef } from './routes/compare.js';
import { emptiedGuards } from './routes/guards.js';
import { getRule } from './rules/catalog.js';
import { colors, plain } from './utils/colors.js';
import { isTestSource } from './utils/fileContext.js';
import { findGateBase } from './utils/git.js';

/**
 * `authwarden gate`: does this change make access worse? Yes (1), no (0) or could not be told (2).
 *
 * It blocks for three reasons and has no settings for them:
 *   1. a route lost its check, or no longer asks for a role, permission, scope or policy
 *   2. a new route that changes data or administers something, and nothing checks the caller
 *   3. a new finding that is grave and exact, such as a live key, or grave by a rule of the project's own
 * What was there before never blocks, and neither does what could not be judged. But where a check was seen
 * before and cannot be shown any more, the answer says so in a line of its own.
 */

const OPEN_ROUTE = new Set(['AUTH-001', 'AUTH-002', 'AUTH-004', 'AUTH-008']);
const GRAVE = new Set(['CRITICAL', 'HIGH']);

/** The same finding after its file was renamed, or its line was edited without changing the route. */
const keyOf = (f) => `${f.ruleId}|${OPEN_ROUTE.has(f.ruleId) ? f.title : (f.snippet || '').trim().replace(/\s+/g, ' ')}`;

/** The guard at the route is gone, and what its handler does by itself does not prove to turn anybody away. */
const lostGuard = (d) => d.change === 'auth-unclear' && d.before.auth === 'protected' && d.after.auth === 'unknown' &&
  /middleware|dependenc|decorator|guard|^@|^auth: /i.test(d.before.evidence) && /\bcheck in (?:the )?(?:view|handler)\b/.test(d.after.evidence);

/**
 * Findings that are left to `authwarden scan`. A vulnerable package says nothing about who may call what, and going
 * from one vulnerable version to a better one must not be stopped. In tests only the keys of a provider count.
 */
const notForGate = (f) => Boolean(f.package) ||
  (isTestSource(f.file) && (!f.ruleId.startsWith('SEC-') || f.ruleId === 'SEC-008'));

/** What of `after` blocks, compared with `before`. Both are results of runScan(); `emptied` is what emptiedGuards() found. */
export function judgeChange(before, after, emptied = () => []) {
  const problems = [];
  const at = new Set();
  const block = (p) => {
    const place = `${p.file}:${p.line}`;
    if (!at.has(place)) { at.add(place); problems.push(p); }
  };
  const accepted = new Set(after.routes.filter(r => r.accepted).map(r => `${r.file}:${r.line}`));
  const changes = diffRoutes(before.routes, after.routes);
  let acceptedCount = 0;
  let signIn = 0;
  let faded = changes.filter(d => d.change === 'auth-unclear' && d.before.auth === 'protected' && !lostGuard(d) && !accepted.has(`${d.file}:${d.line}`));
  const fadedCount = faded.length;
  for (const g of emptied(faded)) {
    faded = faded.filter(d => !g.routes.includes(d));
    if (g.accepted) { acceptedCount++; continue; }
    block({ file: g.file, line: g.line, what: `${g.name} turns nobody away any more`, why: `it is in front of ${g.routes.length} route${g.routes.length > 1 ? 's' : ''}, such as ${g.routes[0].method} ${g.routes[0].path}` });
  }
  for (const d of changes) {
    if (d.change !== 'auth-removed' && d.change !== 'access-widened' && !lostGuard(d)) continue;
    if (accepted.has(`${d.file}:${d.line}`)) { acceptedCount++; continue; }
    // The next step of signing in: what its handler asks for is no session, and a renamed variable changes how it reads
    if (d.change === 'auth-removed' && isPublicByDesign(d.path) && /check in handler/.test(d.before.evidence)) { signIn++; continue; }
    const lost = d.change === 'access-widened' ? lostRequirements(d.before.requires, d.after.requires) : [];
    block({
      file: d.file, line: d.line,
      what: lost.length ? `${d.method} ${d.path} no longer asks for ${lost.join(', ')}` : `${d.method} ${d.path} lost its check`,
      why: lost.length ? 'more callers can use it than before' : `before: ${d.before.evidence}. Now: ${d.after.evidence}`
    });
  }

  const known = new Map();
  for (const f of before.findings) known.set(keyOf(f), (known.get(keyOf(f)) || 0) + 1);
  for (const f of after.findings) {
    if (notForGate(f)) continue;
    const left = known.get(keyOf(f)) || 0;
    if (left) { known.set(keyOf(f), left - 1); continue; }
    if (OPEN_ROUTE.has(f.ruleId) ? f.confidence === 'LOW' : !(GRAVE.has(f.severity) && (f.confidence === 'HIGH' || !getRule(f.ruleId)))) continue;
    block({ file: f.file, line: f.line, what: `new: ${f.title}`, why: f.remediation || f.description });
  }

  const unclear = changes.filter(d => (d.change === 'auth-unclear' && !lostGuard(d)) || (d.change === 'added-open' && d.after.auth === 'unknown')).length - fadedCount + signIn;
  return { problems, unclear, faded, accepted: acceptedCount, gone: changes.filter(d => d.change === 'removed').length };
}

const inCommand = (text) => plain(text).replace(/%/g, '%25');
const inProperty = (text) => inCommand(text).replace(/:/g, '%3A').replace(/,/g, '%2C');
const inMarkdown = (text) => '`' + plain(text).replace(/`/g, "'") + '`';

export async function runGate(targetDir, { base = null, staged = false, untrusted = false } = {}) {
  const started = Date.now();
  const stop = (why) => {
    console.error(colors.red(`AuthWarden gate: COULD NOT COMPARE. ${plain(why)}`));
    return 2;
  };
  const from = findGateBase(targetDir, staged ? 'HEAD' : base);
  if (from.error) return stop(from.error);
  if (from.first) {
    console.log(colors.green('AuthWarden gate: PASSED, nothing to compare the first commit with. For what is there: authwarden scan .'));
    return 0;
  }

  try {
    const { error, nothing, before, after, commit, textsBefore, textsAfter } = await compareWithRef(targetDir, from.ref, { staged, untrusted });
    if (error) return stop(error);
    if (nothing) {
      console.log(colors.green('AuthWarden gate: PASSED, nothing is staged.'));
      return 0;
    }
    const result = judgeChange(before, after, (faded) => emptiedGuards(faded, textsBefore, textsAfter, untrusted));
    report(result, { base: from.ref, since: `${from.ref} (${commit.slice(0, 7)})`, total: after.routes.length, ms: Date.now() - started });
    return result.problems.length ? 1 : 0;
  } catch (err) {
    return stop(err.message);
  }
}

const HOW_TO_ACCEPT = 'Meant to be like this? Say so on that line: authwarden-ignore: <reason>';

function report({ problems, unclear, faded, accepted, gone }, { base, since, total, ms }) {
  const n = problems.length;
  console.log(n
    ? colors.red(colors.bold(`AuthWarden gate: BLOCKED, ${n} problem${n > 1 ? 's' : ''} in this change`))
    : colors.green(colors.bold('AuthWarden gate: PASSED')));
  console.log(colors.gray(`  compared with ${plain(since)}, ${total} routes, ${(ms / 1000).toFixed(1)} s`));
  for (const p of problems) {
    console.log(`\n  ${colors.red('✖')} ${colors.bold(plain(p.what))}`);
    console.log(`    ${plain(p.file)}:${p.line}`);
    console.log(colors.gray(`    ${plain(p.why)}`));
  }
  if (n) console.log(`\n  ${HOW_TO_ACCEPT}`);
  const look = faded.length && `LOOK AT THIS: ${faded.length} route${faded.length > 1 ? 's' : ''} had a check that can no longer be shown`;
  const list = faded.slice(0, 5).map(d => ({ ...d, what: `${d.method} ${d.path}`, why: `before: ${d.before.evidence}. Now: ${d.after.evidence}` }));
  const rest = faded.length > list.length ? `and ${faded.length - list.length} more: authwarden routes --diff ${plain(base)}` : null;
  if (look) {
    console.log(`\n  ${colors.yellow(colors.bold(look))}`);
    for (const d of list) {
      console.log(`    ${plain(d.what)}  ${colors.gray(`${plain(d.file)}:${d.line}`)}`);
      console.log(colors.gray(`      ${plain(d.why)}`));
    }
    if (rest) console.log(`    ${rest}`);
  }
  const notes = [
    unclear && `${unclear} new or changed route${unclear > 1 ? 's' : ''} could not be judged; "authwarden routes" lists them`,
    gone && `${gone} route${gone > 1 ? 's are' : ' is'} no longer there`,
    accepted && `${accepted} accepted by a comment`
  ].filter(Boolean);
  if (notes.length) console.log(colors.gray(`\n  Not blocking: ${notes.join('; ')}.`));

  if (process.env.GITHUB_ACTIONS === 'true') {
    for (const p of problems) console.log(`::error file=${inProperty(p.file)},line=${p.line},title=AuthWarden::${inCommand(`${p.what}. ${p.why}`)}`);
    for (const d of list) console.log(`::warning file=${inProperty(d.file)},line=${d.line},title=AuthWarden::${inCommand(`${d.what} had a check that can no longer be shown. ${d.why}`)}`);
  }
  if (process.env.GITHUB_STEP_SUMMARY) {
    const text = [`## AuthWarden gate: ${n ? 'blocked' : 'passed'}`, '', `Compared with ${inMarkdown(since)}.`, '',
      ...problems.map(p => `- ${inMarkdown(p.what)} in ${inMarkdown(`${p.file}:${p.line}`)}`), ...(n ? ['', HOW_TO_ACCEPT.replace(/<reason>/, 'reason') + '.'] : []),
      ...(look ? ['', `**${look}:**`, '', ...list.map(d => `- ${inMarkdown(d.what)} in ${inMarkdown(`${d.file}:${d.line}`)}`), ...(rest ? [`- and ${faded.length - list.length} more`] : [])] : []),
      ...(notes.length ? ['', `Not blocking: ${notes.join('; ')}.`] : []), ''].join('\n');
    try {
      fs.appendFileSync(path.resolve(process.env.GITHUB_STEP_SUMMARY), text, 'utf8');
    } catch {
      // ignore if not writable
    }
  }
}
