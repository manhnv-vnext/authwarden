import fs from 'fs';
import path from 'path';
import { runScan } from './index.js';
import { isPublicByDesign } from './engines/apiAuthScanner.js';
import { diffRoutes, lostRequirements } from './routes/diff.js';
import { colors } from './utils/colors.js';
import { loadConfig } from './utils/config.js';
import { isTestSource } from './utils/fileContext.js';
import { changedSince, createRefSnapshot, createStagedSnapshot, findGateBase } from './utils/git.js';

/**
 * `authwarden gate`: does this change make access worse? Yes (1), no (0) or could not be told (2).
 *
 * It blocks for three reasons and has no settings for them:
 *   1. a route lost its check, or no longer asks for a role, permission, scope or policy
 *   2. a new route that changes data or administers something, and nothing checks the caller
 *   3. a new finding that is grave and exact, such as a live key
 * What was there before never blocks, and neither does what could not be judged.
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

/** What of `after` blocks, compared with `before`. Both are results of runScan(). */
export function judgeChange(before, after) {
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
    if (OPEN_ROUTE.has(f.ruleId) ? f.confidence === 'LOW' : !(GRAVE.has(f.severity) && f.confidence === 'HIGH')) continue;
    block({ file: f.file, line: f.line, what: `new: ${f.title}`, why: f.remediation || f.description });
  }

  const unclear = changes.filter(d => (d.change === 'auth-unclear' && !lostGuard(d)) || (d.change === 'added-open' && d.after.auth === 'unknown')).length + signIn;
  return { problems, unclear, accepted: acceptedCount, gone: changes.filter(d => d.change === 'removed').length };
}

/** Text of the scanned code: no control characters, so that it can neither colour nor command anything. */
// eslint-disable-next-line no-control-regex
const plain = (text) => String(text).replace(/[\u0000-\u001f\u007f-\u009f]+/g, ' ');
const inCommand = (text) => plain(text).replace(/%/g, '%25');
const inProperty = (text) => inCommand(text).replace(/:/g, '%3A').replace(/,/g, '%2C');
const inMarkdown = (text) => '`' + plain(text).replace(/`/g, "'") + '`';

export async function runGate(targetDir, { base = null, staged = false, untrusted = false } = {}) {
  const started = Date.now();
  const stop = (why) => {
    console.error(colors.red(`AuthWarden gate: COULD NOT COMPARE. ${why}`));
    return 2;
  };
  const from = findGateBase(targetDir, staged ? 'HEAD' : base);
  if (from.error) return stop(from.error);
  if (from.first) {
    console.log(colors.green('AuthWarden gate: PASSED, nothing to compare the first commit with. For what is there: authwarden scan .'));
    return 0;
  }

  let now = null;
  let snapshot = null;
  try {
    if (staged) {
      now = createStagedSnapshot(targetDir);
      if (!now) return stop('The staged files could not be read.');
      if (!now.scanDir) {
        console.log(colors.green('AuthWarden gate: PASSED, nothing is staged.'));
        return 0;
      }
    }
    snapshot = createRefSnapshot(targetDir, from.ref);
    if (snapshot.error) return stop(`${snapshot.error}.`);

    // The settings are those of the base: a change cannot loosen the gate it has to pass
    const config = untrusted ? {} : loadConfig(snapshot.scanDir, { otherwise: snapshot.root }).config;
    const options = {
      untrusted, authIdentifiers: config.authIdentifiers || [], ignoreRules: config.ignoreRules || [],
      ignorePaths: config.ignorePaths || [], allowSecrets: config.allowSecrets || [],
      gitignoreFrom: snapshot.scanDir, lookInto: changedSince(targetDir, snapshot.commit, { staged })
    };
    const before = await runScan(snapshot.scanDir, options);
    const after = await runScan(now ? now.scanDir : targetDir, options);

    // Routes that a crash has hidden must not look like routes that are fine
    const unread = after.unread.filter(e => !before.unread.includes(e));
    if (unread.length) return stop(`The routes of ${unread.join(', ')} could not be read any more. Please open an issue.`);

    const result = judgeChange(before, after);
    report(result, { since: `${from.ref} (${snapshot.commit.slice(0, 7)})`, total: after.routes.length, ms: Date.now() - started });
    return result.problems.length ? 1 : 0;
  } catch (err) {
    return stop(err.message);
  } finally {
    snapshot?.cleanup?.();
    now?.cleanup();
  }
}

const HOW_TO_ACCEPT = 'Meant to be like this? Say so on that line: authwarden-ignore: <reason>';

function report({ problems, unclear, accepted, gone }, { since, total, ms }) {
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
  const notes = [
    unclear && `${unclear} new or changed route${unclear > 1 ? 's' : ''} could not be judged; "authwarden routes" lists them`,
    gone && `${gone} route${gone > 1 ? 's are' : ' is'} no longer there`,
    accepted && `${accepted} accepted by a comment`
  ].filter(Boolean);
  if (notes.length) console.log(colors.gray(`\n  Not blocking: ${notes.join('; ')}.`));

  if (process.env.GITHUB_ACTIONS === 'true') {
    for (const p of problems) console.log(`::error file=${inProperty(p.file)},line=${p.line},title=AuthWarden::${inCommand(`${p.what}. ${p.why}`)}`);
  }
  if (process.env.GITHUB_STEP_SUMMARY) {
    const text = [`## AuthWarden gate: ${n ? 'blocked' : 'passed'}`, '', `Compared with ${inMarkdown(since)}.`, '',
      ...problems.map(p => `- ${inMarkdown(p.what)} in ${inMarkdown(`${p.file}:${p.line}`)}`), ...(n ? ['', HOW_TO_ACCEPT.replace(/<reason>/, 'reason') + '.'] : []),
      ...(notes.length ? ['', `Not blocking: ${notes.join('; ')}.`] : []), ''].join('\n');
    try {
      fs.appendFileSync(path.resolve(process.env.GITHUB_STEP_SUMMARY), text, 'utf8');
    } catch {
      // ignore if not writable
    }
  }
}
