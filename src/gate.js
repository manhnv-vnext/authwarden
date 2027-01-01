import fs from 'fs';
import path from 'path';
import { isPublicByDesign } from './engines/apiAuthScanner.js';
import { diffRoutes, lostRequirements } from './routes/diff.js';
import { compareWithRef } from './routes/compare.js';
import { emptiedGuards } from './routes/guards.js';
import { askedForMany } from './routes/requirements.js';
import { getRule } from './rules/catalog.js';
import { colors, plain } from './utils/colors.js';
import { fileOfText, isTestSource } from './utils/fileContext.js';
import { findGateBase, placeOf } from './utils/git.js';

/**
 * `authwarden gate`: does this change make access worse? Yes (1), no (0) or could not be told (2).
 *
 * It blocks for three reasons and has no settings for them:
 *   1. a route lost its check, or no longer asks for a role, permission, scope or policy
 *   2. a new route that changes data or administers something, and nothing checks the caller
 *   3. a new finding that is grave and exact, such as a live key, or grave by a rule of the project's own
 * What was there before never blocks, and neither does what could not be judged. But where a check was seen
 * before and cannot be shown any more, or a file with routes is not read, the answer says so in a line of its own.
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

/** What engines read in front of a router is in `requires` of its routes; of other frameworks only the declaration is. */
const READS_ROUTERS = /^(?:Express|Fastify|FastAPI)$/;

/**
 * What of `after` blocks, compared with `before`. Both are results of runScan(). `emptied` is emptiedGuards() with the
 * texts of the changed files, `asked` what these files ask for in front of many routes: { was, now }, see askedForMany().
 */
export function judgeChange(before, after, { emptied = () => [], renamed, asked = { was: new Map(), now: new Map() }, leftOut = [] } = {}) {
  const problems = [];
  const at = new Set();
  const block = (p) => {
    const place = `${p.file}:${p.line}`;
    if (!at.has(place)) { at.add(place); problems.push(p); }
  };
  const accepted = new Set(after.routes.filter(r => r.accepted).map(r => `${r.file}:${r.line}`));
  const changes = diffRoutes(before.routes, after.routes, { renamed });
  const look = []; // { file, line, what, why }: does not block, and somebody has to look at it
  const placeOfAll = (places) => places.slice(0, 3).map(p => `${p.file}:${p.line}`).join(', ');
  let acceptedCount = 0;
  let signIn = 0;
  let faded = changes.filter(d => d.change === 'auth-unclear' && d.before.auth === 'protected' && !lostGuard(d) && !accepted.has(`${d.file}:${d.line}`));
  const fadedCount = faded.length;
  // Unknown ones too: a guard that was not proven and refuses nobody any more is a loss all the same
  const had = new Map();
  for (const r of before.routes) if (r.auth !== 'unprotected' && had.get(`${r.method} ${r.path}`) !== 'protected') had.set(`${r.method} ${r.path}`, r.auth);
  const isAt = (d) => (r) => r.file === d.file && r.line === d.line && r.method === d.method && r.path === d.path;
  const guarded = after.routes.filter(r => (r.auth !== 'unprotected' && had.has(`${r.method} ${r.path}`)) || had.get(`${r.method} ${r.path}`) === 'unknown');
  for (const g of emptied(guarded, faded.map(d => guarded.find(isAt(d))).filter(Boolean))) {
    faded = faded.filter(d => !g.routes.some(isAt(d)));
    if (g.accepted) { acceptedCount++; continue; }
    if (g.relies) {
      look.push({ file: g.file, line: g.line, what: `${g.name} refuses nobody itself any more`, why: 'its routes still have a check in front of them, in another dependency' });
      continue;
    }
    block({ file: g.file, line: g.line, what: `${g.name} turns nobody away any more`, why: `it is in front of ${g.routes.length} route${g.routes.length > 1 ? 's' : ''}, such as ${g.routes[0].method} ${g.routes[0].path}` });
  }
  for (const d of changes) {
    if (d.change !== 'auth-removed' && d.change !== 'access-widened' && !lostGuard(d)) continue;
    if (accepted.has(`${d.file}:${d.line}`)) { acceptedCount++; continue; }
    // The next step of signing in: what its handler asks for is no session, and a renamed variable changes how it reads
    if (d.change === 'auth-removed' && isPublicByDesign(d.path) && /check in handler/.test(d.before.evidence)) { signIn++; continue; }
    const lost = d.change === 'access-widened' ? lostRequirements(d.before.requires, d.after.requires) : [];
    // The role may have moved to where many routes are guarded at once, and whether that covers this one is not known
    const route = after.routes.find(isAt(d));
    const elsewhere = (READS_ROUTERS.test(d.framework) ? route?.perhaps || [] : [...asked.now.keys()].filter(r => asked.now.get(r).length > (asked.was.get(r)?.length || 0)));
    if (lost.length && !lostRequirements(lost, elsewhere).length) {
      const places = lost.flatMap(r => asked.now.get(r) || []);
      look.push({ file: d.file, line: d.line, what: `${d.method} ${d.path}`, why: `it does not ask for ${lost.join(', ')} itself any more. ${places.length ? `${placeOfAll(places)} asks for it now` : 'Something in front of it may'}; whether that covers this route could not be told` });
      continue;
    }
    // @Roles('admin') that has become @Auth('admin')
    const old = before.routes.find(r => r.method === d.method && String(r.requires) === String(d.before.requires) && r.path === d.path);
    const other = lost.length && route?.calls ? [...route.calls].find(([name, values]) => !old?.names?.some(n => n.has(name)) && lost.every(r => r.slice(r.indexOf(':') + 1).split('|').every(v => values.has(v)))) : null;
    if (other) {
      look.push({ file: d.file, line: d.line, what: `${d.method} ${d.path}`, why: `it asked for ${lost.join(', ')} before, which is handed to ${other[0]}() now; what that does could not be read` });
      continue;
    }
    // requireRole('admin') that has become requireRole(ADMIN): the same guard, and what it asks for was not read
    const unread = lost.length ? route?.unread?.find(name => before.routes.some(r => r.method === d.method && String(r.requires) === String(d.before.requires) && r.names?.some(n => n.has(name)))) : null;
    if (unread) {
      look.push({ file: d.file, line: d.line, what: `${d.method} ${d.path}`, why: `it asked for ${lost.join(', ')} before; what ${unread}() asks for now could not be read` });
      continue;
    }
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

  for (const d of faded) look.push({ faded: true, file: d.file, line: d.line, what: `${d.method} ${d.path}`, why: `before: ${d.before.evidence}. Now: ${d.after.evidence}` });
  // A guarded route is gone and an open one is new in the same file: it may be the same one at another address
  const open = changes.filter(d => d.change === 'added-open' && d.after.auth === 'unprotected' && !at.has(`${d.file}:${d.line}`) && !accepted.has(`${d.file}:${d.line}`));
  const goneGuarded = changes.filter(d => d.change === 'removed' && d.before.auth === 'protected');
  for (const d of open) {
    const i = isPublicByDesign(d.path) ? -1 : goneGuarded.findIndex(g => (renamed?.get(g.file) || g.file) === d.file && g.method === d.method);
    if (i === -1) continue;
    const [g] = goneGuarded.splice(i, 1);
    look.push({ file: d.file, line: d.line, what: `${d.method} ${d.path}`, why: `it is new and has no check, and ${g.method} ${g.path}, which had one, is gone from this file` });
  }
  // A role that nobody asks for any more in front of a router, where which routes that were could not be told
  const count = (routes, r) => routes.filter(x => x.requires?.includes(r)).length;
  for (const [r, places] of asked.was) {
    if (asked.now.has(r) || count(before.routes, r) || count(after.routes, r) || !places.some(p => after.seen?.has(renamed?.get(p.file) || p.file))) continue;
    const [p] = places.filter(x => after.seen.has(renamed?.get(x.file) || x.file));
    look.push({ file: renamed?.get(p.file) || p.file, line: p.line, what: `${r} is not asked for any more`, why: `it was asked for in front of other routes in ${placeOfAll(places)} before; which ones could not be told` });
  }
  for (const f of leftOut) look.push({ file: f.file, line: f.routes[0].line || 1, what: `${f.routes.length} new route${f.routes.length > 1 ? 's' : ''} not judged, such as ${f.routes[0].method} ${f.routes[0].path}`, why: 'the scanner leaves this file out: it is packed, ignored, or in a directory for build output' });

  const unclear = changes.filter(d => (d.change === 'auth-unclear' && !lostGuard(d)) || (d.change === 'added-open' && d.after.auth === 'unknown')).length - fadedCount + signIn;
  return { problems, unclear, look, open: open.length, accepted: acceptedCount, gone: changes.filter(d => d.change === 'removed').length };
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
    const { error, nothing, before, after, commit, textsBefore, textsAfter, renamed, leftOut } = await compareWithRef(targetDir, from.ref, { staged, untrusted });
    if (error) return stop(error);
    if (nothing) {
      console.log(colors.green('AuthWarden gate: PASSED, nothing is staged.'));
      return 0;
    }
    const result = judgeChange(before, after, {
      emptied: (guarded, faded) => emptiedGuards(guarded, faded, textsBefore, textsAfter, untrusted),
      renamed, leftOut, asked: { was: askedIn(textsBefore), now: askedIn(textsAfter) }
    });
    // GitHub wants paths from the root of the repository
    report(result, { base: from.ref, prefix: placeOf(targetDir).prefix, since: `${from.ref} (${commit.slice(0, 7)})${from.uncommitted ? ': only what is not committed yet' : ''}`, total: after.routes.length, ms: Date.now() - started });
    return result.problems.length ? 1 : 0;
  } catch (err) {
    return stop(err.message);
  }
}

/** askedForMany() of several files: { requirement: [{ file, line }, ...] } */
function askedIn(texts) {
  const out = new Map();
  for (const [file, text] of texts) {
    if (isTestSource(file)) continue;
    for (const [r, lines] of askedForMany(fileOfText(file, text))) out.set(r, [...(out.get(r) || []), ...lines.map(line => ({ file, line }))]);
  }
  return out;
}

const HOW_TO_ACCEPT = 'Meant to be like this? Say so on that line: authwarden-ignore: <reason>';

function report({ problems, unclear, look, open, accepted, gone }, { base, prefix, since, total, ms }) {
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
  const faded = look.filter(d => d.faded);
  const other = look.filter(d => !d.faded);
  const groups = [
    [faded, `LOOK AT THIS: ${faded.length} route${faded.length > 1 ? 's' : ''} had a check that can no longer be shown`, 'authwarden routes --diff'],
    [other, `LOOK AT THIS: ${other.length} change${other.length > 1 ? 's' : ''} that could not be judged`]
  ].filter(([all]) => all.length).map(([all, title, command]) => ({
    title, list: all.slice(0, 5), rest: all.length > 5 ? `and ${all.length - 5} more${command ? `: ${command} ${plain(base)}` : ''}` : null
  }));
  for (const { title, list, rest } of groups) {
    console.log(`\n  ${colors.yellow(colors.bold(title))}`);
    for (const d of list) {
      console.log(`    ${plain(d.what)}  ${colors.gray(`${plain(d.file)}:${d.line}`)}`);
      console.log(colors.gray(`      ${plain(d.why)}`));
    }
    if (rest) console.log(`    ${rest}`);
  }
  const notes = [
    open && `${open} new route${open > 1 ? 's' : ''} without a check that only read${open > 1 ? '' : 's'}`,
    unclear && `${unclear} new or changed route${unclear > 1 ? 's' : ''} could not be judged; "authwarden routes" lists them`,
    gone && `${gone} route${gone > 1 ? 's are' : ' is'} no longer there`,
    accepted && `${accepted} accepted by a comment`
  ].filter(Boolean);
  if (notes.length) console.log(colors.gray(`\n  Not blocking: ${notes.join('; ')}.`));

  if (process.env.GITHUB_ACTIONS === 'true') {
    for (const p of problems) console.log(`::error file=${inProperty(prefix + p.file)},line=${p.line},title=AuthWarden::${inCommand(`${p.what}. ${p.why}`)}`);
    for (const d of groups.flatMap(g => g.list)) console.log(`::warning file=${inProperty(prefix + d.file)},line=${d.line},title=AuthWarden::${inCommand(`Look at this: ${d.what}. ${d.why}`)}`);
  }
  if (process.env.GITHUB_STEP_SUMMARY) {
    const text = [`## AuthWarden gate: ${n ? 'blocked' : 'passed'}`, '', `Compared with ${inMarkdown(since)}.`, '',
      ...problems.map(p => `- ${inMarkdown(p.what)} in ${inMarkdown(`${p.file}:${p.line}`)}`), ...(n ? ['', HOW_TO_ACCEPT.replace(/<reason>/, 'reason') + '.'] : []),
      ...groups.flatMap(({ title, list, rest }) => ['', `**${title}:**`, '', ...list.map(d => `- ${inMarkdown(d.what)} in ${inMarkdown(`${d.file}:${d.line}`)}: ${inMarkdown(d.why)}`), ...(rest ? [`- ${rest.split(':')[0]}`] : [])]),
      ...(notes.length ? ['', `Not blocking: ${notes.join('; ')}.`] : []), ''].join('\n');
    try {
      fs.appendFileSync(path.resolve(process.env.GITHUB_STEP_SUMMARY), text, 'utf8');
    } catch {
      // ignore if not writable
    }
  }
}
