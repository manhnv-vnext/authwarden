import { getLines } from '../../utils/fileContext.js';
import { ADMIN_ROUTE_PATTERNS, MUTATING_METHODS, isLoginPath, isPublicByDesign, looksLikeRegistration, REGISTRATION_NOTE } from '../apiAuthScanner.js';
import { relOf } from './jsSource.js';

/** '/api/' + 'orders' + '/:id' -> '/api/orders/:id' */
export const joinUrl = (...parts) => ('/' + parts.filter(Boolean).join('/')).replace(/\/{2,}/g, '/').replace(/(.)\/$/, '$1');

/**
 * Records routes in the inventory and reports the open ones, the same way for every framework.
 *
 *   route({ file, line, framework, method, path, auth, evidence, note, fix, mutates })
 *     auth     'protected' | 'unprotected' | 'unknown'
 *     note     a sentence for the description of a finding, e.g. why the check found does not count
 *     fix      how to protect a route of this framework
 *     limited  false when no rate limit covers the route: reported for sign-in paths
 *     open     true when the code is named after signing in or the like: public by design
 *     harmless true when there is nothing to protect, e.g. a redirect: listed, never reported
 *     behind   [{ file, from, to }]: where the routers in front of it say what they ask for, see routes/requirements.js
 *     about    what the path is judged by when it says more than the address does, e.g. the name of an action
 *     mutates  whether the route changes state; from the method when left out
 */
export function createReporter(ctx) {
  const findings = [];
  const listed = new Set();
  const reported = new Set();
  const doubts = new Map(); // a middleware that could not be judged -> { finding, more }
  const route = ({ file, line, framework, method, path, auth, evidence, note = '', fix, mutates = MUTATING_METHODS.has(method), limited = true, open: byDesign = false, harmless = false, about = path, behind = [] }) => {
    // /api/rpc/*: it only hands the request to a router whose procedures are listed one by one
    const served = auth === 'unprotected' && ctx.mountFiles?.get(file);
    if (served && served !== framework && /\*|\.\.\./.test(path)) {
      auth = 'unknown';
      harmless = true;
      evidence = `serves the ${served} router; each of its procedures is listed on its own`;
    }
    const rel = relOf(file);
    const id = `${rel}:${line}:${method}:${path}:${auth}`;
    if (listed.has(id)) return;
    listed.add(id);
    if (Array.isArray(ctx.routes)) ctx.routes.push({ method, path, line, framework, file: rel, auth, evidence, ...(behind.length ? { behind } : {}) });
    if (!limited && method === 'POST' && isLoginPath(path)) {
      findings.push({
        ruleId: 'AUTH-006',
        severity: 'HIGH',
        title: `Unthrottled Authentication Endpoint: ${method} ${path}`,
        file: rel,
        line,
        snippet: (getLines(file)[line - 1] || '').trim(),
        description: `Authentication endpoint "${path}" does not apply rate limiting, leaving it vulnerable to automated brute-force and credential stuffing attacks.`,
        remediation: 'Apply a rate limiter to this route, keyed by client address and account.'
      });
    }
    // OPTIONS: browsers ask it before the real request, never with credentials
    if (auth === 'protected' || method === 'OPTIONS' || harmless) return;
    // deleteAdminUser, verifyEmail: the words of a name that is not a URL
    const words = about.replace(/([a-z0-9])([A-Z])/g, '$1-$2');
    // /admin/login, /public/export/:id: named after somebody who has not signed in; /admin/logout, /internal/ping: nothing to administer
    const open = /\/(?:(?:\w+-)?(?:login|sign-?in)|sign-?up|public|invite|register)(?:\/|$)|\/(?:log-?out|sign-?out|ping|healthz?|livez|readyz|heartbeat)$/i.test(about);
    const admin = !open && ADMIN_ROUTE_PATTERNS.some(p => p.test(about) || (about[0] !== '/' && p.test('/' + words.replace(/[-.]/g, '/'))));
    if (!admin && (!mutates || byDesign || isPublicByDesign(words))) return;
    const key = `${rel}:${line}:${method}`;
    if (reported.has(key)) return;
    reported.add(key);
    // One middleware in front of a hundred routes is one question, not a hundred
    const doubt = auth === 'unknown' && !note && evidence?.startsWith('middleware ') ? `${admin}:${evidence}` : null;
    const asked = doubts.get(doubt);
    if (asked) {
      asked.more++;
      asked.finding.description = `${asked.text} The same middleware covers ${asked.more} more route${asked.more > 1 ? 's' : ''} like this one.`;
      return;
    }
    const where = `${method} ${path}`;
    const unknown = auth === 'unknown';
    const signup = !admin && looksLikeRegistration(method, path);
    const because = note || (unknown ? ` What it does have could not be shown to check the caller (${evidence}); if it does, list its name under "authIdentifiers" in .authwardenrc.json.` : '');
    findings.push({
      ruleId: admin ? 'AUTH-001' : 'AUTH-002',
      severity: admin ? 'CRITICAL' : unknown || signup ? 'MEDIUM' : 'HIGH',
      ...(unknown || signup ? { confidence: 'LOW' } : {}),
      title: admin ? `${framework} Admin Endpoint Missing Authentication: ${where}` : `State-Modifying Route Without Auth: ${where}`,
      file: rel,
      line,
      snippet: (getLines(file)[line - 1] || '').trim(),
      description: `${framework} endpoint "${where}" ${admin ? 'looks like an administrative API' : 'changes state'}, but no check of the caller was found that covers it.${signup ? REGISTRATION_NOTE : ''}${because}`,
      remediation: `${fix} If the endpoint is public by design, suppress it with an authwarden-disable-line comment.`
    });
    const finding = findings[findings.length - 1];
    if (doubt) doubts.set(doubt, { finding, text: finding.description, more: 0 });
  };
  return { route, findings };
}
