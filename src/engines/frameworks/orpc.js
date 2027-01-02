import { getCode, getSkeleton, isTestSource, lineAt } from '../../utils/fileContext.js';
import { firstWrite } from '../helperAuth.js';
import { JS_EXTS, argsOf, chainFrom, closeOf, literalAt, property, startOfChain } from './jsSource.js';
import { createJsGuards } from './jsGuards.js';
import { createReporter, joinUrl } from './report.js';
import { stateOf } from './routerTree.js';
import { LINK_TOKEN, createProcedures, memberEnd, routerNames } from './trpc.js';

/**
 * oRPC procedures: authed.route({ method: 'POST', path: '/orders' }).input(...).handler(async ({ context, input }) => { ... }),
 * or, for a contract that was written first, os.orders.create.use(requireUser).handler(...).
 * Like those of tRPC, they are guarded by the middleware they are built with.
 */

const FIX = "Build it on a procedure that checks the session: os.use(requireUser), where requireUser throws new ORPCError('UNAUTHORIZED').";
const WRITES = /(?:^|\.)(?:create|add|insert|update|edit|set|delete|remove|save|upsert|send|invite|revoke|cancel|archive|upload|import|publish|reset|change|toggle|move|rename|assign|approve|reject|complete|generate|run|start|stop)(?![a-z])/;
const packages = ({ spec }) => /^@orpc\/.*rate-?limit/.test(spec) ? 'open' : /^@orpc\//.test(spec) ? 'inner' : null;

export function scanOrpc(files, ctx) {
  const sources = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative));
  if (!sources.some(f => /['"]@orpc\/server['"]/.test(getCode(f) || ''))) return [];
  const guards = createJsGuards(ctx.project || null, { packages });
  const { names } = guards;
  const { route, findings } = createReporter(ctx);

  /** os of @orpc/server, itself or by another name. */
  const isRoot = (file, name, from, depth = 0) => {
    const p = names.packagesOf(file).get(name);
    if (p) return p.spec === '@orpc/server' && p.name === 'os';
    const value = depth < 4 ? names.valueOf(file, name, from) : null;
    const text = value ? getSkeleton(value.file).slice(value.from, value.to).trim() : '';
    if (/^[A-Za-z_$][\w$]*$/.test(text)) return isRoot(value.file, text, value.from, depth + 1);
    return false;
  };
  const procedure = createProcedures(guards, (file, parts, from) => {
    const skel = getSkeleton(file);
    const imported = names.packagesOf(file).get(parts[0]);
    // implement(contract).orders.create
    if (imported?.spec === '@orpc/server' && imported.name === 'implement') return { label: 'implement()', after: memberEnd(skel, closeOf(skel, skel.indexOf('(', from)) + 1) };
    return isRoot(file, parts[0], from) ? { label: parts[0], after: memberEnd(skel, from + parts[0].length) } : null;
  });
  /** { method, path } of .route(); prefixes of the routers around are added by those who read them. */
  const routeOf = (file, start, end) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const head = skel.slice(start).match(/^[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*(?!\s*[<(\w$]))*/);
    let out = {};
    for (const call of chainFrom(skel, start + (head ? head[0].length : 0)).calls) {
      if (call.at >= end || call.name !== 'route') continue;
      const [spec] = argsOf(skel, call.open);
      if (!spec || skel[spec[0]] !== '{') continue;
      const [method, path] = ['method', 'path'].map(k => { const p = property(skel, code, spec[0], k); return p ? k === 'path' ? names.textOf(file, p.from, p.to) : literalAt(skel, code, p.from, p.to) : null; });
      out = { method: method || out.method, path: path || out.path };
    }
    return out;
  };

  let any = false;
  for (const file of sources) {
    const skel = getSkeleton(file) || '';
    const code = getCode(file);
    for (const m of skel.matchAll(/\.\s*handler\s*(?=\()/g)) {
      const start = startOfChain(skel, m.index);
      if (start === -1 || start === m.index) continue;
      const built = procedure(file, start, m.index);
      if (!built) continue;
      const [handler] = argsOf(skel, m.index + m[0].length);
      if (!handler) continue;
      const own = routeOf(file, start, m.index);
      // os.orders.create.use(...): the names of the contract
      const contract = skel.slice(start, m.index).match(/^[A-Za-z_$][\w$]*((?:\s*\.\s*[A-Za-z_$][\w$]*(?!\s*[<(\w$]))+)/);
      const before = code.slice(Math.max(0, start - 120), start);
      const key = before.match(/(?:([\w$]+)|['"]([^'"]+)['"])\s*:\s*$/) || before.match(/\b(?:const|let|var)\s+([\w$]+)\s*(?::[^=]*)?=\s*$/);
      const name = contract ? contract[1].replace(/\s+/g, '').slice(1) : [...routerNames(skel, code, start), key ? key[1] || key[2] : ':handler'].join('.');
      const list = built.guards.map(g => g.byName || g.file === file ? g : { ...g, label: `${built.label} (${g.label})` });
      const done = list.some(g => g.state === 'checked' && !g.covers && !g.unless && !g.leaves);
      const method = (own.method || 'POST').toUpperCase();
      const path = own.path ? joinUrl('', own.path).replace(/\{\+?([\w$-]+)\}/g, ':$1') : name;
      const text = code.slice(handler[0], handler[1] + 1);
      const state = stateOf(path, method, list, done ? null : guards.handler(file, ...handler), { file });
      ctx.routedFiles?.add(file);
      any = true;
      if (state.auth === 'unprotected' && LINK_TOKEN.test(text)) Object.assign(state, { auth: 'unknown', evidence: 'no login, but it works with a token from the input; whether that is enough could not be shown' });
      route({
        file, line: lineAt(code, m.index), framework: 'oRPC', method, path, ...state, fix: FIX,
        // Every procedure can be called with POST; only what it is called and does says whether it changes something
        ...(own.method ? {} : { mutates: WRITES.test(name) || Boolean(firstWrite(skel.slice(...handler))) })
      });
    }
  }
  if (any) for (const file of sources) if (/\bnew\s+(?:RPC|OpenAPI)Handler\s*\(/.test(getSkeleton(file) || '')) ctx.mountFiles?.set(file, 'oRPC');
  return findings;
}
