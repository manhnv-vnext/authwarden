import { getCode, getSkeleton, lineAt, isTestPath } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';
import { createReporter, joinUrl } from './report.js';
import { createElixirCaller, elixirProject, partsOf } from './elixirCaller.js';

const FIX = 'Put the route in a scope with pipe_through [..., :require_authenticated_user], or add a plug to the controller that halts for callers who are not signed in.';
const ROUTE = /^(?:get|post|put|patch|delete|options|head|connect|trace|match|live|resources|resource|forward)$/;
const DEV_ONLY = /\bdev_routes\b|\bMix\.env\(\)\s*(?:==|in\b)(?![^\n]*:prod\b)/;

/** Phoenix: routes of the router with the plugs of their pipelines, their live_session and their controller. */
export function scanPhoenix(files, ctx) {
  const own = files.filter(f => (f.ext === '.ex' || f.ext === '.exs') && !isTestPath(relOf(f)) && !/(?:^|\/)(?:deps|_build)\//.test(relOf(f)));
  const routers = own.filter(f => /\buse\s+Phoenix\.Router\b/.test(getSkeleton(f)) || /\buse\s+[\w.]+,\s*:router\b/.test(getSkeleton(f)));
  if (!routers.length) return [];
  const ex = elixirProject(own);
  const caller = createElixirCaller(ex, ctx.project?.extraAuth || null);
  const { route, findings } = createReporter(ctx);

  for (const file of routers) {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const module = ex.modules.find(m => m.file === file);
    if (!module) continue;
    const arg = (r) => code.slice(r[0], r[1]).trim();
    const string = (r) => r ? /^"([^"]*)"$/.exec(arg(r))?.[1] ?? null : null;
    const option = (args, key) => { for (const r of args) { const m = new RegExp(`^${key}:\\s*`).exec(arg(r)); if (m) return [r[0] + m[0].length, r[1]]; } return null; };
    const atoms = (r) => r ? [...arg(r).matchAll(/:(\w+)/g)].map(m => m[1]) : null;

    /** pipe_through [:browser, :auth, MyPlug] */
    const plugsOf = (r) => {
      const out = [];
      const inner = skel[r[0]] === '[' ? partsOf(skel, r[0] + 1, skel.lastIndexOf(']', r[1])) : [r];
      for (const p of inner) {
        const name = arg(p);
        const pipe = /^:(\w+)$/.exec(name);
        if (!pipe) out.push({ spec: name, args: [] });
        else if (pipelines.has(pipe[1])) out.push(...pipelines.get(pipe[1]).map(x => ({ ...x, pipeline: pipe[1] })));
        else out.push({ spec: name, args: [] });
      }
      return out;
    };
    const pipelines = new Map();
    const blocks = ex.blocksOf(file);
    for (const b of blocks) {
      const m = /^\s*pipeline\s*\(?\s*:(\w+)/.exec(code.slice(b.head, b.open));
      if (!m) continue;
      const plugs = pipelines.get(m[1]) || [];
      for (const s of ex.statements(file, b.open + 2, b.close)) { const c = ex.callAt(file, s); if (c?.name === 'plug' && c.args.length) plugs.push({ spec: arg(c.args[0]), args: c.args.slice(1).map(arg) }); }
      pipelines.set(m[1], plugs);
    }

    const alias = (front, name) => name ? (front ? `${front}.${name}` : name) : front;
    const walk = (from, to, state) => {
      state = { ...state, plugs: [...state.plugs] };
      for (const s of ex.statements(file, from, to)) {
        const c = ex.callAt(file, s);
        if (!c) continue;
        const inside = c.block ? [c.block.open + 2, c.block.close] : null;
        if (c.name === 'pipe_through' && c.args.length) { state.plugs.push(...plugsOf(c.args.length === 1 ? c.args[0] : [c.args[0][0], c.args[c.args.length - 1][1]])); continue; }
        if (c.name === 'pipeline' || c.name === 'def' || c.name === 'defp' || c.name === 'defmacro') continue;
        if (c.name === 'scope' && inside) {
          const path = string(c.args[0]) ?? string(option(c.args, 'path')) ?? '';
          const second = c.args[1] && /^[A-Z][\w.]*$/.test(arg(c.args[1])) ? arg(c.args[1]) : option(c.args, 'alias') ? arg(option(c.args, 'alias')) : null;
          walk(...inside, { ...state, path: joinUrl(state.path, path), alias: second === 'false' ? '' : alias(state.alias, second) });
          continue;
        }
        if (c.name === 'live_session' && inside) {
          const on = option(c.args, 'on_mount');
          const hooks = on ? (skel[on[0]] === '[' ? partsOf(skel, on[0] + 1, skel.lastIndexOf(']', on[1])) : [on]).map(arg) : [];
          walk(...inside, { ...state, hooks: [...state.hooks, ...hooks] });
          continue;
        }
        if (ROUTE.test(c.name) && c.args.length) {
          const line = lineAt(code, s[0]);
          if (c.name === 'match' ? c.args.length >= 3 : c.args.length >= 2) add(c, line, state, inside);
          continue;
        }
        // on_ee do ... end, if Application.compile_env(:app, :dev_routes) do ... end
        if (inside) walk(...inside, { ...state, dev: state.dev || (c.name === 'if' && DEV_ONLY.test(code.slice(s[0], c.block.open))) });
      }
    };

    const add = (c, line, state, inside) => {
      const args = c.name === 'match' ? c.args.slice(1) : c.args;
      const path = string(args[0]);
      if (path === null) return;
      const name = args[1] ? arg(args[1]) : '';
      const target = /^[A-Z][\w.]*$/.test(name) ? alias(state.alias, name) : null;
      const at = (p) => joinUrl(state.path, p).replace(/\*(\w+)/g, '{$1}');
      const emit = (method, full, action) => judge({ line, method, path: at(full), target, action, state, live: c.name === 'live' });
      if (c.name === 'forward') return judge({ line, method: 'ANY', path: at(`${path}/*path`), target: name, action: null, state, forward: true });
      if (c.name !== 'resources' && c.name !== 'resource') {
        const action = args[2] && /^:(\w+[?!]?)$/.exec(arg(args[2]))?.[1] || null;
        const verbs = c.name === 'live' ? ['GET'] : c.name === 'match' ? (atoms(c.args[0]).includes('*') || !atoms(c.args[0]).length ? ['ANY'] : atoms(c.args[0]).map(v => v.toUpperCase())) : [c.name.toUpperCase()];
        for (const v of verbs) emit(v, path, action);
        return;
      }
      const only = atoms(option(args, 'only'));
      const except = atoms(option(args, 'except')) || [];
      const single = c.name === 'resource' || /\bsingleton:\s*true\b/.test(code.slice(...[args[0][0], args[args.length - 1][1]]));
      const param = string(option(args, 'param')) || 'id';
      const one = single ? path : `${path}/:${param}`;
      const all = [['index', 'GET', path], ['new', 'GET', `${path}/new`], ['create', 'POST', path], ['show', 'GET', one], ['edit', 'GET', `${one}/edit`], ['update', 'PATCH', one], ['update', 'PUT', one], ['delete', 'DELETE', one]];
      for (const [action, method, full] of all) if (!(single && action === 'index') && (!only || only.includes(action)) && !except.includes(action)) emit(method, full, action);
      if (inside) {
        const last = path.split('/').filter(Boolean).pop() || '';
        const named = option(args, 'name') ? arg(option(args, 'name')).replace(/"/g, '') : last.replace(/ies$/, 'y').replace(/s$/, '');
        walk(...inside, { ...state, path: joinUrl(state.path, single ? path : `${path}/:${named}_${param}`) });
      }
    };

    const judge = ({ line, method, path, target, action, state, live, forward }) => {
      const answers = [];
      for (const p of state.plugs) {
        const a = caller.plug(p.spec, module, p.args);
        if (a) answers.push({ ...a, evidence: `${a.evidence}${p.pipeline && a.auth === 'protected' ? ` in pipeline :${p.pipeline}` : ''}` });
      }
      for (const h of state.hooks) { const a = caller.hook(h, module, state.alias); if (a) answers.push(a); }
      const found = target ? ex.moduleNamed(target) : null;
      if (found && !forward) answers.push(...(live ? caller.liveView(found) : caller.controller(found, action)));
      let answer = answers.find(a => a.auth === 'protected') || answers.find(a => a.auth === 'unknown') || null;
      if (!answer && (forward || (target && !found))) answer = { auth: 'unknown', evidence: forward ? `everything below it is answered by ${target}` : `${target} was not found in the project` };
      ctx.routedFiles.add(file);
      route({ file, line, framework: 'Phoenix', method, path, auth: answer?.auth || 'unprotected', evidence: `${answer?.evidence || 'no auth check found'}${state.dev ? ' (only in development builds)' : ''}`, harmless: state.dev, fix: FIX });
    };
    walk(module.open + 2, module.close, { path: '', alias: '', plugs: [], hooks: [], dev: false });
  }
  return findings;
}
