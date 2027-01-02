import { getCode, getSkeleton, lineAt, isTestSource } from '../../utils/fileContext.js';
import { firstWrite } from '../helperAuth.js';
import { RATE_LIMIT_SIGNALS } from '../apiAuthScanner.js';
import { JS_EXTS, argsOf, functionAt, methodAt, propertiesOf, property, skipSpace, skipTypeArgs } from './jsSource.js';
import { createJsGuards } from './jsGuards.js';
import { honoPackages } from './honoKoa.js';
import { createReporter } from './report.js';
import { stateOf } from './routerTree.js';

/**
 * The routes of Bun's own server:
 *
 *   Bun.serve({ routes: {
 *     '/orders': { GET: list, POST: async (req) => { ... } },
 *     '/orders/:id': withAuth(showOrder),          // any method, or those it compares req.method with
 *   } })
 */

const METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
const SERVE = /(?<![\w$.])(?:Bun\s*\.\s*)?serve\s*(?=[<(])/g;

export function scanBun(files, ctx) {
  const own = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative) && /\bserve\b/.test(getSkeleton(f) || '') && /\bBun\s*\.\s*serve\b|['"]bun['"]/.test(getCode(f)) && /\b(?:routes|static)\b/.test(getSkeleton(f)));
  if (!own.length) return [];
  const guards = createJsGuards(ctx.project || null, { packages: honoPackages });
  const { names } = guards;
  const { route, findings } = createReporter(ctx);

  /** The object literal an expression stands for. */
  const objectOf = (file, from, to, depth = 0) => {
    const skel = getSkeleton(file);
    const at = skipSpace(skel, from);
    if (skel[at] === '{') return { file, open: at };
    const name = skel.slice(from, to).trim().match(/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?(?=$|\s+(?:as|satisfies)\b)/);
    const value = name && depth < 4 ? names.valueOf(file, name[0], from) : null;
    return value && !value.method ? objectOf(value.file, value.from, value.to, depth + 1) : null;
  };

  const add = (file, line, method, path, from, to, asMethod) => {
    const skel = getSkeleton(file);
    const verdict = guards.handler(file, from, to, asMethod ? { method: true } : {});
    const state = stateOf(path, method, [], verdict, { file });
    route({
      file, line, framework: 'Bun', method, path, ...state, ...(method === 'ANY' ? { mutates: Boolean(firstWrite(skel.slice(from, to))) } : {}),
      limited: RATE_LIMIT_SIGNALS.some(s => s.test(skel)), fix: 'Check the caller at the start of the handler, or wrap it in a function that does.'
    });
  };

  /** One entry of `routes`: what its value answers, and to which methods. */
  const read = (file, line, path, from, to, asMethod, depth = 0) => {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const text = skel.slice(from, to).trim();
    if (/^(?:false|new\s+Response\b|Response\s*\.|(?:await\s+)?(?:Bun\s*\.\s*)?file\s*\()/.test(text)) return;
    const fn = asMethod ? methodAt(skel, from) : functionAt(skel, from);
    if (!fn && !asMethod) {
      if (skel[skipSpace(skel, from)] === '{') {
        for (const p of propertiesOf(skel, code, skipSpace(skel, from))) {
          if (METHODS.has(p.key) && !/^new\s+Response\b/.test(skel.slice(p.from, p.to))) add(file, lineAt(code, p.at), p.key, path, p.from, p.to, p.method);
        }
        return;
      }
      const name = text.match(/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?$/);
      // import homepage from './index.html'
      if (name && /\.html?$/.test(names.packagesOf(file).get(name[0])?.spec || getCode(file).match(new RegExp(`import\\s+${name[0].replace(/[$.]/g, '\\$&')}\\s+from\\s*['"]([^'"]+)['"]`))?.[1] || '')) return;
      const value = name && depth < 4 ? names.valueOf(file, name[0], from) : null;
      if (value && !value.method && !functionAt(getSkeleton(value.file), value.from)) return read(value.file, value.file === file ? line : lineAt(getCode(value.file), value.from), path, value.from, value.to, false, depth + 1);
    }
    // if (req.method === 'PUT') { ... }: the methods it speaks of
    const said = code.slice(from, to);
    const compared = [...said.matchAll(/\.\s*method\s*[!=]==?\s*['"]([A-Z]+)['"]/g), ...(/\bswitch\s*\([^)]*\bmethod\s*\)/.test(said) ? said.matchAll(/\bcase\s*['"]([A-Z]+)['"]/g) : [])].map(m => m[1]).filter(m => METHODS.has(m));
    const only = compared.length && /\b405\b/.test(said) ? [...new Set(compared)] : ['ANY'];
    for (const method of only) add(file, line, method, path, from, to, asMethod);
  };

  const walk = (object, depth = 0) => {
    const { file, open } = object;
    const code = getCode(file);
    for (const p of propertiesOf(getSkeleton(file), code, open)) {
      if (p.key === '...') { const inner = depth < 4 ? objectOf(file, p.from, p.to) : null; if (inner) walk(inner, depth + 1); continue; }
      const path = p.computed ? names.textOf(file, ...p.computed) : p.key;
      if (path === null || path[0] !== '/') continue;
      ctx.routedFiles?.add(file);
      read(file, lineAt(code, p.at), path, p.from, p.to, p.method);
    }
  };

  for (const file of own) {
    const skel = getSkeleton(file);
    for (const m of skel.matchAll(SERVE)) {
      if (!/^Bun/.test(m[0]) && names.packagesOf(file).get('serve')?.spec !== 'bun') continue;
      const open = skipSpace(skel, skipTypeArgs(skel, m.index + m[0].length));
      const [first] = skel[open] === '(' ? argsOf(skel, open) : [];
      const options = first && objectOf(file, ...first);
      const routes = options && property(getSkeleton(options.file), getCode(options.file), options.open, 'routes');
      const object = routes && objectOf(options.file, routes.from, routes.to);
      if (object) walk(object);
    }
  }
  return findings;
}
