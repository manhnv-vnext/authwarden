import { readText, getCode, getLines, getSkeleton, isTestSource, lineAt } from '../utils/fileContext.js';
import { pyFunctionBody, pyHookGuard } from './authContext.js';
import { isLoginPath } from './apiAuthScanner.js';
import { createPyDependencies } from './fastapiDependencies.js';
import { createReporter, joinUrl } from './frameworks/report.js';
import { createPyClasses, pyDefs } from './frameworks/pyClasses.js';
import { pyArgs, pyText } from './frameworks/pySource.js';

/**
 * Connexion (spec-first Flask): routes are declared in an OpenAPI document and each operation
 * names its handler with `operationId: package.module.function`. This engine reads the
 * operations of the documents that add_api() loads, finds the handler, and records whether the
 * document, a decorator or the handler requires authentication. It runs once per scan, and only
 * when the project imports connexion.
 */

const HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch']);
// A handler that turns the caller away (401 / 403 / abort) after looking at a token or session
const HANDLER_REJECTS = /\b40[13]\b|\bUnauthorized\b|\bForbidden\b/;
const HANDLER_IDENTITY = /token|authorization|current_user|jwt|session|api_?key/i;

const HANDLER_PASSWORD = /\bcheck_password|\bverify_password|\bpassword\b/i;
const FIX = 'Add a security requirement to the operation in the OpenAPI document (security: [{ bearerAuth: [] }]), or check the caller in the handler.';

const indentOf = (line) => line.match(/^[ \t]*/)[0].length;
const unquote = (s) => s.trim().replace(/^(['"])(.*)\1$/, '$2');

/** Whether `security:` in line i asks for something: not `[]`, and not with `{}` as one of the choices. */
function asksAt(lines, i) {
  const own = lines[i].replace(/\s#.*$/, '').trim().replace(/^security\s*:\s*/, '');
  if (own) return !/^\[\s*\]$|\{\s*\}/.test(own);
  const indent = indentOf(lines[i]);
  let some = false;
  for (let k = i + 1; k < lines.length; k++) {
    const text = lines[k].trim();
    if (!text || text.startsWith('#')) continue;
    if (indentOf(lines[k]) < indent || (indentOf(lines[k]) === indent && !text.startsWith('-'))) break;
    if (/^-\s*\{\s*\}/.test(text)) return false;
    some = true;
  }
  return some;
}

/** The same operations of a document in JSON. */
function parseJsonOperations(content) {
  let doc;
  try { doc = JSON.parse(content); } catch { return null; }
  const asks = (list) => Array.isArray(list) && list.length > 0 && !list.some(x => !Object.keys(x || {}).length);
  const ops = [];
  for (const [path, item] of Object.entries(doc.paths || {})) {
    const at = Math.max(0, content.indexOf(JSON.stringify(path)));
    for (const [method, op] of Object.entries(item || {})) {
      if (!HTTP_METHODS.has(method) || !op) continue;
      const line = lineAt(content, Math.max(at, content.indexOf(`"${method}"`, at)));
      ops.push({ path, method: method.toUpperCase(), operationId: op.operationId || null, controller: op['x-openapi-router-controller'] || op['x-swagger-router-controller'] || item['x-openapi-router-controller'] || item['x-swagger-router-controller'] || null, security: asks(op.security || doc.security), line });
    }
  }
  return ops;
}

/** The path that the document gives all its operations: the first server, with the defaults of its variables, or basePath. */
function basePathOf(content, lines) {
  let url = null;
  if (/^\s*\{/.test(content)) {
    try {
      const doc = JSON.parse(content);
      url = doc.basePath || (doc.servers?.[0]?.url || '').replace(/\{(\w+)\}/g, (all, name) => doc.servers[0].variables?.[name]?.default ?? all);
    } catch { return ''; }
  } else {
    const swagger = lines.map(l => l.match(/^basePath\s*:\s*(.+)$/)).find(Boolean);
    if (swagger) url = unquote(swagger[1].replace(/\s#.*$/, ''));
    const from = lines.findIndex(l => /^servers\s*:/.test(l));
    if (!url && from !== -1) {
      let to = from + 1;
      while (to < lines.length && !/^[A-Za-z]/.test(lines[to])) to++;
      const block = lines.slice(from + 1, to).filter(l => !l.trim().startsWith('#'));
      const at = block.findIndex(l => /^\s*(?:-\s*)?url\s*:/.test(l));
      if (at !== -1) {
        url = unquote(block[at].replace(/^\s*(?:-\s*)?url\s*:\s*/, '').replace(/\s#.*$/, ''));
        const rest = block.slice(at).join('\n');
        url = url.replace(/\{(\w+)\}/g, (all, name) => unquote((new RegExp(`\\b${name}\\s*:[\\s{][^}]*?\\bdefault\\s*:\\s*([^\\s,}]+)`).exec(rest) || [])[1] || all));
      }
    }
  }
  const path = String(url || '').replace(/^\w+:\/\/[^/]*/, '');
  return path === '/' ? '' : path;
}

/** Operations declared in a YAML OpenAPI document: [{ path, method, operationId, controller, security, line }]. */
export function parseSpecOperations(lines) {
  const ops = [];
  let pathsIndent = -1;
  let globalSecurity = false;
  let currentPath = null;
  let pathIndent = -1;
  let pathController = null;
  let op = null;
  let opIndent = -1;
  const close = () => { if (op) ops.push(op); op = null; };

  for (let i = 0; i < lines.length; i++) {
    // ? /a/long/path  : get:  is the long form of a key and its value
    const raw = lines[i].replace(/^(\s*)\?\s+(\/.*\S)\s*$/, '$1$2:').replace(/^(\s*):(?=\s+\S)/, '$1 ');
    if (!raw.trim() || raw.trim().startsWith('#')) continue;
    const indent = indentOf(raw);
    const text = raw.trim();

    if (indent === 0) {
      close();
      currentPath = null;
      pathsIndent = /^paths\s*:/.test(text) ? 0 : -1;
      // security: [] at the top level requires nothing; a list on the following lines does
      if (/^security\s*:/.test(text)) globalSecurity = asksAt(lines, i);
      continue;
    }
    if (pathsIndent === -1) continue;

    const key = text.match(/^(['"]?)(\/[^'":]*)\1\s*:\s*$/);
    if (key && (currentPath === null || indent <= pathIndent)) {
      close();
      currentPath = key[2];
      pathController = null;
      pathIndent = indent;
      continue;
    }
    if (currentPath === null) continue;

    const method = text.match(/^([a-z]+)\s*:\s*$/);
    if (method && HTTP_METHODS.has(method[1]) && indent > pathIndent && (op === null || indent <= opIndent)) {
      close();
      op = { path: currentPath, method: method[1].toUpperCase(), operationId: null, controller: pathController, security: null, line: i + 1 };
      opIndent = indent;
      continue;
    }
    const shared = !op && text.match(/^x-(?:openapi|swagger)-router-controller\s*:\s*(.+)$/);
    if (shared) pathController = unquote(shared[1]);
    if (!op || indent <= opIndent) continue;

    const id = text.match(/^operationId\s*:\s*(.+)$/);
    if (id) op.operationId = unquote(id[1]);
    const ctl = text.match(/^x-(?:openapi|swagger)-router-controller\s*:\s*(.+)$/);
    if (ctl) op.controller = unquote(ctl[1]);
    if (/^security\s*:/.test(text)) op.security = asksAt(lines, i);
  }
  close();
  return ops.map(o => ({ ...o, security: o.security === null ? globalSecurity : o.security }));
}

export function scanConnexion(files, ctx = {}) {
  const own = files.filter(f => f.ext === '.py' && !isTestSource(relOf(f)));
  const apps = own.filter(f => /^[ \t]*(?:from|import)[ \t]+connexion\b/m.test(getSkeleton(f) || ''));
  if (!apps.length) return [];
  const extraAuth = ctx.project?.extraAuth || null;
  const deps = ctx.project?.pyDependencies || createPyDependencies(files, extraAuth);
  const { names, classNamed, methodsOf } = createPyClasses(own);
  const { route, findings } = createReporter(ctx);

  /* ── which documents are served, and where ── */
  const documents = files.filter(f => ['.yml', '.yaml', '.json'].includes(f.ext) && !isTestSource(relOf(f)) && /^paths\s*:|"paths"\s*:/m.test(readText(f) || ''));
  const loaded = []; // { spec, base, resolver }
  let unread = false; // add_api() with a document that could not be told
  for (const file of apps) {
    const skel = getSkeleton(file);
    const text = (a) => {
      if (!a) return null;
      const said = pyText(file, a);
      if (said !== null) return said;
      const hit = names.lookup(file, skel.slice(a.from, a.to).trim());
      return hit?.kind === 'value' ? pyText(hit.file, hit) : null;
    };
    for (const m of skel.matchAll(/(?:\.\s*add_api|\b(?:Flask|Async|Starlette)Api)\s*\(/g)) {
      const args = pyArgs(skel, m.index + m[0].length - 1);
      const named = (n) => args.find(a => a.name === n);
      const at = args.find(a => !a.name) || named('specification');
      // Path(__file__).parent / "openapi.yml": the last text is the file
      const path = text(at) ?? (at && [...getCode(file).slice(at.from, at.to).matchAll(/["']([^"']+\.(?:ya?ml|json))["']/g)].map(x => x[1]).pop());
      const by = named('resolver');
      const call = by && /^(?:[\w.]+\.)?(RestyResolver|MethodViewResolver|MethodResolver|RelativeResolver)\s*\(\s*["']([\w.]+)["']/.exec(getCode(file).slice(by.from, by.to));
      const specs = path ? servedBy(documents, path, relOf(file)) : [];
      if (!specs.length) { unread = true; continue; }
      for (const spec of specs) loaded.push({ spec, base: text(named('base_path')), resolver: call && { kind: call[1], module: call[2] } });
    }
  }
  if (!loaded.length || unread) for (const spec of documents) if (!loaded.some(l => l.spec === spec)) loaded.push({ spec, base: null, resolver: null });

  /* ── handlers ── */

  /** { file, def } of the function an operation names, or null. */
  const resolveHandler = (dotted) => {
    const parts = String(dotted || '').split('.');
    for (let n = parts.length - 1; n > 0; n--) {
      const module = names.moduleAt(parts.slice(0, n).join('.'), apps[0]);
      if (!module) continue;
      const rest = parts.slice(n);
      if (rest.length === 1) {
        const hit = names.lookup(module, rest[0]);
        const def = hit?.kind === 'def' && pyDefs(hit.file).find(d => d.kind === 'def' && !d.cls && d.name === hit.name);
        return def ? { file: hit.file, def } : null;
      }
      const cls = rest.length === 2 && classNamed(module, rest[0]);
      const def = cls && methodsOf(cls).find(d => d.name === rest[1]);
      return def ? { file: cls.file, def } : null;
    }
    return null;
  };

  /** What an operation without a name of its own leads to with RestyResolver("api"): GET /pets is api.pets.search */
  const dottedOf = (op, resolver) => {
    if (op.operationId) {
      const id = op.controller ? `${op.controller}.${op.operationId}` : op.operationId;
      return resolver?.kind === 'RelativeResolver' && !op.controller ? `${resolver.module}.${id}` : id;
    }
    if (resolver?.kind !== 'RestyResolver') return null;
    const words = op.path.split('/').filter(Boolean);
    const last = /^\{/.test(words[words.length - 1] || '');
    const name = op.method === 'GET' && !last ? 'search' : op.method.toLowerCase();
    return [op.controller || [resolver.module, ...words.filter(w => !w.startsWith('{')).map(w => w.replace(/-/g, '_'))].join('.'), name].join('.');
  };

  const judge = ({ file, def }, op, depth = 0) => {
    const code = getCode(file);
    const body = pyFunctionBody(code, def.at) || '';
    const text = def.decorators.map(d => getSkeleton(file).slice(d.at, d.end)).join('\n');
    if (/@[\w.]*(?:login_required|jwt_required|auth_required|permissions?_required)\b/.test(text) || (text && extraAuth?.test(text))) return { auth: 'protected', evidence: 'auth decorator on the handler' };
    const by = text && deps.decoratorGuard(file, text);
    if (by?.checked) return { auth: 'protected', evidence: `@${by.checked}` };
    const judged = deps.viewGuard(file, def.at, true);
    if (judged?.checked || pyHookGuard(body, extraAuth)) return { auth: 'protected', evidence: 'auth check in handler' };
    const refuses = body.search(HANDLER_REJECTS);
    // A sign-in turns people away too, and one that has read the password is no proof of a check
    if (refuses !== -1 && !isLoginPath(op.path) && !HANDLER_PASSWORD.test(body.slice(0, refuses)) && HANDLER_IDENTITY.test(body.slice(0, refuses))) {
      return /\breturn\b/.test(body.slice(0, refuses).replace(/\breturn\b[^\n]*$/, '')) ? { auth: 'unknown', evidence: 'check in handler' } : { auth: 'protected', evidence: 'auth check in handler' };
    }
    const named = by?.doubt || def.decorators.find(d => /(?:^|[._])(?:protect\w*|requires?_\w+|\w*auth\w*|\w*token\w*|admin_only)$/i.test(d.name))?.name;
    if (named || judged?.doubt) return { auth: 'unknown', evidence: named ? `@${named}: it could not be shown to turn callers away` : 'check in handler' };
    // def set_mapped_note(...): return set_note(...): the handler that it calls carries the decorator
    const only = def.body.filter(s => !(s.type === 'expr' && /^(?:[rbfu]*["']|\.\.\.)/i.test(getSkeleton(file).slice(s.at, s.end))));
    const next = only.length === 1 && depth < 3 && /^return\s+(\w+)\s*\(/.exec(getSkeleton(file).slice(only[0].at, only[0].end));
    const hit = next && names.lookup(file, next[1]);
    const called = hit?.kind === 'def' && pyDefs(hit.file).find(d => d.kind === 'def' && !d.cls && d.name === hit.name);
    return called ? judge({ file: hit.file, def: called }, op, depth + 1) : null;
  };

  for (const { spec, base, resolver } of loaded) {
    const content = readText(spec);
    const lines = getLines(spec);
    const prefix = base ?? basePathOf(content, lines);
    for (const op of (spec.ext === '.json' ? parseJsonOperations(content) : parseSpecOperations(lines)) || []) {
      const dotted = dottedOf(op, resolver);
      if (!dotted) continue;
      const handler = resolveHandler(dotted);
      const where = relOf(spec);
      const verdict = op.security ? { auth: 'protected', evidence: `security requirement in ${where}` }
        : handler ? judge(handler, op) || { auth: 'unprotected', evidence: `no security in ${where} and no auth check in handler` }
        : { auth: 'unknown', evidence: `handler ${dotted} not found` };
      const file = handler ? handler.file : spec;
      const line = handler ? lineAt(getCode(file), handler.def.at) : op.line;
      route({ file, line, framework: 'Connexion', method: op.method, path: joinUrl(prefix, op.path), ...verdict, fix: FIX });
    }
  }
  return findings;
}

const relOf = (file) => file.relative.replace(/\\/g, '/');

/** The documents that a path in add_api() may mean: the one nearest to the file that names it. */
function servedBy(documents, path, from) {
  const clean = path.replace(/\\/g, '/').replace(/^(?:\.{0,2}\/)+/, '');
  const hits = documents.filter(d => relOf(d) === clean || relOf(d).endsWith(`/${clean}`));
  if (hits.length < 2) return hits;
  const shared = (rel) => { const a = rel.split('/'); const b = from.split('/'); let n = 0; while (n < a.length - 1 && a[n] === b[n]) n++; return n; };
  const rank = (rel) => shared(rel) * 100 - rel.split('/').length;
  const best = Math.max(...hits.map(h => rank(relOf(h))));
  return hits.filter(h => rank(relOf(h)) === best);
}
