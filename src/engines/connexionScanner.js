import { readText, getCode, getLines, isTestPath, lineAt } from '../utils/fileContext.js';
import { pyFunctionBody, pyHookGuard } from './authContext.js';
import { ADMIN_ROUTE_PATTERNS, MUTATING_METHODS, isPublicByDesign } from './apiAuthScanner.js';

/**
 * Connexion (spec-first Flask): routes are declared in an OpenAPI document and each operation
 * names its handler with `operationId: package.module.function`. This engine reads the
 * operations from the spec, finds the handler, and records whether the spec or the handler
 * requires authentication. It runs once per scan, and only when the project imports connexion.
 */

const HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch']);
// A handler that turns the caller away (401 / 403 / abort) after looking at a token or session
const HANDLER_REJECTS = /\b40[13]\b|\bUnauthorized\b|\bForbidden\b/;
const HANDLER_IDENTITY = /token|authorization|current_user|jwt|session|api_?key/i;

const indentOf = (line) => line.match(/^[ \t]*/)[0].length;
const unquote = (s) => s.trim().replace(/^(['"])(.*)\1$/, '$2');

/** Operations declared in a YAML OpenAPI document: [{ path, method, operationId, controller, security, line }]. */
export function parseSpecOperations(lines) {
  const ops = [];
  let pathsIndent = -1;
  let globalSecurity = false;
  let currentPath = null;
  let pathIndent = -1;
  let op = null;
  let opIndent = -1;
  const close = () => { if (op) ops.push(op); op = null; };

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    if (!raw.trim() || raw.trim().startsWith('#')) continue;
    const indent = indentOf(raw);
    const text = raw.trim();

    if (indent === 0) {
      close();
      currentPath = null;
      pathsIndent = /^paths\s*:/.test(text) ? 0 : -1;
      // security: [] at the top level requires nothing; a list on the following lines does
      if (/^security\s*:/.test(text) && !/^security\s*:\s*\[\s*\]/.test(text)) globalSecurity = true;
      continue;
    }
    if (pathsIndent === -1) continue;

    const key = text.match(/^(['"]?)(\/[^'":]*)\1\s*:\s*$/);
    if (key && (currentPath === null || indent <= pathIndent)) {
      close();
      currentPath = key[2];
      pathIndent = indent;
      continue;
    }
    if (currentPath === null) continue;

    const method = text.match(/^([a-z]+)\s*:\s*$/);
    if (method && HTTP_METHODS.has(method[1]) && indent > pathIndent && (op === null || indent <= opIndent)) {
      close();
      op = { path: currentPath, method: method[1].toUpperCase(), operationId: null, controller: null, security: null, line: i + 1 };
      opIndent = indent;
      continue;
    }
    if (!op || indent <= opIndent) continue;

    const id = text.match(/^operationId\s*:\s*(.+)$/);
    if (id) op.operationId = unquote(id[1]);
    const ctl = text.match(/^x-(?:openapi|swagger)-router-controller\s*:\s*(.+)$/);
    if (ctl) op.controller = unquote(ctl[1]);
    if (/^security\s*:/.test(text)) op.security = !/^security\s*:\s*\[\s*\]/.test(text);
  }
  close();
  return ops.map(o => ({ ...o, security: o.security === null ? globalSecurity : o.security }));
}

export function scanConnexion(files, ctx = {}) {
  const findings = [];
  const pyFiles = files.filter(f => f.ext === '.py' && !isTestPath(f.relative));
  if (!pyFiles.some(f => /^\s*(?:from|import)\s+connexion\b/m.test(readText(f) || ''))) return findings;
  const byRel = new Map(pyFiles.map(f => [f.relative.replace(/\\/g, '/'), f]));
  const extraAuth = ctx.project?.extraAuth || null;

  /** { file, defIndex } of the function an operation names, or null. */
  const resolveHandler = (op) => {
    const dotted = op.controller ? `${op.controller}.${op.operationId}` : op.operationId;
    const parts = String(dotted || '').split('.');
    if (parts.length < 2) return null;
    const fn = parts.pop();
    const modulePath = parts.join('/');
    const rel = [...byRel.keys()].find(r => r === `${modulePath}.py` || r.endsWith(`/${modulePath}.py`) || r === `${modulePath}/__init__.py` || r.endsWith(`/${modulePath}/__init__.py`));
    if (!rel) return null;
    const code = getCode(byRel.get(rel)) || '';
    const def = new RegExp(`^[ \\t]*(?:async\\s+)?def\\s+${fn}\\s*\\(`, 'm').exec(code);
    return def ? { file: rel, code, defIndex: def.index + def[0].search(/def\s/) } : null;
  };

  for (const spec of files) {
    if (spec.ext !== '.yml' && spec.ext !== '.yaml') continue;
    const content = readText(spec);
    if (!content || !/^paths\s*:/m.test(content) || !content.includes('operationId')) continue;
    const specRel = spec.relative.replace(/\\/g, '/');

    for (const op of parseSpecOperations(getLines(spec))) {
      if (!op.operationId) continue;
      const handler = resolveHandler(op);
      let inHandler = false;
      if (handler) {
        const body = pyFunctionBody(handler.code, handler.defIndex);
        inHandler = Boolean(pyHookGuard(body, extraAuth)) || (HANDLER_REJECTS.test(body) && HANDLER_IDENTITY.test(body));
      }
      const hasAuth = op.security || inHandler;
      const auth = hasAuth ? 'protected' : handler ? 'unprotected' : 'unknown';
      const file = handler ? handler.file : specRel;
      const line = handler ? lineAt(handler.code, handler.defIndex) : op.line;
      if (Array.isArray(ctx.routes)) {
        ctx.routes.push({
          method: op.method, path: op.path, line, framework: 'Connexion', file, auth,
          evidence: op.security ? `security requirement in ${specRel}`
            : inHandler ? 'auth check in handler'
            : handler ? `no security in ${specRel} and no auth check in handler`
            : `handler ${op.operationId} not found`
        });
      }
      if (auth !== 'unprotected') continue;
      const snippet = (getLines(byRel.get(file))[line - 1] || '').trim();
      const where = `${op.method} ${op.path}`;
      if (ADMIN_ROUTE_PATTERNS.some(p => p.test(op.path))) {
        findings.push({
          ruleId: 'AUTH-001', severity: 'CRITICAL', file, line, snippet,
          title: `Connexion Admin Operation Missing Authentication: ${where}`,
          description: `Operation "${where}" (${specRel}:${op.line}) declares no security requirement and its handler ${op.operationId} does not check the caller.`,
          remediation: 'Add a security requirement to the operation in the OpenAPI document, and check the caller\'s role in the handler.'
        });
      } else if (MUTATING_METHODS.has(op.method) && !isPublicByDesign(op.path)) {
        findings.push({
          ruleId: 'AUTH-002', severity: 'HIGH', file, line, snippet,
          title: `State-Modifying Route Without Auth: ${where}`,
          description: `Operation "${where}" (${specRel}:${op.line}) changes state but declares no security requirement, and its handler ${op.operationId} does not check the caller.`,
          remediation: 'Add a security requirement to the operation in the OpenAPI document (security: [{ bearerAuth: [] }]).'
        });
      }
    }
  }
  return findings;
}
