const METHODS = new Set(['GET', 'PUT', 'POST', 'DELETE', 'OPTIONS', 'HEAD', 'PATCH', 'TRACE']);

/**
 * /users/:id, /users/<int:pk>, /files/[...path], /files/* -> /users/{id}, /users/{pk}, /files/{path}, /files/{wildcard}.
 * Every parameter has a name of its own, as OpenAPI wants it.
 */
function templateOf(path) {
  const names = [];
  const name = (raw) => {
    const base = raw.replace(/\W+/g, '_').replace(/^_+|_+$/g, '') || 'param';
    let n = base;
    for (let i = 2; names.includes(n); i++) n = `${base}${i}`;
    names.push(n);
    return `{${n}}`;
  };
  const template = path
    .replace(/\[\[?(?:\.\.\.)?([^[\]]+)\]?\]|<(?:[^<>:]+:)?([^<>]+)>|\{\*{0,2}([\w$-]+)[^{}]*\}|:([A-Za-z_]\w*)(?:\([^()]*\))?[?*+]?|\*{1,2}(\w*)/g,
      (all, a, b, c, d, e) => name(a || b || c || d || e || 'wildcard'));
  return { template, names };
}

/** The inventory as an OpenAPI 3.1 document, for tools that take one: gateways, DAST scanners, API clients. */
export function toOpenApi(routes, { title = 'API', version = '' } = {}) {
  const paths = {};
  const left = [];
  for (const r of routes) {
    if (!r.path.startsWith('/') || !(METHODS.has(r.method) || r.method === 'ANY')) { left.push(r); continue; }
    const { template, names } = templateOf(r.path);
    const item = (paths[template] ||= {});
    const method = r.method === 'ANY' ? 'get' : r.method.toLowerCase();
    // Declared twice: the one that asks for less is what a caller may reach
    const rank = { unprotected: 0, unknown: 1, protected: 2 };
    if (item[method] && rank[item[method]['x-authwarden'].auth] <= rank[r.auth]) continue;
    item[method] = {
      operationId: `${method}_${template.replace(/\W+/g, '_').replace(/^_+|_+$/g, '') || 'root'}`,
      tags: [r.framework],
      ...(names.length ? { parameters: names.map(name => ({ name, in: 'path', required: true, schema: { type: 'string' } })) } : {}),
      responses: { default: { description: 'Not read from the code' } },
      ...(r.auth === 'protected' ? { security: [{ caller: [] }] } : r.auth === 'unprotected' ? { security: [] } : {}),
      'x-authwarden': { auth: r.auth, evidence: r.evidence, ...(r.requires ? { requires: r.requires } : {}), ...(r.method === 'ANY' ? { anyMethod: true } : {}), source: `${r.file}:${r.line}` }
    };
  }
  // Two operations may end in one id: /a-b and /a/b
  const ids = new Set();
  for (const item of Object.values(paths)) for (const op of Object.values(item)) {
    const base = op.operationId;
    for (let i = 2; ids.has(op.operationId); i++) op.operationId = `${base}_${i}`;
    ids.add(op.operationId);
  }
  return {
    document: {
      openapi: '3.1.0',
      info: { title, version: '0.0.0', description: `Route inventory by AuthWarden${version ? ` ${version}` : ''}, read from the source code. Bodies, query parameters and responses are not part of it.` },
      paths: Object.fromEntries(Object.entries(paths).sort(([a], [b]) => a.localeCompare(b))),
      components: { securitySchemes: { caller: { type: 'apiKey', in: 'header', name: 'Authorization', description: 'The route checks its caller. How the credential is sent is not read from the code: put your own scheme here.' } } }
    },
    left
  };
}
