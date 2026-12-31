import { getCode, getSkeleton, readText, balancedRange, isTestPath } from '../../utils/fileContext.js';
import { relOf } from './jsSource.js';
import { joinUrl } from './report.js';
import { splitArgs, typesOf } from './jvmSource.js';

/**
 * What Spring serves without a controller: Actuator endpoints that the settings expose, WebSocket endpoints, and the
 * operations of Spring for GraphQL and Netflix DGS. Also the security Spring Boot adds when nobody configures it.
 */

/** Actuator endpoints that show or change something: id -> [methods, severity] */
const SENSITIVE = new Map(Object.entries({
  env: [['GET'], 'HIGH'], configprops: [['GET'], 'HIGH'], heapdump: [['GET'], 'CRITICAL'], threaddump: [['GET'], 'HIGH'], loggers: [['GET', 'POST'], 'HIGH'],
  mappings: [['GET'], 'MEDIUM'], beans: [['GET'], 'MEDIUM'], conditions: [['GET'], 'MEDIUM'], scheduledtasks: [['GET'], 'MEDIUM'], httpexchanges: [['GET'], 'HIGH'], httptrace: [['GET'], 'HIGH'],
  logfile: [['GET'], 'HIGH'], sessions: [['GET', 'DELETE'], 'HIGH'], shutdown: [['POST'], 'CRITICAL'], gateway: [['GET', 'POST'], 'CRITICAL'], jolokia: [['GET', 'POST'], 'CRITICAL'], caches: [['GET', 'DELETE'], 'MEDIUM'],
  auditevents: [['GET'], 'HIGH'], metrics: [['GET'], 'MEDIUM'], refresh: [['POST'], 'HIGH'], flyway: [['GET'], 'MEDIUM'], liquibase: [['GET'], 'MEDIUM']
}));
const OPEN = new Map([['health', [['GET']]], ['info', [['GET']]], ['prometheus', [['GET']]]]);
/** What `*` exposes in a plain application; the others need a library or a setting of their own. */
const USUAL = ['health', 'info', 'env', 'configprops', 'heapdump', 'threaddump', 'loggers', 'mappings', 'beans', 'conditions', 'scheduledtasks', 'metrics'];

const BUILD = /(?:^|\/)(?:pom\.xml|build\.gradle(?:\.kts)?)$/;

/** Whether the build file of a module names one of the starters: (file) => boolean */
export function buildHas(files, perModule, moduleOf, wanted) {
  return perModule((module) => files.some(f => {
    if (!BUILD.test(relOf(f)) || moduleOf(relOf(f)) !== module) return false;
    const text = /\.xml$/.test(relOf(f)) ? String(readText(f) ?? '').replace(/<!--[\s\S]*?-->/g, '').replace(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>|<exclusions>[\s\S]*?<\/exclusions>/g, '').replace(/<dependency>(?:(?!<\/dependency>)[\s\S])*<scope>\s*test\s*<\/scope>[\s\S]*?<\/dependency>/g, '')
      : (getCode(f) || '').replace(/^\s*(?:test\w*|androidTest\w*)\b.*$/gm, '').replace(/\bexclude\b[^\n;}]*/g, '');
    return wanted.test(text);
  }));
}

/**
 * Spring Boot asks everybody to log in when Spring Security is there and no filter chain is written: (file) => evidence | null.
 * Not said when a chain, an XML configuration or an exclusion is anywhere in the project.
 */
export function defaultSecurity({ files, own, project, perModule, moduleOf, setting }) {
  const written = own.some(f => /\bSecurity(?:Web)?FilterChain\b|\bWebSecurityConfigurerAdapter\b|\bHttpSecurity\b|\bServerHttpSecurity\b|\b\w*Security\w*AutoConfiguration\b/.test(getSkeleton(f) || '') || /\bexcludeName\b[^;{]*Security\w*AutoConfiguration/.test(getCode(f) || ''))
    || project?.springChains?.size || files.some(f => f.ext === '.xml' && /springframework\.org\/schema\/security/.test(readText(f) ?? ''));
  if (written) return () => null;
  const has = buildHas(files, perModule, moduleOf, /\bspring[-.]boot[-.]starter[-.](?:security\b|oauth2[-.]resource[-.]server\b)/);
  return (file) => (has(file) && !/Security/.test([setting(file, 'spring.autoconfigure.exclude')].flat().join(' ')) ? 'Spring Security is in the build and no filter chain is written: Spring Boot asks for a login on every path' : null);
}

export function scanSpringProvided({ files, own, names, filled, record, setting, securityOf, carries }) {
  const { textsOf, textOf, argsOf } = names;

  /* ── Actuator ── */
  const seen = new Set();
  for (const f of files) {
    const rel = relOf(f);
    if (!/^application\.(?:ya?ml|properties)$/.test(rel.split('/').pop()) || isTestPath(rel)) continue;
    const list = (key) => [setting(f, key)].flat().filter(v => v !== undefined).flatMap(v => String(v).split(',')).map(v => v.trim().replace(/^["']|["']$/g, '')).filter(Boolean);
    const include = list('management.endpoints.web.exposure.include');
    if (!include.length || include.some(v => /[$#@]\{?/.test(v)) || String(setting(f, 'management.server.port')) === '-1') continue;
    const exclude = list('management.endpoints.web.exposure.exclude');
    if (exclude.includes('*')) continue;
    const base = String(setting(f, 'management.endpoints.web.base-path') ?? '/actuator');
    if (/[$#]\{/.test(base)) continue;
    const text = getCode(f) || '';
    const at = Math.max(0, text.search(/exposure/));
    const elsewhere = setting(f, 'management.server.port') !== undefined && String(setting(f, 'management.server.port')) !== String(setting(f, 'server.port') ?? '8080');
    const off = (id) => [setting(f, `management.endpoint.${id}.enabled`), setting(f, `management.endpoint.${id}.access`)].some(v => /^(?:false|none)$/i.test(String(v)));
    const on = (id) => [setting(f, `management.endpoint.${id}.enabled`), setting(f, `management.endpoint.${id}.access`)].some(v => /^(?:true|unrestricted)$/i.test(String(v)));
    const quiet = String(setting(f, 'management.endpoints.enabled-by-default')) === 'false' || /^none$/i.test(String(setting(f, 'management.endpoints.access.default')));
    for (const id of include.includes('*') ? [...USUAL, ...(on('shutdown') ? ['shutdown'] : [])] : include) {
      const known = SENSITIVE.get(id) || OPEN.get(id);
      if (!known || exclude.includes(id) || off(id) || ((quiet || id === 'shutdown') && !on(id))) continue;
      const path = joinUrl(base, String(setting(f, `management.endpoints.web.path-mapping.${id}`) ?? id));
      for (const method of known[0]) {
        if (seen.has(`${method} ${path} ${rel.replace(/[^/]*$/, '')}`)) continue;
        seen.add(`${method} ${path} ${rel.replace(/[^/]*$/, '')}`);
        record({ file: f, at, method, path, name: id, doubt: elsewhere ? 'it is served on a port of its own (management.server.port), which may not be reachable from outside' : null, actuator: known[1] ? { id, severity: known[1] } : null, intercepted: false });
      }
    }
  }

  for (const file of own) {
    const skel = getSkeleton(file) || '';

    /* ── WebSocket ── */
    if (/\bStompEndpointRegistry\b|\bWebSocketHandlerRegistry\b/.test(skel)) {
      // A handshake or a message interceptor can turn the caller away
      const inbound = own.some(f => /\bconfigureClientInboundChannel\b|\bAbstractSecurityWebSocketMessageBrokerConfigurer\b|\bEnableWebSocketSecurity\b/.test(getSkeleton(f) || ''));
      for (const m of skel.matchAll(/(?<![\w])(addEndpoint|addHandler)\s*\(/g)) {
        const [o, c] = balancedRange(skel, m.index + m[0].length - 1, skel.length);
        const args = splitArgs(skel, o + 1, c).slice(m[1] === 'addHandler' ? 1 : 0);
        const chain = skel.slice(c + 1).match(/^(?:\s*\.\s*\w+\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))*/)[0];
        const doubt = /\baddInterceptors\s*\(|\bsetHandshakeHandler\s*\(/.test(chain) ? 'an interceptor of the handshake may check the caller' : m[1] === 'addEndpoint' && inbound ? 'an interceptor of the messages may check the caller' : m[1] === 'addHandler' ? 'the handler may check the caller when a connection opens' : null;
        for (const r of args) for (const text of textsOf(file, ...r)) {
          const p = text === null ? { path: '/{path}', known: false } : filled(text, file);
          record({ file, at: m.index, method: 'WS', path: p.path, known: p.known, doubt, intercepted: false });
        }
      }
    }

    /* ── Spring for GraphQL, Netflix DGS ── */
    if (!/@(?:Query|Mutation|Subscription|Schema)Mapping\b|@Dgs(?:Query|Mutation|Subscription|Data)\b/.test(skel)) continue;
    const at = setting(file, 'spring.graphql.path') ?? setting(file, 'spring.graphql.http.path') ?? setting(file, 'dgs.graphql.path') ?? '/graphql';
    for (const type of typesOf(file)) for (const method of type.methods) for (const a of method.annotations) {
      const kind = a.name.match(/^(?:Dgs)?(Query|Mutation|Subscription)(?:Mapping)?$/)?.[1];
      const args = argsOf(file, a.args);
      const say = (...keys) => { const r = keys.map(k => args.get(k)).find(Boolean); return r ? textOf(file, ...r[0]) : null; };
      const parent = /^(?:SchemaMapping|DgsData)$/.test(a.name) ? say('typeName', 'parentType') || (args.has('parentType') ? skel.slice(...args.get('parentType')[0]).match(/DgsConstants\s*\.\s*(QUERY|MUTATION|SUBSCRIPTION)\b/)?.[1] : null) : null;
      const verb = (kind && !/^(?:Query|Mutation|Subscription)$/.test(a.name) ? kind : parent && /^(?:query|mutation|subscription)$/i.test(parent) ? parent : '').toUpperCase();
      if (!verb || (!/^Dgs/.test(a.name) && !carries(type.annotations, /^Controller$/, file) && !carries(type.annotations, /^RestController$/, file))) continue;
      const onMethod = securityOf(method.annotations, file);
      record({ file, at: a.at, method: verb, path: say('field', 'name', 'value') || method.name, name: method.name, served: String(at), security: onMethod || securityOf(type.annotations, file), where: onMethod ? 'method' : 'class', framework: 'GraphQL' });
    }
  }
}
