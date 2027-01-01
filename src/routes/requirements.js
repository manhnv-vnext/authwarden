import { getCode, getSkeleton, getSkeletonLines, getLines, balancedRange, lineAt, regexOf } from '../utils/fileContext.js';

/**
 * What a route asks of its caller beyond being signed in, as it is written around the route:
 *
 *   router.delete('/users/:id', requireAuth, requireRole('admin'), remove)   role:admin
 *   @PreAuthorize("hasAnyRole('ADMIN', 'OPS')")                              role:admin|ops
 *   Security(get_user, scopes=["orders:write"])                              scope:orders:write
 *
 * Read from the declaration itself: decorators and attributes, the arguments of the call, the head of
 * every block around it (a class, a Laravel group), router.use() before it in the same file, and what the
 * engine has read in front of the router (`behind`): app.use('/admin', requireRole('admin'), router) and
 * include_router(router, dependencies=[...]). It is a description, never a reason to call a route protected.
 * What is asked for somewhere else is not listed.
 */

const MAX = 6000;
const KINDS = [
  ['role', /role|authorit/i],
  ['permission', /permission|privilege|(?:^|[_.@]|has|check|need|require)perms?(?:$|[_A-Z(])|abilit|^can$|(?:^|\.)can$|^middleware_can$/i],
  ['scope', /scope/i],
  ['policy', /polic/i]
];
const kindOf = (name) => (KINDS.find(([, re]) => re.test(name)) || [])[0] || null;
// requireAdmin, adminOnly, @admin_required, isSuperuser, IsAdminUser, AdminGuard
const WHO = '(admin|superuser|super_?admin|staff|owner|moderator|manager|editor)';
const NAMED = new RegExp(`^(?:require|requires|ensure|only|verify|check|assert|must_?be|is|has|need|needs|authenticate|authorize)_*${WHO}s?(?:_?(?:user|role|only|access|required|auth|guard))?$|^${WHO}s?_?(?:only|required|guard|auth|middleware|procedure|role_?required|protect\\w*)$|^(?:get_)?current_(?:active_)?${WHO}$|^staff_member_required$`, 'i');
// Things that carry such a word but ask nothing
const UNRELATED = /^(?:list|get|create|update|delete|remove|add|set|assign|revoke|find|fetch|show|index|store|destroy|edit)[A-Z_]|^(?:scoped?|useScope|withScope|scopeBindings|withoutScopedBindings|get_role_or_404|canActivate|CanActivate)$|schema|dto|service|repository|controller$/i;

const escape = (s) => s.replace(/[$]/g, '\\$');

/** Start of the statement or decorated declaration that holds `at`, walking back over balanced brackets. */
function startOf(skel, at) {
  let depth = 0;
  const min = Math.max(0, at - MAX);
  for (let i = at - 1; i >= min; i--) {
    const ch = skel[i];
    if (')]'.includes(ch) || (ch === '}' && depth > 0)) depth++;
    else if ('(['.includes(ch) || (ch === '{' && depth > 0)) { if (--depth < 0) return i + 1; }
    else if (depth === 0 && (ch === ';' || ch === '{' || ch === '}')) return i + 1;
  }
  return min;
}

/** The text with the bodies of functions blanked: what a handler does is not what the route asks for. */
function withoutBodies(skel) {
  let out = skel;
  for (const m of skel.matchAll(/(?:=>|\)[^(){};=]*)\s*\{/g)) {
    const open = m.index + m[0].length - 1;
    if (out[open] !== '{') continue;
    const [, close] = balancedRange(skel, open, skel.length);
    out = out.slice(0, open) + out.slice(open, close + 1).replace(/[^\n]/g, ' ') + out.slice(close + 1);
  }
  return out;
}

const layouts = new WeakMap();
/** Read once for a file with many routes: where its lines start, its blocks, and what each router uses */
function layoutOf(file) {
  if (!layouts.has(file)) {
    const skel = getSkeleton(file);
    const starts = [];
    let at = 0;
    for (const l of getSkeletonLines(file)) { starts.push(at); at += l.length + 1; }
    const around = new Map(); // every brace -> the "{" of the block that the text before it stands in
    const braces = [];
    const open = [];
    for (const m of skel.matchAll(/[{}]/g)) {
      around.set(m.index, open.length ? open[open.length - 1] : -1);
      braces.push(m.index);
      if (m[0] === '{') open.push(m.index); else open.pop();
    }
    layouts.set(file, { starts, around, braces, uses: new Map() });
  }
  return layouts.get(file);
}
/** The "{" of the block that a position stands in, or -1 */
function blockAround(skel, { around, braces }, at) {
  let lo = 0;
  let hi = braces.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (braces[mid] < at) lo = mid + 1; else hi = mid; }
  if (!lo) return -1;
  const last = braces[lo - 1];
  return skel[last] === '{' ? last : lo < braces.length ? around.get(braces[lo]) : -1;
}

/** The parts of a file that say something about the route on a line: [[from, to], ...]. */
function regionsOf(file, line, method, uses = true) {
  const skel = getSkeleton(file);
  const lines = getSkeletonLines(file);
  const layout = layoutOf(file);
  const { starts } = layout;
  const row = Math.min(line, lines.length) - 1;
  const at = starts[row] + (lines[row].match(/^\s*/)[0].length);
  if (file.ext === '.py') return pythonRegions(skel, lines, starts, row, method);
  const out = [];
  const from = startOf(skel, at);
  // Down to the body of the method, or the end of the call
  let depth = 0;
  let to = at;
  let last = ''; // the character before, without white space
  for (; to < Math.min(skel.length, at + MAX); to++) {
    const ch = skel[to];
    if ('(['.includes(ch)) depth++;
    else if (')]'.includes(ch)) { if (--depth < 0) break; }
    else if (depth === 0 && (ch === ';' || ch === '{' || ch === '}')) break;
    else if (ch === '\n' && depth === 0 && last === ')' && !/^\s*[.@[\w]/.test(skel.slice(to + 1, to + 80)) && !/^\s*[@[]/.test(skel.slice(at, at + 2))) break;
    if (ch.trim()) last = ch;
  }
  out.push([from, to]);
  // The heads of the blocks around it: class X with its decorators, Route::middleware(...)->group(function () {
  for (let open = blockAround(skel, layout, from); open !== -1 && out.length < 8;) {
    let head = startOf(skel, open);
    // Route::middleware('role:admin')->group(function () {: what stands before the call is part of it
    const call = /\bgroup\s*\(\s*$/.exec(skel.slice(Math.max(0, head - 40), head));
    if (call) head = startOf(skel, head - call[0].length);
    out.push([head, open]);
    open = blockAround(skel, layout, head);
  }
  // router.use(requireRole('admin')) before it
  const receiver = (skel.slice(at, to).match(/^([A-Za-z_$][\w$]*)\s*\.\s*\w+\s*\(/) || [])[1];
  if (uses && receiver && /^\.(?:[cm]?[jt]sx?|go)$/.test(file.ext)) {
    if (!layout.uses.has(receiver)) {
      layout.uses.set(receiver, [...skel.matchAll(regexOf(`(?<![\\w$.])${escape(receiver)}\\s*\\.\\s*[uU]se\\s*\\(`, 'g'))].map(m => m.index + m[0].length - 1)
        .map(open => [open, balancedRange(skel, open, skel.length)[1]])
        // .use('/admin', ...) covers only some routes
        .filter(([open, close]) => !/^\s*['"`]/.test(skel.slice(open + 1, close))));
    }
    for (const range of layout.uses.get(receiver)) if (range[0] < from) out.push(range);
  }
  return out;
}

function pythonRegions(skel, lines, starts, row, method) {
  const indent = (l) => l.match(/^\s*/)[0].length;
  const out = [];
  const decorated = (r) => {
    const own = indent(lines[r]);
    // up over the decorators, each of which may take several lines
    let top = r;
    for (let i = r - 1, last = r; i >= 0 && r - i < 60; i--) {
      if (!lines[i].trim()) break;
      if (indent(lines[i]) < own) break;
      if (indent(lines[i]) === own) {
        if (/^\s*@/.test(lines[i])) { top = i; last = i; } else if (!/^\s*[)\]}]/.test(lines[i])) break;
      } else if (last - i > 40) break;
    }
    // down to the colon of the def
    let depth = 0;
    let at = r;
    for (let i = starts[r]; i < Math.min(skel.length, starts[r] + MAX); i++) {
      if (skel[i] === '\n') at++;
      if ('([{'.includes(skel[i])) depth++;
      else if (')]}'.includes(skel[i])) depth--;
      else if (depth === 0 && skel[i] === ':' && /\b(?:def|class)\b/.test(skel.slice(starts[r], i))) return [starts[top], i];
      else if (depth === 0 && skel[i] === '\n' && !/^\s*(?:@|(?:async\s+)?def\b|class\b|$)/.test(lines[at] ?? '') && !/^\s*@/.test(lines[r])) return [starts[top], i];
    }
    return [starts[top], starts[r] + lines[r].length];
  };
  out.push(decorated(row));
  // api.add_resource(WidgetResource, '/widgets'), add_url_rule('/widgets', view_func=WidgetResource.as_view('w'))
  const named = lines[row].match(/\badd_\w*resource\s*\(\s*(\w+)|\badd_url_rule\s*\(.*?(\w+)\.as_view\s*\(/);
  if (named) {
    const at = lines.findIndex(l => new RegExp(`^\\s*class\\s+${named[1] || named[2]}\\b`).test(l));
    if (at !== -1) return pythonRegions(skel, lines, starts, at, method);
  }
  // class WidgetResource(Resource): the route stands at the class, and its method has decorators of its own
  if (method && /^\s*class\b/.test(lines[row])) {
    const own = indent(lines[row]);
    const def = new RegExp(`^\\s*(?:async\\s+)?def\\s+(?:on_)?${method.toLowerCase()}\\s*\\(`);
    for (let i = row + 1, inner = 0; i < lines.length; i++) {
      if (!lines[i].trim() || /^\s*[)\]}]/.test(lines[i])) continue;
      const depth = indent(lines[i]);
      if (depth <= own) break;
      if (!inner) inner = depth;
      if (depth === inner && def.test(lines[i])) { out.push(decorated(i)); break; }
    }
  }
  // The class a method stands in
  for (let i = row - 1, own = indent(lines[row]); own > 0 && i >= 0; i--) {
    if (!lines[i].trim() || indent(lines[i]) >= own) continue;
    own = indent(lines[i]);
    if (/^\s*class\b/.test(lines[i])) out.push(decorated(i));
  }
  return out;
}

/** Texts and enum members in a stretch of code: 'admin', Role.Admin, UserRole::ADMIN. */
function valuesIn(code, skel) {
  const out = [];
  for (const m of code.matchAll(/(['"`])((?:(?!\1)[^\\\n])*)\1/g)) {
    // "hasRole('ADMIN') and hasAuthority('x')" is read by springValues()
    for (const v of m[2].split(/\s*[,|]\s*/)) if (/^[\w:.*/-]{1,60}$/.test(v)) out.push(v);
  }
  for (const m of skel.matchAll(/(?<![\w$.])[A-Z]\w*(?:\.|::)([A-Za-z]\w*)\b(?!\s*\()/g)) out.push(m[1]);
  return out;
}

const SPRING = /\b(hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|hasPermission)\s*\(([^()]*)\)/g;

/** helmet({ referrerPolicy: { policy: 'no-referrer' } }): a policy for browsers, which asks the caller for nothing */
function withoutHeaders(text, skel) {
  for (const m of skel.matchAll(/(?<![\w$.])helmet\s*(?:\.\s*\w+\s*)?\(/g)) {
    const [open, close] = balancedRange(skel, m.index + m[0].length - 1, skel.length);
    text = text.slice(0, m.index) + ' '.repeat(open - m.index) + text.slice(open, close + 1).replace(/[^\n]/g, ' ') + text.slice(close + 1);
  }
  return text;
}

function readRegion(code0, skel0, found, add, go = false) {
  const code = withoutHeaders(code0, skel0);
  const skel = withoutHeaders(skel0, skel0);
  const plain = withoutBodies(skel);
  for (const m of code.matchAll(SPRING)) {
    const values = [...m[2].matchAll(/['"]([\w:.-]+)['"]/g)].map(x => x[1]);
    if (!values.length) continue;
    const scopes = values.filter(v => /^SCOPE_/.test(v)).map(v => v.slice(6));
    if (scopes.length) add('scope', scopes);
    const rest = values.filter(v => !/^SCOPE_/.test(v));
    if (rest.length) add(/Role/.test(m[1]) || rest.every(v => /^ROLE_/.test(v)) ? 'role' : 'permission', rest.map(v => v.replace(/^ROLE_/, '')), true);
  }
  // requireRole('admin'), @Roles(Role.Admin), role_required("staff")
  for (const m of plain.matchAll(/(?<![\w$])((?:[A-Za-z_$][\w$]*\s*(?:\.|::|->)\s*)*[A-Za-z_$][\w$]*)\s*\(/g)) {
    const name = m[1].replace(/\s+/g, '').split(/\.|::|->/).pop();
    if (UNRELATED.test(name)) continue;
    if (/^(?:PreAuthorize|PostAuthorize)$/.test(name)) {
      if (/^\s*[A-Za-z_]/.test(plain.slice(m.index + m[0].length))) found.unread.add(name); // @PreAuthorize(Access.ADMIN)
      continue;
    }
    const kind = /^(?:Secured|RolesAllowed)$/.test(name) ? 'role' : kindOf(name);
    if (!kind) {
      const args = code.slice(m.index + m[0].length, balancedRange(plain, m.index + m[0].length - 1, plain.length)[1]);
      const given = args.length < 200 ? [...args.matchAll(/(['"])([\w:.-]+)\1/g)].map(x => x[2].replace(/^ROLE_/, '')) : [];
      if (given.length) found.calls.set(name, new Set([...(found.calls.get(name) || []), ...given, ...given.map(v => v.toLowerCase())]));
    }
    if (!kind || (kind === 'scope' && !/^(?:require|need|check|has|verify|ensure|with|jwt)\w*scope|^scopes?$|scopes?_?(?:required|guard|check)/i.test(name))) continue;
    const open = m.index + m[0].length - 1;
    const [, close] = balancedRange(plain, open, plain.length);
    const inner = [code.slice(open + 1, close), plain.slice(open + 1, close)];
    if (/^\s*(?:async\b|function\b|\([^()]*\)\s*=>)/.test(inner[1])) continue;
    const values = valuesIn(...inner).map(v => v.replace(/^ROLE_/, ''));
    if (values.length) add(kind, values, kind === 'role');
    else if (/\w/.test(inner[1])) found.unread.add(name); // requireRole(ADMIN)
  }
  // Roles = "Admin", scopes=["read"], { permission: Permission.UserRead }, permission_classes = [IsAdmin]
  for (const m of plain.matchAll(/(?<![\w$.])([A-Za-z_]\w*)\s*(?:=(?![=>])|:(?!:))\s*(?=(['"`[({]|[A-Z]\w*(?:\.|::)))/g)) {
    if (UNRELATED.test(m[1]) || /_classes$/.test(m[1])) continue;
    const kind = kindOf(m[1]);
    if (!kind) continue;
    const from = m.index + m[0].length;
    const to = '[({'.includes(plain[from]) ? balancedRange(plain, from, plain.length)[1] : from + plain.slice(from).search(/[,)\]}\n;]|$/);
    const end = /['"`]/.test(plain[from]) ? code.indexOf(plain[from], from + 1) + 1 : to;
    const values = valuesIn(code.slice(from, end), plain.slice(from, end));
    if (values.length) add(kind, values, kind === 'role');
  }
  // Laravel: 'role:admin|editor', 'can:update,post', 'ability:orders.write'; ASP.NET: RequireAuthorization("Policy")
  for (const m of code.matchAll(/(['"])(role|permission|role_or_permission|can|ability|abilities|scope|scopes):([\w|,.:* -]+)\1/g)) {
    if (m[2] === 'can') add('permission', [m[3].split(',')[0]]);
    else add(/^role/.test(m[2]) ? 'role' : /^scope/.test(m[2]) ? 'scope' : 'permission', m[3].split(m[3].includes('|') ? '|' : ',').map(v => v.trim()), true);
  }
  for (const m of code.matchAll(/\bRequireAuthorization\s*\(\s*"([\w.-]+)"/g)) add('policy', [m[1]]);
  for (const m of code.matchAll(/\bAuthorize\s*\(\s*"([\w.-]+)"/g)) add('policy', [m[1]]);
  // auth.PermListsManage, RoleAdmin: constants, as Go has them
  for (const m of plain.matchAll(/(?<![\w$])(?:\w+\.)?(Perm|Permission|Role|Scope)([A-Z]\w*)\b(?!\s*[(:.])/g)) {
    if (go) add(m[1].startsWith('Perm') ? 'permission' : m[1].toLowerCase(), [m[2]]);
  }
  // requireAdmin, adminOnly
  for (const m of plain.matchAll(/(?<![\w$])([A-Za-z_]\w*)\b/g)) {
    const who = m[1].match(NAMED);
    if (who) add('role', [(who[1] || who[2] || who[3] || 'staff').replace(/_/g, '')]);
    if (!/\b(?:def|function)\s+$/.test(plain.slice(Math.max(0, m.index - 12), m.index))) found.names.add(m[1]);
  }
}

/** Sets `requires` on every route whose declaration names a role, permission, scope or policy. */
export function attachRequirements(routes, filesByRel) {
  const memo = new Map();
  const once = (key, read) => {
    if (!memo.has(key)) {
      try { memo.set(key, read()); } catch { memo.set(key, { list: [], names: new Set(), unread: new Set(), calls: new Map() }); }
    }
    return memo.get(key);
  };
  for (const route of routes) {
    const alone = !route.behind; // what the engine has read in front of the route is not looked for here
    const behind = route.behind || [];
    delete route.behind;
    const { asks } = route; // what Django's view asks for, which stands in another file than the route
    delete route.asks;
    if (route.auth === 'unprotected') continue;
    const file = filesByRel.get(route.file);
    if (!file || !getLines(file).length) continue;
    const own = once(`${route.file}:${route.line}${file.ext === '.py' ? ` ${route.method}` : ''}`, () => readRegions(file, regionsOf(file, route.line, route.method, alone)));
    const readAt = (r) => once(`${r.file.relative}:${r.from}-${r.to}`, () => readRegions(r.file, [[r.from, r.to]]));
    const read = [own, ...behind.filter(r => !r.unsure).map(readAt)];
    const list = route.framework === 'Django' ? [...new Set([...djangoRequirements(route.evidence), ...asks?.list || []])].sort() : [...new Set(read.flatMap(r => r.list))].sort();
    if (list.length) route.requires = list;
    // For `authwarden gate`, in no report: the words around the route, among them its guards, and what a router
    // asks for that may stand in front of it
    Object.defineProperties(route, { names: { value: [...read.map(r => r.names), ...(asks ? [new Set([...asks.unread, ...asks.list.length ? DJANGO_ASKS : []])] : [])] }, unread: { value: [...read.flatMap(r => [...r.unread]), ...asks?.unread || []] }, calls: { value: read.flatMap(r => [...r.calls]) }, perhaps: { value: behind.filter(r => r.unsure).flatMap(r => readAt(r).list) } });
  }
}

/** Whether a text can name a role, permission, scope or policy at all. */
export const mayAsk = (text) => /role|perm|privilege|scope|polic|abilit|authorit|\bcan\b|admin|superuser|staff|owner|moderator|manager|editor/i.test(text);

/**
 * What a file asks for where it guards many routes at once: { requirement: [line, ...] }. Which routes that are is
 * not said; `authwarden gate` uses it to tell a requirement that has moved from one that is gone.
 */
export function askedForMany(file) {
  const out = new Map();
  if (!mayAsk(getCode(file) || '')) return out;
  const skel = getSkeleton(file);
  for (const m of skel.matchAll(/(?:\.|->|::)\s*(?:use|Use|UseMiddleware|group|Group|middleware|include_router|register_blueprint|addHook|before_request|mount|pipe|requestMatchers|antMatchers|mvcMatchers|securityMatcher|MapGroup|layer|route_layer|wrap)\s*\(|\b(?:APIRouter|FastAPI|Blueprint|useGlobalGuards|before_action|pipe_through)\b\s*\(?/g)) {
    const open = m.index + m[0].length - 1;
    const from = startOf(skel, m.index);
    // requestMatchers("/admin/**").hasRole("ADMIN")
    const end = skel[open] === '(' ? balancedRange(skel, open, skel.length)[1] + 1 : open + 1;
    const line = skel.slice(end).search(/[;\n]|$/);
    const text = skel.slice(from, end + line);
    if (/middleware/.test(m[0]) && !/\bgroup\s*\(/.test(text)) continue; // of one route
    const body = text.search(/=>|\bfunction\b|\bfunc\b|\{\s*\n/);
    const { list } = readRegions(file, [[from, body === -1 ? end + line : from + body]]);
    for (const r of list) out.set(r, [...new Set([...(out.get(r) || []), lineAt(skel, m.index)])]);
  }
  return out;
}

const DJANGO_ASKS = ['permission_required', 'user_passes_test'];
/** Django routes stand in urls.py, away from what guards them: the evidence names it. */
function djangoRequirements(evidence = '') {
  const name = (evidence.match(/^(\w+) in (?:permission_classes|get_permissions|DEFAULT_PERMISSION_CLASSES|@)/) || [])[1];
  if (!name || /^(?:IsAuthenticated|IsAuthenticatedOrReadOnly)$/.test(name)) return [];
  if (name === 'IsAdminUser') return ['role:staff'];
  return [`permission:${name}`];
}

const assigned = new WeakMap();
/** The names that a file gives a value, so that a route need not search the file for each of its words */
function assignedIn(file) {
  if (!assigned.has(file)) assigned.set(file, new Set([...getSkeleton(file).matchAll(/(?:^|\n)[ \t]*(?:export\s+)?(?:(?:const|let|var)\s+)?([\w$]+)\s*(?::=|=)/g)].map(m => m[1])));
  return assigned.get(file);
}

/** { list, names, unread }: what the parts of a file ask for, every name in them, and the guards whose values could not be read. */
function readRegions(file, regions) {
  const code = getCode(file);
  const skel = getSkeleton(file);
  const out = new Set();
  const add = (kind, values, oneOf = false) => {
    const clean = [...new Set(values.filter(Boolean).map(v => (kind === 'role' ? v.toLowerCase() : v)))].sort();
    if (!clean.length) return;
    // Any one of several roles is enough; of several scopes each is asked for
    if (oneOf) out.add(`${kind}:${clean.join('|')}`);
    else for (const v of clean) out.add(`${kind}:${v}`);
  };
  const found = { names: new Set(), unread: new Set(), calls: new Map() };
  for (const [from, to] of regions) readRegion(code.slice(from, to), skel.slice(from, to), found, add, file.ext === '.go');
  // const managers = [requireAuth, requireRole('manager')]: the name is used on the route
  for (const name of found.names) {
    if (name.length < 3 || NAMED.test(name) || !assignedIn(file).has(name)) continue;
    const m = new RegExp(`(?:^|\\n)[ \\t]*(?:export\\s+)?(?:(?:const|let|var)\\s+)?${escape(name)}\\s*(?::=|=)\\s*(?=[\\w$[@])`).exec(skel);
    if (!m) continue;
    const from = m.index + m[0].length;
    if (regions.some(([a, b]) => a <= from && from < b)) continue;
    const first = skel.slice(from).search(/[[(\n;]/);
    if (first === -1 || !'[('.includes(skel[from + first])) continue;
    const to = balancedRange(skel, from + first, skel.length)[1] + 1;
    // A function, or a router made with options, is not a list of guards
    if (to - from > 600 || /=>|\bfunction\b|Router|express|FastAPI|require\s*\(/.test(skel.slice(from, to))) continue;
    readRegion(code.slice(from, to), skel.slice(from, to), { ...found, names: new Set() }, add, file.ext === '.go');
  }
  return { list: [...out].sort(), ...found };
}
