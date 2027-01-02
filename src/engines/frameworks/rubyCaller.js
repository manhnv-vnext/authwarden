import { readText } from '../../utils/fileContext.js';

/**
 * Follows Ruby code for a caller who has not signed in: which callbacks end the request, and does it get
 * to the end of the action? The same idea as phpCaller.js, with what is special about Rails: a callback
 * ends the request by rendering, an action goes on after it, and callbacks hand over instance variables.
 *
 * A value is what is known about it for that caller: { truth: true | false | null, nul, why, ... }.
 *   caller    it follows from nobody being signed in, e.g. current_user is nil
 *   choice    the caller can have it either way, e.g. what the request contains or which record it asks for
 *   setting   it depends on the configuration
 *   unsure    it says something about the caller, but what could not be read
 */

const NOBODY = { truth: false, nul: true, why: 'caller' };
const NO = { truth: false, why: 'caller' };
const YES = { truth: true, why: 'caller' };
const UNSURE = { truth: null, why: 'unsure' };
const SETTING = { truth: null, why: 'setting', secret: true };
const FIXED = { truth: true, why: 'setting', secret: true, fixed: true }; // a secret that has to be set
const CHOICE = { truth: null, why: 'choice' };
const SENT = { truth: null, why: 'choice', sent: true };
const THING = { truth: true };
const NIL = { truth: false, nul: true, known: true, v: null };
const REQUEST = { truth: true, type: 'request' };

const CREDENTIAL = /token|api_?key|secret|signature|credential|session|hash|password|digest|hmac|jwt|(?:^|_)key$|uuid|auth_code/i;
/** Columns only somebody who holds the secret can look a record up by; a uuid, a hash or a key may also be its public name */
const SECRET_COLUMN = /token|(?:api|access|auth|private|secret)_?key|secret|signature|credential|password|hmac|jwt|auth_code/i;
const MAYBE_COLUMN = /hash|session|digest|(?:^|_)key$|uuid|^(?:value|code)$/i;
const SENT_AS_KEY = /token|api[-_]?key|secret|signature|authorization|credential|session|bearer/i;
const BUILT_IN_ERROR = /^(?:Exception|\w*Error)$/;
const IDENTITY = /user|admin|login|logged|auth|account|member|customer|employee|staff|person|operator|warden|\bu?id$/i;
/** Tokens that are written into a public web page */
const PUBLIC = /website_token|widget_token|site_?key|publishable|public_(?:key|token|id)|client_id|tracking/i;
const PERSON = /^(?:user|admin|admin_user|member|customer|employee|staff|person|operator|account_user|session|login|identity|principal|actor|current_\w*user)$/;
const ABOUT_CALLER = /auth|permission|(?:^|_)role|is_admin|admin\?|allowed|access|privilege|signed|signature|(?:^|_)token|apikey|api_key|guest|logged|owner|forbid|deny|denied|gate|policy|can_\w+\?|^can\?$/i;
const MAY_STOP = /^(?:authori[sz]e|authenticate|deny|guard|restrict)|^(?:ensure|check|require|requires|assert|verify|validate|must|enforce|confirm|block|reject|protect|limit_to)_?\w*(?:auth|access|permission|role|admin|staff|user|login|logged|sign|token|owner|member|webhook|allowed|key|secret|moderator|account)/i;
const WRITES = /^(?:save!?|update!?|update_attributes?!?|update_columns?|update_all|destroy!?|destroy_all|destroy_by|delete_all|delete_by|create!?|create_or_find_by!?|insert!?|insert_all!?|upsert|upsert_all|increment!|decrement!|toggle!|touch|find_or_create_by!?|first_or_create!?|perform_later|perform_async|deliver_later|deliver_now|purge|purge_later|enqueue|soft_delete!?|discard!?)$/;
const FIRST = /^(?:find|find!|find_by|find_by!|find_by_\w+|find_sole_by|first|first!|last|take|take!|sole|exists\?|any\?|none\?|empty\?|count|size|pluck|pick|all|to_a|ids|find_each|each|map)$/;
const ONCE = /^(?:transaction|with_lock|synchronize|tap|then|yield_self|with_locale|use_zone|instrument|measure|benchmark|with_scope|connected_to|silence|with_options|unscoped|ignored|with|with_tenant|cache_if|execute|span|in_span|with_indifferent_access|skip_bullet|uncached|not_to_exceed)$/;
const SETTINGS = /^(?:ENV|SETTINGS|CONFIG|Settings?|Config|AppConfig|Figaro|Chamber|GlobalConfig\w*|\w*SiteSettings?|\w*Settings?|\w*Config(?:uration|Service)?)$/;
const SIGNED = /^(?:verified\?|valid_signature\?|signature_valid\?|signature_verified\?|verify_signature\??)$/;
const STATUS = { bad_request: 400, unauthorized: 401, payment_required: 402, forbidden: 403, not_found: 404, method_not_allowed: 405, not_acceptable: 406, conflict: 409, gone: 410, unprocessable_entity: 422, unprocessable_content: 422, locked: 423, too_many_requests: 429, internal_server_error: 500, not_implemented: 501, bad_gateway: 502, service_unavailable: 503 };
const WORTH_READING = /auth|user|raise|render|redirect|head\b|permission|token|session|cookie|allow|current|role|guard|signature|secret|key|login|admin|staff|member|account|policy|warden|ensure|require|verify|yield|super|can_|deny|forbid|access/i;
const LEAVES = /^(?:raise|render|redirect_to|redirect_back|head|fail)$/;

const not = (v) => ({ truth: v.truth === null ? null : !v.truth, why: v.why, weak: v.weak, asked: v.asked });
const weaker = (a, b) => ['unsure', 'unset', 'setting', 'scoped'].find(x => a === x || b === x) || null;
/**
 * What has to hold outside the request for a way through the code: null for nothing, or a list of
 * alternatives, each a Map(condition -> [held, kind]). `return unless ENV['X']; head 401` can be passed
 * while X is not set. When it can be passed either way, nothing has to hold.
 */
const under = (doubt, kind, key, held) => {
  const terms = (doubt || [new Map()]).filter(t => !t.has(key) || t.get(key)[0] === held).map(t => new Map(t).set(key, [held, kind]));
  return terms.length ? terms : doubt;
};
const anyOf = (doubts) => {
  if (doubts.some(d => !d)) return null;
  const terms = doubts.flat().map(t => new Map(t));
  const within = (u, t, but) => [...u].every(([k, [held]]) => k === but || t.get(k)?.[0] === held);
  for (let changed = true; changed;) {
    changed = false;
    for (let i = 0; i < terms.length; i++) for (let j = 0; j < terms.length; j++) {
      if (i === j || !terms[i] || !terms[j]) continue;
      const [t, u] = [terms[i], terms[j]];
      if (within(u, t)) { terms.splice(i, 1); i = -1; changed = true; break; }
      const k = [...t.keys()].find(x => u.has(x) && u.get(x)[0] !== t.get(x)[0] && within(u, t, x));
      if (k !== undefined) { t.delete(k); changed = true; if (!t.size) return null; }
    }
  }
  return terms.slice(0, 12);
};
const kindOf = (doubts) => doubts.flat().flatMap(t => [...t.values()].map(x => x[1])).reduce((a, b) => weaker(a, b), null);
const asks = (v) => Boolean(v.asked) || v.why === 'caller';
const camel = (s) => s.replace(/(?:^|_)([a-z0-9])/g, (_, c) => c.toUpperCase());
export const singular = (s) => (/ies$/.test(s) ? s.replace(/ies$/, 'y') : /(?:ss|x|ch|sh)es$/.test(s) ? s.replace(/es$/, '') : /(?:ss|us|is)$/.test(s) ? s : s.replace(/s$/, ''));
export const nameIn = (v) => (v?.known && typeof v.v === 'string' ? v.v : null);

/** A path ended here. Its outcome is { kind: 'stop' | 'return' | 'next' | 'break' | 'halted' | 'pass', value, st }. */
class Leave { constructor(outcome) { this.outcome = outcome; } }

export function createRubyCaller(ruby, { extraAuth = null, gems = new Set(), scopes = new Set(), rack = false } = {}) {
  // st = { file, cls, owner, self, vars, iv, req, doubt, asked, decided, wrote, after, performed, signedIn, set,
  //        depth, route, budget, out, method, given, block, macro }
  // How often a request has ended, or may have: ways that all lead back without that have nothing to tell apart
  let ended = 0;
  let turnedAway = 0; // answers with 401, and 403 in a filter: whoever writes that is asking who the caller is
  const child = (st) => ({ ...st, mark: ended, vars: new Map(st.vars), iv: new Map(st.iv), req: new Map(st.req), set: new Set(st.set) });
  const fresh = (file, cls, route, more = {}) => ({ file, cls, owner: cls, self: null, vars: new Map(), iv: new Map(), req: new Map(), doubt: null, asked: false, decided: false, wrote: null, after: null, performed: null, signedIn: false, set: new Set(), depth: 0, route, budget: { n: 0 }, out: [], method: null, given: null, block: null, macro: null, ...more });
  const leave = (kind, st, value = NIL, more = {}) => { if (kind === 'stop') ended++; throw new Leave({ kind, value, st: { ...st }, ...more }); };
  /** Nobody gets past this point: an exception because nobody is signed in, or nil.something */
  const stop = (st, how) => { st.asked = true; return leave('stop', st, NIL, { how }); };

  // ── the classes of an object ──
  const lines = new Map();
  /** The class itself, what it includes and its parents, in the order in which Ruby looks for a method */
  const ancestors = (cls) => {
    if (!cls) return { list: [], outside: [] };
    if (lines.has(cls)) return lines.get(cls);
    const line = { list: [], outside: [] };
    lines.set(cls, line);
    const add = (c, depth) => {
      if (!c || depth > 12 || line.list.includes(c)) return;
      const mixed = (word) => c.calls.filter(x => x.e.name === word && !x.e.obj).flatMap(x => x.e.args).filter(a => a.e.k === 'const').reverse();
      for (const m of mixed('prepend')) { const k = ruby.classOf(m.e.v, c.scopes, c.file); if (k) add(k, depth + 1); }
      line.list.push(c);
      for (const m of mixed('include')) { const k = ruby.classOf(m.e.v, c.scopes, c.file); if (k) add(k, depth + 1); else line.outside.push(m.e.v); }
      if (c.parent) {
        const name = c.parent.k === 'const' ? c.parent.v : null;
        const k = name && ruby.classOf(name, c.parent.top ? [] : c.scopes.slice(0, -1), c.file);
        if (k && k !== c) add(k, depth + 1); else line.outside.push(name || '?');
      }
    };
    add(cls, 0);
    return line;
  };
  /** The class above this one; what is prepended to a class comes before it in the list */
  const parentOf = (cls) => { const { list } = ancestors(cls); return list.slice(list.indexOf(cls) + 1).find(c => c.kind === 'class') || null; };
  const methodOf = (cls, name, after = null) => {
    let { list } = ancestors(cls);
    if (after) list = list.slice(list.indexOf(after) + 1);
    for (const c of list) { const m = c.methods.get(name); if (m) return m; }
    return null;
  };
  const extended = (c) => c.calls.filter(x => x.e.name === 'extend').flatMap(x => x.e.args).filter(a => a.e.k === 'const').map(a => ruby.classOf(a.e.v, c.scopes, c.file)).filter(Boolean);
  const classMethodOf = (cls, name) => {
    for (const c of ancestors(cls).list) {
      const m = c.own.get(name) || (c.kind === 'module' && c === cls && c.calls.some(x => x.e.name === 'module_function' || (x.e.name === 'extend' && x.e.args[0]?.e.k === 'self')) && c.methods.get(name));
      if (m) return m;
      for (const x of extended(c)) { const n = methodOf(x, name); if (n) return n; }
    }
    return null;
  };
  /** Instance variables of classes, and class_attribute */
  const classIv = new Map();
  const ivOf = (cls) => { if (!classIv.has(cls)) classIv.set(cls, new Map()); return classIv.get(cls); };
  const attributeOf = (cls, name) => { for (const c of ancestors(cls).list) { const v = classIv.get(c)?.get(`.${name}`); if (v) return v; } return null; };
  const constantOf = (name, st) => {
    const parts = name.split('::');
    const last = parts.pop();
    const where = parts.length ? [ruby.classOf(parts.join('::'), st.owner?.scopes, st.file)] : [...(st.owner?.scopes || []).map(s => ruby.classAt(s, st.file)).reverse(), ...ancestors(st.owner).list];
    for (const c of where) if (c?.consts.has(last)) return { e: c.consts.get(last), cls: c };
    return null;
  };

  // ── running code ──
  /** Runs a list and gives the value of its last expression, or undefined when its end is not reached. */
  const run = (list, st) => {
    let v = NIL;
    for (const [i, e] of list.entries()) {
      const was = st.performed;
      try { v = value(e, st); } catch (err) {
        if (!(err instanceof Leave)) throw err;
        if (err.outcome) st.out.push(err.outcome);
        return undefined;
      }
      // status 401 unless current_user; json Order.all: what comes next is sent all the same
      if (st.performed?.open && st.performed !== was && i < list.length - 1 && e.name !== 'status') st.performed = { ...st.performed, open: false, went: true, refused: false };
    }
    return v;
  };
  /** The same for code that runs for sure: when it does not get to the end, neither does what is around it. */
  const here = (list, st) => { const v = run(list, st); if (v === undefined) throw new Leave(null); return v; };
  const branch = (list, st) => ({ st, v: run(list, st) });

  const combine = (a, b, c = CHOICE) => {
    if (a.nul && b.nul) return a.why === 'caller' ? a : b;
    if (a === b || (a.truth === b.truth && a.nul === b.nul && a.v === b.v && a.cls === b.cls && a.type === b.type)) return a;
    return { truth: a.truth === b.truth ? a.truth : null, nul: a.nul && b.nul, sent: c.why !== 'unsure' && (a.sent || b.sent), anybody: a.anybody || b.anybody, secret: a.secret || b.secret, fixed: a.fixed && b.fixed, of: a.of || b.of, cls: a.nul ? b.cls : b.nul || a.cls === b.cls ? a.cls : null, iv: a.nul ? b.iv : b.nul ? a.iv : null, why: [a, b, c].some(x => x.why === 'unsure' || x.why === 'caller') ? 'unsure' : [a, b, c].some(x => x.why === 'setting') ? 'setting' : 'choice' };
  };
  /** The session keys the project fills with somebody at the sign-in: session[:u] = user.session_token */
  let filled = null;
  const signInKeys = () => {
    filled ??= new Set(ruby.files.flatMap(f => [...readText(f).matchAll(/\bsession\[:(\w+)\]\s*=\s*@?\w*(?:user|admin|member|account|customer|person)\w*\.(?:id|\w*token)\b/g)].map(m => m[1])));
    return filled;
  };
  const mergeMaps = (maps, over) => {
    const out = new Map(maps[0]);
    for (const m of maps.slice(1)) {
      for (const [k, v] of m) { const w = out.get(k); if (w !== v) out.set(k, combine(w || NIL, v, over)); }
      for (const [k, w] of out) if (!m.has(k)) out.set(k, combine(w, NIL, over));
    }
    return out;
  };
  /** Goes on with what is known on every way that leads here. `what` are the maps the ways share with st. */
  const merge = (st, branches, what = ['vars', 'iv', 'req'], over = undefined) => {
    const asked = branches.some(b => b.st.asked);
    let live = branches.filter(b => b.v !== undefined);
    // One way has answered the request and the other has not: they are not the same any more
    const done = live.filter(b => b.st.performed && !st.performed);
    if (done.length && done.length < live.length) {
      for (const b of done) st.out.push({ kind: 'halted', value: b.v, st: { ...b.st } });
      live = live.filter(b => !done.includes(b));
    }
    // One way refuses, the other one shows the page: both answers count
    if (!st.performed && live.length > 1 && live.every(b => b.st.performed)) {
      const kind = ({ st: { performed: p } }) => (p.refused ? 2 : p.missing || p.vague ? 1 : 0);
      const most = Math.max(...live.map(kind));
      for (const b of live) if (kind(b) < most) st.out.push({ kind: 'halted', value: b.v, st: { ...b.st } });
      live = live.filter(b => kind(b) === most);
    }
    st.asked = st.asked || asked;
    if (!live.length) throw new Leave(null);
    for (const k of what) st[k] = live.length === 1 ? live[0].st[k] : mergeMaps(live.map(b => b.st[k]), over);
    if (what.includes('vars')) st.set = new Set([...live[0].st.set].filter(x => live.every(b => b.st.set.has(x))));
    st.performed = live[0].st.performed;
    st.after = live.map(b => b.st.after).find(Boolean) || null;
    st.wrote = live.map(b => b.st.wrote).find(Boolean) || null;
    st.signedIn = live.every(b => b.st.signedIn);
    if (branches.some(b => b.st.mark !== ended)) st.doubt = anyOf(live.map(b => b.st.doubt));
    return live.map(b => b.v).reduce((a, b) => combine(a, b, over));
  };
  /** It may be refused here, but whether it is could not be read */
  const perhaps = (st, kind, key) => { ended++; st.doubt = under(st.doubt, kind, key, true); };
  const doubtOf = (c) => (c.weak ? 'unset' : c.why === 'unsure' || c.why === 'setting' ? c.why : null);

  const leaves = (list) => { const e = list?.[list.length - 1]; return Boolean(e) && (e.k === 'return' || (e.k === 'call' && LEAVES.test(e.name)) || (e.k === 'bin' && e.r.k === 'return')); };
  /** Code that does not run: what it would have set is nil, if nothing else has set it */
  const leftOut = (n, why, st) => {
    if (n.k === 'bin') { leftOut(n.l, why, st); leftOut(n.r, why, st); }
    if (n.k !== 'assign' || n.op !== '=') return;
    const map = n.l.k === 'ivar' ? st.iv : n.l.k === 'call' && !n.l.obj ? st.vars : null;
    if (map && !map.has(n.l.name)) map.set(n.l.name, why === 'caller' ? NOBODY : NIL);
  };
  const conditional = (cond, then, other, st) => {
    const c = value(cond, st);
    if (asks(c)) st.asked = true;
    if (c.truth !== null && !c.weak) {
      learn(cond, c.truth, st);
      // @app = token.owner if token: without the token, @app is nil
      for (const n of (c.truth ? other : then) || []) leftOut(n, c.why, st);
      const was = st.decided;
      if (c.why === 'caller') st.decided = true;
      const v = here((c.truth ? then : other) || [], st);
      st.decided = was || (c.why === 'caller' && leaves(c.truth ? other : then) ? 'after' : false);
      return c.why === 'caller' && !(c.truth ? then : other)?.length ? NOBODY : v;
    }
    const yes = child(st);
    const no = child(st);
    learn(cond, true, yes);
    learn(cond, false, no);
    const doubt = doubtOf(c);
    // The comparison only fails to refuse while the secret is not set
    if (c.weak) { const [right, wrong] = c.truth ? [yes, no] : [no, yes]; wrong.doubt = under(st.doubt, doubt, condKey(cond)[0], true); right.decided = true; } else if (doubt) { const [key, held] = condKey(cond); yes.doubt = under(st.doubt, doubt, key, held); no.doubt = under(st.doubt, doubt, key, !held); }
    // What is set for a caller that may have been recognised is not simply what the caller sent
    const before = turnedAway;
    const ways = [branch(then || [], yes)];
    const first = turnedAway > before;
    ways.push(branch(other || [], no));
    const second = turnedAway > before && !first;
    if (rack && !doubt && !c.weak && (first || second)) { const [key, held] = condKey(cond); const past = ways[first ? 1 : 0].st; past.asked = true; past.doubt = under(past.doubt, 'unsure', key, first ? !held : held); }
    return merge(st, ways, undefined, c.why === 'unsure' ? UNSURE : undefined);
  };
  /** Runs the block of a call: for sure, or perhaps not at all (each, if there is nothing to go through) */
  const runBlock = (fn, args, st, surely = true) => {
    const inner = child(st);
    inner.out = [];
    bind(fn.fn.params || [], { pos: args, kw: new Map() }, inner);
    if (!fn.fn.params) { inner.vars.set('it', args[0] || CHOICE); inner.vars.set('_1', args[0] || CHOICE); }
    const v = run(fn.fn.body, inner);
    const ways = [{ st: inner, v }];
    for (const o of inner.out) if (o.kind === 'next' || o.kind === 'break') ways.push({ st: o.st, v: o.value }); else st.out.push(o);
    if (!surely) ways.push({ st: child(st), v: NIL });
    return merge(st, ways);
  };
  /** Calls a lambda or a block that was made earlier */
  const invoke = (fn, args, st) => {
    if (fn.type === 'pass') return leave('pass', st);
    if (!fn.fn) return CHOICE; // &:name
    if (!fn.env || fn.env === st || fn.env.vars === st.vars) return runBlock(fn, args.pos, st);
    return enter({ name: null, params: fn.fn.params || [], body: fn.fn.body, cls: fn.env.owner, file: fn.env.file }, args, st, { cls: fn.env.cls, self: fn.env.self, same: fn.env.cls === st.cls, vars: fn.env.vars, block: fn.env.block });
  };

  const bind = (params, args, st) => {
    const names = params.filter(p => !p.splat && !p.key);
    let n = 0;
    const kw = new Map(args.kw);
    // def show(options = {}) called with show(id: 1)
    const pos = [...args.pos];
    if (kw.size && !params.some(p => p.key || p.splat === '**' || p.splat === '...') && names.length > pos.length) { pos.push({ truth: true, map: new Map(kw), known: true }); kw.clear(); }
    const after = names.length - params.slice(0, params.findIndex(p => p.splat === '*') + 1 || 0).filter(p => !p.splat && !p.key).length;
    for (const p of params) {
      let v;
      if (p.items) { const x = pos[n++]; bind(p.items, { pos: x?.items || [], kw: new Map() }, st); continue; }
      if (p.splat === '*') { const until = Math.max(n, pos.length - (params.some(x => x.splat === '*') ? after : 0)); v = { truth: true, items: pos.slice(n, until), known: !args.more }; n = until; } else if (p.splat === '**') { v = { truth: true, map: new Map(kw), known: !args.more }; } else if (p.splat === '&') v = args.block || NIL;
      else if (p.splat === '...') { st.vars.set('...', { ...args, pos: pos.slice(n), kw }); continue; } else if (p.key) { v = kw.get(p.name) ?? (args.more ? CHOICE : p.value ? value(p.value, st) : CHOICE); kw.delete(p.name); } else { v = pos[n++]; v = v ?? (p.value && !args.more ? value(p.value, st) : CHOICE); }
      st.vars.set(p.name, v);
    }
  };

  /** Runs a method of the project. */
  const enter = (method, args, st, { cls = st.cls, self = null, same = true, iv = null, vars = null, block = args.block || null, macro = null } = {}) => {
    if (st.depth > 9 || ++st.budget.n > 400) return UNSURE;
    const inner = { ...st, mark: ended, whole: null, file: method.file || method.cls?.file || st.file, cls, owner: method.cls || cls, self, vars: new Map(vars || []), iv: same ? new Map(st.iv) : iv || new Map(), req: new Map(st.req), asked: false, set: new Set(same ? [...st.set].filter(x => x[0] === '@') : []), depth: st.depth + 1, out: [], method: method.name || st.method, given: args, block, macro };
    const ways = [];
    try { bind(method.params, args, inner); } catch (err) { if (!(err instanceof Leave)) throw err; if (err.outcome) st.out.push(err.outcome); throw new Leave(null); }
    const v = run(method.body, inner);
    ways.push({ st: inner, v });
    for (const o of inner.out) if (o.kind === 'return' || o.kind === 'next') ways.push({ st: o.st, v: o.value }); else st.out.push(o);
    // Nothing reached the end, and what ended it is on the list already
    return merge(st, ways, same ? ['iv', 'req'] : ['req']);
  };
  const worth = new Map();
  const worthReading = (m) => { if (!worth.has(m)) worth.set(m, (m.end ?? m.at + 2000) - m.at < 250 || WORTH_READING.test((m.cls ? readText(m.cls.file) : '').slice(m.at, m.end ?? m.at + 2000).replace(/^def\s+\S+/, ''))); return worth.get(m); };
  const telling = (args) => [...args.pos, ...args.kw.values()].some(a => a.type || a.fn || a.sent || a.who || (a.nul && a.why === 'caller') || a.iv || a.why === 'unsure') || Boolean(args.block);

  /** A method of `cls` on the object itself (same) or on another object of the project */
  const ownMethod = (m, args, st, how = {}) => {
    if (!worthReading(m) && !telling(args) && !how.self?.who) return CHOICE;
    const v = enter(m, args, st, how);
    return v.truth === null && v.why === 'choice' && ABOUT_CALLER.test(m.name) && !args.pos.some(a => a.sent) && !v.sent ? { ...v, why: 'unsure' } : v;
  };

  // ── what conditions teach ──
  const keyOf = (e) => e.k === 'ivar' ? e.name : e.k === 'assign' ? keyOf(e.l) : e.k === 'const' ? e.v : e.k === 'str' || e.k === 'sym' ? `:${e.v}` : e.k === 'idx' ? `${keyOf(e.obj)}[${e.args.map(a => keyOf(a.e))}]` : e.k === 'call' ? `${e.obj ? `${keyOf(e.obj)}.` : ''}${e.name}(${e.args.map(a => keyOf(a.e))})` : `${e.k}@${e.at}`;
  /** The condition without the negations around it, and whether it holds then */
  const condKey = (cond, held = true) => (cond.k === 'un' && cond.op === '!' ? condKey(cond.e, !held) : [keyOf(cond), held]);
  /** if secret.present?: inside, the secret is known to be set */
  const learn = (cond, held, st) => {
    if (cond.k === 'un' && cond.op === '!') return learn(cond.e, !held, st);
    if (cond.k === 'bin' && ((held && cond.op === '&&') || (!held && cond.op === '||'))) { learn(cond.l, held, st); learn(cond.r, held, st); return; }
    if (cond.k === 'call' && cond.obj && /^(?:blank\?|nil\?|empty\?)$/.test(cond.name)) return learn(cond.obj, !held, st);
    if (cond.k === 'call' && cond.obj && /^(?:present\?|presence)$/.test(cond.name)) return learn(cond.obj, held, st);
    if (held) { st.set.add(keyOf(cond)); if (cond.k === 'assign') st.set.add(keyOf(cond.r)); }
  };
  const isSet = (e, st) => st.set.has(keyOf(e)) || (e.k === 'call' && e.obj && /^(?:to_s|strip|presence)$/.test(e.name) && isSet(e.obj, st));

  const assign = (target, v, st) => {
    switch (target.k) {
      case 'call':
        if (!target.obj) { st.vars.set(target.name, v); st.set.delete(keyOf(target)); return; }
        {
          const o = value(target.obj, st);
          if (rack && o.type === 'response' && target.name === 'status') { const s = statusOf(v); st.req.set('status', v); if (s >= 400) onlyStatus(st, s, target.at); return; }
          if (o.nul && o.why === 'caller' && !target.safe) stop(st, 'NoMethodError');
          const setter = !o.current && o.klass && classMethodOf(o.klass, `${target.name}=`);
          if (o.current) st.req.set(`Current.${target.name}`, v);
          else if (setter) ownMethod(setter, { pos: [v], kw: new Map() }, st, { cls: o.klass, self: { truth: true, klass: o.klass }, same: false, iv: ivOf(o.klass) });
          else if (target.obj.k === 'self' && st.self?.klass) ivOf(st.self.klass).set(`.${target.name}`, v);
          else if (target.obj.k === 'self' || o.iv) {
            const cls = o.cls || st.cls;
            const m = methodOf(cls, `${target.name}=`);
            if (m) ownMethod(m, { pos: [v], kw: new Map() }, st, o.iv ? { cls, self: o, same: false, iv: o.iv } : {}); else (o.iv || st.iv).set(`@${target.name}`, v);
          }
        }
        return;
      case 'ivar': (target.name.startsWith('@@') ? ivOf(st.owner) : st.iv).set(target.name, v); st.set.delete(target.name); return;
      case 'mlhs': target.items.forEach((t, i) => assign(t, v.items?.[i] || (v.nul ? NIL : { ...CHOICE, why: v.why || 'choice', sent: v.sent }), st)); return;
      case 'idx': {
        const o = value(target.obj, st);
        const key = target.args[0] ? nameIn(value(target.args[0].e, st)) : null;
        if (o.type === 'session' && key) st.req.set(`session.${key}`, v);
        else if (o.map && key) o.map.set(key, v);
        return;
      }
      default:
    }
  };

  // ── values ──
  const value = (e, st) => {
    switch (e?.k) {
      case 'nil': return NIL;
      case 'guest': return NOBODY;
      case 'true': return { truth: true, known: true, v: true };
      case 'false': return { truth: false, known: true, v: false };
      case 'self': return st.self || { truth: true, cls: st.cls, me: true };
      case 'num': return { truth: true, known: true, v: e.v };
      case 'sym': case 'str': {
        if (!e.parts) return { truth: true, known: true, v: e.v };
        const parts = e.parts.map(p => (typeof p === 'string' ? { truth: true, known: true, v: p } : value(p, st)));
        const secret = parts.find(p => p.secret);
        const inside = secret && e.parts[parts.indexOf(secret)];
        return { truth: true, sent: parts.some(p => p.sent), known: parts.length > 0 && parts.every(p => p.known && p.v !== null), v: parts.map(p => p.v).join(''), ...(secret ? { secret: true, why: 'setting', fixed: secret.fixed || isSet(inside, st), soft: !secret.fixed && !isSet(inside, st) } : {}) };
      }
      case 're': return { truth: true, re: e.v };
      case 'arr': {
        const items = [];
        let known = !e.unread;
        for (const x of e.items) { const v = value(x.k === 'splat' ? x.e : x, st); if (x.k === 'splat') { if (v.items) items.push(...v.items); else known = false; } else items.push(v); }
        return { truth: true, items, known, sent: items.some(v => v.sent), secret: items.some(v => v.secret), fixed: items.every(v => v.fixed || !v.secret) };
      }
      case 'hash': return hash(e.items, st);
      case 'lambda': return { truth: true, fn: e, env: st };
      case 'ivar': {
        const v = (e.name.startsWith('@@') ? ivOf(st.owner) : st.iv).get(e.name);
        return v || (st.self?.klass ? { truth: false, nul: true } : /^@_?(?:current_\w+|user|admin|member|staff)$/.test(e.name) ? UNSURE : CHOICE);
      }
      case 'gvar': return CHOICE;
      case 'const': return constant(e, st);
      case 'range': return THING;
      case 'splat': return value(e.e, st);
      case 'seq': return here(e.body, st);
      case 'def': case 'class': case 'module': case 'sclass': case 'alias': case 'unread': return CHOICE;
      case 'defined': return e.e.k === 'ivar' ? (st.iv.has(e.e.name) ? { truth: true, why: st.iv.get(e.e.name).why } : { truth: false, known: true }) : e.e.k === 'super' ? { truth: null, why: 'choice' } : CHOICE;
      case 'assign': return assignment(e, st);
      case 'un': {
        const v = value(e.e, st);
        return e.op === '!' ? not(v) : e.op === '-' && v.known ? { ...v, v: -v.v } : CHOICE;
      }
      case 'bin': return binary(e, st);
      case 'if': return conditional(e.cond, e.then, e.other, st);
      case 'case': return choose(e, st);
      case 'loop': {
        if (e.head) value(e.head, st);
        for (const t of e.as || []) assign(t, CHOICE, st);
        return runBlock({ fn: { params: [], body: e.body } }, [], st, false);
      }
      case 'begin': return attempt(e, st);
      case 'return': {
        const v = e.e ? value(e.e, st) : NIL;
        return leave('return', st, st.decided && v.truth !== null && !v.why ? { ...v, why: 'caller' } : v); // return false unless user
      }
      case 'next': return leave('next', st, e.e ? value(e.e, st) : NIL);
      case 'break': return leave('break', st, e.e ? value(e.e, st) : NIL);
      case 'yield': {
        const args = argsOf(e, st);
        return st.block ? invoke(st.block, args, st) : CHOICE;
      }
      case 'super': {
        const args = e.args.length || e.paren ? argsOf(e, st) : st.given || { pos: [], kw: new Map() };
        const m = st.self?.klass ? null : methodOf(st.cls, st.method, st.owner);
        if (m) return ownMethod(m, args, st, st.self ? { cls: st.cls, self: st.self, same: true } : {});
        if (st.macro) return CHOICE;
        return st.method === 'initialize' || st.method?.endsWith('=') ? THING : helper(st.method || '', args, st, e) || outside(st.method || '', args, st);
      }
      case 'idx': return element(e, st);
      case 'call': return call(e, st);
      default: return CHOICE;
    }
  };
  const hash = (items, st) => {
    const map = new Map();
    let known = true;
    for (const a of items) {
      const v = value(a.e, st);
      if (a.splat) { if (v.map) for (const [k, x] of v.map) map.set(k, x); if (!v.map || !v.known) known = known && v.nul === true; continue; }
      const key = a.key ?? (a.keyE ? value(a.keyE, st).v : null);
      if (key === null || key === undefined) known = false; else map.set(String(key), v);
    }
    const all = [...map.values()];
    return { truth: true, map, known, sent: all.some(v => v.sent) };
  };
  const argsOf = (e, st) => {
    const out = { pos: [], kw: new Map(), more: false, block: null, nodes: e.args };
    for (const a of e.args) {
      if (a.pass) { const v = a.e.k === 'nil' ? st.block : a.e.k === 'sym' ? { truth: true, each: a.e.v } : value(a.e, st); if (v) out.block = v.fn || v.type === 'pass' || v.each ? v : null; continue; }
      if (a.splat === '...') { const g = st.vars.get('...'); if (g) { out.pos.push(...g.pos); for (const [k, v] of g.kw) out.kw.set(k, v); out.block = g.block; } else out.more = true; continue; }
      const v = value(a.e, st);
      if (a.splat === '*') { if (v.items) out.pos.push(...v.items); if (!v.items || !v.known) out.more = true; } else if (a.splat === '**') { if (v.map) for (const [k, x] of v.map) out.kw.set(k, x); if ((!v.map || !v.known) && !v.nul) out.more = true; } else if (a.key !== undefined) out.kw.set(a.key ?? '?', v);
      else out.pos.push(v);
    }
    if (e.block) out.block = { truth: true, fn: e.block, env: st };
    return out;
  };
  const constant = (e, st) => {
    if (e.of) return CHOICE;
    if (e.v === 'Current' || /::Current$/.test(e.v)) return { truth: true, current: true, klass: ruby.classOf(e.v, st.owner?.scopes, st.file), name: 'Current' };
    const c = constantOf(e.v, st);
    if (c && st.depth < 9) {
      const inner = fresh(c.cls.file, c.cls, null, { self: { truth: true, klass: c.cls }, depth: st.depth + 1, budget: st.budget });
      const v = run([c.e], inner);
      return v ? { ...v, constant: true } : CHOICE;
    }
    const klass = ruby.classOf(e.v, e.top ? [] : st.owner?.scopes, st.file);
    if (klass?.parent && /(?:^|::)CurrentAttributes$/.test(klass.parent.v || '')) return { truth: true, current: true, klass, name: e.v };
    return { truth: true, klass, name: e.v, constant: true };
  };

  const assignment = (e, st) => {
    if (e.op === '=') { const v = value(e.r, st); assign(e.l, v, st); return v; }
    if (e.op === '||=' || e.op === '&&=') {
      const unset = e.l.k === 'ivar' && !st.iv.has(e.l.name) && !e.l.name.startsWith('@@');
      const known = e.l.k === 'call' && !e.l.obj && !st.vars.has(e.l.name);
      const old = unset || known ? NIL : value(e.l, st);
      const or = e.op === '||=';
      if (old.truth !== null) {
        if (old.truth === or) return old;
        const v = value(e.r, st);
        const now = or && old.why === 'caller' && v.truth ? { ...v, who: true } : v;
        assign(e.l, now, st);
        return now;
      }
      const inner = child(st);
      const v = run([{ ...e, op: '=' }], inner);
      return merge(st, [{ st: inner, v }, { st: child(st), v: { ...old, truth: or } }]);
    }
    const v = value(e.r, st);
    const old = value(e.l, st);
    assign(e.l, { truth: true, sent: v.sent || old.sent, secret: v.secret || old.secret }, st);
    return THING;
  };

  const choose = (e, st) => {
    if (!e.e) return e.whens.length ? conditional(e.whens[0].conds.reduce((l, r) => ({ k: 'bin', op: '||', at: l.at, l, r })), e.whens[0].body, [{ ...e, whens: e.whens.slice(1) }], st) : here(e.other || [], st);
    const on = value(e.e, st);
    if (asks(on)) st.asked = true;
    const ways = [];
    const key = keyOf(e.e);
    for (const w of e.whens) {
      const cs = w.conds ? w.conds.map(c => (c.k === 'splat' ? CHOICE : c.k === 'nil' ? { truth: on.nul ? true : on.truth === true ? false : null, why: on.why } : c.k === 'const' && on.nul ? { truth: false, why: on.why } : equal(value(c, st), on, c, e.e, st))) : [CHOICE];
      if (cs.every(c => c.truth === false && !c.weak)) continue;
      const b = child(st);
      const doubt = cs.map(doubtOf).find(Boolean);
      if (doubt) b.doubt = under(st.doubt, doubt, `${key}===${w.conds?.map(keyOf)}`, true);
      if (on.why === 'caller') b.decided = true;
      if (!ways.length && cs.some(c => c.truth === true && !c.weak)) { Object.assign(st, { decided: b.decided }); return here(w.body, st); }
      ways.push(branch(w.body, b));
      if (cs.some(c => c.truth === true && !c.weak)) return merge(st, ways);
    }
    const rest = child(st);
    if (on.why === 'unsure' || on.why === 'setting') for (const w of e.whens) rest.doubt = under(rest.doubt, on.why, `${key}===${w.conds?.map(keyOf)}`, false);
    ways.push(branch(e.other || [], rest));
    return merge(st, ways);
  };

  /** begin ... rescue ... end */
  const attempt = (e, st) => {
    const inner = child(st);
    inner.out = [];
    let v = run(e.body, inner);
    if (v !== undefined && e.other) v = run(e.other, inner);
    /** Whether a rescue gets what was raised: 'yes' | 'no' | 'maybe' when the classes are not in the project */
    const catches = (r, o) => {
      const all = r.types.map(t => gets(t, o));
      return !all.length || all.includes('yes') ? 'yes' : all.includes('maybe') ? 'maybe' : 'no';
    };
    const gets = (t, o) => {
      const name = t.k === 'const' ? t.v : '';
      if (!name || /^(?:StandardError|Exception)$/.test(name) || !o.how) return 'yes';
      const a = name.split('::').pop();
      const b = o.how.split('::').pop();
      const klass = ruby.classOf(name, st.owner?.scopes, st.file);
      const raised = o.how === '?' ? null : ruby.classOf(o.how, o.scopes, o.file);
      if (raised) {
        const { list, outside } = ancestors(raised);
        if (klass ? list.includes(klass) : outside.some(x => x.split('::').pop() === a)) return 'yes';
        // a class of the project is not above one that comes from outside
        return klass || outside.every(x => BUILT_IN_ERROR.test(x)) ? 'no' : 'maybe';
      }
      if (a === b || (o.how.startsWith('JWT') && /JWT|Decode|Verif|Expired/.test(name)) || (/^(?:RecordNotFound)$/.test(b) && /NotFound|ActiveRecordError/.test(a)) || (o.how === '?' && /auth|token|invalid|error|expired|verif|signature/i.test(a))) return 'yes';
      if (o.how === '?') return 'maybe';
      return klass || (BUILT_IN_ERROR.test(o.how) && o.how !== 'RuntimeError') || name.split('::')[0] !== o.how.split('::')[0] ? (a === 'RuntimeError' && !BUILT_IN_ERROR.test(o.how) ? 'maybe' : 'no') : 'maybe';
    };
    const ways = [{ st: inner, v }];
    const caught = new Map();
    for (const o of inner.out) {
      let sure = false;
      if (o.kind === 'stop') for (const r of e.rescues) {
        const how = catches(r, o);
        if (how === 'no') continue;
        sure = how === 'yes';
        caught.set(r, [...(caught.get(r) || []), sure ? o : { ...o, st: { ...o.st, doubt: under(o.st.doubt, 'unsure', `rescue@${e.at}`, true) } }]);
        if (sure) break;
      }
      if (!sure) st.out.push(o);
    }
    for (const [r, os] of caught) {
      const b = child(st);
      b.asked = b.asked || os.some(o => o.st.asked);
      b.decided = b.decided || os.some(o => o.st.asked);
      b.doubt = anyOf(os.map(o => o.st.doubt));
      if (r.name) assign(r.name, { truth: true }, b);
      const way = branch(r.body, b);
      // rescue JWT::DecodeError; {} : nothing is known about somebody without a token
      if (way.v && way.v.truth !== null && !way.v.why && os.every(o => o.st.asked)) way.v = { ...way.v, why: 'caller' };
      ways.push(way);
    }
    const back = merge(st, ways);
    // def update; authorize @order; ...; rescue NotAuthorized; render :edit; end: nothing comes after it
    if (e === st.whole && ways.every(w => w.v === undefined || w.st.decided)) st.decided = true;
    if (e.last.length) here(e.last, st);
    return back;
  };

  const binary = (e, st) => {
    const { op } = e;
    if (op === '&&' || op === '||') {
      const and = op === '&&';
      const l = value(e.l, st);
      // request.headers['Authorization'] || ''
      if (!and && l.sent && l.truth === null && e.r.k === 'str') return l;
      if (l.truth === !and && !l.weak) { leftOut(e.r, l.why, st); return l; }
      if (l.truth === and && !l.weak) {
        learn(e.l, and, st);
        const was = st.decided;
        // resume_session || redirect_to(login_path)
        const { asked, doubt, performed } = st;
        if (l.why === 'caller') st.decided = st.asked = true;
        const r = value(e.r, st);
        st.decided = was;
        st.asked = asked || asks(r) || st.doubt !== doubt || st.performed !== performed;
        if (and || l.why !== 'caller') return r.why || r.known === undefined ? r : { ...r, why: l.why };
        // current_user&.role || UserRole.nobody: the object that stands for somebody without an account
        return r.truth ? { ...r, who: r.who || !r.sent, nobody: /nobody|no_one|nulluser/i.test(e.r.name || e.r.v || ''), why: r.why } : { ...r, why: r.why === 'unsure' ? 'unsure' : 'caller' };
      }
      const inner = child(st);
      learn(e.l, and, inner);
      const doubt = l.weak ? null : doubtOf(l);
      const [key, held] = condKey(e.l);
      if (doubt) inner.doubt = under(st.doubt, doubt, key, held === and);
      const { v: r } = branch([e.r], inner);
      const rest = child(st);
      if (l.weak && (r === undefined || inner.performed)) rest.doubt = under(st.doubt, 'unset', key, true); else if (doubt) rest.doubt = under(st.doubt, doubt, key, held !== and);
      merge(st, [{ st: inner, v: r }, { st: rest, v: l }]);
      const asked = asks(l) || (r && asks(r));
      if (r === undefined) return { truth: !and, why: l.why, asked };
      if (r.truth === !and) return { ...r, asked }; // also if only for as long as the secret is set
      if (r.truth === and && !r.weak) return { ...l, asked };
      return l.weak ? { ...l, asked } : r.weak && l.truth === null ? { truth: null, why: weaker(l.why, 'unset') === 'unset' ? 'setting' : l.why, asked } : { truth: null, why: weaker(l.why, r.why) || 'choice', asked, sent: l.sent || r.sent, secret: l.secret || r.secret };
    }
    const l = value(e.l, st);
    const r = value(e.r, st);
    if (/^(?:==|===|!=|eql\?)$/.test(op)) { const same = equal(l, r, e.l, e.r, st); return op === '!=' ? not(same) : same; }
    if (op === '=~' || op === '!~') return l.nul && l.why === 'caller' ? NO : CHOICE;
    if (l.nul && l.why === 'caller') return stop(st, 'NoMethodError');
    if (op === '<<') return THING;
    if (l.secret || r.secret) return { ...SETTING, truth: true };
    return l.sent || r.sent ? SENT : /^[-+*/%|&]$/.test(op) ? { truth: true, why: weaker(l.why, r.why) || 'choice', items: op === '+' && l.items && r.items ? [...l.items, ...r.items] : undefined, known: op === '+' && l.items && r.items ? l.known && r.known : undefined } : { truth: null, why: weaker(l.why, r.why) || 'choice' };
  };
  const equal = (l, r, le, re, st) => {
    if (l.nul && r.nul) return { truth: true, why: l.why === 'caller' || r.why === 'caller' ? 'caller' : 'choice' };
    if (l.known && r.known && l.v !== undefined && r.v !== undefined) return { truth: l.v === r.v, why: 'choice' };
    for (const [a, b] of [[l, r], [r, l]]) if (b.known && typeof b.v === 'boolean' && a.truth !== null) return { truth: a.nul ? false : a.truth === b.v, why: a.why || 'choice' };
    for (const [a, b] of [[l, r], [r, l]]) if (a.nul) return b.truth === true || b.known ? { truth: false, why: a.why || 'choice' } : a.why === 'caller' ? (b.sent ? UNSURE : NO) : CHOICE;
    for (const [a, b, x, y] of [[l, r, re, le], [r, l, le, re]]) if (a.sent && b.secret) return { ...NO, ...(b.fixed || isSet(x, st) || isSet(y, st) ? {} : { weak: true }) };
    if (l.why === 'unsure' || r.why === 'unsure') return UNSURE;
    return l.why === 'setting' || r.why === 'setting' ? { truth: null, why: 'setting' } : CHOICE;
  };
  const blank = (v) => (v.nul ? { truth: true, why: v.why || 'choice', asked: v.asked } : v.truth === false ? { truth: true, why: v.why } : typeof v.v === 'string' ? { truth: v.v === '', why: 'choice' } : v.items && v.known ? { truth: !v.items.length, why: 'choice' } : v.map && v.known ? { truth: !v.map.size, why: 'choice' } : v.truth === true && !v.sent && !v.items ? { truth: false, why: v.why } : { truth: null, why: v.why === 'caller' ? 'unsure' : v.why || 'choice' });

  const element = (e, st) => {
    const o = value(e.obj, st);
    const keys = e.args.map(a => value(a.e, st));
    if (o.nul && o.why === 'caller') return stop(st, 'NoMethodError');
    return at(o, keys[0], st);
  };
  /** object[key] */
  const at = (o, key, st) => {
    const name = nameIn(key);
    if (o.type === 'session') return st.req.get(`session.${name}`) || (name && !IDENTITY.test(name) && !CREDENTIAL.test(name) && !signInKeys().has(name) ? CHOICE : st.signedIn ? THING : NOBODY);
    if (o.type === 'cookies') return o.signed ? NOBODY : SENT;
    if (o.type === 'env') return name === 'warden' ? { truth: true, type: 'warden' } : /session/.test(name || '') ? { truth: true, type: 'session' } : name && !/^(?:HTTP_|QUERY_|REQUEST_|PATH_|REMOTE_|CONTENT_|rack\.|action_dispatch\.)/.test(name) ? (IDENTITY.test(name) ? NOBODY : CHOICE) : SENT;
    if (o.type === 'params') return name === 'action' && st.route?.action ? { truth: true, known: true, v: st.route.action } : name === 'controller' && st.route?.controller ? { truth: true, known: true, v: st.route.controller } : st.route?.defaults?.has(name) ? { truth: true, known: true, v: st.route.defaults.get(name) } : SENT;
    if (o.map) return (name !== null && o.map.get(name)) || (o.known && name !== null ? (o.why === 'caller' ? NOBODY : NIL) : CHOICE);
    if (o.items) return typeof key?.v === 'number' ? o.items[key.v] || (o.known ? NIL : CHOICE) : CHOICE;
    if (o.name && SETTINGS.test(o.name)) return SETTING;
    if (o.sent) return SENT;
    return o.why === 'setting' ? SETTING : o.why === 'unsure' ? UNSURE : CHOICE;
  };

  // ── answers ──
  const statusOf = (v) => (v?.known ? (typeof v.v === 'number' ? v.v : STATUS[v.v] || Number(v.v) || 200) : null);
  /** render, head, redirect_to: the request has its answer; a callback ends here, an action goes on */
  const perform = (st, status, { away = false, text = '', vague = false } = {}, at = 0) => {
    ended++;
    // return show_draft if user.admin?; redirect_to order: where everybody else goes, not a refusal
    const elsewhere = away && st.decided === 'after' && st.acting && /^(?:GET|HEAD)$/.test(st.route?.method) && !/log_?in|sign_?in|session/i.test(text);
    if (status === 401 || (status === 403 && !st.acting)) turnedAway++;
    if (!st.performed) st.performed = { refused: status === 401 || status === 403 || (st.decided && !elsewhere && (away || vague || status >= 400 || /log_?in|sign_?in|unauth|forbidden|denied|session/i.test(text))), missing: status >= 400 || away, away, vague, at };
    return THING;
  };
  /** status 401: the answer has that status, but the code goes on */
  const onlyStatus = (st, status, at) => { const was = st.performed; perform(st, status, {}, at); if (!was) st.performed.open = true; };
  const wrote = (st, e) => {
    st.wrote = st.wrote || e.at;
    if (st.performed?.refused || st.performed?.went) st.after = st.after || e.at;
  };

  // ── calls ──
  const isRefusingName = (name) => MAY_STOP.test(name) || Boolean(extraAuth?.test?.(name));
  /** A method whose code is not in the project, and that may well turn the caller away */
  const outside = (name, args, st) => {
    if (isRefusingName(name) && !name.endsWith('?')) { perhaps(st, 'unsure', `passes ${name}`); return UNSURE; }
    const all = [...args.pos, ...args.kw.values()];
    if (all.some(a => a.nul && a.why === 'caller') && ABOUT_CALLER.test(name)) return UNSURE;
    return ABOUT_CALLER.test(name) ? UNSURE : all.some(a => a.sent) ? SENT : CHOICE;
  };
  /** A strategy of Warden that signs in whoever comes as User.anonymous */
  let strangers = null;
  const letsStrangersIn = () => (strangers ??= ruby.files.some(f => /\bWarden::Strategies\b/.test(readText(f)) && /anonymous|guest/i.test(readText(f))));
  const signedOut = (st) => (st.signedIn ? THING : NOBODY);

  /** Methods Rails and its best-known gems give to a controller */
  const helper = (name, args, st, e) => {
    const { pos, kw, block } = args;
    if (st.signedIn && /^(?:authenticate_|require_(?:login|user)|current_)/.test(name)) return THING;
    if (/^authenticate_\w+!$/.test(name) && (gems.has('devise') || gems.has('devise_token_auth') || gems.has('devise-jwt'))) return stop(st, 'throw');
    if (name === 'doorkeeper_authorize!') return stop(st, 'throw');
    if (name === 'secure_compare' || name === 'fixed_length_secure_compare') return staticCall({ truth: true, name: 'ActiveSupport::SecurityUtils' }, name, args, st, e);
    if (/^(?:require_login|authenticate_user|require_authentication|authenticate_request!?|login_required)$/.test(name) && ['clearance', 'sorcery', 'authlogic', 'knock', 'authentication-zero'].some(g => gems.has(g))) return stop(st, 'throw');
    if (/^(?:\w+_)?(?:signed_in|logged_in)\?$/.test(name)) return st.signedIn ? YES : NO;
    if (/^(?:current_|true_)/.test(name)) { const who = name.replace(/^(?:current_|true_)/, ''); return PERSON.test(who) || scopes.has(who) ? signedOut(st) : /account|session|identity|resource_owner/.test(who) ? UNSURE : CHOICE; }
    if (/^(?:valid_)?doorkeeper_token\??$/.test(name)) return name.endsWith('?') ? NO : NOBODY;
    if (/^(?:warden)$/.test(name)) return { truth: true, type: 'warden' };
    if (/^authenticate_(?:or_request_with|with)_http_(?:basic|token|digest)$/.test(name)) {
      const v = block?.fn ? quietly(() => runBlock(block, [SENT, SENT], st)) : UNSURE;
      if (!v) return CHOICE;
      if (/or_request/.test(name)) {
        if (v.truth === false && !v.weak) { st.asked = true; return perform(st, 401, {}, e.at); }
        const doubt = doubtOf(v);
        if (doubt) { st.asked = true; perhaps(st, doubt, `passes ${name}@${e.at}`); }
        return v.truth === true ? v : { ...v, truth: null };
      }
      return v.truth === false ? { ...v, nul: true } : v;
    }
    if (/^http_basic_authenticate_or_request_with$/.test(name)) return stop(st, 'throw');
    if (/^request_http_(?:basic|token|digest)_authentication$/.test(name)) { st.asked = true; return perform(st, 401, {}, e.at); }
    if (/^(?:sign_in|bypass_sign_in|auto_login|log_in|sign_in_and_redirect|start_new_session_for)$/.test(name)) { if (pos.every(a => a.nul !== true)) st.signedIn = true; return THING; }
    if (name === 'pundit_user') return current(st);
    if (name === 'policy' && (pos[0] || args.nodes?.length)) return policyFor(args, st) || UNSURE;
    if (name === 'policy_scope' || name === 'authorized_scope') return CHOICE;
    if (name === 'authorize' || name === 'authorize!' || name === 'can?' || name === 'cannot?' || name === 'allowed_to?') return permission(name, args, st);
    return null;
  };
  const quietly = (f) => { try { return f(); } catch (err) { if (!(err instanceof Leave)) throw err; if (err.outcome) return { ...NO, nul: true }; throw err; } };
  const current = (st) => call({ k: 'call', obj: null, name: 'current_user', args: [], at: 0 }, st);

  /** Pundit and Action Policy: the policy object for authorize(record) */
  const policyFor = (args, st) => {
    const given = args.kw.get('policy_class') || args.kw.get('with');
    let cls = given?.klass || null;
    if (!cls) {
      const record = args.pos[0]?.items ? args.pos[0].items[args.pos[0].items.length - 1] : args.pos[0];
      const node = args.nodes?.[0]?.e;
      const last = node?.k === 'arr' ? node.items[node.items.length - 1] : node;
      // authorize [:admin, @status] is about Admin::StatusPolicy
      const spaces = args.pos[0]?.items ? args.pos[0].items.slice(0, -1).map(x => nameIn(x) && camel(nameIn(x))).filter(Boolean) : [];
      const names = [record?.of, record?.klass?.full || (record?.constant ? record.name : null), record?.cls?.full, nameIn(record) && camel(nameIn(record)), last?.k === 'ivar' ? camel(last.name.replace(/^@+/, '')) : last?.k === 'call' ? camel(singular(last.name)) : null, st.route?.controller ? camel(singular(st.route.controller.split('/').pop())) : null];
      for (const n of names) { if (!n) continue; const policy = `${n.replace(/[?!]/g, '')}Policy`; cls = (spaces.length && ruby.classOf([...spaces, policy].join('::'), [], st.file)) || ruby.classOf(policy, st.owner?.scopes, st.file); if (cls) break; }
    }
    if (!cls) return null;
    const own = methodOf(st.cls, 'pundit_user');
    const user = own ? ownMethod(own, { pos: [], kw: new Map() }, st) : current(st);
    return make(cls, { pos: [user, args.pos[0] || THING], kw: new Map([['user', user]]) }, st);
  };
  const permission = (name, args, st) => {
    const { pos, kw } = args;
    const asksOnly = name.endsWith('?');
    const no = () => { if (asksOnly) return name === 'cannot?' ? YES : NO; return stop(st, 'NotAuthorizedError'); };
    const unsure = () => { st.asked = true; if (!asksOnly) perhaps(st, 'unsure', `passes ${name}`); return UNSURE; };
    if (st.signedIn) return THING;
    if (/^(?:can\?|cannot\?|authorize!)$/.test(name) && !kw.has('to') && !kw.has('with') && (nameIn(pos[0]) || !pos.length)) return granted(nameIn(pos[0]), pos[1], st) ? unsure() : no();
    const query = name === 'allowed_to?' ? nameIn(pos[0]) : nameIn(kw.get('to')) || nameIn(kw.get('query')) || nameIn(pos[1]) || (st.route?.action ? `${st.route.action}?` : null);
    const object = policyFor(name === 'allowed_to?' ? { ...args, pos: pos.slice(1), nodes: args.nodes?.slice(1) } : args, st);
    const m = object && query && methodOf(object.cls, query);
    if (!m) return (object && query === null) || (!object && query && !asksOnly && anyPolicy(query, st)) ? no() : unsure();
    const v = enter(m, { pos: [], kw: new Map() }, st, { cls: object.cls, self: object, same: false, iv: object.iv });
    if (v.truth === false) return no();
    if (v.truth === true) return asksOnly ? v : THING;
    return unsure();
  };
  /** authorize(record) with a record of a kind that is not known: whether every policy with such a method refuses */
  const everyPolicy = new Map();
  const anyPolicy = (query, st) => {
    if (!everyPolicy.has(query)) {
      const all = ruby.classesNamed(/Policy$/).filter(c => methodOf(c, query));
      everyPolicy.set(query, all.length > 0 && all.every(c => {
        const quiet = { ...child(st), out: [], budget: { n: 0 }, depth: 2 };
        try {
          const o = make(c, { pos: [NOBODY, THING], kw: new Map([['user', NOBODY]]) }, quiet);
          return enter(methodOf(c, query), none(), quiet, { cls: c, self: o, same: false, iv: o.iv }).truth === false;
        } catch (err) { if (!(err instanceof Leave)) throw err; return quiet.asked || quiet.out.some(x => x.st.asked); }
      }));
    }
    return everyPolicy.get(query);
  };
  /** CanCan: whether the Ability of the project lets a guest do this */
  let guest = null;
  const granted = (action, subject, st) => {
    if (!guest) {
      guest = [];
      const cls = ruby.classOf('Ability', [], st.file);
      const m = cls && methodOf(cls, 'initialize');
      if (!m) guest.push({ all: true }); else {
        const own = fresh(cls.file, cls, null, { grants: guest });
        run([{ k: 'call', obj: { k: 'const', v: cls.full, at: 0 }, name: 'new', args: [{ e: { k: 'guest' } }], at: 0 }], own);
      }
    }
    if (!action) return guest.length > 0;
    const same = { new: 'create', edit: 'update', index: 'read', show: 'read' }[action] || action;
    const about = subject?.name?.split('::').pop() || subject?.klass?.name || null;
    return guest.some(g => g.all || ((g.actions.includes('manage') || g.actions.includes(action) || g.actions.includes(same)) && (!about || !g.subjects || g.subjects.includes('all') || g.subjects.includes(about))));
  };

  /** Klass.new(...) of the project */
  const make = (cls, args, st) => {
    const object = { truth: true, cls, iv: new Map() };
    const m = methodOf(cls, 'initialize');
    if (!m) return object;
    const inner = { ...st, iv: object.iv };
    enter(m, args, inner, { cls, self: object, same: true });
    object.iv = inner.iv;
    st.asked = st.asked || inner.asked;
    st.req = inner.req;
    if (inner.doubt !== st.doubt) st.doubt = inner.doubt;
    return object;
  };

  const call = (e, st) => {
    const { name } = e;
    if (!e.obj) {
      if (!e.args.length && !e.block && !e.paren && st.vars.has(name)) return st.vars.get(name);
      return ownCall(e, name, st);
    }
    const o = value(e.obj, st);
    if (o.nul && !/^(?:nil\?|present\?|blank\?|presence|to_s|to_i|to_a|to_h|inspect|==|is_a\?|respond_to\?|try|try!|instance_of\?|kind_of\?|in\?|!|then|tap|dup|class|frozen\?|to_json|as_json|equal\?|===)$/.test(name)) {
      if (e.safe) return o.why === 'caller' ? NOBODY : NIL;
      if (o.why === 'caller') { e.args.forEach(a => value(a.e, st)); return stop(st, 'NoMethodError'); }
      return o.known ? leave('stop', st, NIL, { how: 'NoMethodError' }) : CHOICE;
    }
    const args = argsOf(e, st);
    if (e.block?.body && !o.type && refusesInside(e.block)) { st.asked = true; perhaps(st, 'unsure', `passes ${name}@${e.at}`); }
    return on(o, name, args, st, e);
  };

  /** def current_user; ...; end that could not be followed still is the signed-in user */
  const nobody = new Set();
  const person = (m, args, st, how) => {
    if (st.signedIn) return THING;
    if (nobody.has(m)) return NOBODY;
    const tried = child(st);
    tried.out = [];
    tried.budget = { n: Math.max(st.budget.n, 320) }; // eighty methods are enough to see that it is nobody
    let v;
    try { v = ownMethod(m, args, tried, how); } catch (err) { if (!(err instanceof Leave)) throw err; v = NOBODY; }
    // User.first is somebody, whoever asks, and User.find(params[:id]) is whoever the caller says
    if (v.truth !== null || v.sent || v.anybody) { if (v.nul && tried.out.length === 0) { st.iv = tried.iv; st.req = tried.req; } return v; }
    nobody.add(m);
    return NOBODY;
  };
  /** name(...) without a receiver */
  const ownCall = (e, name, st) => {
    const flow = kernel(e, name, st);
    if (flow) return flow;
    const args = argsOf(e, st);
    if (st.grants && name === 'can') { const list = (v) => (v?.items || (v ? [v] : [])); st.grants.push({ actions: list(args.pos[0]).map(x => String(x.v)), subjects: args.pos[1] ? list(args.pos[1]).map(x => (x.known ? String(x.v) : x.name?.split('::').pop() || 'all')) : null }); return THING; }
    if (st.self?.klass) return classCall(st.self.klass, name, args, st, e);
    const m = methodOf(st.cls, name);
    if (m) {
      return /^current_\w*user$/.test(name) ? person(m, args, st) : ownMethod(m, args, st);
    }
    if (st.iv.has(`@${name}`) && !args.pos.length) return st.iv.get(`@${name}`);
    const attr = attributeOf(st.cls, name);
    if (attr && !args.pos.length) return attr;
    return helper(name, args, st, e) || (args.block?.fn && ONCE.test(name) ? runBlock(args.block, [], st) : args.block?.type === 'pass' ? leave('pass', st) : rest(name, args, st, e));
  };
  /** Service.call(params) { on_failed_policy(:can_edit) { raise InvalidAccess } }: it asks, but where is not known */
  const refusing = new Map();
  const refusesInside = (block) => {
    if (!refusing.has(block)) {
      const says = (n) => (n?.k === 'call' && ((n.name === 'raise' && n.args.some(a => /Access|Unauthori[sz]ed|Forbidden|NotAuthori[sz]ed|NotPermitted|Denied/.test(a.e.v || a.e.obj?.v || ''))) || (/^(?:head|render)$/.test(n.name) && n.args.some(a => /^(?:unauthorized|forbidden|401|403)$/.test(String(a.e.v)))))) || (n?.k === 'if' && [...n.then, ...(n.other || [])].some(says));
      refusing.set(block, block.body.some(n => n.k === 'call' && n.block && /fail|den(?:y|ied)|error|unauth|forbid|invalid|policy/i.test(n.name) && n.block.body.some(says)));
    }
    return refusing.get(block);
  };
  const rest = (name, args, st, e) => {
    if (args.block?.fn) runBlock(args.block, [CHOICE], st, false);
    if (WRITES.test(name) && st.self?.iv) wrote(st, e);
    return outside(name, args, st);
  };

  /** halt 401; error!('Forbidden', 403); redirect '/login': the answer, and the end of the request */
  const answer = (st, status, how, at) => {
    ended++;
    if (st.performed && !st.performed.refused) st.performed = null;
    if (st.decided && (how.away || status >= 400)) st.asked = true;
    perform(st, status, how, at);
    return leave('halted', st);
  };
  /** The status among the arguments of halt: 401, [401, {}, ''], :unauthorized */
  const statusAmong = (pos) => { for (const p of pos) { const s = p.items ? statusAmong(p.items) : p.known && (typeof p.v === 'number' || STATUS[p.v]) ? statusOf(p) : null; if (s) return s; } return null; };
  const ofRack = (e, name, st, values) => {
    if (name === 'env') return { truth: true, type: 'env' };
    if (name === 'headers') { values(); return e.args.length ? THING : { ...SENT, truth: true }; }
    if (name === 'settings') return { truth: true, type: 'settings' };
    if (name === 'declared') { values(); return { truth: true, type: 'params', sent: true }; }
    if (name === 'rodauth') return { truth: true, type: 'rodauth' };
    if (name === 'response') return { truth: true, type: 'response' };
    if (name === 'pass') { ended++; throw new Leave(null); }
    if (/^(?:erb|haml|slim)$/.test(name)) { const { pos } = values(); const text = nameIn(pos[0]) || ''; if (st.decided && /log_?in|sign_?in|denied|unauth|forbidden/i.test(text)) perform(st, 200, { text }, e.at); return THING; }
    const { pos } = values();
    const status = statusAmong(name === 'error!' ? pos.slice(1) : pos);
    const said = st.req.get('status')?.v;
    if (name === 'status') { if (!e.args.length) return CHOICE; if (status) st.req.set('status', { truth: true, known: true, v: status }); if (status >= 400) onlyStatus(st, status, e.at); return THING; }
    if (name === 'redirect') return answer(st, 302, { away: true, text: nameIn(pos[0]) || '' }, e.at);
    if (name === 'error' && !e.args.length) return CHOICE;
    return answer(st, status ?? (name === 'not_found' ? 404 : /^error/.test(name) ? 500 : typeof said === 'number' ? said : 200), {}, e.at);
  };

  const kernel = (e, name, st) => {
    const values = () => argsOf(e, st);
    switch (name) {
      case 'raise': case 'fail': {
        const [a] = e.args;
        const cls = a?.e.k === 'const' ? a.e.v : a?.e.k === 'call' && a.e.obj?.k === 'const' ? a.e.obj.v : null;
        e.args.forEach(x => value(x.e, st));
        if (rack && e.args.some(x => x.e.k === 'call' && x.e.args.some(y => y.e.k === 'num' && y.e.v === 401)) || /Unauthori[sz]ed|Unauthenticated|NotAuthenticated/.test(cls || '')) turnedAway++;
        if (st.decided) st.asked = true;
        return leave('stop', st, NIL, { how: cls || (a && a.e.k !== 'str' ? '?' : 'RuntimeError'), scopes: st.owner?.scopes, file: st.file });
      }
      case 'render': case 'render_to_body': {
        const { pos, kw } = values();
        const first = nameIn(pos[0]) || nameIn(kw.get('template')) || nameIn(kw.get('action')) || nameIn(kw.get('json')) || nameIn(kw.get('plain')) || '';
        const status = kw.get('status') || pos[0]?.map?.get('status');
        return perform(st, statusOf(status) ?? 200, { text: first, vague: Boolean(status) && statusOf(status) === null }, e.at);
      }
      case 'head': { const { pos } = values(); return perform(st, statusOf(pos[0]) ?? 200, { vague: statusOf(pos[0]) === null }, e.at); }
      case 'redirect_to': case 'redirect_back': case 'redirect_back_or_to': values(); return perform(st, 302, { away: true }, e.at);
      case 'send_data': case 'send_file': values(); return perform(st, 200, {}, e.at);
      case 'performed?': return { truth: Boolean(st.performed), why: st.performed && st.asked ? 'caller' : 'choice' };
      case 'respond_to': {
        if (!e.block) return null;
        // format.html { ... }: one of the blocks runs
        const ways = [];
        const inner = child(st);
        inner.vars.set(e.block.params?.[0]?.name || 'format', { truth: true, type: 'format' });
        inner.formats = ways;
        const v = run(e.block.body, inner);
        return ways.length ? merge(st, ways) : merge(st, [{ st: inner, v }]);
      }
      case 'halt': case 'error!': case 'error': case 'not_found': case 'redirect': case 'status': case 'env': case 'headers': case 'settings': case 'declared': case 'rodauth': case 'response': case 'erb': case 'haml': case 'slim': case 'pass':
        if (rack && !methodOf(st.cls, name)) return ofRack(e, name, st, values);
        if (name === 'headers' || name === 'response') return THING;
        return null;
      case 'params': return { truth: true, type: 'params', sent: true };
      case 'request': return REQUEST;
      case 'session': return { truth: true, type: 'session' };
      case 'cookies': return { truth: true, type: 'cookies' };
      case 'flash': case 'logger': return THING;
      case 'action_name': return st.route?.action ? { truth: true, known: true, v: st.route.action } : CHOICE;
      case 'controller_name': return st.route?.controller ? { truth: true, known: true, v: st.route.controller.split('/').pop() } : CHOICE;
      case 'controller_path': return st.route?.controller ? { truth: true, known: true, v: st.route.controller } : CHOICE;
      case 'devise_controller?': return { truth: st.cls ? ancestors(st.cls).outside.some(x => /^Devise|DeviseTokenAuth/.test(x)) : false, known: true };
      case 'block_given?': return { truth: Boolean(st.block), known: true };
      case 'binding': case 'puts': case 'p': case 'sleep': values(); return NIL;
      case 'catch': case 'loop': if (e.block) return runBlock({ fn: e.block }, [], st, name === 'catch'); return CHOICE;
      case 'throw': values(); st.asked = st.asked || e.args[0]?.e.v === 'warden'; return leave('stop', st, NIL, { how: 'throw' });
      case 'send': case 'public_send': case '__send__': {
        const args = values();
        const to = nameIn(args.pos[0]);
        if (!to) return UNSURE;
        const m = methodOf(st.cls, to);
        const more = { ...args, pos: args.pos.slice(1), nodes: args.nodes.slice(1) };
        return m ? ownMethod(m, more, st) : helper(to, more, st, e) || outside(to, more, st);
      }
      default: return null;
    }
  };

  /** Something the class body or a class method calls: Klass.name(...) */
  const classCall = (cls, name, args, st, e) => {
    if (st.macro && st.macro(name, args, st, e)) return THING;
    const own = classMethodOf(cls, name);
    if (own) {
      const v = ownMethod(own, args, st, { cls, self: { truth: true, klass: cls }, same: false, iv: ivOf(cls), macro: st.macro });
      // User.authenticate(name, password): nobody for whoever does not have them
      return name === 'authenticate' && args.pos.length > 1 && args.pos.every(a => a.sent) && v.truth === null ? NOBODY : v;
    }
    if (name === 'new') return { ...make(cls, args, st), ...(stranger(cls.full) ? { who: true } : {}) };
    const attr = attributeOf(cls, name);
    if (attr) return attr;
    return staticCall({ truth: true, klass: cls, name: cls.full, constant: true }, name, args, st, e, true);
  };

  /** object.name(...) */
  const on = (o, name, args, st, e) => {
    const { pos, kw, block } = args;
    const [a] = pos;
    switch (name) {
      case 'nil?': return o.nul ? { truth: true, why: o.why || 'choice' } : o.truth === true ? { truth: false, why: o.why } : { truth: null, why: o.why || 'choice' };
      case 'blank?': if (!(o.cls && methodOf(o.cls, name))) return blank(o); break;
      case 'present?': return o.cls && methodOf(o.cls, 'blank?') ? not(on(o, 'blank?', args, st, e)) : not(blank(o));
      case 'empty?': if (o.type !== 'query') return blank(o); break;
      case 'presence': { const b = blank(o); return b.truth === true ? { ...NIL, why: o.why, known: o.known } : b.truth === false ? o : { ...o, truth: null, why: o.why || 'choice' }; }
      case 'to_s': case 'strip': case 'downcase': case 'upcase': case 'to_str': case 'squish': case 'chomp': case 'b': if (o.nul) return { truth: true, known: true, v: '' }; return o.secret ? { ...o, truth: true, soft: !o.fixed && !isSet(e.obj, st) } : { ...o, truth: true };
      case 'to_sym': case 'to_i': case 'to_a': case 'to_h': case 'dup': case 'freeze': case 'itself': case 'to_proc': case 'with_indifferent_access': case 'symbolize_keys': case 'stringify_keys': case 'to_unsafe_h': case 'compact': case 'flatten': case 'uniq': case 'to_set': return o.nul ? THING : o;
      case 'is_a?': case 'kind_of?': case 'instance_of?': return o.nul ? { truth: false, why: o.why || 'choice' } : o.cls && a?.klass ? { truth: ancestors(o.cls).list.includes(a.klass), why: o.why } : o.who ? UNSURE : CHOICE;
      case 'respond_to?': return CHOICE;
      case '==': case 'eql?': case 'equal?': case '===': return a ? equal(o, a, e.obj, args.nodes[0].e, st) : CHOICE;
      case '!': return not(o);
      case 'try': case 'try!': case 'public_send': case 'send': case '__send__': {
        if (o.nul) return o.why === 'caller' ? NOBODY : NIL;
        const to = nameIn(a);
        return to ? on(o, to, { ...args, pos: pos.slice(1), nodes: args.nodes.slice(1) }, st, e) : UNSURE;
      }
      case 'in?': return include(a || CHOICE, o);
      case 'include?': case 'member?': case 'key?': case 'has_key?': case 'exclude?': if (o.items || o.map || o.type === 'params' || o.constant || o.secret) { const v = include(o, a || CHOICE); return name === 'exclude?' ? not(v) : v; } break;
      case 'tap': if (block?.fn) { runBlock(block, [o], st); return o; } return o;
      case 'inquiry': return { ...o, inquiry: true };
      case 'then': case 'yield_self': return block?.fn ? runBlock(block, [o], st) : o;
      case 'call': case '()': case 'yield': case 'instance_exec': case 'instance_eval': if (o.fn || o.type === 'pass') return invoke(o, args, st); break;
      case 'class': return { truth: true, klass: o.cls || (o.me ? st.cls : null), name: o.cls?.full || '' };
      case 'merge': if (o.map) { const m = new Map(o.map); for (const x of [...pos, { map: kw }]) for (const [k, v] of x.map || []) m.set(k, v); return { ...o, map: m }; } break;
      case 'any?': case 'find': case 'detect': case 'none?': case 'all?': case 'one?':
        if (name === 'any?' && a && !block && o.items) return include(o, a);
        if (block?.fn && o.type !== 'query' && !o.klass) {
          const v = runBlock(block, [o.items?.[0] || { ...CHOICE, sent: o.sent, secret: o.secret, why: o.why || 'choice', fixed: o.fixed }], st);
          if (name === 'all?') return v.truth === false ? { ...v } : v.truth === true ? CHOICE : v;
          const w = v.truth === false ? { ...v, nul: /find|detect/.test(name) } : v.truth === true ? { ...CHOICE, why: v.why || 'choice' } : v;
          return name === 'none?' ? not(w) : w;
        }
        break;
      case 'fetch': case 'dig': if (o.map || o.type || (o.name && SETTINGS.test(o.name)) || o.sent) { if (o.name === 'ENV' && name === 'fetch') return pos.length > 1 ? (a && pos[1].nul ? SETTING : { ...FIXED, soft: false, fixed: !(nameIn(pos[1]) === '') }) : block ? SETTING : FIXED; if (block?.fn) runBlock(block, [], st, false); const v = at(o, a, st); return name === 'dig' && pos.length > 1 && !v.nul ? (v.map ? at(v, pos[1], st) : v) : v.nul && pos[1] ? pos[1] : v; } break;
      case 'each': case 'map': case 'each_with_index': case 'each_with_object': case 'select': case 'filter': case 'reject': case 'filter_map': case 'flat_map': case 'reduce': case 'inject': case 'each_pair': case 'times': case 'index_by': case 'group_by': case 'sum': case 'sort_by': case 'find_each': case 'in_batches': case 'each_slice': case 'collect':
        if (block?.fn && /^(?:map|collect|flat_map)$/.test(name) && o.items && o.known && o.items.length < 40 && o.items.every(i => i.known)) {
          const items = o.items.map(i => runBlock(block, [i], st));
          return { truth: true, items, known: items.every(i => i.known) };
        }
        if (block?.fn) { runBlock(block, [o.items?.[0] || { ...CHOICE, sent: o.sent, why: o.why || 'choice' }], st, false); return { truth: true, sent: o.sent, secret: o.secret }; }
        break;
      default:
    }
    switch (o.type) {
      case 'request':
        // r.halt(401), r.redirect('/login'), r.rodauth: the request is the router of Roda
        if (rack && name === 'halt' && !e.args.length && !st.req.get('status')) return answer(st, 404, {}, e.at); // an empty answer of Roda
        if (rack && /^(?:halt|redirect|pass)$/.test(name)) return ofRack({ ...e, obj: null }, name, st, () => args);
        return requestCall(name, args, st);
      case 'response':
        if (/^redirect(?:_to)?$/.test(name)) return answer(st, 302, { away: true, text: nameIn(a) || '' }, e.at);
        if (name === 'finish') return answer(st, st.req.get('status')?.v ?? 200, {}, e.at);
        return THING;
      case 'rodauth':
        if (/^require_|^(?:check_session_expiration|check_active_session)$/.test(name)) return /^require_(?:authentication|login|account|two_factor\w*|http_basic_auth|password_authentication|bearer\w*)/.test(name) ? stop(st, 'throw') : UNSURE;
        return /^(?:logged_in\?|authenticated\?|valid_jwt\?)$/.test(name) ? NO : /^(?:session_value|account_id|account|account_from_session|rails_account|jwt_payload)$/.test(name) ? NOBODY : CHOICE;
      case 'basic':
        return /\?$/.test(name) ? NO : NOBODY;
      case 'params': return /^(?:permit!?|require|slice|except|expect|to_unsafe_h|permitted\?|values_at|merge|delete|key\?)$/.test(name) ? { ...SENT, type: name === 'delete' || name === 'require' ? undefined : 'params' } : SENT;
      case 'session': if (name === 'delete' || name === 'fetch') return at(o, a, st); return name === 'id' ? THING : CHOICE;
      case 'cookies': return /^(?:signed|encrypted|signed_or_encrypted)$/.test(name) ? { ...o, signed: true } : name === 'permanent' ? o : o.signed ? NOBODY : SENT;
      case 'env': return SENT;
      case 'warden': if (/^authenticate!$/.test(name)) { if (!st.signedIn && letsStrangersIn()) { st.asked = true; perhaps(st, 'unsure', `passes ${name}@${e.at}`); return UNSURE; } return st.signedIn ? THING : stop(st, 'throw'); } if (/^(?:authenticate|user)$/.test(name)) return signedOut(st); if (name === 'authenticated?') return NO; if (name === 'set_user') { st.signedIn = true; return THING; } return UNSURE;
      case 'format': {
        if (st.formats) {
          const b = child(st);
          b.formats = null;
          st.formats.push({ st: b, v: block?.fn ? run(block.fn.body, b) : (perform(b, 200, {}, e.at), NIL) });
        }
        return THING;
      }
      case 'verifier': return name === 'verify' ? stop(st, 'InvalidSignature') : name === 'verified' ? NOBODY : THING;
      case 'query': return query(o, name, args, st, e);
      case 'settings': return /^(?:logger|cache|root|env)$/.test(name) ? THING : /[?]$/.test(name) ? { truth: null, why: 'setting' } : SETTING;
      default:
    }
    if (o.current) {
      const m = o.klass && (classMethodOf(o.klass, name) || methodOf(o.klass, name));
      if (m && !/=$/.test(name) && !st.req.has(`Current.${name}`)) { const v = enter(m, args, st, { cls: o.klass, self: o, same: false }); if (v.why !== 'choice' || v.truth !== null) return v; }
      return st.req.get(`Current.${name}`) || (name === 'set' ? (block?.fn ? runBlock(block, [], st) : THING) : PERSON.test(name) ? NOBODY : IDENTITY.test(name) ? UNSURE : CHOICE);
    }
    if (o.klass || o.constant) return o.klass ? classCall(o.klass, name, args, st, e) : staticCall(o, name, args, st, e);
    if (o.me) return ownCall({ ...e, obj: null }, name, st);
    if (o.cls) {
      const how = { cls: o.cls, self: o, same: o === st.self, iv: o.iv };
      let m = methodOf(o.cls, name);
      if (m && /^current_\w*user$/.test(name)) return person(m, args, st, how);
      // request_signature.verified?(key): how it is worked out does not matter, a caller without the key fails
      if (m && SIGNED.test(name) && /sign|request|token|webhook|hmac|jwt/i.test(o.cls.full)) { const v = ownMethod(m, args, st, how); return v.truth === null ? NO : v; }
      if (m) { const v = ownMethod(m, args, st, how); return o.nobody && v.truth === null && name.endsWith('?') ? NO : o.who && v.truth !== null && !v.why ? { ...v, why: 'caller' } : v; }
      if (o.iv?.has(`@${name}`)) return o.iv.get(`@${name}`);
      // guardian.ensure_can_edit!(post) for can_edit?(post)
      m = /^ensure_\w+!$/.test(name) && methodOf(o.cls, name.replace(/^ensure_(\w+)!$/, '$1?'));
      if (m) { const v = ownMethod(m, args, st, how); if (v.truth === false && !v.weak) { if (asks(v)) st.asked = true; return leave('stop', st, NIL, { how: 'InvalidAccess' }); } const doubt = v.truth === null ? doubtOf(v) || 'unsure' : null; if (doubt) { st.asked = true; perhaps(st, doubt, `passes ${name}`); } return THING; }
      if (o.who) return /\?$/.test(name) ? NO : UNSURE;
    }
    // @story.editable_by?(current_user): the model says it
    if (o.of && !o.nul && [...pos, ...kw.values()].some(p => (p.nul && p.why === 'caller') || p.who)) {
      const cls = ruby.classOf(o.of);
      const m = cls && methodOf(cls, name);
      if (m) return ownMethod(m, args, st, { cls, self: { truth: true, cls, of: o.of, iv: new Map() }, same: false, iv: new Map() });
    }
    // provider.current_user: what it returns is the user who is signed in
    if (/^current_\w*user$/.test(name) || (name === 'user' && o.why !== 'choice' && /session|auth|request/i.test(e.obj.name || ''))) return signedOut(st);
    if (/^(?:authenticate|valid_password\?|authenticate_\w+|valid_otp\w*|validate_and_consume_otp!)$/.test(name) && args.pos.some(x => x.sent)) return name.endsWith('?') ? NO : NOBODY;
    if (/^(?:verify|decode|validate)!?$/.test(name) && a?.sent && /verif|jwt|decod|valid|token|auth/i.test(`${name === 'verify' ? 'verifier' : ''}${e.obj?.name || e.obj?.v || ''}`)) return stop(st, '?');
    if (o.inquiry && o.known && name.endsWith('?')) return { truth: `${o.v}?` === name, why: o.why || 'choice' };
    if (o.sent) { if (block?.fn) runBlock(block, [SENT], st, false); return SENT; }
    if (o.secret) return /[?]$/.test(name) ? { truth: null, why: 'setting' } : { ...o, truth: null };
    if (o.why === 'unsure') return UNSURE;
    if (o.why === 'setting') return SETTING;
    if (WRITES.test(name) || (name === 'delete' && !pos.length)) { wrote(st, e); return block?.fn ? runBlock(block, [THING], st, false) : CHOICE; }
    if (name === 'hexdigest' || name === 'digest') return o;
    if (/^(?:where|find_by|joins|includes|order|find|scoped|kept|active)$/.test(name) || /^find_by_/.test(name)) return query({ truth: true, type: 'query' }, name, args, st, e);
    if (CREDENTIAL.test(name) && !name.endsWith('?')) return { truth: null, why: 'choice', secret: true, fixed: true };
    if (block?.fn) return runBlock(block, [CHOICE], st, ONCE.test(name));
    if (block?.type === 'pass') return leave('pass', st);
    return outside(name, args, st);
  };
  const include = (list, x) => {
    if (x.type === 'rails-env' && list.items && list.known) return { truth: list.items.some(i => i.v === 'production'), known: true, env: true };
    if (x.nul && x.why === 'caller') return NO;
    const name = x.known ? x.v : undefined;
    if (list.items && list.known && name !== undefined && list.items.every(i => i.known)) return { truth: list.items.some(i => String(i.v) === String(name)), why: 'route' };
    if (list.map && list.known && name !== undefined) return { truth: list.map.has(String(name)), why: 'route' };
    if (list.items && !list.known && name !== undefined) return list.items.some(i => i.known && String(i.v) === String(name)) ? { truth: true, why: 'route' } : UNSURE;
    if (x.sent && list.secret) return NO;
    return x.sent && list.constant ? UNSURE : list.why === 'unsure' ? UNSURE : CHOICE;
  };
  const requestCall = (name, args, st) => {
    switch (name) {
      case 'headers': return { ...SENT, truth: true };
      // a header the project fills in itself: request.fetch_header(ADMIN_USER) { find_admin }
      case 'fetch_header': case 'get_header': return /user|admin|session|auth|account|token/i.test(args.nodes?.[0]?.e?.name || args.nodes?.[0]?.e?.v || '') ? NOBODY : SENT;
      case 'env': return { truth: true, type: 'env' };
      case 'session': return { truth: true, type: 'session' };
      case 'cookies': case 'cookie_jar': return { truth: true, type: 'cookies' };
      case 'params': case 'query_parameters': case 'request_parameters': case 'path_parameters': return { truth: true, type: 'params', sent: true };
      case 'get?': case 'post?': case 'put?': case 'patch?': case 'delete?': case 'head?': return st.route?.method && st.route.method !== 'ANY' ? { truth: `${st.route.method}?`.toLowerCase() === name, why: 'route' } : CHOICE;
      case 'request_method': case 'method': return st.route?.method && st.route.method !== 'ANY' ? { truth: true, known: true, v: st.route.method } : CHOICE;
      case 'local?': return NO;
      default: return SENT;
    }
  };

  /** User.find_by(api_token: sent): there is no such user for somebody who has no token */
  /** AnonymousUser.find_by(...), Guest.new: the object a project has for somebody without an account */
  const stranger = (name) => { const cls = name && /(?:^|::)(?:Anonymous|Guest|Nobody|Null)\w*$/.test(name) ? ruby.classOf(name) : null; return cls && { truth: true, cls, iv: new Map(), who: true }; };
  /** Whether what is handed over is a token by its name: hash(params[:token]), request.headers['X-Api-Key'] */
  const namesKey = (n, depth = 0) => {
    if (!n || typeof n !== 'object' || depth > 9) return false;
    if (Array.isArray(n)) return n.some(x => namesKey(x, depth + 1));
    if (/^(?:call|ivar|sym|str)$/.test(n.k) && SENT_AS_KEY.test(n.name || n.v || '')) return true;
    return [n.e, n.obj, n.args, n.l, n.r, n.items].some(x => namesKey(x, depth + 1));
  };
  const query = (q, name, args, st, e) => {
    const next = { ...q, type: 'query' };
    if (args.pos.length || args.kw.size || (args.block && !FIRST.test(name))) next.narrow = true;
    const pairs = [...args.kw, ...args.pos.flatMap(p => [...(p.map || [])])];
    const by = /^find_by_(\w+?)!?$/.exec(name);
    if (by && args.pos[0]) pairs.push([by[1], args.pos[0]]);
    // where('a = ? AND b = ?', x, y): [condition, value] for each; none for a condition with OR, NOT or !=
    const sql = typeof args.pos[0]?.v === 'string' && /[\s=?:]/.test(args.pos[0].v) ? args.pos[0].v : null;
    const terms = [];
    if (sql && !/\bor\b/i.test(sql)) {
      let n = 1;
      for (const term of sql.split(/\band\b/i)) {
        const given = (term.match(/\?/g) || []).map(() => args.pos[n++]).concat([...term.matchAll(/(?<!:):(\w+)/g)].map(m => pairs.find(([k]) => k === m[1])?.[1])).filter(Boolean);
        if (!/!=|<>|[<>]|\b(?:not|i?like)\b/i.test(term)) terms.push(...given.map(v => [term, v]));
      }
    } else if (!sql && !/^(?:not|or|where_not|excluding|without|invert_where)$/.test(name)) terms.push(...pairs, ...args.pos.map(v => ['', v]));
    const key = namesKey(e.args) || /(?:Token|Key|Session|Credential)$/.test(q.of || '');
    for (const [k, v] of terms) {
      if ((v.sent || (v.secret && v.truth === true)) && !PUBLIC.test(k) && (SECRET_COLUMN.test(k) || ((key || v.secret) && MAYBE_COLUMN.test(k)))) next.cred = true;
      if (v.nul && v.why === 'caller') next.own = true;
    }
    // a.or(b) finds what either finds
    if (name === 'or') { const other = args.pos[0] || {}; next.own = Boolean(q.own && (other.own || other.cred)); next.cred = Boolean(q.cred && (other.own || other.cred)); }
    if (WRITES.test(name) || (name === 'delete' && !args.pos.length)) { if (next.own || next.cred) perhaps(st, 'scoped', `there is a user@${e.at}`); else wrote(st, e); return CHOICE; }
    if (pairs.some(([, v]) => v.why === 'unsure') || args.pos.some(p => p.why === 'unsure')) next.vague = true;
    if (!FIRST.test(name)) return next;
    const bang = /!$|^sole$|^find_sole_by$/.test(name) || (name === 'find' && !args.block);
    if (next.cred || next.own) {
      if (bang) return stop(st, 'ActiveRecord::RecordNotFound');
      return /^(?:none\?|empty\?)$/.test(name) ? YES : /\?$|^(?:count|size)$/.test(name) ? NO : /^(?:first|last|take|find_by|find_by_\w+|pick|find)$/.test(name) ? NOBODY : CHOICE;
    }
    if (args.block?.fn) return runBlock(args.block, [CHOICE], st, false);
    if (/^(?:find|find_by!?|first!?|take!?|sole|find_sole_by)$/.test(name) && stranger(next.of)) return stranger(next.of);
    if (next.vague) return UNSURE;
    return bang ? { ...THING, why: 'choice', of: next.of } : /^(?:all|to_a|pluck|ids|map|each|find_each)$/.test(name) ? { ...next } : { ...CHOICE, of: next.of, sent: pairs.some(([, v]) => v.sent) || args.pos.some(p => p.sent), anybody: !next.narrow && /^(?:first|last|take)$/.test(name) };
  };

  const staticCall = (o, name, args, st, e, mine = false) => {
    const { pos, kw, block } = args;
    const short = (o.name || '').split('::').pop();
    const sent = [...pos, ...kw.values()].some(a => a.sent);
    if (!mine) {
      if (o.name === 'Rails') return name === 'env' ? { truth: true, type: 'rails-env', cls: null, constant: true, name: 'Rails.env' } : name === 'cache' || name === 'logger' || name === 'root' ? THING : { truth: true, type: 'settings' };
      if (o.name === 'Rails.env') return name === 'production?' ? { truth: true, known: true } : name.endsWith('?') ? { truth: false, known: true } : THING;
      if (o.name === 'JWT') return name === 'decode' ? (pos[2]?.known && pos[2].v === false ? SENT : stop(st, 'JWT::DecodeError')) : THING;
      if (/SecurityUtils$|^Rack::Utils$|^Devise$/.test(o.name) && /secure_compare$/.test(name)) {
        const [a, b] = pos;
        const secret = a?.secret ? a : b?.secret ? b : null;
        if (!secret && !sent) return UNSURE;
        if (!secret) return pos.some(p => p.nul && p.why === 'caller') ? NO : pos.some(p => p.why === 'unsure') || !sent ? UNSURE : pos.every(p => p.sent) ? CHOICE : NO;
        return { ...NO, ...(secret.soft && !args.nodes.some(n => isSet(n.e, st)) ? { weak: true } : {}) };
      }
      if (o.name === 'OpenSSL::HMAC' || /^(?:Digest|OpenSSL::Digest)/.test(o.name)) return pos.some(p => p.secret) || /HMAC/.test(o.name) ? { truth: true, secret: true, fixed: true } : { truth: true, sent };
      if (/^(?:Base64|CGI|URI|JSON|ERB::Util)$/.test(o.name)) return pos[0]?.secret ? pos[0] : sent ? SENT : THING;
      if (o.name === 'Rack::Auth::Basic::Request' && name === 'new') return { truth: true, type: 'basic' };
      if (o.name === 'BCrypt::Password') return { truth: true, secret: true, fixed: true };
      if (/Webhook$/.test(o.name) && /construct_event|verify/.test(name)) return stop(st, 'SignatureVerificationError');
      if (/^(?:verify|authenticate|validate)(?:_signature|_token)?!$/.test(name) && (sent || pos.some(p => p.type))) return stop(st, '?');
      if (/^(?:GoogleIDToken|Google::Auth::IDTokens|FirebaseIdToken)/.test(o.name) && /^(?:verify|check)/.test(name)) return stop(st, '?');
      if (o.name === 'GlobalID::Locator') return /signed/.test(name) ? NOBODY : CHOICE;
      if (/MessageVerifier$|MessageEncryptor$/.test(o.name) && name === 'new') return { truth: true, type: 'verifier' };
      if (/^(?:Time|Date|DateTime|SecureRandom|I18n|Logger|StandardError|Set|Struct|OpenStruct|Hash|Array|String|Integer)$/.test(o.name)) return block?.fn ? runBlock(block, [CHOICE], st) : block?.type === 'pass' ? leave('pass', st) : THING;
      if (o.name === 'Rack::MiniProfiler') return CHOICE;
      if (o.name === 'Warden' || o.name === 'Doorkeeper') return UNSURE;
      if (SETTINGS.test(short)) return /\?$/.test(name) ? { truth: null, why: 'setting' } : SETTING;
    } else if (SETTINGS.test(short) && !/^(?:find|where|create|new|update|destroy)/.test(name)) return /\?$/.test(name) ? { truth: null, why: 'setting' } : SETTING;
    if (/^(?:find_signed|find_by_token_for|locate_signed)/.test(name)) return name.endsWith('!') ? stop(st, 'InvalidSignature') : NOBODY;
    if (name === 'authenticate_by') return NOBODY;
    if (/^(?:find|authenticate|from|verify|lookup|for|by|with|valid)\w*(?:token|api_?key|secret|signature|jwt)/i.test(name) && sent) return name.endsWith('!') ? stop(st, '?') : name.endsWith('?') ? NO : NOBODY;
    if (/^(?:insert|update|upsert)$/.test(name) || (WRITES.test(name) && !/^(?:touch|with)$/.test(name))) { if (block?.fn) runBlock(block, [THING], st, false); wrote(st, e); return CHOICE; }
    if (block?.fn && ONCE.test(name)) return runBlock(block, [CHOICE], st);
    if (block?.type === 'pass') return leave('pass', st);
    if (FIRST.test(name) || /^(?:where|joins|includes|preload|eager_load|left_|order|select|scoped|with|not|unscoped|distinct|lock|active|kept|limit)/.test(name)) return query({ truth: true, type: 'query', of: o.klass?.full || o.name }, name, args, st, e);
    if (name === 'new') { if (block?.fn) runBlock(block, [THING], st, false); return { truth: true, sent, of: o.klass?.full || o.name, who: pos.some(p => p.nul && p.why === 'caller') || undefined }; }
    if (block?.fn) runBlock(block, [CHOICE], st, false);
    if (isRefusingName(name) && !name.endsWith('?')) return outside(name, args, st);
    return pos.concat([...kw.values()]).some(p => p.nul && p.why === 'caller') || ABOUT_CALLER.test(name) ? UNSURE : sent ? SENT : CHOICE;
  };

  // ── the questions ──
  const DOUBT = {
    unsure: 'it does not refuse every caller it cannot identify, as far as could be read',
    setting: 'whether it refuses callers depends on a setting',
    unset: 'its comparison lets a request without a credential through while the secret is not set',
    scoped: 'it only looks for records of the signed-in user, without asking whether there is one'
  };
  const none = () => ({ pos: [], kw: new Map() });

  /** Evaluates a condition of a callback: a method name, a lambda or code */
  const condition = (c, st) => {
    if (c.fn) return enter({ name: null, params: c.fn.params || [], body: c.fn.body, cls: c.env?.owner, file: c.env?.file }, { pos: [{ truth: true, cls: st.cls, me: true }], kw: new Map() }, st);
    const name = nameIn(c);
    return name ? ownCall({ k: 'call', obj: null, name, args: [], at: 0 }, name, st) : c;
  };
  const step = (cb, st) => {
    if (cb.fn) return cb.around ? enter({ name: null, params: cb.fn.params || [], body: cb.fn.body, cls: cb.env?.owner, file: cb.env?.file }, { pos: [{ truth: true, cls: st.cls, me: true }, { truth: true, type: 'pass' }], kw: new Map() }, st) : enter({ name: null, params: cb.fn.params || [], body: cb.fn.body, cls: cb.env?.owner, file: cb.env?.file }, { pos: [{ truth: true, cls: st.cls, me: true }], kw: new Map() }, st, cb.on ? { cls: cb.on } : {});
    if (cb.stops) return stop(st, 'throw');
    if (cb.cancan) return permission('authorize!', { pos: [{ known: true, v: st.route.action, truth: true }, { truth: true, name: cb.cancan }], kw: new Map() }, st);
    if (cb.klass) { const m = classMethodOf(cb.klass, cb.around ? 'around' : 'before'); return m ? enter(m, { pos: [{ truth: true, cls: st.cls, me: true }], kw: new Map() }, st, { cls: cb.klass, self: { truth: true, klass: cb.klass }, same: false }) : CHOICE; }
    const args = none();
    if (cb.around) args.block = { truth: true, type: 'pass' };
    const m = methodOf(st.cls, cb.name);
    return m ? enter(m, args, st) : helper(cb.name, args, st, { args: [], at: 0 }) || outside(cb.name, args, st);
  };

  // Most routes of a controller run the same callbacks. What a callback does to a state is kept, unless it
  // asked for the action or the method; then it is kept for those.
  let now = null;
  let used = false;
  const seen = Object.defineProperties({}, Object.fromEntries(['method', 'path', 'action', 'controller', 'defaults'].map(k => [k, { get() { if (k !== 'controller') used = true; return now[k]; } }])));
  const starts = new Map();
  const kept = new WeakMap();
  /** The states after a callback, and the ways that end in it */
  const advance = (st, cb) => {
    if (!kept.has(st)) kept.set(st, new Map());
    const memo = kept.get(st);
    const own = `${now.method} ${now.action} ${now.path} ${now.defaults ? [...now.defaults] : ''}`;
    const old = memo.get(cb);
    if (old && old.has('')) return old.get('');
    if (old && old.has(own)) return old.get(own);
    const outer = used;
    used = false;
    const res = { ends: [], nexts: [] };
    callback(child(st), cb, res);
    if (!old) memo.set(cb, new Map());
    memo.get(cb).set(used ? own : '', res);
    used = outer || used;
    return res;
  };
  const callback = (st, cb, res) => {
    st.budget = { n: 0 };
    const { ends } = res;
    for (const [c, held] of [...cb.ifs.map(x => [x, true]), ...cb.unlesses.map(x => [x, false])]) {
      const key = nameIn(c) || c;
      let v = st.assumed?.get(key);
      if (!v) {
        const quiet = child(st);
        quiet.out = [];
        try { v = condition(c, quiet); } catch (err) { if (!(err instanceof Leave)) throw err; v = UNSURE; }
        if (v.truth !== null) { st.iv = quiet.iv; st.req = quiet.req; }
      }
      if (v.truth === null) {
        // Both can be true, and stay true for the callbacks behind it
        const doubt = v.why === 'unsure' || v.why === 'setting' ? v.why : null;
        if ((st.assumed?.size || 0) > 5) { res.nexts.push(st); return; }
        for (const truth of [true, false]) {
          const other = child(st);
          other.assumed = new Map(st.assumed || []).set(key, { truth, why: v.why });
          if (doubt) { other.by = other.by || cb; other.doubt = under(st.doubt, doubt, typeof key === 'string' ? `${key}()` : key, truth); other.asked = other.asked || doubt === 'unsure'; }
          callback(other, cb, res);
        }
        return;
      }
      if (v.truth !== held) { res.nexts.push(st); return; }
    }
    const { asked, doubt } = st;
    st.out = [];
    st.asked = false;
    let gone = false;
    try { step(cb, st); } catch (err) { if (!(err instanceof Leave)) throw err; gone = true; if (err.outcome) st.out.push(err.outcome); }
    const outcomes = st.out;
    st.out = [];
    const passes = outcomes.filter(o => o.kind === 'pass');
    for (const o of outcomes) if (o.kind !== 'pass') ends.push({ kind: 'ended', st: o.st, by: cb });
    // Whether it redirects to the right host is not a question about the caller
    const says = (p) => p && (p.vague || (p.missing && !p.away));
    const concerns = outcomes.some(o => o.st.performed?.refused || o.st.decided || (o.st.asked && says(o.st.performed)) || (o.kind === 'stop' && o.st.asked)) || (st.doubt && !outcomes.length);
    st.asked = st.asked || asked;
    if (gone && !passes.length) return;
    if (passes.length) { const p = passes[passes.length - 1].st; st.doubt = anyOf(passes.map(x => x.st.doubt)); st.performed = p.performed; if (p.cls === st.cls) { st.iv = p.iv; st.req = p.req; } }
    if (st.performed?.open || st.performed?.went) st.performed = null; // only halt ends the request
    if (st.performed) { ends.push({ kind: 'ended', st: { ...st }, by: cb }); return; }
    if (!concerns) st.doubt = doubt; else if (st.doubt && !st.by) st.by = cb;
    res.nexts.push(st);
  };

  /**
   * One request: the callbacks in order, then the action.
   * { state: 'stop' | 'late' | 'maybe' | 'open', why, by, at, away }; `by` is the callback that ends it.
   */
  const request = (cls, callbacks, action, route) => {
    now = route;
    if (!starts.has(cls)) starts.set(cls, fresh(cls.file, cls, seen));
    const ends = []; // { kind, st, by }
    let states = [starts.get(cls)];
    for (const cb of callbacks) states = states.flatMap(st => { const x = advance(st, cb); ends.push(...x.ends); return x.nexts; });
    for (const st of states) {
      const inner = Object.assign(child(st), { out: [], asked: false, acting: true, budget: { n: 0 }, whole: action?.body.length === 1 ? action.body[0] : null }, action ? { file: action.cls.file, owner: action.cls, method: action.name, given: none() } : {});
      const v = action ? run(action.body, inner) : NIL;
      if (v !== undefined) inner.out.push({ kind: 'return', value: v, st: inner });
      // next 401, [403, {}, []]: the value of the block is the answer
      if (rack) for (const o of inner.out) if (/^(?:return|next)$/.test(o.kind) && !o.st.performed) { const s = o.value?.items ? statusAmong(o.value.items.slice(0, 1)) : typeof o.value?.v === 'number' ? o.value.v : null; if (s >= 400 && s < 600) { const w = o.st.wrote; o.st = { ...o.st }; perform(o.st, s, {}, 0); o.st.after = w ? w : null; o.left = true; } }
      for (const o of inner.out) ends.push({ kind: o.kind === 'stop' ? 'stop' : 'end', left: o.left || (o.kind === 'return' && o.st !== inner) || o.st.whole, st: { ...o.st, checked: o.st.asked, asked: o.st.asked || st.asked, by: st.by }, by: null });
    }

    // return unless current_user, before anything is changed
    const idle = (o) => o.left && o.st.decided && o.st.asked && !o.st.wrote && !/^(?:GET|HEAD|ANY)$/.test(route.method);
    const refused = (o) => o.kind === 'ended' || o.kind === 'stop' || idle(o) || (o.kind === 'end' && o.st.performed?.refused && !o.st.after);
    const asked = ends.some(o => o.st.asked);
    const checks = ends.some(o => o.st.asked && refused(o));
    const after = ends.find(o => o.kind === 'end' && o.st.after);
    // "No such order", said before the check to whoever asks, is not a way past it
    const through = ends.filter(o => !refused(o) && !(checks && o.kind === 'end' && !o.st.wrote && o.st.performed?.missing && (!o.st.performed.away || (!o.st.checked && !o.st.asked))));
    // The callback that lets nobody through; when the action was reached, it is the action that refuses
    const inAction = ends.some(o => !o.by && o.st.checked && refused(o));
    const by = inAction ? null : [...ends].reverse().find(o => o.st.asked && o.by && refused(o))?.by || null;
    if (!through.length) {
      if (!asked) return { state: 'open' };
      // The route always ends in an error, for whoever asks; a callback in front of it may have asked, but did not refuse
      if (rack && !ends.some(o => refused(o) && (o.by ? o.st.asked : o.st.checked))) return { state: 'open' };
      const late = ends.find(o => o.kind !== 'ended' && o.st.wrote && o.st.asked && !by);
      return late ? { state: 'late', at: late.st.wrote, file: action.cls.file } : { state: 'stop', by };
    }
    if (after) return { state: 'late', at: after.st.after, file: action.cls.file, after: true };
    // Leaves before the check, e.g. because of a limit, and was not seen to change anything until then
    if (checks && !/^(?:GET|HEAD|ANY)$/.test(route.method) && through.every(o => o.left && !o.st.wrote && (!o.st.performed || o.st.performed.vague))) return { state: 'maybe', why: 'the action can be left before its check', by: null };
    const doubt = anyOf(through.map(o => o.st.doubt));
    const kind = doubt && kindOf([doubt]);
    if (doubt && (asked || kind !== 'setting')) return { state: 'maybe', why: DOUBT[kind], by: through[0].st.by || by };
    if (rack && checks && through.every(o => o.st.performed?.away && !o.st.wrote)) return { state: 'maybe', why: 'the action can be left before its check', by: null };
    return { state: 'open', away: through.every(o => o.st.performed?.away && !o.st.wrote) };
  };

  return {
    /** After a class was given more to include */
    changed: () => lines.clear(),
    request, ancestors, parentOf, methodOf, classMethodOf, ivOf,
    /** The arguments of a macro in a class body, and what a class method of the project does with them */
    macro: (cls, e, hook) => {
      const st = fresh(cls.file, cls, null, { self: { truth: true, klass: cls }, macro: hook });
      try { return value(e, st); } catch (err) { if (err instanceof Leave) return CHOICE; throw err; }
    },
    argsOf: (cls, e, file) => { const st = fresh(file || cls.file, cls, null, { self: cls ? { truth: true, klass: cls } : null }); try { return argsOf(e, st); } catch (err) { if (err instanceof Leave) return { pos: [], kw: new Map(), more: true }; throw err; } },
    /** What a route constraint says about somebody who is not signed in */
    constraint: (e, file, vars = new Map()) => {
      const st = fresh(file, null, null, { vars });
      try {
        const v = value(e, st);
        if (v.fn) return enter({ name: null, params: v.fn.params || [], body: v.fn.body, file }, { pos: [REQUEST], kw: new Map() }, st);
        if (v.klass && classMethodOf(v.klass, 'matches?')) return classCall(v.klass, 'matches?', { pos: [REQUEST], kw: new Map() }, st, e);
        return v.cls ? on(v, 'matches?', { pos: [REQUEST], kw: new Map(), nodes: [] }, st, e) : CHOICE;
      } catch (err) { if (err instanceof Leave) return st.asked || st.out.some(o => o.st.asked) ? NO : CHOICE; throw err; }
    }
  };
}
