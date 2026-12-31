import { getCode, lineAt } from '../../utils/fileContext.js';
import { matchesStars } from '../../utils/safeRegex.js';

/**
 * Follows PHP code for a caller who has not signed in: does it get past a middleware, does it get to the
 * end of a controller action?
 *
 * A value is what is known about it for that caller: { truth: true | false | null, nul, why, ... }.
 * `why` says where it comes from:
 *   caller    it follows from nobody being signed in, e.g. $request->user() is null
 *   choice    the caller can have it either way, e.g. what the request contains or which record it asks for
 *   setting   it depends on the configuration
 *   unsure    it says something about the caller, but what could not be read
 */

const NOBODY = { truth: false, nul: true, why: 'caller' };
const NO = { truth: false, why: 'caller' };
const YES = { truth: true, why: 'caller' };
const UNSURE = { truth: null, why: 'unsure' };
const SETTING = { truth: null, why: 'setting', secret: true };
const CHOICE = { truth: null, why: 'choice' };
const SENT = { truth: null, why: 'choice', sent: true };
const SENT_KEY = { ...SENT, key: true }; // what was sent as a token, e.g. $request->bearerToken()
const THING = { truth: true };
const NULL = { truth: false, nul: true, known: true };
const REFUSAL = { truth: true, refusal: 'always' };
const LATER = { truth: true, refusal: 'decided' }; // a refusal when the caller is why it is given
const GUARD = { truth: true, type: 'guard' };
const REQUEST = { truth: true, type: 'request' };

const CREDENTIAL = /token|api_?key|secret|signature|credential|session|hash|password|hmac|jwt|\bkey$/i;
/** Columns only somebody who holds the secret can look a record up by; a hash or a key may also be a public name of the record */
const SECRET_COLUMN = /token|(?:api|access|auth|private|secret)_?key|secret|signature|credential|password|hmac|jwt/i;
const MAYBE_COLUMN = /hash|session|digest|\bkey$/i;
const SENT_AS_KEY = /token|api[-_]?key|secret|signature|authorization|credential|session|\bsid\b/i;
const IDENTITY = /user|person|staff|admin|login|logged|auth|account|member|customer|employee|\bu?id$/i;
const ABOUT_CALLER = /parse_?token|check_?token|auth|permission|\brole|hasrole|isadmin|allowed|access|privilege|canuser|usercan|signed|signature|\btoken|verifytoken|validtoken|apikey|guest|logged|owner|forbid|deny|denies|gate|polic(?:y|ies)/i;
const MAY_STOP = /^(?:authori[sz]e|deny|denies|guard)|^(?:ensure|check|require|assert|verify|validate|must|abort|enforce)\w*(?:auth|access|permission|role|admin|user|login|signature|token|owner|webhook|allowed|key|secret)/i;
const WRITES = /^(?:delete|forceDelete|save|saveOrFail|saveQuietly|update|updateOrFail|create|createMany|forceCreate|insert|insertGetId|upsert|increment|decrement|attach|detach|sync|syncWithoutDetaching|destroy|updateOrCreate|updateOrInsert|firstOrCreate|push|truncate|restore|forceFill)$/;
const STATIC_WRITES = /^(?:create|insert|destroy|updateOrCreate|updateOrInsert|firstOrCreate|upsert|truncate|forceCreate)$/;
const FIRST = /^(?:first|find|firstWhere|value|sole|findOrFail|firstOrFail|get|exists|count|doesntExist|all|paginate|pluck)$/;
const WORTH_READING = /auth|user|abort|throw|gate|permission|token|session|denies|allow|request|next|role|guard|signature|secret|hash|key|401|403/i;
/** The exceptions of PHP itself, with the one each extends */
const SPL = {
  Exception: null, Error: null, ErrorException: 'Exception', JsonException: 'Exception', LogicException: 'Exception', RuntimeException: 'Exception', InvalidArgumentException: 'LogicException', DomainException: 'LogicException', LengthException: 'LogicException', OutOfRangeException: 'LogicException', BadFunctionCallException: 'LogicException', BadMethodCallException: 'BadFunctionCallException',
  OutOfBoundsException: 'RuntimeException', OverflowException: 'RuntimeException', RangeException: 'RuntimeException', UnderflowException: 'RuntimeException', UnexpectedValueException: 'RuntimeException', TypeError: 'Error', ValueError: 'Error', ArithmeticError: 'Error'
};
const HTTP = { UNAUTHORIZED: 401, FORBIDDEN: 403, NOT_FOUND: 404 };

const not = (v) => ({ ...v, truth: v.truth === null ? null : !v.truth, nul: false, type: null, refusal: null });
const weaker = (a, b) => { const order = ['unsure', 'unset', 'setting', 'nonce', 'scoped', 'absent']; return order.find(x => a === x || b === x) || null; };

const ZERO = { truth: false, why: 'caller', known: true, v: 0 }; // get_current_user_id()
const NONCE = { truth: null, why: 'nonce' };
const WP_WRITES = /^(?:(?:add|update|delete)_(?:option|site_option|network_option|\w*meta|user|role|blog\w*)|wp_(?:insert|update|delete|trash|untrash|publish|create|set|remove|schedule|clear|handle|mail|upload)\w*|activate_plugins?|deactivate_plugins|switch_theme|unzip_file|media_handle_\w+|file_put_contents|unlink|move_uploaded_file)$/;

/**
 * plain: PSR-7 requests, PSR-15 handlers and CodeIgniter objects are known by their names
 * cake: the components and the session of CakePHP controllers
 * yii: Yii::$app, its user, and what a Yii controller has
 * laminas: MvcEvent, RouteMatch, the authentication service and identity()
 * think: the helpers and controllers of ThinkPHP
 * lenient: a property of null is only a warning, as it is in PHP itself: the framework does not make it an exception
 * wordpress: { filters(name) } when the code runs in WordPress: the functions the project adds to a filter, null when they cannot be told
 */
export function createPhpCaller(php, { extraAuth = null, granted = null, wordpress = null, plain = false, yii = false, cake = false, laminas = false, think = false, lenient = false } = {}) {
  let policies = null;
  /** update(?User $user, ...): a policy or gate that also answers for guests */
  const allowsGuests = (ability) => {
    if (!policies) {
      policies = new Set();
      for (const list of php.classes.values()) for (const c of list) {
        if (!/Policy$/.test(c.name)) continue;
        for (const m of php.classOf(c.full, c.file)?.methods.values() || []) if (m.params[0]?.nullable && /^\??\\?(?:\w+\\)*(?:User|Authenticatable|Member|Admin)\w*$/.test(m.params[0].type)) policies.add(m.name.toLowerCase());
      }
    }
    return !ability || policies.has(ability.toLowerCase().split(/[.:-]/).pop()) || guestGates().has(ability.toLowerCase());
  };
  let gates = null;
  /** Gate::define('see', fn (?User $user) => ...) */
  const guestGates = () => {
    if (gates) return gates;
    gates = new Set();
    for (const f of php.files) for (const m of (getCode(f) || '').matchAll(/\bGate::define\s*\(\s*['"]([^'"]+)['"]\s*,\s*(?:static\s+)?(?:fn|function)\s*\(\s*([^,)]*)/g)) {
      if (/^\?|\bnull\b/i.test(m[2])) gates.add(m[1].toLowerCase());
    }
    return gates;
  };
  const textOfArg = (args, n) => args[n]?.e?.k === 'str' ? args[n].e.v : null;

  /** The status a response is given: a number, or null when it cannot be told. */
  const statusOf = (e) => {
    if (!e) return null;
    if (e.k === 'num') return e.v;
    const m = e.k === 'const' && /^HTTP_(\w+)$/.exec(e.name);
    if (m) return HTTP[m[1]] ?? (/^(?:OK|CREATED|ACCEPTED|NO_CONTENT|FOUND|SEE_OTHER)$/.test(m[1]) ? 200 : 400);
    if (e.k === 'prop' && e.name === 'value') return statusOf(e.obj);
    return e.k === 'const' ? HTTP[e.name.replace(/([a-z])([A-Z])/g, '$1_$2').toUpperCase()] ?? null : null;
  };
  const answer = (status) => status === 401 || status === 403 ? REFUSAL : status >= 400 ? LATER : THING;

  class Stop extends Error { constructor(outcome) { super('stop'); this.outcome = outcome; } }
  /** Nobody gets past this point: an exception, abort(), or null->something(). */
  const stop = (st, how) => { throw new Stop({ kind: 'stop', how, asked: true, decided: true, wrote: st.wrote, doubt: st.doubt }); };
  const halt = (st, how = 'throw', full = null) => { throw new Stop({ kind: 'stop', how, full, file: st.file, asked: st.asked, decided: st.decided, wrote: st.wrote, doubt: st.doubt }); };

  // ── running statements ──
  // st = { file, cls, vars, doubt, asked, decided, wrote, signedIn, set, depth, route, out }
  const child = (st) => ({ ...st, vars: new Map(st.vars), set: new Set(st.set) });

  /** Runs a list; true when its end is reached. What leaves on the way goes to st.out. */
  const run = (list, st) => {
    for (const s of list) {
      try { if (!step(s, st)) return false; } catch (err) {
        if (!(err instanceof Stop)) throw err;
        st.out.push(err.outcome);
        return false;
      }
    }
    return true;
  };
  const merge = (st, branches, before) => {
    const live = branches.filter(b => b.falls).map(b => b.st);
    if (!live.length) return false;
    const [a, ...rest] = live;
    st.vars = new Map(a.vars);
    for (const b of rest) for (const [name, v] of b.vars) {
      const w = st.vars.get(name);
      if (w === v) continue;
      if (!w) st.vars.set(name, v);
      else if (w.truth !== v.truth || w.nul !== v.nul) st.vars.set(name, { truth: w.truth === v.truth ? w.truth : null, why: [w, v].some(x => x.why === 'caller' || x.why === 'unsure') ? 'unsure' : w.why || v.why || 'choice' });
    }
    st.wrote = live.map(b => b.wrote).find(Boolean) || null;
    st.asked = branches.some(b => b.st.asked);
    st.signedIn = live.every(b => b.signedIn);
    st.status = live.every(b => b.status) ? live[0].status : null;
    st.set = new Set([...a.set].filter(x => rest.every(b => b.set.has(x))));
    // All ways go on: whichever it was, we are here. One of them ended: only the others get here.
    st.doubt = branches.every(b => b.falls) ? before : live.map(b => b.doubt).reduce((x, y) => (x && y ? weaker(x, y) : null));
    return true;
  };

  const step = (s, st) => {
    switch (s.s) {
      case 'expr': value(s.e, st); return true;
      case 'block': return run(s.body, st);
      case 'return': {
        const v = s.e ? value(s.e, st) : NULL;
        const refused = v.refusal === 'always' || (v.refusal === 'decided' && st.decided) || st.status === 'always';
        st.out.push({ kind: 'return', value: v, refused, gone: st.gone, asked: st.asked, wrote: st.wrote, doubt: st.doubt });
        return false;
      }
      case 'if': {
        const c = value(s.cond, st);
        const before = st.doubt;
        const then = child(st);
        const other = child(st);
        learn(s.cond, true, then);
        learn(s.cond, false, other);
        if (asks(c)) { st.asked = true; then.asked = other.asked = true; }
        if (c.truth !== null && !c.weak) {
          const way = c.truth ? then : other;
          if (c.why === 'caller') way.decided = true;
          const falls = run((c.truth ? s.then : s.other) || [], way);
          if (!falls) return false;
          Object.assign(st, { vars: way.vars, set: way.set, wrote: way.wrote, asked: way.asked, signedIn: way.signedIn, doubt: way.doubt });
          return true;
        }
        const doubt = c.weak ? 'unset' : c.why === 'unsure' || c.why === 'setting' || c.why === 'nonce' ? c.why : null;
        if (doubt) then.doubt = other.doubt = weaker(before, doubt);
        if (c.weak) { // the comparison only fails to refuse while the secret is not set
          (c.truth ? then : other).doubt = before;
          (c.truth ? then : other).decided = true;
        }
        const absent = wordpress && s.cond.k === 'bin' && /^(?:&&|and)$/.test(s.cond.op) && asks(c) && !doubt && isRecord(s.cond.l, st) && quietNull(s.cond.r, child(then)).truth === true;
        if (absent) other.doubt = weaker(before, 'absent');
        const branches = [{ st: then, falls: run(s.then, then) }, { st: other, falls: s.other ? run(s.other, other) : true }];
        return merge(st, branches, before);
      }
      case 'loop': {
        for (const h of s.head || []) value(h, st);
        const inner = child(st);
        if (s.as) assign(s.as, CHOICE, inner);
        const out = [];
        inner.out = out;
        const falls = run(s.body, inner);
        // foreach ($ids as $id) { if (! current_user_can(...)) return new WP_Error(); }: only a request for nothing goes on
        if (wordpress && s.as && !falls && out.length && out.every(o => o.kind === 'return' && !o.doubt && (o.refused || o.value.refusal || o.value.truth === false))) st.doubt = weaker(st.doubt, 'absent');
        else if (wordpress && s.as && inner.doubt) st.doubt = weaker(st.doubt, inner.doubt);
        // foreach (PUBLIC_PATHS as $path) { if (...) return $next($request); }: may leave early
        st.out.push(...out);
        st.asked = st.asked || inner.asked;
        st.wrote = st.wrote || inner.wrote;
        for (const [k, v] of inner.vars) if (st.vars.has(k) && st.vars.get(k) !== v) st.vars.set(k, { truth: null, why: v.why === 'caller' ? 'unsure' : v.why || 'choice' });
        return true;
      }
      case 'switch': {
        const e = value(s.e, st);
        const before = st.doubt;
        const branches = s.cases.map(c => { const b = child(st); if (e.why === 'unsure' || e.why === 'setting') b.doubt = weaker(before, e.why); return { st: b, falls: run(c.body.filter(x => x.s !== 'break'), b) }; });
        if (!s.cases.some(c => !c.on)) branches.push({ st: child(st), falls: true });
        return merge(st, branches, before);
      }
      case 'try': {
        const inner = child(st);
        const out = [];
        inner.out = out;
        const falls = run(s.body, inner);
        let flying = out.filter(o => o.kind === 'stop');
        st.out.push(...out.filter(o => o.kind !== 'stop'));
        const branches = [{ st: inner, falls }];
        for (const c of s.catches) {
          const how = flying.map(o => catches(c.type, o, st.file));
          const thrown = flying.filter((o, i) => how[i] !== 'no');
          if (!thrown.length) continue;
          flying = flying.filter((o, i) => how[i] !== 'yes');
          const b = child(st);
          b.asked = b.asked || thrown.some(o => o.asked);
          b.decided = b.asked;
          b.doubt = how.includes('yes') ? (thrown.every(o => o.doubt) ? thrown[0].doubt : st.doubt) : weaker(st.doubt, 'unsure');
          branches.push({ st: b, falls: run(c.body, b), maybe: !how.includes('yes') });
        }
        st.out.push(...flying);
        const before = st.doubt;
        const ways = falls ? branches : branches.slice(1);
        const on = merge(st, ways, before);
        if (on && !falls && ways.every(b => !b.falls || b.maybe)) st.doubt = weaker(before, 'unsure');
        return on && run(s.last, st);
      }
      case 'break': case 'continue': return false;
      default: return true;
    }
  };

  /** Whether catch (type) gets what was thrown: 'yes' | 'no' | 'maybe' when the classes are not in the project */
  const catches = (type, o, file) => {
    const all = type.split('|').map(t => php.resolve(file, t).replace(/^\\/, ''));
    if (all.some(t => /^(?:Exception|Throwable)$/.test(t))) return 'yes';
    let known = false; // every class above the thrown one was seen
    const above = [];
    for (let full = o.full, at = o.file, n = 0; full && n < 9; n++) {
      const cls = php.classOf(full, at);
      above.push(full, ...(cls?.interfaces || []));
      if (!cls && !(full in SPL)) break;
      if (cls ? !cls.parent : !SPL[full]) { known = !cls || !cls.interfaces.length; break; }
      [full, at] = cls ? [cls.parent, cls.file] : [SPL[full], at];
    }
    if (all.some(t => above.includes(t))) return 'yes';
    if (known) return 'no';
    // a class of the project is not above one that comes from outside
    if (above.length && all.every(t => php.classOf(t, file))) return 'no';
    if (/^(?:abort|missing)$/.test(o.how) && all.every(t => php.classOf(t, file))) return 'no';
    if (o.how === 'null') return all.some(t => /(?:^|\\)(?:Type)?Error$/.test(t)) ? 'yes' : 'no';
    return all.some(t => (above.length ? /HttpException(?:Interface)?$/.test(t) && /Http\w*Exception$/.test(above[above.length - 1]) : /(?:^|\\)\w*(?:Auth|Token|JWT|Http|Signature|Access|Decrypt|ModelNotFound|Invalid|Unauthori[sz]ed|Error)\w*$/i.test(t))) ? 'yes' : 'maybe';
  };

  /** $post && ! current_user_can(...): who asks for a record that is there is refused; the way on is for one that is not */
  const RECORD = /^(?:\w*_)?(?:get|find|load|fetch)(?:_|[A-Z]|$)(?!.*(?:param|option|header|meta|query|setting|status|type)s?$)/;
  const isRecord = (e, st) => {
    if (e.k === 'un' && e.op === 'cast') return isRecord(e.e, st);
    if (e.k === 'bin' && /^(?:&&|and)$/.test(e.op)) return isRecord(e.l, st) && isRecord(e.r, st);
    if (e.k === 'bin' && e.op === 'instanceof') return isRecord(e.l, st);
    if (e.k === 'bin' && /^!==?$/.test(e.op)) { const [none, some] = [[e.l, e.r], [e.r, e.l]].find(([x]) => (x.k === 'num' && x.v === 0) || (x.k === 'name' && /^(?:null|false)$/i.test(x.v))) || []; return Boolean(none) && isRecord(some, st); }
    if (e.k === 'prop') return /^(?:ID|id)$/.test(e.name || '') && isRecord(e.obj, st);
    if (e.k === 'mcall') return /^get_?id$/i.test(e.name || '') && isRecord(e.obj, st);
    return e.k === 'var' && Boolean(st.vars.get(e.name)?.record);
  };
  /** if ($secret) ...: inside, the secret is known to be set */
  const learn = (cond, held, st) => {
    if (cond.k === 'un' && cond.op === '!') return learn(cond.e, !held, st);
    if (cond.k === 'bin' && ((held && /^(?:&&|and)$/.test(cond.op)) || (!held && /^(?:\|\||or)$/.test(cond.op)))) { learn(cond.l, held, st); learn(cond.r, held, st); return; }
    if (cond.k === 'call' && /^(?:empty|blank|is_null)$/i.test(cond.fn.v || '')) return cond.args[0] && learn(cond.args[0].e, !held, st);
    if (held && wordpress && cond.k === 'call' && cond.fn.v === 'is_wp_error' && cond.args[0]?.e.k === 'var') { st.vars.set(cond.args[0].e.name, REFUSAL); return undefined; }
    if (cond.k === 'call' && /^(?:filled|isset|is_string)$/i.test(cond.fn.v || '')) return cond.args[0] && learn(cond.args[0].e, held, st);
    if (cond.k === 'bin' && /^[!=]==?$/.test(cond.op)) {
      const empty = (e) => (e.k === 'name' && /^null$/i.test(e.v)) || (e.k === 'str' && e.v === '');
      const [side] = empty(cond.r) ? [cond.l] : empty(cond.l) ? [cond.r] : [];
      if (side && (cond.op[0] === '!') === held) st.set.add(keyOf(side));
      return;
    }
    if (held) st.set.add(keyOf(cond));
  };
  const keyOf = (e) => e.k === 'var' ? `$${e.name}` : e.k === 'un' && e.op === 'cast' ? keyOf(e.e) : e.k === 'assign' ? keyOf(e.l) : e.k === 'prop' ? `${keyOf(e.obj)}->${e.name}` : e.k === 'call' && e.fn.k === 'name' ? `${e.fn.v}(${e.args.map(a => a.e.v ?? '?').join()})` : e.k;

  const assign = (target, given, st, from = null) => {
    let call = from;
    while (call?.k === 'un' && call.op === 'cast') call = call.e;
    const name = call && (call.k === 'call' ? call.fn.v : /call$/.test(call.k) ? call.name : null);
    const v = wordpress && name && RECORD.test(name) && given.truth !== false ? { ...given, record: true } : given;
    if (target.k === 'var') { st.vars.set(target.name, v); st.set.delete(`$${target.name}`); } else if (target.k === 'prop' && target.obj.k === 'var' && target.obj.name === 'this') st.vars.set(`this->${target.name}`, v);
    else if (target.k === 'arr') for (const item of target.items) assign(item.value, v.truth === false ? v : { ...CHOICE, why: v.why || 'choice' }, st);
  };

  // ── values ──
  const sentAs = (name) => (SENT_AS_KEY.test(name || '') ? SENT_KEY : SENT);
  /** What is made of values that were sent: still what was sent */
  const carried = (all) => (all.some(v => v.key) ? SENT_KEY : SENT);
  const value = (e, st) => {
    switch (e?.k) {
      case 'str': return { truth: e.v === null ? true : e.v !== '' && e.v !== '0', known: e.v !== null, v: e.v };
      case 'num': return { truth: e.v !== 0, known: true, v: e.v };
      case 'name': {
        const w = e.v.toLowerCase();
        return w === 'true' ? { truth: true, known: true } : w === 'false' ? { truth: false, known: true } : w === 'null' ? NULL : CHOICE;
      }
      case 'var': return e.name === 'this' ? { truth: true, cls: st.cls, self: true } : st.vars.get(e.name) || CHOICE;
      case 'arr': { const all = e.items.map(x => value(x.value, st)); return { truth: all.length > 0, items: e.items, refusal: null, sent: all.some(v => v.sent) }; }
      case 'fn': return { truth: true, fn: e, env: st };
      case 'assign': {
        let v = value(e.r, st);
        if (e.op === '??=') { const old = value(e.l, st); v = old.nul ? v : old.truth ? old : { truth: null, why: v.why || old.why || 'choice' }; }
        assign(e.l, v, st, e.r);
        return v;
      }
      case 'un': {
        const v = value(e.e, st);
        if (e.op === '!') return not(v);
        if (e.op === 'cast') return { ...v, nul: false };
        return e.op === '@' || e.op === 'clone' ? v : CHOICE;
      }
      case 'bin': return binary(e, st);
      case 'tern': {
        const c = value(e.c, st);
        if (c.truth !== null && !c.weak) return c.truth ? (e.a ? value(e.a, st) : c) : value(e.b, st);
        return either(e.a ? value(e.a, child(st)) : c, quietValue(e.b, st), c);
      }
      case 'match': {
        const on = value(e.e, st);
        const sure = e.e.k === 'name' && /^true$/i.test(e.e.v);
        const vals = [];
        for (const arm of e.arms) {
          const cs = arm.conds.map(c => value(c, st));
          if (sure && cs.length && cs.every(c => c.truth === false)) continue;
          const taken = sure && cs.some(c => c.truth === true);
          vals.push(quietValue(arm.e, st));
          if (taken) break;
        }
        return vals.length ? vals.reduce((a, b) => either(a, b, on)) : CHOICE;
      }
      case 'throw': if (wordpress && e.e.k === 'other') return done(st); value(e.e, st); return halt(st, 'throw', e.e.k === 'new' && e.e.cls?.k === 'name' ? php.resolve(st.file, e.e.cls.v).replace(/^\\/, '') : null);
      case 'new': return creation(e, st);
      case 'idx': {
        const o = value(e.obj, st);
        if (e.i) value(e.i, st);
        if (e.obj.k === 'var' && /^_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)$/.test(e.obj.name)) return sentAs(e.i?.v);
        if (e.obj.k === 'var' && e.obj.name === '_SESSION') return IDENTITY.test(e.i?.v || '') ? NOBODY : CHOICE;
        if (wordpress && o.items?.length && o.items.length < 80) {
          const each = o.items.map(i => quietValue(i.value, st));
          if (each.every(v => v.truth === false && v.why === 'caller')) return NO;
        }
        return o.nul && o.why === 'caller' ? NOBODY : o.sent ? carried([o]) : o.why === 'setting' ? SETTING : CHOICE;
      }
      case 'prop': return property(e, st);
      case 'sprop': return yii && e.name === 'app' && /(?:^|\\)(?:Yii|Craft)$/.test(e.cls.v || '') ? { truth: true, type: 'yiiapp' } : CHOICE;
      case 'const': return e.name === 'class' ? (think && e.cls.k === 'name' && !/^(?:self|static|parent)$/i.test(e.cls.v) ? { ...THING, of: php.resolve(st.file, e.cls.v) } : THING) : { truth: true, constant: e };
      case 'call': return call(e, st);
      case 'mcall': return methodCall(e, st);
      case 'scall': return staticCall(e, st);
      case 'include': return CHOICE;
      default: return CHOICE;
    }
  };
  /** A value from a branch that may not be taken: when it ends there, the other branch is what goes on. */
  const quietValue = (e, st) => {
    const inner = child(st);
    try { return value(e, inner); } catch (err) { if (!(err instanceof Stop)) throw err; return { ...UNSURE, ends: true }; }
  };
  const either = (a, b, c) => a.truth === b.truth && a.nul === b.nul && a.refusal === b.refusal ? a : { truth: a.truth === b.truth ? a.truth : null, why: [a, b, c].some(x => x.why === 'unsure' || x.why === 'caller') ? 'unsure' : c.why === 'setting' ? 'setting' : 'choice' };

  const asks = (v) => Boolean(v.asked) || v.why === 'caller';
  const binary = (e, st) => {
    const op = e.op;
    if (op === '&&' || op === 'and') {
      const l = value(e.l, st);
      if (l.truth === false && !l.weak) return l;
      const inner = child(st);
      learn(e.l, true, inner);
      const r = guarded(e.r, inner, st, l.truth === true);
      if (r.truth === false && !r.weak) return r;
      if (l.truth === true && !l.weak) return r;
      if (r.truth === true && !r.weak) return { ...l, asked: l.asked || r.asked || r.why === 'caller' };
      return { truth: null, why: weaker(l.why, r.why) || 'choice', asked: asks(l) || asks(r) };
    }
    if (op === '||' || op === 'or') {
      const l = value(e.l, st);
      if (l.truth === true && !l.weak) return l;
      const inner = child(st);
      learn(e.l, false, inner);
      const r = guarded(e.r, inner, st, l.truth === false);
      if (r.truth === true && !r.weak) return r;
      if (l.truth === false) return l.why === 'caller' && r.truth === false ? { ...r, why: r.why === 'caller' || l.why === 'caller' ? 'caller' : r.why } : r;
      if (r.truth === false) return { ...l, asked: asks(l) || asks(r) };
      return l.weak ? l : r.weak ? r : { truth: null, why: weaker(l.why, r.why) || 'choice', asked: asks(l) || asks(r) };
    }
    if (op === '??') {
      const l = quietNull(e.l, st);
      if (l.nul) return value(e.r, st);
      if (l.truth === true) return l;
      const r = quietValue(e.r, st);
      return { ...either(l, r, l), sent: l.sent, key: l.key || r.key, secret: l.secret, why: l.why || r.why || 'choice' };
    }
    const l = value(e.l, st);
    if (op === 'instanceof') return l.nul ? { truth: false, why: l.why || 'choice' } : l.why === 'unsure' ? UNSURE : CHOICE;
    const r = value(e.r, st);
    if (/^(?:===|==|!==|!=|<>)$/.test(op)) {
      const same = equal(l, r, e, st);
      return op[0] === '!' || op === '<>' ? not(same) : same;
    }
    if ((l === ZERO || r === ZERO) && l.known && r.known && /^[<>]=?$/.test(op)) return { truth: op === '>' ? l.v > r.v : op === '<' ? l.v < r.v : op === '>=' ? l.v >= r.v : l.v <= r.v, why: 'caller' };
    if (l.nul && l.why === 'caller' && /^[<>]=?$/.test(op)) return UNSURE;
    if (l.secret || r.secret) return { ...SETTING };
    return l.sent || r.sent ? carried([l, r]) : { truth: op === '.' ? true : null, why: weaker(l.why, r.why) || 'choice' };
  };
  /** The right side of && and ||; it only runs when the left side lets it. */
  const guarded = (e, inner, st, surely) => {
    try { const v = value(e, inner); st.wrote = st.wrote || inner.wrote; return v; } catch (err) {
      if (!(err instanceof Stop)) throw err;
      if (surely) throw err;
      return UNSURE;
    }
  };
  const quietNull = (e, st) => { try { return value(e, st); } catch (err) { if (err instanceof Stop) return NOBODY; throw err; } };

  const equal = (l, r, e, st) => {
    if (l.nul && r.nul) return { truth: true, why: l.why === 'caller' || r.why === 'caller' ? 'caller' : 'choice' };
    if (l.known && r.known && l.v !== undefined && r.v !== undefined) return { truth: l.v === r.v, why: l === ZERO || r === ZERO ? 'caller' : 'choice' };
    if (l === ZERO || r === ZERO) return UNSURE;
    // true !== $this->allowed(): an error is not true
    if (wordpress && e.op.length > 2) for (const [a, b] of [[l, r], [r, l]]) if (a.refusal && b.known) return { truth: false, why: 'caller' };
    // $user === false, $isAdmin == true
    for (const [a, b] of [[l, r], [r, l]]) if (b.known && b.v === undefined && !b.nul && a.truth !== null) return { truth: a.nul && e.op.length > 2 ? false : a.truth === b.truth, why: a.why || 'choice' };
    for (const [a, b] of [[l, r], [r, l]]) if (a.nul) return b.truth === true || b.known ? { truth: false, why: a.why || 'choice' } : a.why === 'caller' ? (b.sent ? UNSURE : NO) : CHOICE;
    for (const [a, b, x] of [[l, r, e.r], [r, l, e.l]]) if (a.sent && b.secret) return { ...NO, ...(b.fixed || st.set.has(keyOf(x)) || st.set.has(keyOf(x === e.r ? e.l : e.r)) ? {} : { weak: true }) };
    if (l.why === 'unsure' || r.why === 'unsure') return UNSURE;
    return l.why === 'setting' || r.why === 'setting' ? { truth: null, why: 'setting' } : CHOICE;
  };

  const creation = (e, st) => {
    const args = e.args.map(a => value(a.e, st));
    const name = e.cls?.k === 'name' ? e.cls.v.split('\\').pop() : '';
    if (wordpress && name === 'WP_Error') return REFUSAL;
    if (/Response$/.test(name)) {
      if (/^RedirectResponse$/.test(name)) return LATER;
      const status = e.args.map(a => statusOf(a.e)).find(x => x >= 400);
      return status ? answer(status) : { ...THING, type: 'response' };
    }
    const full = e.cls?.k === 'name' ? php.resolve(st.file, e.cls.v) : null;
    return { truth: true, cls: full ? php.classOf(full, st.file) : null, sent: args.some(a => a.sent) && !full };
  };

  /** Yii::$app->user, $this->request, $action->id; null for anything else */
  const yiiProperty = (low, o, own, st) => {
    if (o.type === 'yiiapp' || own) {
      if (/^(?:get)?user$/.test(low) && (!own || !php.propOf(st.cls, 'user'))) return { truth: true, type: 'yiiuser' };
      if (/^(?:get)?request$/.test(low)) return REQUEST;
      if (/^(?:get)?session$/.test(low)) return { truth: true, type: 'session' };
      if (own) return low === 'action' ? { truth: true, type: 'yiiaction' } : null;
      return low === 'params' ? SETTING : /^(?:get)?(?:is|has)/.test(low) ? CHOICE : { ...THING, type: 'yiipart' };
    }
    if (o.type === 'yiiaction' && st.route?.action) return low === 'id' ? { truth: true, known: true, v: st.route.action, action: true } : low === 'uniqueid' || low === 'getuniqueid' ? { truth: true, known: true, v: st.route.route, action: true } : null;
    if (o.type !== 'yiiuser') return null;
    if (/^(?:get)?isguest$/.test(low)) return st.signedIn ? NO : YES;
    if (/^(?:get)?(?:identity|id|username|guid)$/.test(low)) return st.signedIn ? THING : NOBODY;
    return /^(?:can|checkpermission|(?:get)?is\w*admin|(?:get)?haselevatedsession|has\w*(?:role|permission))$/.test(low) ? (st.signedIn ? CHOICE : NO) : null;
  };

  const injected = (cls, name) => {
    const made = cls.methods.get('__construct');
    if (!made || !php.files.includes(cls.file)) return false;
    if (made.params.some(p => p.promoted && p.name === name)) return true;
    const set = [...cls.methods.values()].flatMap(m => php.bodyOf(cls.file, m).filter(s => s.e?.k === 'assign' && s.e.l.k === 'prop' && s.e.l.obj.name === 'this' && s.e.l.name === name).map(s => ({ m, r: s.e.r })));
    return set.length > 0 && set.every(x => x.m === made && x.r.k === 'var' && made.params.some(p => p.name === x.r.name));
  };
  const property = (e, st) => {
    if (yii && e.name && e.obj.name === 'this' && e.obj.k === 'var' && !st.vars.get(`this->${e.name}`)) { const v = yiiProperty(e.name.toLowerCase(), {}, true, st); if (v) return v; }
    if (cake && e.obj.name === 'this' && /^Auth(?:entication)?$/.test(e.name || '')) return { truth: true, type: 'cakeauth' };
    if (cake && e.obj.name === 'this' && e.name === 'Session') return { truth: true, type: 'session' };
    if (cake && e.name === 'action' && st.route?.action && value(e.obj, st).type === 'request') return { truth: true, known: true, v: st.route.action, action: true };
    if (plain && e.name === 'session') return { truth: true, type: 'session' };
    if ((plain || think) && e.name === 'request' && e.obj.name === 'this') return REQUEST;
    if (plain && e.name === 'response' && e.obj.name === 'this' && !st.vars.get('this->response')) return { ...THING, type: 'response' };
    if (e.obj.k === 'var' && e.obj.name === 'this') {
      const set = st.vars.get(`this->${e.name}`);
      if (set) return set;
      // public $space = null; is what it holds before somebody sets it
      if (e.name === 'auth' && php.isA(st.cls, /^Illuminate\\Auth\\Middleware\\Authenticate$/)) return GUARD;
      const prop = php.propOf(st.cls, e.name || '');
      // private string $apiKey, handed to the constructor: what the application was set up with
      if (plain && prop && !prop.value && CREDENTIAL.test(e.name) && /^\??string$/.test(prop.type || '') && injected(prop.cls, e.name)) return SETTING;
      return prop ? typed(prop.type, prop.cls.file, prop.value && !(prop.value.k === 'name' && /^null$/i.test(prop.value.v)) ? value(prop.value, { ...st, vars: new Map() }) : CHOICE) : /^user$/i.test(e.name || '') ? UNSURE : CHOICE;
    }
    const o = value(e.obj, st);
    if (o.type === 'wpuser') return e.name === 'ID' ? ZERO : NOBODY;
    if (yii && e.name) { const v = yiiProperty(e.name.toLowerCase(), o, false, st); if (v) return v; }
    if (o.nul && o.why === 'caller') { if (e.safe || lenient) return NOBODY; stop(st, 'null'); }
    if (o.type === 'request') return think && /^(?:uid|(?:admin|user|member)_?(?:id|info)?)$/i.test(e.name || '') ? NOBODY : e.name === 'user' ? UNSURE : sentAs(e.name);
    if (o.sent) return carried([o]);
    return o.why === 'unsure' ? UNSURE : CREDENTIAL.test(e.name || '') && o.why !== 'setting' ? { truth: null, why: 'choice', secret: true, fixed: true } : o.why === 'setting' ? SETTING : CHOICE;
  };

  /** What a declared type says: Request $request, Guard $auth, OrderService $orders */
  const typed = (type, file, otherwise = CHOICE) => {
    const name = (type || '').replace(/^\?/, '').split('|')[0];
    if (!name || /^(?:string|int|bool|array|float|mixed|callable|iterable|object|self|static|null)$/i.test(name)) return otherwise;
    const full = php.resolve(file, name);
    if (/^Illuminate\\(?:Contracts\\)?Auth\\(?:Factory|Guard|StatefulGuard|AuthManager|SessionGuard)$/.test(full)) return GUARD;
    if (/^Illuminate\\Contracts\\Auth\\Authenticatable$/.test(full)) return NOBODY;
    if (/(?:^|\\)(?:Illuminate|Symfony|Laravel)\\.*\\Request$/.test(full) || full === 'Request' || /(?:^|\\)WP_REST_Request$/.test(full)) return REQUEST;
    if (wordpress && /(?:^|\\)WP_User$/.test(full)) return { truth: true, type: 'wpuser' };
    if (granted && /^Symfony\\(?:Component|Bundle)\\Security\w*\\(?:[\w\\]*\\)?(?:Security|AuthorizationCheckerInterface)$/.test(full)) return { truth: true, type: 'symfony' };
    if (plain) {
      if (/(?:^|\\)(?:ServerRequestInterface|ServerRequest|IncomingRequest|RequestInterface)$/.test(full)) return REQUEST;
      if (/(?:^|\\)(?:RequestHandlerInterface|RequestHandler)$/.test(full)) return { truth: true, type: 'next' };
      if (/(?:^|\\)Response(?:Interface)?$/.test(full)) return { truth: true, type: 'response' };
    }
    if (full === 'Closure') return { truth: true, type: 'closure' };
    const cls = php.classOf(full, file);
    if (cls && php.isA(cls, /^Illuminate\\Foundation\\Http\\FormRequest$|^Laravel\\Lumen\\Http\\Request$|^Illuminate\\Http\\Request$/)) return { ...REQUEST, cls };
    return { ...(otherwise === CHOICE ? THING : otherwise), cls };
  };

  // ── calls ──
  const isRefusingName = (name) => MAY_STOP.test(name) || Boolean(extraAuth?.test?.(name));
  /** A function that is not in the project, and may well turn the caller away */
  const outside = (name, st, args = []) => {
    if (isRefusingName(name)) { st.budget.mayStop = true; st.doubt = weaker(st.doubt, 'unsure'); return UNSURE; }
    if (args.some(a => a.nul && a.why === 'caller') && ABOUT_CALLER.test(name)) return UNSURE;
    return ABOUT_CALLER.test(name) ? UNSURE : args.some(a => a.sent) ? carried(args) : CHOICE;
  };

  /** Runs a function of the project: what it gives back, or a stop when nobody gets through it. */
  const enter = (body, params, args, st, { cls = null, file, named = [], vars = null }) => {
    if (st.depth > 7) return UNSURE;
    const inner = { file, cls, vars: new Map(vars || []), doubt: st.doubt, asked: false, decided: false, wrote: st.wrote, signedIn: st.signedIn, set: new Set(), depth: st.depth + 1, route: st.route, budget: st.budget, passed: st.passed, out: [] };
    params.forEach((p, i) => {
      const given = args[named.indexOf(p.name)] ?? (named[i] ? undefined : args[i]);
      const own = typed(p.type, file, null);
      inner.vars.set(p.name, given ? (given.truth === true && own?.cls && !given.type ? { ...given, cls: given.cls || own.cls } : given.why === 'choice' && own?.type ? own : given) : p.value ? value(p.value, inner) : own || CHOICE);
    });
    if (++st.budget.n > 1500) return UNSURE;
    const falls = run(body, inner);
    const out = inner.out;
    const back = out.filter(o => o.kind === 'return');
    if (falls) back.push({ kind: 'return', value: NULL, asked: inner.asked, wrote: inner.wrote, doubt: inner.doubt });
    st.asked = st.asked || inner.asked || out.some(o => o.asked);
    if (!back.length) { const by = out.find(o => o.asked) || out[0]; if (!by) return CHOICE; st.wrote = st.wrote || out.map(o => o.wrote).find(Boolean) || null; throw new Stop({ ...by, kind: 'stop', asked: (think && st.decided) || out.some(o => o.asked), decided: st.decided || by.decided, doubt: st.doubt }); }
    if (!back.some(o => !o.wrote)) st.wrote = back[0].wrote;
    if (falls && inner.signedIn) st.signedIn = true;
    if (out.some(o => o.kind === 'stop' && o.asked)) st.budget.mayStop = true;
    if (out.some(o => o.kind === 'stop' && o.asked) || back.some(o => o.doubt && !st.doubt)) st.doubt = back.some(o => !o.doubt || o.doubt === st.doubt) ? st.doubt : weaker(st.doubt, back[0].doubt);
    const vals = back.map(o => (o.refused ? REFUSAL : o.value));
    const one = fork(back, vals, st);
    if (one) return one;
    return vals.reduce((a, b) => (a.refusal && b.refusal ? a : either(a, b, { why: back.some(o => o.doubt === 'setting') ? 'setting' : back.some(o => o.asked) ? 'unsure' : 'choice' })));
  };
  /**
   * A permission check may come back with an error, with false or with true. What follows depends on which, so
   * the check is gone through once for each: the script says which one it is this time.
   */
  const fork = (back, vals, st) => {
    const { script } = st.budget;
    if (!script) return null;
    const kinds = new Map();
    back.forEach((o, i) => { const v = vals[i]; const key = `${v.truth}|${Boolean(v.nul)}|${v.refusal}|${v.why === 'caller'}|${o.doubt}`; if (!kinds.has(key)) kinds.set(key, { o, v }); });
    if (kinds.size < 2 || !vals.some(v => v.refusal || v.why === 'caller')) return null;
    const n = st.budget.forks++;
    if (n >= script.length) { script.push(0); st.budget.sizes[n] = kinds.size; }
    const { o, v } = [...kinds.values()][script[n]] || [...kinds.values()][0];
    st.doubt = o.doubt;
    st.asked = st.asked || o.asked;
    return v;
  };
  const ownMethod = (found, args, st, node) => {
    const { cls, method } = found;
    const body = php.bodyOf(cls.file, method);
    const text = php.open(cls.file).text;
    const first = body[0]?.at ?? method.at;
    const from = method.at;
    const until = Math.max(first, lastAt(body)) + 400;
    if (!args.some(a => a.type === 'request' || a.type === 'next' || a.fn || (a.nul && a.why === 'caller') || a.sent) && !WORTH_READING.test(text.slice(from, until))) return CHOICE;
    const v = enter(body, method.params, args, st, { cls: found.as || cls, file: cls.file, named: node.args.map(a => a.name) });
    return v.truth === null && v.why === 'choice' && ABOUT_CALLER.test(method.name) && (wordpress || !args.some(a => a.sent)) ? { ...v, why: 'unsure' } : v;
  };
  const lastAt = (body) => { const s = body[body.length - 1]; return s ? Math.max(s.at, lastAt(s.body || s.then || [])) : 0; };

  const closure = (f, args, st) => enter(f.fn.body, f.fn.params, args, st, { cls: f.env.cls, file: f.env.file, vars: f.env.vars });
  /** Closures handed to a function that runs them right away */
  const runNow = (args, st) => {
    let back = CHOICE;
    for (const a of args) if (a.fn) back = closure(a, [], st);
    return back;
  };

  const call = (e, st) => {
    if (e.fn.k !== 'name') {
      const f = value(e.fn, st);
      const args = e.args.map(a => value(a.e, st));
      if (f.type === 'next') { st.passed.push({ doubt: st.doubt }); st.gone = true; return THING; }
      return f.fn ? closure(f, args, st) : CHOICE;
    }
    const name = e.fn.v.split('\\').pop();
    const low = name.toLowerCase();
    if (low === 'isset') { const v = quietNull(e.args[0]?.e, st); return v.nul ? { truth: false, why: v.why || 'choice' } : v.truth === true ? { truth: true, why: v.why } : { truth: null, why: v.why || 'choice' }; }
    if (low === 'empty' || low === 'blank') return not(quietNull(e.args[0]?.e, st));
    const args = e.args.map(a => value(a.e, st));
    const [a, b] = args;
    if (plain && (low === 'logged_in' || low === 'user_id')) return low === 'user_id' ? NOBODY : NO;
    if (plain && (low === 'model' || low === 'config' || low === 'service' || low === 'single_service')) {
      const x = e.args[0]?.e;
      if (x?.k === 'str' && /^(?:request|response|session)$/.test(x.v || '')) return x.v === 'request' ? REQUEST : { truth: true, type: x.v };
      const cls = x?.k === 'const' && x.cls.k === 'name' ? typed(x.cls.v, st.file, THING).cls : null;
      return low === 'config' && !cls ? SETTING : { ...THING, cls };
    }
    if (low === 'count' && a?.items) return { truth: a.items.length > 0, known: true, v: a.items.length };
    if (wordpress) { const v = wordpressCall(low, e, args, st); if (v) return v; }
    if (think) { const v = thinkFunction(low, e, args, st); if (v) return v; }
    switch (low) {
      case 'auth': return GUARD;
      case 'request': return args.length ? sentAs(textOfArg(e.args, 0)) : REQUEST;
      case 'session': return args.length ? (e.args[0].e.k === 'str' && IDENTITY.test(e.args[0].e.v) ? NOBODY : CHOICE) : { truth: true, type: 'session' };
      case 'config': case 'env': case 'setting': case 'settings': case 'getenv': return textOfArg(e.args, 0) === 'app.key' ? { truth: true, secret: true, fixed: true } : SETTING;
      case 'abort': return halt(st, 'abort');
      case 'abort_if': case 'throw_if': case 'abort_unless': case 'throw_unless': {
        const c = low.endsWith('if') ? a : not(a || CHOICE);
        if (!c) return CHOICE;
        if (asks(c)) st.asked = true;
        if (c.truth === true) { if (c.weak) { st.doubt = weaker(st.doubt, 'unset'); return CHOICE; } if (c.why === 'caller') stop(st, 'abort'); halt(st, 'abort'); }
        learn(e.args[0].e, !low.endsWith('if'), st);
        if (c.truth === null && (c.why === 'unsure' || c.why === 'setting')) st.doubt = weaker(st.doubt, c.why);
        return NULL;
      }
      case 'response': { const status = e.args.map(x => statusOf(x.e)).find(x => x >= 400); return args.length ? (status ? answer(status) : THING) : { truth: true, type: 'response' }; }
      case 'redirect': case 'to_route': case 'back': return args.length || low === 'back' ? LATER : { truth: true, type: 'redirect' };
      case 'hash_equals': return { ...(args.some(x => x.secret) || (args.some(x => x.sent) && !args.every(x => x.sent)) ? NO : UNSURE), ...(args.some(x => x.secret && !x.fixed) && !e.args.some(x => st.set.has(keyOf(x.e))) ? { weak: true } : {}) };
      case 'password_verify': case 'openssl_verify': return NO;
      case 'hash_hmac': case 'hash': case 'md5': case 'sha1': case 'base64_encode': return args.some(x => x.secret) || (low === 'hash_hmac' && args[2] && !args[2].sent) ? { truth: true, secret: true, fixed: low === 'hash_hmac' ? !args.some(x => x.why === 'setting') || st.set.has(keyOf(e.args[2]?.e || {})) : false } : args.some(x => x.sent) ? carried(args) : THING;
      case 'is_null': return a?.nul ? { truth: true, why: a.why || 'choice' } : a?.truth === true ? { truth: false, why: a.why } : { truth: null, why: a?.why || 'choice' };
      case 'filled': case 'boolval': case 'is_object': case 'optional': case 'value': case 'tap': case 'trim': case 'strval': case 'intval': case 'str': case 'strtolower': case 'strtoupper': case 'count': case 'collect': case 'array_filter':
        if (low === 'tap' || low === 'value') runNow(args.slice(low === 'tap' ? 1 : 0), st);
        return low === 'optional' && a?.nul ? { ...NOBODY, soft: true } : low === 'collect' && !args.length ? THING : a ? { ...a, nul: low === 'optional' || low === 'value' || low === 'tap' ? a.nul : false } : CHOICE;
      case 'in_array': case 'array_key_exists':
        // in_array($request->route()->getName(), $this->except): the group may have put a prefix before the name
        if (a?.routeName !== undefined && b?.items?.every(x => x.value.k === 'str')) return a.routeName === undefined ? SETTING : { truth: a.routeName !== null && b.items.some(x => x.value.v.endsWith(a.routeName)), why: 'route' };
        if (a?.action && b?.items?.every(x => x.value.k === 'str')) return { truth: b.items.some(x => x.value.v === a.v), why: 'route' };
        return a?.nul && a.why === 'caller' ? NO : b?.nul && b.why === 'caller' ? NO : a?.sent && (b?.secret || b?.constant) ? UNSURE : CHOICE;
      case 'app': case 'resolve': { const cls = e.args[0]?.e.k === 'const' && e.args[0].e.cls.k === 'name' ? typed(e.args[0].e.cls.v, st.file, THING) : null; return cls || (/^auth/.test(textOfArg(e.args, 0) || '') ? GUARD : /^request$/.test(textOfArg(e.args, 0) || '') ? REQUEST : THING); }
      case 'rescue': return UNSURE;
      case 'decrypt': return a?.sent ? stop(st, 'throw') : CHOICE;
      default:
    }
    const own = php.functionOf(name, st.file);
    if (own) return enter(php.bodyOf(own.file, own), own.params, args, st, { file: own.file, named: e.args.map(x => x.name) });
    return outside(name, st, args);
  };
  /** The request ends here with whatever was printed: a refusal when it was decided by who is asking */
  const done = (st, value = THING) => { throw new Stop({ kind: 'return', ended: true, value, refused: Boolean(st.decided), decided: st.decided, asked: st.asked, wrote: st.wrote, doubt: st.doubt }); };
  /** What the functions of WordPress say about somebody who has not signed in; null for any other function */
  const wordpressCall = (low, e, args, st) => {
    switch (low) {
      case 'current_user_can': case 'current_user_can_for_blog': case 'current_user_can_for_site': case 'is_user_logged_in': case 'is_super_admin': case 'wp_validate_auth_cookie': case 'is_user_member_of_blog': if (textOfArg(e.args, 0) === 'exist') return YES; return st.signedIn ? CHOICE : NO;
      case 'get_current_user_id': return st.signedIn ? CHOICE : ZERO;
      case 'wp_get_current_user': return { truth: true, type: 'wpuser' };
      case 'user_can': case 'user_has_cap': return args[0]?.why === 'caller' || args[0]?.type === 'wpuser' ? NO : CHOICE;
      case 'get_userdata': case 'get_user_by': return args.some(a => a.why === 'caller') ? NOBODY : CHOICE;
      case 'array_intersect': return args.some(a => a.nul && a.why === 'caller') ? NO : CHOICE;
      case 'auth_redirect': return stop(st, 'throw');
      case 'check_ajax_referer': case 'check_admin_referer': case 'wp_verify_nonce': st.budget.mayStop = true; if (low !== 'wp_verify_nonce') st.doubt = weaker(st.doubt, 'nonce'); return NONCE;
      case 'wp_die': case 'wp_send_json': case 'wp_send_json_success': case 'wp_send_json_error': return done(st);
      case 'is_wp_error': return args[0]?.refusal ? { ...YES } : args[0]?.truth === true && args[0].why !== 'choice' ? { truth: false, why: 'choice' } : CHOICE;
      case '__return_true': return { truth: true, known: true };
      case '__return_false': return { truth: false, known: true };
      case 'rest_ensure_response': return args[0] || CHOICE;
      case 'absint': return args[0] || CHOICE;
      case 'get_option': case 'get_site_option': return SETTING;
      case 'apply_filters': {
        const all = wordpress.filters(textOfArg(e.args, 0));
        if (!all) return UNSURE;
        let v = args[1] || CHOICE;
        for (const f of all) v = f.name === '__return_true' ? { truth: true, known: true } : f.name === '__return_false' ? { truth: false, known: true } : f.body ? enter(f.body, f.params, [v, ...args.slice(2)], st, { cls: f.cls, file: f.file }) : UNSURE;
        return v;
      }
      default:
        if (WP_WRITES.test(low)) { wrote(st, e); return CHOICE; }
        return null;
    }
  };

  const guardCall = (name, args, st, e) => {
    const low = name.toLowerCase();
    if (/^(?:user|id|getuser|getauthidentifier|token|payload|getpayload)$/.test(low)) return st.signedIn ? THING : NOBODY;
    if (/^(?:check|hasuser|viaremember)$/.test(low)) return st.signedIn ? YES : NO;
    if (low === 'guest') return st.signedIn ? NO : YES;
    if (/^(?:authenticate|userorfail|parsetoken|gettokenfrom\w+|checkorfail)$/.test(low)) return st.signedIn ? THING : stop(st, 'throw');
    if (/^(?:basic|oncebasic)$/.test(low)) return { truth: true, refusal: 'always', why: 'caller' };
    if (/^(?:guard|setrequest|settoken|resolved|driver)$/.test(low)) return GUARD;
    if (/^(?:login|setuser|loginusingid|onceusingid)$/.test(low)) { if (args[0]?.nul) stop(st, 'null'); if (args[0]?.why !== 'unsure') st.signedIn = true; else st.doubt = weaker(st.doubt, 'unsure'); return THING; }
    if (/^(?:attempt|validate|once|attemptwhen)$/.test(low)) return CHOICE;
    return e.name && /^(?:shoulduse|logout|setdefaultdriver|routes|extend|provider|viarequest)$/.test(low) ? THING : UNSURE;
  };
  const gateCall = (name, e, st) => {
    const low = name.toLowerCase();
    const guests = allowsGuests(abilityOf(e.args[0]?.e));
    if (/^(?:authorize|allowif|denyif)$/.test(low)) { if (guests) { st.doubt = weaker(st.doubt, 'unsure'); return UNSURE; } return stop(st, 'throw'); }
    if (/^(?:allows|any|check|has)$/.test(low)) return guests ? UNSURE : NO;
    if (/^(?:denies|none)$/.test(low)) return guests ? UNSURE : YES;
    if (low === 'inspect') return UNSURE;
    return { truth: true, type: low === 'forrequest' || low === 'foruser' ? 'gate' : null };
  };
  /** 'update', Ability::Update, [..]; a name that cannot be read counts as one that asks for a user */
  const abilityOf = (x) => x?.k === 'str' && x.v ? x.v : x?.k === 'const' ? x.name : '-';

  /** Symfony: $this->getUser(), $this->isGranted('ROLE_ADMIN'), $security->...; null for anything else */
  const symfonyCall = (low, e, st) => {
    if (!granted) return null;
    if (low === 'getuser') return NOBODY;
    if (low === 'createaccessdeniedexception') { st.asked = true; return THING; }
    if (low === 'redirecttoroute' || low === 'redirect') return LATER;
    if (low === 'json') return answer(statusOf(e.args[1]?.e) || 200);
    if (low !== 'isgranted' && low !== 'denyaccessunlessgranted') return null;
    const x = e.args[0]?.e;
    const says = granted(x?.k === 'str' ? x.v : x?.k === 'const' && /^(?:IS_|ROLE_|PUBLIC_)/.test(x.name) ? x.name : null);
    if (low === 'isgranted') return says === 'no' ? NO : says === 'yes' ? YES : UNSURE;
    if (says === 'no') return stop(st, 'throw');
    if (says !== 'yes') st.doubt = weaker(st.doubt, 'unsure');
    return CHOICE;
  };

  const requestCall = (name, e, args, st, v) => {
    const low = name.toLowerCase();
    if (low === 'user') return st.signedIn ? THING : NOBODY;
    if (cake && low === 'getattribute' && textOfArg(e.args, 0) === 'identity') return st.signedIn ? THING : NOBODY;
    if (cake && low === 'getparam' && textOfArg(e.args, 0) === 'action' && st.route?.action) return { truth: true, known: true, v: st.route.action, action: true };
    if (plain && low === 'getattribute') { const x = e.args[0]?.e; return IDENTITY.test((x?.k === 'const' && x.name === 'class' ? x.cls.v?.replace(/Interface$/, '') : textOfArg(e.args, 0)) || '') ? NOBODY : CHOICE; }
    if (plain && low === 'withattribute') return v;
    if (/^hasvalid\w*signature/.test(low)) return NO;
    if (low === 'session') return { truth: true, type: 'session' };
    if (low === 'getsession') return { truth: true, type: 'session' };
    if (low === 'getuser' || low === 'getpassword') return SENT;
    if (low === 'bearertoken') return SENT_KEY;
    if (/^(?:is|routeis|ispath)$/.test(low) && st.route?.path) {
      if (low === 'routeis') return SETTING;
      const path = st.route.path.replace(/^\//, '') || '/';
      // is('login', 'api/*'), is($this->except)
      const patterns = args.flatMap(a => a.items ? a.items.map(x => (x.value.k === 'str' ? x.value.v : null)) : [a.known && typeof a.v === 'string' ? a.v : null]);
      if (patterns.every(p => p !== null)) return { truth: patterns.some(p => matchesStars(p.replace(/^\//, '') || '/', path)), why: 'route' };
      return SETTING;
    }
    if (low === 'ismethod' && st.route?.method) { const m = textOfArg(e.args, 0); if (m && st.route.method !== 'ANY') return { truth: m.toUpperCase() === st.route.method, why: 'route' }; }
    if (/^(?:method|getmethod)$/.test(low) && st.route?.method && st.route.method !== 'ANY') return { truth: true, known: true, v: st.route.method };
    if (/^(?:route|path|url|fullurl|decodedpath|getpathinfo|getrequesturi)$/.test(low)) return low !== 'route' ? SETTING : args.length ? SENT : { ...SENT, type: 'route' };
    if (v.cls) { const found = php.methodOf(v.cls, name); if (found.method) return ownMethod({ ...found, as: v.cls }, args, st, e); }
    return sentAs(textOfArg(e.args, 0));
  };

  /** Laminas\Mvc: null when it is nothing special */
  const laminasCall = (low, self, o, e, args, st) => {
    if (o.type === 'mvcevent') return low === 'getroutematch' ? { truth: true, type: 'routematch' } : low === 'getrequest' ? REQUEST : low === 'getresponse' ? { truth: true, type: 'response' } : CHOICE;
    if (o.type === 'routematch' || (self && low === 'params' && args.length) || (o.type === 'params' && low === 'fromroute')) {
      if (low === 'getmatchedroutename') return st.route?.name ? { truth: true, known: true, v: st.route.name } : CHOICE;
      const name = textOfArg(e.args, 0);
      if (name === null || !st.route?.defaults) return CHOICE;
      if (name === 'action' && st.route.action) return { truth: true, known: true, v: st.route.action };
      if (st.route.path?.includes(`{${name}}`)) return SENT;
      const set = st.route.defaults[name];
      return set === undefined ? args[1] || { ...NULL, why: 'route' } : set === null ? UNSURE : { truth: !/^(?:|0|false|null)$/i.test(set), known: true, v: set };
    }
    if (self && low === 'getevent') return { truth: true, type: 'mvcevent' };
    if (self && low === 'params') return { truth: true, type: 'params' };
    if (self && low === 'getresponse') return { truth: true, type: 'response' };
    if (self && low === 'getrequest') return REQUEST;
    if (self && low === 'redirect') return { truth: true, type: 'redirect' };
    if (/^(?:has|get)?identity$/.test(low) && !(o.cls && !self) && (self || low !== 'identity')) return low === 'hasidentity' ? (st.signedIn ? YES : NO) : st.signedIn ? THING : NOBODY;
    if (low === 'setstatuscode' && (o.type === 'response' || !o.type)) {
      const status = statusOf(e.args[0]?.e);
      st.status = status === 401 || status === 403 ? 'always' : null;
      return { ...o, ...answer(status || 200) };
    }
    return null;
  };

  /** json(['code' => 0, 'msg' => 'Log in first']): what is said to somebody who is turned away */
  const refusingJson = (e) => {
    const all = e.args.flatMap(a => (a.e.k === 'arr' ? a.e.items : [])).map(i => i.key?.v).filter(Boolean);
    return all.some(k => /^(?:msg|message|error|errmsg|info)$/i.test(k)) && !all.some(k => /^(?:data|list|rows|result)$/i.test(k));
  };
  /** Cache::get(md5($token)), Token::get($token): there is none for somebody who has no token */
  const keptFor = (low, holder, e, args) => /^(?:get|has|find|exists|check)$/.test(low) && /cache|token|redis|session/i.test(holder || '') && args.some((a, i) => a.sent && /token|key|sess|sid/i.test(e.args[i].e.name || ''));
  /** ThinkPHP: null when it is nothing special */
  const thinkCall = (low, self, o, e, args, st) => {
    // each throws the answer: success() is how an action ends, error() how it turns somebody away
    if (self && /^(?:success|result)$/.test(low)) return done(st);
    if (self && /^(?:error|redirect)$/.test(low)) return halt(st);
    if (o.type === 'request' && /^(?:action|actionname)$/.test(low) && st.route?.action) return { truth: true, known: true, v: st.route.action.toLowerCase(), action: true };
    if (o.type === 'request' && (low === 'instance' || low === 'filter')) return REQUEST;
    if (o.type === 'request' && /^(?:is\w*login|(?:admin|user|member)(?:id|info)?|uid)$/.test(low)) return NOBODY;
    if (/^(?:fail|error)\w*$/.test(low) && !o.cls) return LATER;
    if (/^(?:make|get|invokeclass)$/.test(low) && args[0]?.of) { const cls = php.classOf(args[0].of, st.file); return cls ? { ...THING, cls } : null; } // app()->make(X::class)
    if (!o.cls && keptFor(low, e.obj.name, e, args)) return NOBODY;
    return null;
  };
  const thinkFunction = (low, e, args, st) => {
    const key = textOfArg(e.args, 0);
    switch (low) {
      case 'session': if (!args.length) return { truth: true, type: 'session' }; return args.length > 1 ? CHOICE : IDENTITY.test(key || '') ? NOBODY : CHOICE;
      case 'input': case 'cookie': return sentAs(key);
      case 'json': case 'jsonp': case 'xml': { const status = statusOf(e.args[1]?.e); return status >= 400 ? answer(status) : refusingJson(e) ? LATER : THING; }
      case 'action': st.budget.mayStop = true; st.doubt = weaker(st.doubt, 'unsure'); return UNSURE; // action('api/common/upload'): what that one does
      case 'db': case 'model': return { truth: true, type: 'query' };
      case 'app': { const cls = args[0]?.of ? php.classOf(args[0].of, st.file) : null; return cls ? { ...THING, cls } : key === 'request' ? REQUEST : key === 'session' ? { truth: true, type: 'session' } : key ? { ...CHOICE } : null; }
      case 'cache': return args.length === 1 && args[0].sent && /token|key/i.test(e.args[0].e.name || '') ? NOBODY : CHOICE;
      case 'md5': case 'sha1': case 'trim': case 'substr': case 'str_replace': case 'ltrim': case 'urldecode': case 'htmlspecialchars': return args.some(a => a.sent) && !args.some(a => a.secret) ? carried(args) : null;
      case 'is_array': return args[0]?.items ? { truth: true, known: true } : args[0]?.known ? { truth: false, known: true } : CHOICE;
      case 'explode': return args[1]?.known && typeof args[1].v === 'string' ? { truth: true, items: args[1].v.split(key || ',').map(v => ({ key: null, value: { k: 'str', v } })) } : args[1] || CHOICE;
      case 'array_map': return args[1]?.items && key?.toLowerCase() === 'strtolower' && args[1].items.every(x => x.value.k === 'str') ? { ...args[1], items: args[1].items.map(x => ({ ...x, value: { ...x.value, v: x.value.v?.toLowerCase() } })) } : CHOICE;
      case 'in_array': return args[0]?.known && typeof args[0].v === 'string' && args[1]?.items?.every(x => x.value.k === 'str' && x.value.v !== null) ? { truth: args[1].items.some(x => (args[0].action ? x.value.v.toLowerCase() === args[0].v.toLowerCase() : x.value.v === args[0].v)), why: 'route' } : null;
      default: return null;
    }
  };

  const methodCall = (e, st) => {
    const { name } = e;
    const self = e.obj.k === 'var' && e.obj.name === 'this';
    const o = value(e.obj, st);
    const args = e.args.map(a => value(a.e, st));
    // Doctrine: $em->remove($order); $this->entityManager->flush();
    if (/^(?:persist|remove|flush)$/.test(name) && /^(?:em|om|\w*(?:entity|object|document)_?manager|manager|doctrine)$/i.test(e.obj.name || '')) { wrote(st, e); return CHOICE; }
    if (!name) return CHOICE;
    const low = name.toLowerCase();
    if (o.nul && o.why === 'caller' && !o.soft) { if (e.safe) return NOBODY; return stop(st, 'null'); }
    if (o.nul && o.soft) return o;
    if (o.type === 'wpuser') return /^(?:exists|has_cap)$/.test(low) ? NO : CHOICE;
    if (wordpress && e.obj.name === 'wpdb' && /^(?:insert|update|delete|replace)$/.test(low)) { wrote(st, e); return CHOICE; }
    if (think) {
      const own = self ? php.methodOf(st.cls, name) : {};
      if (own.method && (low === 'success' || low === 'error' || (low === 'result' && !st.depth))) {
        let v = null;
        try { v = ownMethod({ ...own, as: st.cls }, args, st, e); } catch (err) { if (!(err instanceof Stop)) throw err; if (low === 'error') throw err; return done(st); }
        return low === 'error' ? LATER : v;
      }
      const v = own.method ? null : thinkCall(low, self, o, e, args, st);
      if (v) return v;
      // whoever has not signed in is not logged in, however that is found out
      if (/^(?:is|check|has)_?log(?:in|ged(?:in)?)$/.test(low)) { const w = own.method ? ownMethod({ ...own, as: st.cls }, args, st, e) : o.cls && php.methodOf(o.cls, name).method ? ownMethod(php.methodOf(o.cls, name), args, st, e) : NOBODY; return w.truth === false ? { ...NO, nul: w.nul } : w; }
    }
    if (laminas && !(self && php.methodOf(st.cls, name).method)) { const v = laminasCall(low, self, o, e, args, st); if (v) return v; }
    if (yii && o.type === 'yiiapp' && low === 'end') return done(st);
    if (yii && o.type === 'yiiuser' && low === 'loginrequired') { st.asked = true; return REFUSAL; }
    if (yii && o.type === 'yiiuser' && /^(?:login|loginbyuserid)$/.test(low)) { if (args[0]?.why !== 'caller') st.signedIn = true; return CHOICE; }
    if (yii && !self) { const v = yiiProperty(low, o, false, st); if (v) return v; }
    if (yii && /^checkaccess$/.test(low) && !self && args.some(a => a.nul && a.why === 'caller')) return NO;
    if (self) {
      const found = php.methodOf(st.cls, name);
      if (found.method) return ownMethod({ ...found, as: st.cls }, args, st, e);
      if (yii && found.outside && /^craft\\/.test(found.outside) && /^require(?:login|admin|permission|authorization|elevatedsession|cprequest)$/.test(low) && low !== 'requirecprequest') return stop(st, 'throw');
      if (yii && /^(?:redirect|gohome|goback|refresh)$/.test(low)) return LATER;
      if (cake && low === 'redirect') return LATER;
      if (yii) { const v = yiiProperty(low, {}, true, st); if (v) return v; }
      if (plain && /^fail/.test(low)) return /^fail(?:unauthorized|forbidden)$/.test(low) ? REFUSAL : LATER;
      const symfony = symfonyCall(low, e, st);
      if (symfony) return symfony;
      if (/^(?:authorize|authorizeforuser|authorizeresource)$/.test(low)) return gateCall('authorize', e, st);
      if (low === 'user' && php.isA(st.cls, /FormRequest$|\\Request$/)) return NOBODY;
      if (php.isA(st.cls, /FormRequest$|\\Request$/)) return requestCall(name, e, args, st, REQUEST);
      if (found.outside && /\\Middleware\\(?:Authenticate\w*|Authorize)$/.test(found.outside) && /^(?:handle|authenticate|unauthenticated)$/.test(low)) return stop(st, 'throw');
      if (/^(?:validate|validatewith|dispatch|dispatchsync|middleware|render|view)$/.test(low)) return CHOICE;
      return outside(name, st, args);
    }
    // league/oauth2-server: throws when the request has no valid access token
    if (low === 'validateauthenticatedrequest' && !(o.cls && php.methodOf(o.cls, name).method)) return stop(st, 'throw');
    if (plain) {
      if (o.type === 'next' && low === 'handle') { st.passed.push({ doubt: st.doubt }); st.gone = true; return THING; }
      if (/^with(?:status|json|redirect|header)$|^setstatuscode$/.test(low)) {
        const status = e.args.map(x => statusOf(x.e)).find(x => x >= 300);
        if (o.refusal === 'always') return o;
        if (low === 'withredirect' || (low === 'withheader' && /^location$/i.test(textOfArg(e.args, 0) || '')) || (status >= 300 && status < 400)) return LATER;
        return status ? { ...o, ...answer(status) } : o;
      }
      // $container->get('user')
      if (low === 'get' && !o.type && IDENTITY.test(textOfArg(e.args, 0) || '')) return UNSURE;
    }
    switch (o.type) {
      case 'request': return requestCall(name, e, args, st, o);
      case 'route': return /^getname$/i.test(name) ? { truth: null, why: 'route', routeName: st.route?.name } : SENT;
      case 'guard': return guardCall(name, args, st, e);
      case 'gate': return gateCall(name, e, st);
      case 'symfony': return symfonyCall(low, e, st) || CHOICE;
      case 'session': if (cake && /^(?:read|check)$/.test(low)) return IDENTITY.test(textOfArg(e.args, 0) || '') ? NOBODY : CHOICE; return /^(?:get|has|exists|pull|missing)$/.test(low) && IDENTITY.test(textOfArg(e.args, 0) || '') ? (low === 'missing' ? YES : NOBODY) : CHOICE;
      case 'response': { const status = e.args.map(x => statusOf(x.e)).find(x => x >= 400); return /^redirect/.test(low) ? LATER : status ? answer(status) : o.refusal ? o : { ...THING, type: 'response' }; }
      case 'cakeauth': return /^(?:user|getidentity|getidentitydata)$/.test(low) ? (st.signedIn ? THING : NOBODY) : low === 'setuser' || low === 'setidentity' ? (args[0]?.nul || (st.signedIn = true), CHOICE) : low === 'getresult' ? { truth: true, type: 'cakeresult' } : CHOICE;
      case 'cakeresult': return low === 'isvalid' ? NO : CHOICE;
      case 'redirect': return LATER;
      case 'next': return THING;
      case 'query': return query(o, name, e, args, st);
      default:
    }
    if (o.refusal) return o; // redirect()->route('login')->with(...)
    if (o.fn && low === 'call') return closure(o, args, st);
    if (o.cls) {
      const found = php.methodOf(o.cls, name);
      if (found.method) return ownMethod(found, args, st, e);
      if (WRITES.test(name)) { wrote(st, e); return CHOICE; }
    } else if (WRITES.test(name) && !o.type && o.why !== 'setting') wrote(st, e);
    if (o.nul === undefined && o.why === 'unsure') return UNSURE;
    if (/^(?:setstatuscode)$/.test(low)) { const status = statusOf(e.args[0]?.e); return status >= 400 ? answer(status) : o; }
    if (FIRST.test(name) || /^(?:where|query|newquery|with)/i.test(name)) return query({ truth: true, type: 'query' }, name, e, args, st);
    if (/^(?:can|cannot|cant|tokencan|hasrole|haspermission\w*|is[A-Z]\w*)$/i.test(name) && o.why === 'caller') return UNSURE;
    return outside(name, st, args);
  };
  const wrote = (st, e) => { st.wrote = st.wrote || e.on || e.at; };

  /** hash('sha256', $token): it is a token by the name of the variable */
  const namesKey = (x) => (x.k === 'var' || x.k === 'prop' ? SENT_AS_KEY.test(x.name || '') : x.k === 'call' ? x.args.some(a => namesKey(a.e)) : x.k === 'arr' ? x.items.some(i => namesKey(i.value)) : x.k === 'bin' ? namesKey(x.l) || namesKey(x.r) : false);

  /** User::where('api_token', $sent)->first(): there is no such user for somebody who has no token */
  const query = (q, name, e, args, st) => {
    const low = name.toLowerCase();
    const next = { ...q };
    // find()->where(['user_id' => Yii::$app->user->id])->one()
    // or(...), not(...), 'user_id != ?': others can be found as well
    const words = e.args.map(a => a.e).flatMap(x => (x.k === 'arr' ? x.items.flatMap(i => [i.key, i.key ? null : i.value]) : [x])).filter(x => x?.k === 'str').map(x => x.v ?? x.raw ?? '');
    if (/^or(?=where|filter|having|on)/.test(low) || words.some(w => /\s(?:or|\|\|)\s|^or$/i.test(w))) { next.wide = true; next.own = next.cred = false; }
    const plainly = !next.wide && !/^(?:and)?where(?:not|doesnt|column)|filterwhere/.test(low) && !words.some((w, i) => /!=|<>|\bnot\b/i.test(w) || (i === 1 && /^(?:[<>]=?|i?like)$/i.test(w)));
    if (yii && plainly) for (const a of args) if (a.items?.some(i => { const v = quietValue(i.value, st); return v.nul && v.why === 'caller' && !v.ends; })) next.own = true;
    if (plainly && /where|find/.test(low)) {
      const column = e.args.map(a => a.e).concat(e.args.flatMap(a => a.e.k === 'arr' ? a.e.items.map(i => i.key).filter(Boolean) : [])).map(x => x.k === 'str' ? x.v : null).filter(Boolean);
      const sent = args.some(a => a.sent || (a.secret && a.truth === true));
      const key = args.some(a => a.key || a.secret) || e.args.some(a => namesKey(a.e));
      if ((column.some(c => SECRET_COLUMN.test(c) || (key && MAYBE_COLUMN.test(c))) || /token|apikey/.test(low)) && sent) next.cred = true;
      if (args.some(a => a.nul && a.why === 'caller')) next.own = true;
    }
    if (WRITES.test(name)) { if (next.own || next.cred) st.doubt = weaker(st.doubt, 'scoped'); else wrote(st, e); return CHOICE; }
    if (!(FIRST.test(name) || (yii && /^(?:findone|findall|one|scalar)$/.test(low))) || (/^find/.test(low) && !args.length && !think)) return { ...next, type: 'query' };
    if (next.cred || next.own) {
      if (/orfail$|^sole$/.test(low)) return stop(st, 'missing');
      return low === 'doesntexist' ? YES : low === 'get' || low === 'all' || low === 'paginate' || low === 'pluck' ? { ...CHOICE } : /^(?:exists|count)$/.test(low) ? NO : NOBODY;
    }
    return /orfail$|^sole$|^get$|^all$|^paginate$|^pluck$/.test(low) ? { ...THING, why: 'choice' } : CHOICE;
  };

  const staticCall = (e, st) => {
    const { name } = e;
    const short = e.cls.k === 'name' ? e.cls.v.split('\\').pop() : '';
    const own = /^(?:self|static|parent)$/i.test(short);
    const args = e.args.map(a => value(a.e, st));
    const low = name.toLowerCase();
    if (own && st.cls) {
      const parent = /^parent$/i.test(short);
      const from = parent ? (st.cls.parent ? php.classOf(st.cls.parent, st.cls.file) : null) : st.cls;
      const found = parent && st.cls.parent && !from ? { outside: st.cls.parent } : php.methodOf(from, name);
      if (yii && low === 'beforeaction' && parent && (!found.method || /^(?:craft\\web|humhub\\components)\\/.test(found.cls.full))) return CHOICE;
      if (parent && !found.method && /^(?:beforefilter|initialize|initcontroller|init|before|ondispatch|__construct)$/.test(low)) return NULL;
      if (yii && low === 'currentuser') return st.signedIn ? THING : NOBODY;
      if (found.method) return ownMethod({ ...found, as: st.cls }, args, st, e);
      if (found.outside && /\\Middleware\\(?:Authenticate\w*|Authorize|EnsureEmailIsVerified)$/.test(found.outside)) return stop(st, 'throw');
      if (low === 'handle' && args.some(a => a.type === 'next')) { st.passed.push({ doubt: st.doubt }); st.gone = true; return THING; }
      return outside(name, st, args);
    }
    const full = e.cls.k === 'name' ? php.resolve(st.file, e.cls.v) : '';
    const cls = php.classOf(full, st.file);
    if (think && keptFor(low, short, e, args)) return NOBODY;
    if (!cls && think && /^(?:is_?login|get_?user_?id)$/.test(low)) return NOBODY;
    if (!cls && think && /^Admin(?:Service|Auth)|Auth$/.test(short)) return UNSURE;
    if (!cls && think) switch (short) {
      case 'Session': return /^(?:get|has|pull)$/.test(low) && IDENTITY.test(textOfArg(e.args, 0) || '') ? NOBODY : CHOICE;
      case 'Cookie': return SENT;
      case 'Request': { const v = thinkCall(low, false, REQUEST, e, args, st); if (v) return v; break; }
      case 'Db': if (/^(?:execute|transaction)$/.test(low)) { if (low === 'transaction') return runNow(args, st); wrote(st, e); return CHOICE; } return { truth: true, type: 'query' };
      default:
    }
    if (!cls) switch (short) {
      case 'Auth': case 'JWTAuth': case 'Sentinel': case 'Sanctum': return guardCall(name, args, st, e);
      case 'Gate': return gateCall(name, e, st);
      case 'Request': return requestCall(name, e, args, st, REQUEST);
      case 'Session': return /^(?:get|has|pull)$/.test(low) && IDENTITY.test(textOfArg(e.args, 0) || '') ? NOBODY : CHOICE;
      case 'Config': case 'Setting': return SETTING;
      case 'Configure': if (cake) return SETTING; break;
      case 'URL': return /signature/i.test(low) ? NO : THING;
      case 'Hash': return low === 'check' ? (args.length > 1 && args.every(a => a.sent) ? UNSURE : NO) : THING;
      case 'Crypt': return low.startsWith('decrypt') && args[0]?.sent ? stop(st, 'throw') : THING;
      case 'JWT': return low === 'decode' ? stop(st, 'throw') : THING;
      case 'Webhook': return low === 'constructevent' ? stop(st, 'throw') : UNSURE;
      case 'Response': { const status = e.args.map(x => statusOf(x.e)).find(x => x >= 400); return status ? answer(status) : THING; }
      case 'Redirect': return LATER;
      case 'DB': if (low === 'transaction') return runNow(args, st); if (/^(?:insert|update|delete|statement|unprepared)$/.test(low)) { wrote(st, e); return CHOICE; } return { truth: true, type: 'query' };
      case 'App': return low === 'environment' || low === 'islocal' || low === 'runningunittests' ? { truth: null, why: 'setting' } : THING;
      case 'Log': case 'Cache': case 'Str': case 'Arr': case 'Carbon': case 'Event': case 'Mail': case 'Storage': case 'Validator': case 'View': case 'Lang': case 'Route': case 'Http': case 'Notification': case 'Artisan': case 'RateLimiter': case 'Inertia':
        return low === 'remember' ? CHOICE : args.some(a => a.sent) ? SENT : THING;
      default:
    }
    if (cls && think && /^(?:get)?instance$/.test(low)) return { ...THING, cls }; // Auth::instance(): the one object of the class
    if (cls) {
      const found = php.methodOf(cls, name);
      if (found.method && found.method.static) return ownMethod({ ...found }, args, st, e);
    }
    if (/token|apikey/i.test(name) && /^find|^get/i.test(name) && args.some(a => a.sent)) return /orfail/i.test(name) ? stop(st, 'missing') : NOBODY;
    if (STATIC_WRITES.test(name)) { wrote(st, e); return CHOICE; }
    if (FIRST.test(name) || /^(?:where|query|with|on|select|orderby|latest)/i.test(name) || (yii && /^find/i.test(name))) return query({ truth: true, type: 'query' }, name, e, args, st);
    if (/^(?:Permission|Access|Authorization|Acl)/i.test(short)) return UNSURE;
    return outside(name, st, args);
  };

  // ── the two questions ──
  const fresh = (file, cls, route) => ({ file, cls, vars: new Map(), doubt: null, asked: false, decided: false, wrote: null, signedIn: false, set: new Set(), depth: 0, route, budget: { n: 0 }, passed: [], out: [] });
  const DOUBT = {
    unsure: 'it does not refuse every caller it cannot identify, as far as could be read',
    setting: 'whether it refuses callers depends on a setting',
    unset: 'its comparison lets a request without a credential through while the secret is not set',
    nonce: 'it only checks a nonce, which visitors who have not signed in can be given as well',
    absent: 'it lets requests for records that are not there through',
    scoped: 'it only looks for records of the signed-in user, without asking whether there is one'
  };

  /** A middleware: { state: 'checked' | 'partly' | 'open', why } */
  const middleware = (file, cls, params, body, route, extra = [], props = null) => {
    const st = fresh(file, cls, route);
    given(st, props);
    const args = [REQUEST, { truth: true, type: 'next' }, ...extra];
    const NEXT = args[1];
    const psr = (p) => { const v = typed(p.type, file, null); return v?.type ? v : /^(?:next|handler)$/i.test(p.name) ? NEXT : /^res(?:ponse)?$/i.test(p.name) ? { truth: true, type: 'response' } : null; };
    params.forEach((p, i) => st.vars.set(p.name, (plain && psr(p)) || args[i] || (p.value ? value(p.value, st) : { truth: false, known: true })));
    const falls = run(body, st);
    const asked = st.asked || st.out.some(o => o.asked);
    // It never ends a request, or not because of who is asking
    const ends = st.budget.mayStop || st.out.some(o => o.kind === 'stop' || !o.gone);
    if (st.passed.length && (!ends || (!asked && st.passed.every(p => p.doubt === 'setting')))) return { state: 'open' };
    if (!st.passed.length) return asked && !falls ? { state: 'checked' } : { state: asked ? 'partly' : 'open', why: DOUBT.unsure };
    if (st.passed.some(p => !p.doubt)) return { state: 'open' };
    return { state: 'partly', why: DOUBT[st.passed.map(p => p.doubt).find(d => d !== 'setting') || 'setting'] };
  };

  /** What the constructor set: Map of property -> { e, scope } */
  const given = (st, props) => {
    for (const [name, { e, scope }] of props || []) {
      if (e.k !== 'arr' && e.k !== 'str' && e.k !== 'num' && e.k !== 'name') continue;
      try { st.vars.set(`this->${name}`, value(e, fresh(scope.file, scope.cls, st.route))); } catch (err) { if (!(err instanceof Stop)) throw err; }
    }
  };
  /** A CodeIgniter filter: what before() gives back is sent instead of running the controller */
  const filter = (file, cls, params, body, route, extra = []) => {
    const st = fresh(file, cls, route);
    params.forEach((p, i) => st.vars.set(p.name, i ? extra[i - 1] || NULL : laminas ? { truth: true, type: 'mvcevent' } : REQUEST));
    const falls = run(body, st);
    const asked = st.asked || st.out.some(o => o.asked);
    // Only a response ends the request; after true, a text or nothing the controller runs
    const answers = (o) => o.kind === 'stop' || o.ended || o.refused || o.value.refusal || /^(?:response|redirect)$/.test(o.value.type || '');
    const says = (v) => v.nul || v.known || v.truth === false || v.items || v.type;
    const on = st.out.filter(o => !answers(o)).map(o => (says(o.value) ? o : { doubt: weaker(o.doubt, 'unsure') }));
    if (falls) on.push({ doubt: st.doubt });
    if (!on.length) return { state: asked ? 'checked' : 'open' };
    if (!asked && on.every(o => !o.doubt || o.doubt === 'setting')) return { state: 'open' };
    return on.some(o => !o.doubt) ? { state: 'open' } : { state: 'partly', why: DOUBT[on[0].doubt] };
  };

  /** A controller action or closure: { state: 'stop' | 'late' | 'maybe' | 'open', why } */
  const handler = (file, cls, params, body, route) => {
    const st = fresh(file, cls, route);
    const refused = () => ({ state: 'stop' });
    for (const p of params) {
      let v = typed(p.type, file, SENT);
      if (p.attributes?.some(a => /CurrentUser$|^Auth(?:enticated)?$/.test(a.name))) { if (!p.nullable) return refused(); v = NOBODY; }
      if (v === NOBODY && !p.nullable) return refused();
      // a FormRequest is asked before the action runs
      if (v.type === 'request' && v.cls) {
        const found = php.methodOf(v.cls, 'authorize');
        if (found.method) {
          const own = fresh(found.cls.file, v.cls, route);
          own.vars.set('this', THING);
          const falls = run(php.bodyOf(found.cls.file, found.method), own);
          const back = own.out.filter(o => o.kind === 'return');
          const passes = back.filter(o => o.value.truth !== false);
          if (!falls && !passes.length && own.out.some(o => o.asked || o.value?.why === 'caller')) return refused();
          if (passes.length && passes.every(o => o.doubt || o.value.why === 'unsure' || o.value.why === 'setting')) st.doubt = 'unsure';
        }
      }
      st.vars.set(p.name, v.type === 'request' || v === GUARD || v.nul || v.truth === true ? v : { ...SENT, cls: v.cls });
    }
    const falls = run(body, st);
    const out = [...st.out];
    if (falls) out.push({ kind: 'return', value: NULL, refused: false, asked: st.asked, wrote: st.wrote, doubt: st.doubt });
    const asked = st.asked || out.some(o => o.asked);
    const checks = out.some(o => o.asked && (o.kind === 'stop' || o.refused));
    // "No such order", said before the check to whoever asks, is not a way past it
    const through = out.filter(o => o.kind === 'return' && !o.refused && !(checks && !o.asked && !o.wrote && o.value.refusal));
    if (route) route.writes = out.some(o => o.wrote); // for a route that takes any method
    const why = (d) => ({ state: 'maybe', why: DOUBT[d] });
    if (!through.length) {
      if (!asked) return { state: 'open' };
      const late = out.find(o => o.wrote && (o.asked || o.refused));
      return late ? { state: 'late', line: lineAt(getCode(file), late.wrote) } : refused();
    }
    const sure = through.filter(o => !o.doubt);
    const ends = st.budget.mayStop || out.some(o => o.kind === 'stop' || o.refused) || through.some(o => o.doubt === 'scoped');
    if (!sure.length && ends && (asked || through.some(o => o.doubt !== 'setting'))) return why(through[0].doubt);
    return { state: 'open', away: through.every(o => o.value?.refusal === 'decided' && !o.wrote) };
  };
  /** A function that says whether a request may go on: 'refuses' | 'partly' | 'open' for a caller who has not signed in */
  const permission = (file, cls, params, body, route, first = REQUEST, onlyFalse = false) => {
    const all = [];
    let falls = false;
    const script = [];
    const sizes = [];
    for (let runs = 0; runs < 48; runs++) {
      const st = fresh(file, cls, route);
      Object.assign(st.budget, { script, sizes, forks: 0 });
      params.forEach((p, i) => st.vars.set(p.name, i ? CHOICE : first));
      falls = run(body, st) || falls;
      all.push(...st.out);
      // the next way through the checks, as an odometer counts
      script.length = Math.min(script.length, st.budget.forks);
      while (script.length && script[script.length - 1] + 1 >= sizes[script.length - 1]) script.pop();
      if (!script.length) break;
      script[script.length - 1]++;
    }
    const through = all.filter(o => o.kind === 'return' && o.value.truth !== false && (onlyFalse ? !o.ended : !o.refused && !o.value.refusal));
    if (through.every(o => o.doubt === 'absent')) return { state: falls || all.length ? 'refuses' : 'partly', why: DOUBT.unsure, asked: all.some(o => o.asked || o.refused || o.value?.why === 'caller') };
    const doubt = (o) => o.doubt || (o.value.weak ? 'unset' : /^(?:unsure|setting|nonce|caller)$/.test(o.value.why || '') ? (o.value.why === 'caller' ? 'unsure' : o.value.why) : null);
    const open = through.find(o => !doubt(o) && o.doubt !== 'absent');
    // return $this->allowed($request): nothing was seen that depends on who asks
    return open ? { state: 'open', line: null } : { state: 'partly', why: DOUBT[doubt(through[0])] };
  };
  /** beforeAction($action) of Yii: the action runs unless it is false that comes back; a response is not */
  const gate = (file, cls, params, body, route) => {
    const v = permission(file, cls, params, body, route, { truth: true, type: 'yiiaction' }, true);
    return v.state === 'refuses' && !v.asked ? { state: 'partly', why: DOUBT.unsure } : v;
  };
  /** What runs before an action and cannot answer by returning: only an exception or exit turns the caller away */
  const before = (file, cls, params, body, route, first = CHOICE) => {
    const st = fresh(file, cls, route);
    for (const p of params) { const v = typed(p.type, file, p === params[0] ? first : CHOICE); st.vars.set(p.name, v.type ? v : p.value ? value(p.value, st) : v); }
    const falls = run(body, st);
    const asked = st.out.some(o => (o.ended || o.kind === 'stop') && o.decided); // refused because of who is asking
    const on = st.out.filter(o => o.kind === 'return' && !o.ended);
    if (falls) on.push({ doubt: st.doubt });
    if (!on.length) return asked ? { state: 'checked' } : { state: 'partly', why: DOUBT.unsure };
    const ends = st.budget.mayStop || st.out.some(o => o.kind === 'stop' || o.ended);
    if (!ends || on.some(o => !o.doubt)) return { state: 'open' };
    return asked || on.some(o => o.doubt !== 'setting') ? { state: 'partly', why: DOUBT[on[0].doubt] } : { state: 'open' };
  };
  return { request: REQUEST, allowsGuests, middleware, filter, before, handler, permission, gate, value: (e, file, cls) => { const st = fresh(file, cls, null); try { return value(e, st); } catch (err) { if (err instanceof Stop) return UNSURE; throw err; } } };
}
