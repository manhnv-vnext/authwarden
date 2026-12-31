import { getCode, getSkeleton } from '../../utils/fileContext.js';
import { closeOf } from './jsSource.js';
import { skipGenerics } from './rust.js';

/**
 * Does a verification that fails end the request? The value of every call that verifies or looks up a credential, and
 * of every comparison with a secret, is followed to where it is used:
 *
 *   verify(token)?   if verify(token).is_err() { return Err(..) }   match find(token) { Some(u) => .., None => 401 }
 *
 * `let _ = verify(token)`, a log line, .ok() that nobody looks at, `verify(..).is_err() && STRICT` do not count.
 */
const VERIFIES = /\b((?:\w+::)*\w*(?:decode|verif(?:y|ied|ies)|valid|compare|ct_eq|constant_time|authenticat|authoriz|introspect|lookup|find|fetch|load|select|query|get_user|get_session|get_private|current_user|require|_for_(?:key|token|secret)|by_token|by_id|by_key|check|is_(?:admin|logged|signed|auth)|get|contains(?:_key)?|contains|any|one|first)\w*)\s*(?=::<|[(!])/gi;
// Shape and other matters: none of them tells who is calling
const OTHER = /csrf|xsrf|limit|throttl|captcha|turnstile|base64|percent|url_?(?:en|de)code|\bhex\b|utf_?8|decode_header|decode_payload|insecure|unverified|without_verif|content_type|user_agent|\borigin\b|metric|version|\bis_empty\b|\blen\b|starts_with/i;
const ABOUT = /auth|token|secret|session|cookie|cred|bearer|jwt|claims|\bsid\b|passw|signature|\bsig\b|identity|login|api_?key|\bkeys?\b|current_?user|\bAUTHORIZATION\b|hmac|digest|\bextensions(?:_mut)?\s*\(\s*\)[\s\S]*(?:user|account|principal|member|caller|admin)/i;
const FAILS = /\b(?:Err|bail!|abort!|panic!|err_handler!|UNAUTHORIZED|FORBIDDEN|Failure|Forward|reject\w*)|\bOutcome::Error\b|\bErrorUnauthorized|\bErrorForbidden|\b(?:Unauthori[sz]ed|unauthori[sz]ed|Forbidden|forbidden)\b|\bRedirect::/;
const GOES_ON = /\bnext\s*\.\s*(?:run|call)\s*\(|\b(?:service|svc|inner|srv|ep|endpoint)\s*\.\s*call\s*\(|\bcall_next\s*\(/;
const OPTIONAL = /(?:^|::)(?:fetch_optional|optional|one|get|find\w*|lookup\w*|first)$/;
const LEAVES = /\breturn\b|\bbail!|\bpanic!|\berr_handler!|\babort!|\bErr\s*\([^;]*\)\s*\?/;
/** A comparison that takes the same time for every input is trusted by its name */
const COMPARES = /^(?:\w*(?:constant_time|ct_eq|secure_(?:compare|eq)|safe_(?:compare|eq))\w*)$/;
const PASSES_THROUGH = /^(?:map|and_then|filter|then|inspect|flat_map)$/;
const SAYS_YES = /^(?:is_some_and|is_ok_and|any|map_or)$/;
const RUNS = /(?:^|::)(?:spawn_blocking|block|block_in_place|block_on|timeout|pin|boxed|from|into|run_blocking|ready)$/;

export function createDecides(project) {
  const masks = new WeakMap(); // file -> Map(opening bracket -> text of the level inside it)
  const memo = new Map();

  /** The bracket that a position stands in, not further out than `from` */
  const opener = (skel, from, at) => {
    let depth = 0;
    for (let i = at - 1; i > from; i--) { if (')]}'.includes(skel[i])) depth++; else if ('([{'.includes(skel[i]) && depth-- === 0) return i; }
    return from;
  };
  /** The text inside a bracket, with what stands in further brackets blanked: { at, text, end } */
  const level = (file, open) => {
    if (!masks.has(file)) masks.set(file, new Map());
    const known = masks.get(file);
    if (known.has(open)) return known.get(open);
    const skel = getSkeleton(file);
    const end = closeOf(skel, open);
    const out = skel.slice(open + 1, end).split('');
    let depth = 0;
    for (let i = 0; i < out.length; i++) { if (')]}'.includes(out[i])) depth--; if (depth > 0) out[i] = out[i] === '\n' ? '\n' : '_'; if ('([{'.includes(skel[open + 1 + i])) depth++; }
    const made = { at: open + 1, text: out.join(''), end };
    known.set(open, made);
    return made;
  };
  /** Where `state.auth(x)?.` starts, for the position of what comes after the dot */
  const receiverStart = (skel, at, from) => {
    for (;;) {
      let i = at - 1;
      const back = () => { while (i > from && /\s/.test(skel[i])) i--; };
      back();
      if (skel[i] !== '.' || skel[i - 1] === '.' || i <= from) return at;
      i--;
      back();
      for (;;) {
        if (skel[i] === '?') { i--; back(); } else if (skel[i] === ')' || skel[i] === ']') {
          let depth = 0;
          for (; i > from; i--) { if (')]}'.includes(skel[i])) depth++; else if ('([{'.includes(skel[i]) && --depth === 0) break; }
          i--;
          if (skel[i] === '!') i--;
          if (skel[i] === '>') { const open = skel.lastIndexOf('::<', i); if (open > from) i = open - 1; }
        } else break;
      }
      while (i > from && /[\w:]/.test(skel[i])) i--;
      if (i + 1 >= at || i < from) return at;
      at = i + 1;
    }
  };
  const HEAD_OF_CLOSURE = /(?:\bmove\s*)?\|[^|;{}]*\|\s*(?:->\s*[^{;|]+)?$/;
  const HEAD_OF_ASYNC = /\basync\s*(?:move\s*)?$/;

  /** How the request ends in a block: refused, and without going on */
  const refuses = (code) => {
    if (GOES_ON.test(code) || /\bOk\s*\((?![^;]*(?:UNAUTHORIZED|FORBIDDEN|nauthori[sz]ed|orbidden|Redirect|401|403))|\bSuccess\s*\(/.test(code)) return false;
    return (FAILS.test(code) || /\breturn\s+(?:None|false)\b|^\s*(?:else\s*)?\{?\s*(?:None|false)\s*,?\s*\}?\s*,?\s*$/.test(code) || /\breturn\b[^;]*\b(?:StatusCode|HttpResponse|Response|Status)\b/.test(code));
  };

  /** c: { file, body, helper, depth, seen }. kind: 'res' for a Result or an Option, 'ok' true when it is fine, 'bad' true when it failed */
  const flow = (c, s, e, kind, left = 12) => {
    if (left < 0) return false;
    const skel = getSkeleton(c.file);
    const code = getCode(c.file);
    const open = opener(skel, c.body[0], s);
    const { at, text, end } = level(c.file, open);
    const again = (a, b, k) => flow(c, a, b, k, left - 1);
    /* the calls after it */
    let optional = c.optional;
    for (;;) {
      const rest = /^\s*(?:(\?)|\.\s*(\w+)\s*)/.exec(skel.slice(e, end));
      if (!rest) break;
      if (rest[1]) {
        if (kind !== 'res') return false;
        e += rest[0].length;
        if (!optional) return passedOn(c, s, left);
        optional = false; // Result<Option<User>>: the other half
        c = { ...c, optional: false, half: true };
        continue;
      }
      let to = e + rest[0].length;
      if (skel.startsWith('::<', to)) to = skipGenerics(skel, to + 2);
      const args = skel[to] === '(' ? [to + 1, closeOf(skel, to)] : null;
      const name = rest[2];
      const given = args ? code.slice(...args).trim() : '';
      if (args) to = args[1] + 1; else if (name !== 'await') { if (c.half) return true; } // user.id: it is no Option
      if (/^is_(?:err|none)$/.test(name)) kind = 'bad';
      else if (/^is_(?:ok|some)(?:_and)?$/.test(name)) kind = 'ok';
      else if (/^(?:unwrap|expect)$/.test(name) && kind === 'res') { if (!optional) return true; optional = false; c = { ...c, optional: false, half: true }; }
      else if (name === 'unwrap_or') { if (given === 'false') kind = 'ok'; else if (given !== 'None') return false; } else if (name === 'unwrap_or_default') kind = 'ok';
      else if (/^(?:unwrap_or_else|or_else|or)$/.test(name)) { if (/\bfalse\s*$/.test(given)) kind = 'ok'; else if (name === 'unwrap_or_else' ? !refuses(given) : /\bOk\b|guest|anonymous|default/i.test(given)) return false; } else if (name === 'map_or') { if (!/^false\b/.test(given)) return false; kind = 'ok'; } else if (/^(?:then|then_some)$/.test(name) && kind !== 'res') { if (kind === 'bad') return false; kind = 'res'; } else if (/^(?:into_response|to_string)$/.test(name)) return false;
      e = to;
    }
    /* what stands in front of it */
    let front = text.slice(0, s - at);
    s = receiverStart(skel, s, open);
    for (;;) {
      front = text.slice(0, s - at);
      const sign = /(?:!|&\s*mut\s|&|\*)\s*$/.exec(front);
      if (!sign || /[\w)]\s*$/.test(front.slice(0, sign.index)) && sign[0][0] !== '!') break;
      s -= sign[0].length;
      if (sign[0][0] === '!') { if (kind === 'res') return false; kind = kind === 'ok' ? 'bad' : 'ok'; }
    }
    let after = text.slice(e - at);
    const than = /^\s*(==|!=)\s*(true|false|0|1|Ok|Some|None)\b(?:\([^)]*\))?/.exec(after);
    if (than) {
      const same = (than[1] === '==') === /^(?:true|1|Ok|Some)$/.test(than[2]);
      if (kind === 'res') kind = same ? 'ok' : 'bad'; else if (!same) kind = kind === 'ok' ? 'bad' : 'ok';
      e += than[0].length;
      after = after.slice(than[0].length);
    }
    const before = text.slice(0, s - at);

    /* match verify(token) { Ok(claims) => .., Err(_) => .. } */
    const matched = /\bmatch\s*$/.exec(before);
    if (matched) {
      const block = e + after.indexOf('{');
      if (block < e) return false;
      const inside = level(c.file, block);
      const good = kind === 'bad' ? /^\s*false\b/ : /^\s*(?:(?:\w+::)*(?:Ok|Some|Success)\b|true\b)/;
      // Ok(None) => ... , Ok(Some(user)) => ...
      const bad = armsOf(inside.text).filter(a => { const pattern = skel.slice(inside.at + a.from, inside.at + a.arrow); return !good.test(pattern) || /\bOk\s*\(\s*(?:None|false)\s*\)/.test(pattern); }).map(a => code.slice(inside.at + a.arrow + 2, inside.at + a.to));
      return bad.length > 0 && bad.every(t => refuses(t)) && (c.implicit || bad.every(t => LEAVES.test(t)) || again(at + matched.index, inside.end + 1, bad.every(t => /^\s*(?:\{\s*)?false\b/.test(t)) ? 'ok' : 'res'));
    }

    /* inside ( ) or [ ] */
    if (skel[open] !== '{') {
      const outer = level(c.file, opener(skel, c.body[0], open));
      const callee = /([\w:]+)(?:::<[^;()]*>)?\s*(!?)\s*$/.exec(outer.text.slice(0, open - outer.at));
      const name = callee?.[1] || '';
      const start = callee ? open - callee[0].length : open;
      const lifted = (k) => again(start, end + 1, k);
      if (callee?.[2]) {
        if (/^(?:try_outcome|try)$/.test(name)) return passedOn(c, s, left);
        if (/(?:^|::)ensure$/.test(name)) return kind === 'ok' && !/\|\||&&/.test(before);
        const wanted = name === 'matches' && /^\s*,\s*(\w+)/.exec(after)?.[1];
        return wanted ? again(start, end + 1, /^(?:Ok|Some|true)$/.test(wanted) ? 'ok' : 'bad') : false;
      }
      const closure = HEAD_OF_CLOSURE.exec(before);
      if (closure || !callee || /^(?:if|while|match|return|in)$/.test(name)) {
        // |t| t.is_some() && verify(t), (a || b)
        if (!closure && callee) return joined(before, after, kind) ? again(open, end + 1, kind) : false;
        if (!closure) return joined(before, after, kind) && !/,/.test(after) ? again(open, end + 1, kind) : false;
        return closureValue(c, open, start, end, name, kind, left);
      }
      return RUNS.test(name) && /^\s*,?\s*$/.test(after) ? lifted(kind) : false;
    }

    /* a statement */
    const edge = Math.max(before.lastIndexOf(';'), lastBlockEnd(before));
    const inMatch = /\bmatch\b[^;{}]*$/.test(level(c.file, opener(skel, c.body[0], open)).text.slice(0, open - level(c.file, opener(skel, c.body[0], open)).at)) && open !== c.body[0];
    if (inMatch) {
      const arm = armAt(text, s - at);
      const guard = /^\s*(?:Some|Ok|true|\w+)\b[^=]*?\bif\b([\s\S]*)$/.exec(text.slice(arm.from, s - at));
      if (guard && s - at < arm.arrow) {
        if (kind === 'bad') return refuses(code.slice(at + arm.arrow, at + arm.to));
        return joined(guard[1], text.slice(e - at, arm.arrow), kind) && armsOf(text).filter(a => a.from !== arm.from).every(a => refuses(code.slice(at + a.arrow + 2, at + a.to)));
      }
      if (/=>\s*$/.test(before)) {
        const others = armsOf(text).filter(a => a.from !== arm.from);
        if (!others.every(a => refuses(code.slice(at + a.arrow + 2, at + a.to)) || ABOUT.test(code.slice(at + a.arrow + 2, at + a.to)))) return false;
        return again(matchStart(c, open), end + 1, kind);
      }
    }
    const lineFrom = inMatch ? 0 : edge + 1;
    const said = text.slice(lineFrom, s - at);
    const returned = /(?:^|=>)\s*return\s*$/.test(said) || /\breturn\s*$/.test(before);
    if (returned) return passedOn(c, s, left, kind);
    const let_ = /\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=;]*)?=\s*$/.exec(said) || /^\s*(\w+)\s*=\s*$/.exec(said);
    if (let_ && !/\b(?:if|while)\s+let\b/.test(said)) return let_[1] !== '_' && !/^\s*(?:&&|\|\|)/.test(after) && uses(c, let_[1], e, end, kind, left);
    if (/\blet\s+(?:mut\s+)?\w+\s*(?::[^=;]*)?=/.test(said) && !/\b(?:if|while)\s+let\b/.test(said) && kind !== 'res') {
      const m = /\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=;]*)?=([\s\S]*)$/.exec(said); // let ok = !t.is_empty() && verify(t);
      return joined(m[2], after.slice(0, after.search(/;|$/)), kind) && uses(c, m[1], e, end, kind, left);
    }
    const fine = /\blet\s+(?:\w+::)*(Ok|Some|Err|None)\b[^=;]*=\s*$/.exec(said);
    if (fine && !/\b(?:if|while)\s+let\b/.test(said)) { // let Ok(claims) = verify(token) else { return Err(..) };
      const other = /^\s*else\s*(?=\{)/.exec(after);
      return Boolean(other) && /^(?:Ok|Some)$/.test(fine[1]) && refuses(code.slice(e + other[0].length, closeOf(skel, e + other[0].length)));
    }
    const cond = /\b(if|while)\b([\s\S]*)$/.exec(said);
    if (cond) {
      const block = after.indexOf('{');
      if (block === -1) return false;
      if (fine) kind = /^(?:Ok|Some)$/.test(fine[1]) ? 'ok' : 'bad';
      if (kind === 'res') return false;
      const others = cond[2].replace(/\blet\b[^=]*=\s*$/, '');
      if (!joined(others, after.slice(0, block), kind)) return false;
      const a = e + block;
      const stop = closeOf(skel, a);
      const other = /^\s*else\b/.exec(skel.slice(stop + 1, end));
      const to = elseEnd(skel, stop + 1, end);
      // let user = if verify(token) { Some(id) } else { None }: what is made of it comes next
      const value = (t) => refuses(t) && (c.implicit || LEAVES.test(t) || (Boolean(other) && again(at + lineFrom + cond.index, to, /^\s*(?:else\s*)?\{?\s*false\b/.test(t) ? 'ok' : 'res')));
      if (kind === 'bad') return value(code.slice(a + 1, stop));
      if (cond[1] === 'while') return false;
      if (other) return value(code.slice(stop + 1, to));
      // if verify(token) { return next.run(req).await; } Err(..)
      if (!LEAVES.test(code.slice(a, stop))) return false;
      // nothing after it here: what comes after the `if` around it
      let [from, to_] = [stop + 1, end];
      for (let inner = open; inner !== c.body[0] && /^\s*$/.test(skel.slice(from, to_));) {
        const around = opener(skel, c.body[0], inner);
        if (skel[around] !== '{' || !/\bif\b[^;{}]*$/.test(skel.slice(around + 1, inner))) return false;
        from = elseEnd(skel, to_ + 1, closeOf(skel, around));
        if (from !== to_ + 1 && !refuses(code.slice(to_ + 1, from))) return false;
        [inner, to_] = [around, closeOf(skel, around)];
      }
      return refuses(code.slice(from, to_));
    }
    // the last value of a block
    if (/^\s*$/.test(after) && (/^\s*$/.test(said) || joined(said, '', kind))) return blockValue(c, open, end, kind, left);
    return false;
  };

  /** a || b, a && b: true when a failure alone still decides */
  const joined = (before, after, kind) => {
    const all = `${before} ${after}`;
    return kind === 'bad' ? !/&&/.test(all) : kind === 'ok' ? !/\|\|/.test(all) : !/&&|\|\|/.test(all);
  };
  const lastBlockEnd = (text) => { let at = -1; for (const m of text.matchAll(/\}(?!\s*(?:else\b|\.|\?|,|\)|;|==|!=|&&|\|\|))/g)) at = m.index; return at; };
  const elseEnd = (skel, from, end) => {
    let at = from;
    for (let m; (m = /^\s*else\b[^{;]*\{/.exec(skel.slice(at, end)));) at = closeOf(skel, at + m[0].length - 1) + 1;
    return at;
  };
  /** The arms of a match, from its blanked text: [{ from, arrow, to }] */
  const armsOf = (text) => {
    const out = [];
    let from = 0;
    for (let arrow; (arrow = text.indexOf('=>', from)) !== -1;) {
      const block = /^=>\s*\{_*[\s\S]*?\}\s*,?/.exec(text.slice(arrow));
      const comma = text.indexOf(',', arrow);
      const to = block && !/^\s*[.?]/.test(text.slice(arrow + block[0].length)) ? arrow + block[0].length : comma === -1 ? text.length : comma + 1;
      out.push({ from, arrow, to });
      from = to;
    }
    return out;
  };
  const armAt = (text, at) => armsOf(text).find(a => a.from <= at && at < a.to) || { from: 0, arrow: text.length, to: text.length };
  const matchStart = (c, open) => { const skel = getSkeleton(c.file); const outer = level(c.file, opener(skel, c.body[0], open)); return outer.at + outer.text.slice(0, open - outer.at).lastIndexOf('match'); };

  /** What becomes of the value that a block ends in */
  const blockValue = (c, open, end, kind, left) => {
    if (left < 0) return false;
    const skel = getSkeleton(c.file);
    if (open === c.body[0]) return kind === 'res' || c.helper;
    const around = opener(skel, c.body[0], open);
    const outer = level(c.file, around);
    const head = outer.text.slice(0, open - outer.at);
    const code = getCode(c.file);
    const async = HEAD_OF_ASYNC.exec(head);
    if (async) return flow(c, open - async[0].length, end + 1, kind, left - 1);
    const closure = HEAD_OF_CLOSURE.exec(head);
    if (closure) {
      if (skel[around] === '(') { const o = level(c.file, opener(skel, c.body[0], around)); const callee = /([\w:]+)(?:::<[^;()]*>)?\s*$/.exec(o.text.slice(0, around - o.at)); return closureValue(c, around, around - (callee?.[0].length || 0), outer.end, callee?.[1] || '', kind, left); }
      const name = /\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=;]*)?=\s*$/.exec(head.slice(0, closure.index));
      return Boolean(name) && uses(c, name[1], end + 1, outer.end, kind, left); // let check = || { ... }; check()?
    }
    if (/=>\s*$/.test(head)) { // the block of an arm
      const arm = armAt(outer.text, open - outer.at);
      const others = armsOf(outer.text).filter(a => a.from !== arm.from).map(a => code.slice(outer.at + a.arrow + 2, outer.at + a.to));
      return others.every(t => refuses(t) || ABOUT.test(t)) && flow(c, matchStart(c, around), outer.end + 1, kind, left - 1);
    }
    const branch = /\bif\b[^;{}]*$/.exec(head);
    if (branch) {
      const to = elseEnd(skel, end + 1, outer.end);
      const other = code.slice(end + 1, to);
      return to > end + 1 && (refuses(other.replace(/^\s*else\s*/, '')) || ABOUT.test(other)) && flow(c, outer.at + branch.index, to, kind, left - 1);
    }
    return /(?:^|[;}])\s*(?:unsafe\s*)?$/.test(head) ? flow(c, open, end + 1, kind, left - 1) : false;
  };
  /** headers.get(X).and_then(|t| verify(t).ok()): what the closure says is what the call says */
  const closureValue = (c, open, start, end, callee, kind, left) => {
    if (PASSES_THROUGH.test(callee)) return kind !== 'bad' && flow(c, start, end + 1, 'res', left - 1);
    if (SAYS_YES.test(callee)) return kind === 'ok' && (callee !== 'map_or' || /^\(\s*false\b/.test(getSkeleton(c.file).slice(open))) && flow(c, start, end + 1, 'ok', left - 1);
    if (/^(?:is_none_or|map_or)$/.test(callee)) return kind === 'bad' && /^\(\s*(?:true\b|\|)/.test(getSkeleton(c.file).slice(open)) && flow(c, start, end + 1, 'bad', left - 1);
    return RUNS.test(callee) && flow(c, start, end + 1, kind, left - 1);
  };
  /** `?` and `return` leave the function, or only the closure or async block they stand in */
  const passedOn = (c, s, left, kind = 'res') => {
    const skel = getSkeleton(c.file);
    for (let open = opener(skel, c.body[0], s); ; open = opener(skel, c.body[0], open)) {
      if (open === c.body[0]) return kind === 'res' || c.helper;
      const outer = level(c.file, opener(skel, c.body[0], open));
      const head = outer.text.slice(0, open - outer.at);
      if (skel[open] === '{' && (HEAD_OF_ASYNC.test(head) || HEAD_OF_CLOSURE.test(head))) return blockValue(c, open, closeOf(skel, open), kind, left - 1);
      if (skel[open] === '{' && /\bfn\s+\w+[^;{}]*$/.test(head)) return false;
      if (skel[open] === '(' && HEAD_OF_CLOSURE.test(level(c.file, open).text.slice(0, s - open - 1).replace(/[^|]*$/, ''))) return flow(c, s, s, kind, 0);
    }
  };
  /** Any of the places a variable is used in */
  const uses = (c, name, from, end, kind, left) => {
    const skel = getSkeleton(c.file);
    let n = 0;
    for (const m of skel.slice(from, end).matchAll(new RegExp(`(?<![\\w.])${name}\\b(?!\\s*:(?!:))`, 'g'))) {
      if (++n > 20) return false;
      const at = from + m.index;
      if (/\blet\s+(?:mut\s+)?$/.test(skel.slice(at - 12, at))) return false; // another one of that name
      const called = /^\s*\(/.exec(skel.slice(at + name.length, end));
      if (flow(c, at, called ? closeOf(skel, at + name.length + called[0].length - 1) + 1 : at + name.length, kind, left - 1)) return true;
    }
    return false;
  };

  /** Is an expression about the credential: a name says so, or what the name was taken from does */
  const isAbout = (c, text, depth = 0) => {
    if (ABOUT.test(text)) return true;
    if (depth > 3) return false;
    const code = getCode(c.file).slice(...c.body);
    const names = new Set([...text.replace(/"[^"]*"/g, '').matchAll(/(?<![\w.:])[a-z_]\w*(?!\s*[(!:\w])/g)].map(m => m[0]).filter(n => !/^(?:self|state|db|pool|conn|let|if|mut|true|false|match|await|move)$/.test(n)));
    return [...names].slice(0, 8).some(n => [...code.matchAll(new RegExp(`(?:\\blet\\s+(?:mut\\s+)?|\\b(?:Some|Ok)\\s*\\(\\s*(?:ref\\s+|mut\\s+)*|\\|\\s*(?:&\\s*)?|[(,]\\s*)${n}\\b(?=\\s*(?:[:=|),]))`, 'g'))].slice(0, 6).some(m => {
      const from = Math.max(code.lastIndexOf(';', m.index), 0);
      const to = code.indexOf(';', m.index + m[0].length);
      const source = code.slice(from, to === -1 ? code.length : to).replace(text, '');
      return ABOUT.test(source) || isAbout(c, source.slice(0, 400), depth + 1);
    }));
  };

  /**
   * True when the body holds a verification whose failure refuses. helper: what the function returns says how it went.
   * implicit: Salvo goes on by itself, a refusal that is written is enough. until: where the request is handed on.
   */
  const decides = (file, body, { helper = false, implicit = false, until = Infinity, depth = 0 } = {}) => {
    const key = `${file.relative}:${body[0]}:${helper}:${implicit}:${until}`;
    if (memo.has(key)) return memo.get(key);
    if (depth > 4 || body[1] - body[0] > 20000) return false;
    memo.set(key, false); // functions that call each other prove nothing
    const answer = read({ file, body, helper, implicit, until, depth });
    memo.set(key, answer);
    return answer;
  };
  const read = (c) => {
    const skel = getSkeleton(c.file);
    const code = getCode(c.file);
    const [from, to] = c.body;
    for (const m of skel.slice(from, to).matchAll(/(?<![\w])((?:\w+::)*[a-z_]\w*)\s*(!?)\s*(?=::<|\()/g)) {
      const s = from + m.index;
      if (s >= c.until) break;
      if (/^(?:if|match|while|for|return|fn|move|in|let)$/.test(m[1]) || /\bfn\s+$/.test(skel.slice(Math.max(0, s - 10), s))) continue;
      let open = s + m[0].length;
      if (skel.startsWith('::<', open)) open = skipGenerics(skel, open + 2);
      if (skel[open] !== '(') continue;
      const e = closeOf(skel, open) + 1;
      const last = m[1].split('::').pop();
      const dot = /\.\s*$/.test(skel.slice(Math.max(0, s - 40), s));
      const own = m[2] ? null : project.resolve(c.file, m[1].replace(/^Self::/, ''));
      const method = own && /\bself\b/.test(getSkeleton(own.file).slice(...own.params));
      const fn = own && (!dot || method) ? own : null;
      const lead = dot ? s - receiverStart(skel, s, from) : 0;
      const whole = code.slice(dot ? s - lead : s, e);
      if (OTHER.test(m[1]) || (dot && OTHER.test(code.slice(s - Math.min(lead, 60), s)) && !fn) || /csrf|captcha|turnstile/i.test(whole)) continue;
      if (!isAbout(c, whole) && !(fn && /\b(?:req|request|parts|headers|cookies|jar|ctx)\b/.test(whole))) continue;
      let sure;
      if (fn?.body && !COMPARES.test(last)) sure = decides(fn.file, fn.body, { helper: true, depth: c.depth + 1 });
      else { VERIFIES.lastIndex = 0; sure = new RegExp(VERIFIES.source, 'i').test(`${last}(`) && !(/^(?:get|get_one|get_all|get_mut|find|first|any|contains\w*|one)$/.test(last) && !looksUp(whole, last)); }
      if (!sure) continue;
      const optional = fn ? /\bResult\s*<\s*Option\b/.test(fn.result) : OPTIONAL.test(last) && !dot ? true : /^(?:fetch_optional|optional|one)$/.test(last);
      if (flow({ ...c, optional }, s, e, 'res') || (/bool\b/.test(fn?.result || 'bool') && flow({ ...c, optional: false }, s, e, 'ok'))) return true;
    }
    // match api_key.key.as_str() { "k1" => Some(user), _ => None }
    for (const m of skel.slice(from, to).matchAll(/\bmatch\s+[\w.&*]*(?:key|token|secret|password)(?:\s*\.\s*(?:as_str|as_ref|as_deref|trim)\s*\(\s*\))*\s*\{/gi)) {
      if (from + m.index >= c.until) break;
      const arms = level(c.file, from + m.index + m[0].length - 1);
      const other = /(?:^|[,}\n])\s*_\s*=>/.exec(arms.text);
      const before = other && arms.text.slice(0, other.index);
      if (other && /^\s*(?:Some\s*_|&?"|[A-Z_]{3,}\b)/.test(before) && !/(?:^|[,}\n])\s*[a-z]\w*\s*=>/.test(before) && refuses(code.slice(arms.at + other.index + other[0].length, arms.end)) && flow({ ...c, optional: false }, from + m.index, arms.end + 1, 'res')) return true;
    }
    // token != secret
    for (const m of skel.slice(from, to).matchAll(/(?<![=!<>])(==|!=)(?!=)/g)) {
      const at = from + m.index;
      if (at >= c.until) break;
      const open = opener(skel, from, at);
      const { at: base, text, end } = level(c.file, open);
      const a = /(?:[^&|=;{},!<>]|&(?!&)|<[^<>;]*>|(?<=\w)!)*$/.exec(text.slice(Math.max(0, at - base - 400), at - base))[0].replace(/^[\s\S]*\b(?:if|return|while)\s/, '');
      const b = /^(?:\s*&)?[^&|;{},]*/.exec(text.slice(at + 2 - base))[0];
      const s = at - a.trimStart().length;
      const e = at + 2 + b.trimEnd().length;
      if (e > end) continue;
      const left = code.slice(s, at).trim();
      const right = code.slice(at + 2, e).trim();
      const plain = (t) => /^(?:\w+\s*\(\s*)?[&*]*\s*b?(?:"\s*(?:bearer|basic|token|)\s*"|'.'|\d+|true|false|None|Ok|Some)(?:\.\w+\(\))*\s*\)?$/i.test(t) || /\.\s*len\s*\(|\bMethod::|\bmethod\b|csrf|xsrf|captcha|version|content_type|\borigin\b|\bscheme\b|\[\s*\d*\s*(?:\.\.)?\s*\d*\s*\]\s*$/i.test(t);
      if (!left || !right || plain(left) || plain(right) || !isAbout(c, `${left} ${right}`)) continue;
      if (flow({ ...c, optional: false }, s, e, m[1] === '==' ? 'ok' : 'bad')) return true;
    }
    return false;
  };
  /** sessions.get(&token), session.get("user_id"), extensions().get::<User>(): not headers.get("authorization") */
  const looksUp = (whole, last) => {
    if (/\bextensions(?:_mut)?\s*\(\s*\)\s*\.\s*get\b/.test(whole)) return true;
    const i = whole.lastIndexOf(last);
    const receiver = whole.slice(0, i);
    const args = whole.slice(i + last.length);
    if (/\b(?:headers?|query|params?|vars|env|config|map|cookies?|jar)\s*(?:\(\s*\))?\s*\.\s*$/i.test(receiver)) return false;
    return /session|identity/i.test(receiver) || (last !== 'one' && last !== 'first' ? !/^\s*(?:::<[^>]*>)?\s*\(\s*"/.test(args) : true);
  };
  return { decides };
}
