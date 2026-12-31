import { getCode, getSkeleton, lineAt, isTestSource } from '../../utils/fileContext.js';
import { JS_EXTS, argsOf, classesOf, closeOf, escapeRe, expressionEnd, functionAt, propertiesOf, property, relOf, skipSpace } from './jsSource.js';
import { trustedName } from '../bodyJudge.js';
import { createJsGuards, letsPast, methodsLeftOut, topLevelIfs, HARMLESS_NAME, AUTH_WORD } from './jsGuards.js';
import { createReporter, joinUrl } from './report.js';
import { underCondition } from './jsRuns.js';
import { wayAround } from '../jsFlow.js';
import { honoCovers } from './honoKoa.js';
import { stateOf } from './routerTree.js';

/**
 * NestJS controllers, and the resolvers of NestJS GraphQL and TypeGraphQL.
 *
 * A guard counts for what its canActivate() does, not for its name. It can come from the method, the class,
 * a decorator of the project that is made of others, or the whole app (APP_GUARD, useGlobalGuards). A guard that
 * reads metadata (@Public(), @Roles('admin')) counts only where the metadata says so.
 */

const SIGNAL = /['"](?:@nestjs\/(?:common|core|graphql)|type-graphql)['"]/;
const HTTP = new Map([['Get', 'GET'], ['Post', 'POST'], ['Put', 'PUT'], ['Patch', 'PATCH'], ['Delete', 'DELETE'], ['All', 'ANY'], ['Sse', 'GET']]);
const GRAPHQL = new Map([['Query', 'QUERY'], ['Mutation', 'MUTATION'], ['Subscription', 'SUBSCRIPTION']]);
const AUTHISH = /auth|role|permission|admin|member|owner|jwt|token|session|access|polic|api_?key|user|login|secret|acl|scope|protect/i;
const CALLER = /\b(?:\w*user\w*|\w*session\w*|\w*token\w*|\w*auth\w*|\w*role\w*|\w*permission\w*|\w*secret\w*|api_?key\w*|payload|claims|credentials?|member\w*)\b/i;
const RAW_REQUEST = /\.\s*(?:headers|cookies|query|params|body)\b|\.\s*(?:header|get)\s*\(/;
// Calls that do not ask anybody about the caller
const PLUMBING = /^(?:if|return|switch|for|while|catch|canActivate|switchTo\w+|getRequest|getResponse|getContext|getArgs?|getArgByIndex|getClass|getHandler|create|Boolean|String|split|trim|slice|substring|replace|startsWith|toLowerCase|get|header|log|debug|warn|error|\w*(?:Exception|Error))$/;
const YES = /\breturn\s+true\b/;
const FIX = "Add @UseGuards(YourAuthGuard) to the method or its class, or register the guard for the whole app with APP_GUARD.";

/** Contents of inner blocks blanked, same offsets: what is left runs in any case. */
function blankInner(skel) {
  const out = skel.split('');
  for (let i = 0; i < skel.length; i++) {
    if (skel[i] !== '{') continue;
    const close = closeOf(skel, i);
    for (let k = i + 1; k < close; k++) if (out[k] !== '\n') out[k] = ' ';
    i = close;
  }
  return out.join('');
}

export function scanNest(files, ctx) {
  const project = ctx.project || null;
  const sources = files.filter(f => JS_EXTS.has(f.ext) && !isTestSource(f.relative) && !/\.fixture\.[cm]?[jt]sx?$/i.test(f.relative));
  const own = sources.filter(f => SIGNAL.test(getCode(f) || ''));
  if (!own.length) return [];
  const guards = createJsGuards(project);
  const { names } = guards;
  const { route, findings } = createReporter(ctx);
  const classMemo = new Map();
  const classes = (file) => {
    if (!classMemo.has(file)) classMemo.set(file, classesOf(getSkeleton(file) || ''));
    return classMemo.get(file);
  };
  const text = (file, from, to) => getCode(file).slice(from, to);

  /** The class that a name stands for: { file, cls } or null. */
  const classOf = (file, name) => {
    const value = names.valueOf(file, name);
    if (!value) return null;
    const cls = classes(value.file).find(c => c.at === value.from || (c.name === value.name && value.from <= c.at));
    return cls ? { file: value.file, cls } : null;
  };

  /** Name under which metadata is stored: the text of the key, or the name of a constant or Reflector.createDecorator(). */
  const metadataKey = (file, from, to) => names.textOf(file, from, to) ?? getSkeleton(file).slice(from, to).trim().replace(/\s+/g, '').split('.').pop();

  /**
   * The judgement of a method body, with the methods of the same class that it always calls:
   *   async remove(req) { await this.assertOwner(req); ... }
   */
  const judgeMethod = (file, cls, m, options = {}, depth = 0) => {
    const [from, to] = [m.body[0], m.body[1] + 1];
    const verdict = guards.body(file, from, to, options);
    if (verdict.checked || depth > 2) return verdict;
    const skel = getSkeleton(file);
    const top = blankInner(skel.slice(from + 1, to - 1));
    const stop = options.middleware ? top.search(/(?<![\w$.])next\s*(?:\.\s*handle\s*)?\(/) : -1;
    for (const call of (stop === -1 ? top : top.slice(0, stop)).matchAll(/(?:^|[;}\n=]|\breturn|\bawait)\s*(?:await\s+)?this\s*\.\s*([A-Za-z_$][\w$]*)\s*\(/g)) {
      const inner = cls.members.find(x => x.name === call[1] && x !== m);
      if (!inner) continue;
      const waits = /\b(?:await|return)\b/.test(call[0]) || !/\basync\b/.test(skel.slice(inner.at, inner.params[0]));
      if (waits && judgeMethod(file, cls, inner, {}, depth + 1).checked) return { ...verdict, checked: true, helper: `this.${call[1]}()` };
    }
    return verdict;
  };

  /* ───────────── guards ───────────── */

  const guardMemo = new Map();
  /** { state, exempts: [{ key, option }], requires: [key], why } of a guard, interceptor or middleware class. */
  const judgeClass = (file, cls, depth = 0) => {
    const id = `${relOf(file)}:${cls.at}`;
    if (guardMemo.has(id)) return guardMemo.get(id);
    guardMemo.set(id, { state: 'other', exempts: [], requires: [] });
    const verdict = readClass(file, cls, depth);
    guardMemo.set(id, verdict);
    return verdict;
  };

  const readClass = (file, cls, depth) => {
    const skel = getSkeleton(file);
    const plain = (state, more = {}) => ({ state, exempts: [], requires: [], ...more });
    // PublicApiAuthMiddleware guards the public API: it is open only if it refuses nobody
    const strict = /^Public/i.test(cls.name) && /\bthrow\b|unauthorized|forbidden|\b40[13]\b/i.test(text(file, cls.at, cls.close));
    if (!strict && (/^(?:Optional|Maybe|Anonymous|Public|NoAuth)/i.test(cls.name) || HARMLESS_NAME.test(cls.name))) return plain('open');
    const parent = cls.parent ? judgeExpression(file, cls.parent[0], cls.parent[1], depth + 1) : plain('open');
    const method = (name) => cls.members.find(m => m.name === name);
    let result = parent;
    const handle = method('handleRequest');
    if (handle && result.state === 'checked') {
      const body = text(file, handle.body[0], handle.body[1] + 1);
      const user = (skel.slice(handle.params[0] + 1, handle.params[1]).split(',')[1] || 'user').trim().match(/^\w*/)[0] || 'user';
      const refuses = new RegExp(`\\bif\\s*\\([^)]*!\\s*${escapeRe(user)}\\b[^;]*\\bthrow\\b`).test(body) || /\bsuper\s*\.\s*handleRequest\s*\(/.test(body);
      if (!refuses) result = /\bthrow\b/.test(body) ? plain('partly', { why: `${cls.name} lets some requests without a user through` }) : plain('open');
    }
    const run = method('canActivate') || method('intercept') || method('use');
    if (!run) return result;
    const [from, to] = [run.body[0], run.body[1] + 1];
    const body = skel.slice(from, to);
    const code = text(file, from, to);
    const metadata = readMetadata(file, from, to);
    const rest = { exempts: metadata.exempts, requires: metadata.requires };
    if (run.name === 'canActivate') {
      const lets = yesBefore(body, metadata.names);
      if (lets === 'all') return plain('open');
      if (lets) return plain('partly', { ...rest, why: `${cls.name} ${lets}` });
      rest.leaves = methodsLeftOut(body, code, YES);
    }
    if (run.name !== 'canActivate') {
      // An interceptor or a middleware: what it refuses before it goes on
      const verdict = judgeMethod(file, cls, run, { middleware: true });
      if (verdict.checked) return plain('checked', rest);
      if (!/\b(?:Unauthorized|Forbidden)\w*|\b40[13]\b/i.test(code) || !CALLER.test(body)) return plain('open');
      // It answers 401 after it has asked somebody: const org = await this.keys.find(key); if (!org) { res.status(401)...; return; }
      const asked = [...body.matchAll(/\bawait\s+(?:this\s*\.\s*)?[\w$.\s]*?([A-Za-z_$][\w$]*)\s*\(/g)].some(m => !PLUMBING.test(m[1]));
      const skipsOver = letsPast(body) || /\bcatch\s*(?:\([^)]*\)\s*)?\{[^{}]*(?<![\w$.])next\s*\(\s*\)/.test(body);
      return run.name === 'use' && AUTHISH.test(cls.name) && asked && !skipsOver ? plain('checked', rest) : plain('partly', rest);
    }
    const refuses = /\bthrow\b|\breturn\s+false\b|\breturn\s+(?!true\b|undefined\b|null\b|;)/.test(body.replace(/=>\s*\{[^{}]*\}/g, ' '));
    if (/\bsuper\s*\.\s*canActivate\s*\(/.test(body) && parent.state === 'checked') {
      const passed = new RegExp('\\breturn\\s+(?:\\(?\\s*(?:await\\s+)?|!!\\s*\\(?\\s*(?:await\\s+)?)super\\s*\\.\\s*canActivate|!\\s*\\(?\\s*(?:await\\s+)?super\\s*\\.\\s*canActivate|(?:^|[;{}])\\s*await\\s+super\\s*\\.\\s*canActivate').test(body);
      const kept = /\b(?:const|let)\s+(\w+)\s*(?::[^=]+)?=\s*(?:\(?\s*await\s+)?\(?\s*(?:await\s+)?super\s*\.\s*canActivate/.exec(body);
      const used = kept && new RegExp(`\\breturn\\s+(?:\\(?\\s*)?${escapeRe(kept[1])}\\b|!\\s*${escapeRe(kept[1])}\\b`).test(body);
      if ((passed || used) && !/\bcatch\s*(?:\([^)]*\)\s*)?\{[^{}]*\breturn\s+true\b/.test(body)) {
        const around = wayAround({ file, skel: body, code, base: from, goal: 'yes', project, given: metadata.names, callers: ['(?:request|req)\\.user'], trusted: new Set(['super.canActivate']) });
        if (!around?.why) return plain('checked', rest);
      }
      return plain('partly', { ...rest, why: `${cls.name} does not always pass on the answer of the guard it extends` });
    }
    // const valid = this.auth.validate(token); if (!valid) throw ...: a promise is always there
    const unawaited = refuses && promiseTested(body);
    if (unawaited) return plain('partly', { ...rest, why: `${cls.name} tests the promise of ${unawaited}(), which is not awaited` });
    const judged = judgeMethod(file, cls, run, { more: ['request.user', 'req.user'].map(n => n.replace('.', '\\??\\.')) });
    // if (request.headers['x-debug']) return true: whoever writes that gets in
    const early = [...body.matchAll(/\bif\s*\(/g)].some(m => {
      const close = closeOf(body, m.index + m[0].length - 1);
      return /^\s*\{?\s*return\s+true\b/.test(body.slice(close + 1)) && RAW_REQUEST.test(body.slice(m.index, close)) && !/\b(?:verif|valid|compare|equal|check|find|includes|has)\w*\s*\(|===?/i.test(body.slice(m.index, close));
    });
    if (early) return plain('partly', { ...rest, why: `${cls.name} lets some requests through for what they say about themselves` });
    // return !!request.headers.authorization: any value will do
    const chosen = /\.\s*user\s*=(?!=)/.test(body); // request.user = { id: request.headers['x-user-id'] }
    if (RAW_REQUEST.test(body) && (chosen || !/\.\s*(?:user|session|auth|account|member)\b/.test(body)) && ![...body.matchAll(/([A-Za-z_$][\w$]*)\s*\(/g)].some(m => !PLUMBING.test(m[1]))) {
      const compared = /[=!]==?(?!=?\s*(?:null|undefined|''|""|true|false)(?!\w))/.test(body);
      if (!compared) return plain('open');
      if (!/\.\s*(?:headers|cookies|header|get)\b/.test(body)) return plain('partly', { ...rest, why: `${cls.name} only looks at what the request says about itself` });
    }
    /** A check that counts, unless there is a way to `return true` for somebody unknown. */
    const checkedUnless = () => {
      const around = wayAround({ file, skel: body, code, base: from, goal: 'yes', project, given: metadata.names, callers: ['(?:request|req)\\.user'], trusted: trustedName(judged.helper) });
      return around?.why ? plain('partly', { ...rest, why: `${cls.name} (${relOf(file)}:${lineAt(getCode(file), around.at)}) can answer yes without a caller being known` }) : plain('checked', rest);
    };
    if (judged.checked) return checkedUnless();
    // What it says about the caller; AuthException is only the name of an error
    const caller = CALLER.test(body.replace(/\b\w*(?:Exception|Error)\w*|\bmessages?\b/g, ' '));
    if (!refuses) return AUTHISH.test(cls.name) && /\breturn\b(?!\s+true)/.test(body) ? plain('partly', rest) : plain('open');
    // return Boolean(request.user), return this.auth.validate(request), if (!allowed) return false
    if (caller && (AUTHISH.test(cls.name) || /\b(?:Unauthorized|Forbidden)\w*Exception\b/.test(code))) return checkedUnless();
    // class SignedIn: return !!request.session.userId
    if (caller && !judged.doubt && wayAround({ file, skel: body, code, base: from, goal: 'yes', project, given: metadata.names, prove: true })?.proven) return plain('checked', rest);
    if (caller || AUTHISH.test(cls.name)) return plain('partly', rest);
    return asksElsewhere(file, cls, from, to) ? plain('other', rest) : plain('open');
  };

  /** The name of an async method of the project whose promise is tested as if it were the answer, or null */
  const promiseTested = (body) => {
    const isAsync = (name) => {
      let all = 0;
      let waits = 0;
      for (const f of files) {
        const skel = getSkeleton(f);
        if (!skel.includes(name)) continue;
        for (const m of skel.matchAll(new RegExp(`(?:^|\\n)[ \\t]*((?:(?:public|private|protected|static|override|async)\\s+)*)${escapeRe(name)}\\s*\\([^()]*\\)\\s*(?::\\s*([^{;=]+))?\\{`, 'g'))) { all++; if (/\basync\b/.test(m[1]) || /^Promise\s*</.test(m[2] || '')) waits++; }
      }
      return all > 0 && all === waits;
    };
    for (const m of body.matchAll(/\b(?:const|let)\s+(\w+)\s*(?::[^=;]+)?=\s*this\s*\.\s*(?:\w+\s*\.\s*)*(\w+)\s*\(/g)) {
      const v = escapeRe(m[1]);
      if (new RegExp(`\\bif\\s*\\(\\s*!\\s*${v}\\s*\\)`).test(body) && !new RegExp(`\\bawait\\s+${v}\\b|\\b${v}\\s*\\.\\s*then\\b|\\breturn\\s+${v}\\b`).test(body) && isAsync(m[2])) return m[2];
    }
    for (const m of body.matchAll(/\bif\s*\(\s*!\s*this\s*\.\s*(?:\w+\s*\.\s*)*(\w+)\s*\(/g)) if (isAsync(m[1])) return m[1];
    return null;
  };

  /**
   * What a guard answers "yes" to before it has asked who is calling:
   *   'all'    if (!request.headers['x-act-as']) return true;   leaving something out is enough
   *   text     if (request.path.startsWith('/auth/')) return true;   some requests are not checked
   * Metadata (@Public()) and the method of the request are read elsewhere.
   */
  const yesBefore = (body, metadata) => {
    let some = null;
    const read = metadata.length ? new RegExp(`(?<![\\w$.])(?:${metadata.map(escapeRe).join('|')})(?![\\w$])`) : null;
    for (const { cond, branch } of topLevelIfs(body)) {
      if (!YES.test(body.slice(...branch))) continue;
      const test = body.slice(...cond);
      if (/eflector/.test(test)) continue;
      for (const part of test.split('||')) {
        if (/&&/.test(part) || read?.test(part) || /\bmethod\b|\bgetType\b/i.test(part)) continue;
        if (/^[\s(]*!(?![=!])\s*[\w$.?]*(?:\.\s*(?:headers|cookies)\b[^()]*(?:\([^()]*\)[^()]*)*|\??\.\s*(?:user|session|token|account)(?:\s*\??\.\s*id)?|(?<![\w$.])(?:user|session|token|apiKey|account|authorization|authHeader)(?:\s*\??\.\s*id)?)[\s)]*$/.test(part)) return 'all';
        if (/\b(?:path|url|originalUrl|baseUrl|route)\b/i.test(part)) some = 'lets some paths through, and which ones could not be read';
      }
    }
    return some;
  };

  /** Hands the request over to code that may look at the caller: return this.checker.run(request). */
  const asksElsewhere = (file, cls, from, to) => {
    const skel = getSkeleton(file);
    for (const m of skel.slice(from, to).matchAll(/(?<![\w$.])((?:this\s*\.\s*)?[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\(\s*(?:req|request|ctx|context|executionContext)\b/g)) {
      const name = m[1].replace(/\s+/g, '');
      if (/^(?:get\w*|create\w*|if|return|switch)$|\.create$|\.getArg|^this\.logger\b/i.test(name)) continue;
      const own2 = /^this\.\w+$/.test(name) ? cls.members.find(x => x.name === name.slice(5)) : null;
      const value = own2 ? { file, from: own2.body[0], to: own2.body[1] } : names.valueOf(file, name, from + m.index);
      if (!value || CALLER.test(getSkeleton(value.file).slice(value.from, value.to))) return true;
    }
    return false;
  };

  /** Metadata that lets a route out of a guard, and metadata without which the guard does nothing. */
  const readMetadata = (file, from, to) => {
    const skel = getSkeleton(file);
    const body = skel.slice(from, to);
    const exempts = [];
    const requires = [];
    const keyOf = (open) => { const args = argsOf(skel, open); return args.length ? metadataKey(file, ...args[0]) : null; };
    const reads = []; // { name, key }
    for (const m of body.matchAll(/(?:\b(?:const|let)\s+(\w+|\{[^}]*\})\s*(?::[^=;]+)?=\s*)?(?:await\s+)?(?:this\s*\.\s*)?(\w*[rR]eflector\w*\s*\??\.\s*(?:get\w*)|get\w*(?:Options|Metadata|Roles|Permissions)|is\w*(?:Public|Anonymous)\w*)\s*(?:<(?:[^<>()]|<[^<>]*>)*>\s*)?\(/g)) {
      const open = from + m.index + m[0].length - 1;
      let key = null;
      if (/eflector/.test(m[2])) key = keyOf(open);
      else {
        // const options = getOptions(this.reflector, ...): a function that reads the metadata
        const helper = names.valueOf(file, m[2], open);
        const fn = helper ? functionAt(getSkeleton(helper.file), helper.from) : null;
        const inner = fn && getSkeleton(helper.file).slice(fn.from, fn.to + 1).match(/eflector\s*\.\s*get\w*\s*(?:<(?:[^<>()]|<[^<>]*>)*>\s*)?\(/);
        if (inner) {
          const args = argsOf(getSkeleton(helper.file), fn.from + inner.index + inner[0].length - 1);
          key = args.length ? metadataKey(helper.file, ...args[0]) : null;
        }
      }
      if (key) reads.push({ name: m[1] || null, key, at: open });
    }
    const branches = [];
    for (const m of body.matchAll(/\bif\s*\(/g)) {
      const open = from + m.index + m[0].length - 1;
      const close = closeOf(skel, open);
      const k = skipSpace(skel, close + 1);
      const end = skel[k] === '{' ? closeOf(skel, k) : expressionEnd(skel, k);
      if (/\breturn\s+true\b/.test(skel.slice(k, end))) branches.push({ open, close, cond: skel.slice(open + 1, close) });
    }
    for (const { name, key, at } of reads) {
      // if (this.reflector.get(IS_PUBLIC, handler)) return true
      const inline = branches.find(b => b.open < at && at < b.close);
      if (inline) { (/^\s*!/.test(inline.cond) ? requires : exempts).push(/^\s*!/.test(inline.cond) ? key : { key, option: null }); continue; }
      if (!name || name[0] === '{') continue;
      const id = escapeRe(name);
      for (const { cond } of branches) {
        if (new RegExp(`(?:^|\\|\\|)\\s*(?:!\\s*${id}\\b|!\\s*isDefined\\s*\\(\\s*${id}\\s*\\)|${id}\\s*===?\\s*(?:undefined|null)|${id}\\s*\\??\\.\\s*length\\s*===?\\s*0|isEmpty\\s*\\(\\s*${id})`).test(cond)) requires.push(key);
        else {
          const option = cond.match(new RegExp(`^\\s*${id}(?:\\s*\\??\\.\\s*(\\w+))?\\s*(?:===?\\s*true\\s*)?$`));
          if (option) exempts.push({ key, option: option[1] || null });
        }
      }
      // return isPublic || super.canActivate(context)
      if (new RegExp(`\\breturn\\s+${id}\\s*\\|\\|`).test(body)) exempts.push({ key, option: null });
    }
    return { exempts, requires: [...new Set(requires)], names: reads.map(r => r.name).filter(n => n && n[0] !== '{') };
  };

  /** A guard as it is written: JwtAuthGuard, new RolesGuard(), AuthGuard('jwt'), AccessPolicyGuard(ADMIN). */
  const judgeExpression = (file, from, to, depth = 0) => {
    const plain = (state, more = {}) => ({ state, exempts: [], requires: [], ...more });
    if (depth > 5) return plain('other');
    const skel = getSkeleton(file);
    const head = skel.slice(from, to).match(/^\s*(?:new\s+)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)/);
    if (!head) return plain('other');
    const name = head[1];
    if (guards.extraAuth?.test(name)) return plain('checked');
    const known = classOf(file, name);
    if (known) return judgeClass(known.file, known.cls, depth + 1);
    const value = names.valueOf(file, name, from);
    if (value) {
      // a function that makes the class: return mixin(PolicyGuard)
      const there = getSkeleton(value.file);
      const fn = functionAt(there, value.from);
      const inner = fn && classes(value.file).find(c => fn.from <= c.at && c.close <= fn.to + 1);
      if (inner) return judgeClass(value.file, { ...inner, name: `${inner.name}${name}` }, depth + 1);
      const made = there.slice(value.from, value.to).match(/^(?:class\b[^{]*\bextends\s+)?([A-Za-z_$][\w$.]*)\s*\(/);
      if (!fn && made && made[1] !== name) return judgeExpression(value.file, value.from + made[0].indexOf(made[1]), value.to, depth + 1);
      return plain(guards.isAuthName(name) || /guard$/i.test(name) && AUTHISH.test(name) ? 'checked' : 'other');
    }
    const packaged = names.packagesOf(file).get(name.split('.')[0]);
    if (HARMLESS_NAME.test(name) || /^(?:Optional|Throttler|CacheInterceptor|ClassSerializer|File|Files|AnyFiles|NoFiles)/.test(name)) return plain('open');
    // import { PoliciesGuard } from '@shop/api/guards': a file of the project that could not be found
    if (packaged && names.isInstalled(packaged.spec, '@nestjs/common') === false) return plain('other');
    // AuthGuard(['jwt', 'anonymous']): passport takes the last one for everybody without a token
    if (/['"`]anonymous['"`]/.test(text(file, from, to))) return plain('open');
    if (packaged && AUTH_WORD.test(`${packaged.spec} ${name}`)) return plain('checked', { byName: true });
    if (packaged && /^@nestjs\/(?!passport)/.test(packaged.spec)) return plain('open');
    return plain(guards.isAuthName(name) || AUTHISH.test(name) ? 'checked' : 'other', { byName: true });
  };

  const guardAt = (file, [from, to], where) => ({
    ...judgeExpression(file, from, to), file, line: lineAt(getCode(file), from),
    label: `${getSkeleton(file).slice(from, to).trim().replace(/^new\s+/, '').replace(/\s*\([\s\S]*$/, '').slice(0, 40)}${where ? ` ${where}` : ''}`
  });

  /* ───────────── decorators ───────────── */

  /** What the decorators of a class or method bring: { guards, metadata: Map(key -> text of its value) }. */
  const readDecorators = (file, decorators, depth = 0) => {
    const out = { guards: [], metadata: new Map() };
    const skel = getSkeleton(file);
    for (const d of decorators) {
      const args = d.open === -1 ? [] : argsOf(skel, d.open);
      const packaged = names.packagesOf(file).get(d.name.split('.')[0]);
      const ownDecorator = names.bindingsOf(file).has(d.name.split('.')[0]) || !packaged;
      if (d.name === 'UseGuards' || d.name === 'UseInterceptors' || d.name === 'UseMiddleware') {
        for (const arg of args) {
          if (d.name === 'UseMiddleware') { out.guards.push(guards.argument(file, ...arg)); continue; }
          const guard = guardAt(file, arg);
          // An interceptor by the name of AuthInterceptor may as well add a header
          if (d.name === 'UseInterceptors' && guard.byName && guard.state === 'checked') { out.guards.push({ ...guard, state: 'partly', why: `what ${guard.label} does could not be read` }); continue; }
          if (d.name === 'UseGuards' || guard.state === 'checked') out.guards.push(guard);
        }
      } else if (d.name === 'SetMetadata' && args.length) out.metadata.set(metadataKey(file, ...args[0]), args[1] ? text(file, ...args[1]) : 'true');
      else if (d.name === 'Authorized' && packaged?.spec === 'type-graphql') out.guards.push({ state: 'checked', exempts: [], requires: [], label: '@Authorized()', file, line: lineAt(getCode(file), d.at) });
      else if (ownDecorator && depth < 4) composed(file, d, args, out, depth);
      else if (packaged && !/^@nestjs\/|^type-graphql|swagger|class-/.test(packaged.spec) && /^(?:Auth|Authenticated|Authorized|Protected|RequireAuth\w*|Secured)$/.test(d.name)) {
        out.guards.push({ state: 'checked', exempts: [], requires: [], label: `@${d.name}`, file, line: lineAt(getCode(file), d.at) });
      }
    }
    return out;
  };

  /** A decorator of the project: @Public() => SetMetadata(...), @Auth(Role.Admin) => applyDecorators(UseGuards(...)). */
  const composed = (file, d, args, out, depth) => {
    const value = names.valueOf(file, d.name, d.at);
    if (!value) {
      if (/^(?:Authenticated|Authorized|Protected|RequireAuth\w*)$/.test(d.name)) out.guards.push({ state: 'other', exempts: [], requires: [], label: `@${d.name}`, file, line: lineAt(getCode(file), d.at) });
      return;
    }
    const skel = getSkeleton(value.file);
    const line = lineAt(getCode(file), d.at);
    const given = args.map(([a, b]) => text(file, a, b)).join(', ') || 'true';
    const body = skel.slice(value.from, Math.min(value.to, functionAt(skel, value.from)?.to + 1 || value.to));
    if (/^\s*Reflector\s*\.\s*createDecorator\b/.test(body)) { out.metadata.set(value.name, given); return; }
    let conditional = false;
    for (const m of body.matchAll(/(?<![\w$.@])(UseGuards|UseInterceptors|SetMetadata|[A-Z][\w$]*)\s*\(/g)) {
      const open = value.from + m.index + m[0].length - 1;
      const inner = argsOf(skel, open);
      if (m[1] === 'SetMetadata') {
        const content = inner[1] ? text(value.file, ...inner[1]) : 'true';
        out.metadata.set(metadataKey(value.file, ...inner[0]), /^(?:true|false|\[\s*\]|['"`])/.test(content) ? content : given);
      } else if (/^Use(?:Guards|Interceptors)$/.test(m[1])) {
        for (const arg of inner) {
          const guard = guardAt(value.file, arg);
          if (m[1] === 'UseGuards' || guard.state === 'checked') out.guards.push({ ...guard, label: `${guard.label} from @${d.name}()`, line, file, conditional });
        }
      } else if (names.bindingsOf(value.file).has(m[1]) && depth < 3) {
        composed(value.file, { name: m[1], at: open }, inner, out, depth + 1);
      }
    }
  };

  /* ───────────── the whole app ───────────── */

  const dirOf = (file) => { const rel = relOf(file); return rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : ''; };
  const newApp = () => ({ prefix: '', excluded: [], versioned: null, guards: [], middleware: [], roots: [] });
  const apps = new Map(); // directory of the package -> settings of the app in it
  for (const file of own) {
    const skel = getSkeleton(file);
    for (const m of skel.matchAll(/\bNestFactory\s*\.\s*create\s*(?:<[^()]*>\s*)?\(\s*([A-Z][\w$]*)/g)) {
      const dir = dirOf(file).replace(/(?:^|\/)(?:src|scripts|migrations|bin)(?:\/.*)?$/, '');
      if (!apps.has(dir)) apps.set(dir, newApp());
      const root = classOf(file, m[1]);
      const { roots } = apps.get(dir);
      if (root && !roots.some(r => r.file === root.file && r.cls.at === root.cls.at)) roots.push(root);
    }
  }
  if (!apps.size) apps.set('', newApp());
  const appOf = (file) => {
    const rel = relOf(file);
    const dirs = [...apps.keys()].filter(d => d === '' || rel.startsWith(d + '/')).sort((a, b) => b.length - a.length);
    return dirs.length ? apps.get(dirs[0]) : null;
  };
  /** '1' | ['1', VERSION_NEUTRAL] | API_VERSION -> ['1', null]; null stands for a route without a version. */
  const versionsAt = (file, { from, to }) => {
    const skel = getSkeleton(file);
    const items = skel.slice(from).match(/^\s*\[/) ? argsOf(skel, skel.indexOf('[', from)) : [[from, to]];
    return items.map(([a, b]) => (/\bVERSION_NEUTRAL\s*$/.test(skel.slice(a, b).trim()) ? null : names.textOf(file, a, b) ?? `:${skel.slice(a, b).trim().split('.').pop().replace(/\W/g, '')}`));
  };
  /** setGlobalPrefix(), enableVersioning(), useGlobalGuards() */
  const readSettings = (file, skel, code, app) => {
    const prefix = skel.match(/\.\s*setGlobalPrefix\s*\(/);
    if (prefix) {
      const args = argsOf(skel, prefix.index + prefix[0].length - 1);
      app.prefix = (args[0] && names.textOf(file, ...args[0])) || app.prefix;
      const exclude = args[1] && skel[args[1][0]] === '{' ? property(skel, code, args[1][0], 'exclude') : null;
      if (exclude) {
        // exclude: ['health'], or a list that has a name: exclude: excludePaths
        const id = skel.slice(exclude.from, exclude.to).match(/^\s*([A-Za-z_$][\w$]*(?:\.[\w$]+)?)\s*$/);
        const list = (id && names.valueOf(file, id[1], exclude.from)) || { file, from: exclude.from, to: exclude.to };
        const at = getSkeleton(list.file).indexOf('[', list.from);
        // 'health', or { path: 'health', method: RequestMethod.GET }
        app.excluded = (at === -1 || at >= list.to ? [] : argsOf(getSkeleton(list.file), at)).map(([a, b]) => {
          const there = getSkeleton(list.file);
          const p = there[a] === '{' ? property(there, getCode(list.file), a, 'path') : { from: a, to: b };
          const verb = there[a] === '{' ? (there.slice(a, b).match(/\bRequestMethod\s*\.\s*(\w+)/) || [])[1] : null;
          return { path: p && names.textOf(list.file, p.from, p.to), method: !verb || verb === 'ALL' ? null : verb };
        }).filter(e => e.path !== null && e.path !== undefined && e.path !== false);
      }
    }
    const versioning = skel.match(/\.\s*enableVersioning\s*\(/);
    if (versioning) {
      const options = argsOf(skel, versioning.index + versioning[0].length - 1)[0];
      const optionText = options ? code.slice(...options) : '';
      if (!options || /VersioningType\s*\.\s*URI/.test(optionText)) {
        const option = (key) => (options && skel[options[0]] === '{' ? property(skel, code, options[0], key) : null);
        const standard = option('defaultVersion');
        const letter = option('prefix');
        app.versioned = {
          fallback: standard ? versionsAt(file, standard) : null,
          prefix: !letter ? 'v' : /^\s*false/.test(skel.slice(letter.from, letter.to)) ? '' : names.textOf(file, letter.from, letter.to) ?? 'v'
        };
      }
    }
    for (const m of skel.matchAll(/\.\s*useGlobalGuards\s*\(/g)) for (const arg of argsOf(skel, m.index + m[0].length - 1)) app.guards.push({ ...guardAt(file, arg, 'for the whole app'), conditional: underCondition(skel, m.index + m[0].indexOf('useGlobalGuards')) });
  };

  // A file that only sets the app up may import nothing but its type, from @nestjs/platform-express
  for (const file of sources) if (!own.includes(file) && /\.\s*(?:setGlobalPrefix|useGlobalGuards|enableVersioning)\s*\(/.test(getSkeleton(file) || '')) {
    const app = appOf(file);
    if (app) readSettings(file, getSkeleton(file), getCode(file), app);
  }
  for (const file of own) {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const app = appOf(file);
    const into = app ? [app] : [...apps.values()];
    if (app) readSettings(file, skel, code, app);
    for (const m of skel.matchAll(/\bprovide\s*:\s*APP_GUARD\b/g)) {
      const open = skel.lastIndexOf('{', m.index);
      const props = new Map(propertiesOf(skel, code, open).map(p => [p.key, p]));
      const target = props.get('useClass') || props.get('useExisting') || props.get('useValue');
      let guard = null;
      if (target) guard = guardAt(file, [target.from, target.to], 'for the whole app');
      else if (props.has('useFactory')) {
        const made = skel.slice(props.get('useFactory').from, props.get('useFactory').to).match(/\bnew\s+(?=[A-Z])/);
        if (made) guard = guardAt(file, [props.get('useFactory').from + made.index, props.get('useFactory').to], 'for the whole app');
      }
      if (guard) into.forEach(a => a.guards.push({ ...guard, at: m.index, conditional: !app || underCondition(skel, open) }));
    }
    // consumer.apply(AuthMiddleware).exclude('/health').forRoutes('*')
    for (const m of skel.matchAll(/(?<![\w$])\w+\s*\.\s*apply\s*\((?=[\s\S]{0,2000}?\.\s*forRoutes\s*\()/g)) {
      const open = m.index + m[0].length - 1;
      const applied = argsOf(skel, open);
      let pos = closeOf(skel, open) + 1;
      const excluded = [];
      for (let link = skel.slice(pos).match(/^\s*\.\s*(exclude|forRoutes)\s*\(/); link; link = skel.slice(pos).match(/^\s*\.\s*(exclude|forRoutes)\s*\(/)) {
        const at = pos + link[0].length - 1;
        // forRoutes(...signedInControllers)
        const listed = argsOf(skel, at).flatMap(([a, b]) => {
          const spread = skel.slice(a, b).match(/^\.\.\.\s*([A-Za-z_$][\w$]*)$/);
          const value = spread && names.valueOf(file, spread[1], a);
          if (!value || !/^\s*\[/.test(getSkeleton(value.file).slice(value.from))) return [{ a, b }];
          return argsOf(getSkeleton(value.file), getSkeleton(value.file).indexOf('[', value.from)).map(([x, y]) => ({ name: getSkeleton(value.file).slice(x, y).trim() }));
        });
        const targets = listed.map(({ a, b, name }) => name ? { path: null, method: 'ALL', controller: /^[A-Z][\w$]*$/.test(name) ? name : null } : ({
          path: skel[a] === '{' ? (property(skel, code, a, 'path') && names.textOf(file, property(skel, code, a, 'path').from, property(skel, code, a, 'path').to)) : names.textOf(file, a, b),
          method: skel[a] === '{' ? (code.slice(a, b).match(/RequestMethod\s*\.\s*(\w+)/) || [])[1] : 'ALL',
          controller: /^[A-Z][\w$]*$/.test(skel.slice(a, b)) ? skel.slice(a, b) : null
        }));
        if (link[1] === 'exclude') excluded.push(...targets);
        else {
          for (const [a, b] of applied) {
            const verdict = judgeExpression(file, a, b);
            if (verdict.state !== 'open' && verdict.state !== 'other') into.forEach(x => x.middleware.push({ ...verdict, targets, excluded, label: `middleware ${skel.slice(a, b).trim()}`, file, line: lineAt(code, a), conditional: !app }));
          }
        }
        pos = closeOf(skel, at) + 1;
      }
    }
  }

  /* An app may start with one of several root modules, each with its own guards: which modules does a root bring in? */
  const reachMemo = new Map();
  const reach = (root) => {
    if (reachMemo.has(root)) return reachMemo.get(root);
    const seen = new Set();
    const ranges = [];
    const visit = (file, from, to, depth) => {
      const key = `${relOf(file)}:${from}`;
      if (depth > 12 || seen.has(key)) return;
      seen.add(key);
      ranges.push({ file, from, to });
      const inside = getSkeleton(file).slice(from, to);
      for (const name of new Set(inside.match(/(?<![\w$])(?<!(?<!\.\.)\.)[A-Za-z_$][\w$]*(?![\w$]|\s*:)/g) || [])) {
        const known = classOf(file, name);
        if (known) {
          seen.add(`${relOf(known.file)}#${known.cls.at}`);
          for (const d of known.cls.decorators) if (d.name === 'Module' && d.open > 0) visit(known.file, d.open + 1, d.close, depth + 1);
        } else {
          const value = names.valueOf(file, name, from);
          if (value && /^\s*\[/.test(getSkeleton(value.file).slice(value.from))) visit(value.file, value.from, value.to, depth + 1);
        }
      }
    };
    for (const d of root.cls.decorators) if (d.name === 'Module' && d.open > 0) visit(root.file, d.open + 1, d.close, 0);
    const result = {
      has: (file, cls) => seen.has(`${relOf(file)}#${cls.at}`),
      covers: (g) => ranges.some(r => r.file === g.file && r.from <= g.at && g.at < r.to)
    };
    reachMemo.set(root, result);
    return result;
  };

  /** The guards of the whole app that this controller gets. */
  const appGuards = (app, file, cls) => {
    if (app.roots.length < 2) return app.guards;
    const roots = app.roots.map(reach);
    const home = roots.filter(r => r.has(file, cls));
    return app.guards.flatMap(g => {
      if (g.at === undefined) return [{ ...g, conditional: true }];
      const reached = roots.some(r => r.covers(g));
      if (!home.length || !reached) return [{ ...g, conditional: true }];
      if (!home.some(r => r.covers(g))) return [];
      return [{ ...g, conditional: g.conditional || home.some(r => !app.guards.some(x => x.state === 'checked' && r.covers(x))) }];
    });
  };

  /* ───────────── routes ───────────── */

  const pathCovers = (pattern, path) => pattern === null ? null : /^\/?(?:\*|\(\.\*\)|\{\*\w+\})?$/.test(pattern) ? true : honoCovers('/' + pattern.replace(/^\//, '').replace(/\(\.\*\)$|\{\*\w+\}$/, '*'), path);

  /** Guards that count for a route with this metadata. */
  const active = (list, metadata) => list.filter(g => {
    if (g.requires?.length && !g.requires.some(k => metadata.has(k))) return false;
    return !(g.exempts || []).some(({ key, option }) => {
      if (!metadata.has(key)) return false;
      const value = metadata.get(key);
      return option ? new RegExp(`\\b${option}\\s*:\\s*true\\b`).test(value) : !/^\s*false\s*$/.test(value);
    });
  });

  /* RouterModule.register([{ path: 'admin', module: AdminModule, children: [...] }]) */
  const placedModules = new Map(); // class of a module -> path in front of its controllers
  const placeModules = (file, open, prefix, depth = 0) => {
    const skel = getSkeleton(file);
    if (depth > 6) return;
    for (const [a, b] of argsOf(skel, open)) {
      if (skel[a] !== '{') {
        const known = depth ? classOf(file, skel.slice(a, b).trim()) : null;
        if (known) placedModules.set(known.cls, prefix);
        continue;
      }
      const p = property(skel, getCode(file), a, 'path');
      const text = p ? names.textOf(file, p.from, p.to) ?? `:${skel.slice(p.from, p.to).trim().split('.').pop().replace(/\W/g, '')}` : '';
      const here = joinUrl(prefix, text);
      const module = property(skel, getCode(file), a, 'module');
      const known = module && classOf(file, skel.slice(module.from, module.to).trim());
      if (known) placedModules.set(known.cls, here);
      const children = property(skel, getCode(file), a, 'children');
      if (children && skel[children.from] === '[') placeModules(file, children.from, here, depth + 1);
    }
  };
  for (const file of own) {
    const skel = getSkeleton(file);
    for (const m of skel.matchAll(/\bRouterModule\s*\.\s*(?:register|forRoutes)\s*\(/g)) {
      const arg = argsOf(skel, m.index + m[0].length - 1)[0];
      if (!arg) continue;
      const id = skel.slice(...arg).trim().match(/^[A-Za-z_$][\w$]*(?:\.[\w$]+)?$/);
      const list = id ? names.valueOf(file, id[0], arg[0]) : { file, from: arg[0] };
      const at = list ? getSkeleton(list.file).slice(list.from).match(/^\s*\[/) : null;
      if (at) placeModules(list.file, list.from + at[0].length - 1, '');
    }
  }
  let homes = null; // class of a controller -> path of the module it is listed in
  const under = (cls, file) => {
    if (!placedModules.size) return '';
    if (!homes) {
      homes = new Map();
      for (const f of own) for (const c of classes(f)) for (const d of c.decorators) {
        if (d.name !== 'Module' || !(d.open > 0) || !placedModules.has(c)) continue;
        const arg = argsOf(getSkeleton(f), d.open)[0];
        const listed = arg && getSkeleton(f)[arg[0]] === '{' ? property(getSkeleton(f), getCode(f), arg[0], 'controllers') : null;
        if (listed && getSkeleton(f)[listed.from] === '[') for (const [a, b] of argsOf(getSkeleton(f), listed.from)) {
          const known = classOf(f, getSkeleton(f).slice(a, b).trim());
          if (known) homes.set(known.cls, placedModules.get(c));
        }
      }
    }
    return homes.get(cls) || '';
  };

  /** Members of a class and of the classes it extends; the class's own win. */
  const membersOf = (file, cls, depth = 0) => {
    const found = cls.members.map(m => ({ file, m, owner: cls }));
    if (!cls.parent || depth > 3) return found;
    const parent = classOf(file, (getSkeleton(file).slice(...cls.parent).match(/^[A-Za-z_$][\w$]*/) || [''])[0]);
    if (!parent) return found;
    return [...found, ...membersOf(parent.file, parent.cls, depth + 1).filter(x => !cls.members.some(m => m.name === x.m.name))];
  };

  for (const file of own) {
    const skel = getSkeleton(file);
    const code = getCode(file);
    const imported = names.packagesOf(file);
    const from = (d, spec) => spec.test(imported.get(d.name)?.spec || '');
    for (const cls of classes(file)) {
      const controller = cls.decorators.find(d => d.name === 'Controller' && from(d, /^@nestjs\/common$/));
      // @Resolver(), or a decorator of the project around it: what counts is that it has @Query() or @Mutation() methods
      const resolver = !controller && cls.members.some(m => m.decorators.some(d => GRAPHQL.has(d.name) && from(d, /^(?:@nestjs\/graphql|type-graphql)$/)));
      if (!controller && !resolver) continue;
      ctx.routedFiles?.add(file);
      const app = appOf(file) || { ...newApp(), guards: [...apps.values()].flatMap(a => a.guards.map(g => ({ ...g, conditional: true }))) };
      const wide = appGuards(app, file, cls);
      const onClass = readDecorators(file, cls.decorators);
      let bases = [''];
      let version = null;
      if (controller?.open > 0) {
        const arg = argsOf(skel, controller.open)[0];
        if (arg && skel[arg[0]] === '{') {
          const path = property(skel, code, arg[0], 'path');
          const v = property(skel, code, arg[0], 'version');
          bases = (path && names.textsOf(file, path.from, path.to)) || (path ? [`:${skel.slice(path.from, path.to).split('.').pop()}`] : ['']);
          version = v ? versionsAt(file, v) : null;
        } else if (arg) bases = names.textsOf(file, ...arg) || [`:${skel.slice(...arg).trim().split('.').pop().slice(0, 30)}`];
      }
      for (const { file: where, m, owner } of membersOf(file, cls)) {
        const there = getSkeleton(where);
        const packs = names.packagesOf(where);
        for (const d of m.decorators) {
          const method = controller ? HTTP.get(d.name) : GRAPHQL.get(d.name);
          if (!method || !(controller ? /^@nestjs\/common$/ : /^(?:@nestjs\/graphql|type-graphql)$/).test(packs.get(d.name)?.spec || '')) continue;
          const args = d.open === -1 ? [] : argsOf(there, d.open);
          const onMethod = readDecorators(where, m.decorators);
          const metadata = new Map([...onClass.metadata, ...onMethod.metadata]);
          const list = active([...wide, ...onClass.guards, ...onMethod.guards], metadata);
          const line = lineAt(getCode(where), d.at);
          let verdict = null;
          const judge = () => {
            // @CurrentUser() user: the caller, in a parameter
            const callers = [...there.slice(m.params[0], m.params[1]).matchAll(/@(\w*(?:User|Session|Auth|Account|Member|Viewer)\w*)\s*\([^()]*\)\s*(?:(?:private|readonly)\s+)*(\w+)/g)].map(x => x[2]);
            verdict = verdict || judgeMethod(where, owner, m, { more: callers });
            // postEvent(@Headers('stripe-signature') signature) { await this.webhooks.handle(signature); }
            const credential = [...getCode(where).slice(m.params[0], m.params[1]).matchAll(/@Headers\s*\(\s*['"`]([\w-]*(?:authorization|signature|api-?key|token|secret)[\w-]*)['"`]\s*\)\s*(\w+)/gi)]
              .find(x => new RegExp(`[(,]\\s*${x[2]}\\s*[,)]`).test(there.slice(...m.body)));
            if (credential && !verdict.checked && !verdict.doubt && !verdict.late && !verdict.floating) verdict = { ...verdict, doubt: `${credential[2]} (the header ${credential[1]}) is handed on, and whether it is verified could not be read` };
            return verdict;
          };
          if (resolver) {
            let name = m.name;
            for (const [a, b] of args) {
              const named = there[a] === '{' ? property(there, getCode(where), a, 'name') : null;
              name = (named ? names.textOf(where, named.from, named.to) : there[a] === '{' ? null : names.textOf(where, a, b)) || name;
            }
            const state = stateOf(name, method, list, list.some(g => g.state === 'checked' && !g.conditional) ? null : judge(), { file: where });
            route({ file: where, line, framework: 'GraphQL', method, path: name, ...state, mutates: method === 'MUTATION', fix: FIX.replace('the method', 'the resolver method') });
            continue;
          }
          const paths = args[0] && there[args[0][0]] !== '{' ? names.textsOf(where, ...args[0]) || [`:${there.slice(...args[0]).trim().split('.').pop().slice(0, 30)}`] : [''];
          for (const base of bases) for (const p of paths) {
            const local = joinUrl(base, p);
            const own2 = m.decorators.find(x => x.name === 'Version');
            const versionArg = own2?.open > 0 ? argsOf(there, own2.open)[0] : null;
            const versions = !app.versioned ? [null] : versionArg ? versionsAt(where, { from: versionArg[0], to: versionArg[1] }) : version || app.versioned.fallback || [null];
            const placed = joinUrl(under(cls), local);
            const excluded = app.excluded.some(e => (!e.method || e.method === method) && pathCovers(e.path, placed) === true);
            const pathOf = (v) => joinUrl(excluded ? '' : app.prefix, v === null ? '' : `${app.versioned.prefix}${v}`, placed);
            const path = pathOf(versions[0]);
            const applied = active(app.middleware, metadata).flatMap(mw => {
              const hits = (t) => t.controller ? t.controller === cls.name : (!t.method || t.method === 'ALL' || t.method === method) ? pathCovers(t.path, placed) : false;
              if (mw.excluded.some(t => hits(t) === true)) return [];
              const covers = mw.targets.map(hits);
              return covers.includes(true) ? [mw] : covers.includes(null) ? [{ ...mw, conditional: true }] : [];
            });
            const all = [...list, ...applied];
            const state = stateOf(path, method, all, all.some(g => g.state === 'checked' && !g.conditional) ? null : judge(), { file: where });
            for (const v of versions) route({ file: where, line, framework: 'NestJS', method, path: pathOf(v), ...state, fix: FIX });
          }
        }
      }
    }
  }
  return findings;
}
