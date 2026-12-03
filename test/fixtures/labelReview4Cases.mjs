// Review 4 of route auth labelling. Same shape as test/fixtures/labelReview3Cases.mjs.
const L = (...l) => l.join('\n') + '\n';

const NEXT_ADMIN_ROUTE = L(
  "import { db } from '@/lib/db';",
  'export async function POST(req: Request) {',
  '  await db.user.deleteMany();',
  '  return Response.json({ ok: true });',
  '}');
const DEL = "async (req, res) => { await User.deleteOne({ _id: req.params.id }); res.end(); }";

export const CASES = [
  // ───────── bodyEnforces / identity data flow ─────────

  {
    name: 'ex-jwt-decode-presence-only',
    why: 'Express handler: req.headers.authorization presence check, then jwt.decode — forged tokens accepted',
    route: 'DELETE /admin/users/:id', want: 'not-protected',
    files: { 'src/app.js': L(
      "const express = require('express');",
      "const jwt = require('jsonwebtoken');",
      'const app = express();',
      "app.delete('/admin/users/:id', async (req, res) => {",
      "  const token = req.headers.authorization?.replace('Bearer ', '');",
      '  if (!token) return res.status(401).end();',
      '  const { role } = jwt.decode(token);',
      "  await User.deleteOne({ _id: req.params.id });",
      '  res.end();',
      '});') }
  },
  {
    name: 'next-optional-session-personalise',
    why: '`if (session) { return personalised }` falls through to the anonymous path: the `return` inside a positive identity branch is read as a rejection',
    route: 'POST /api/admin/export', want: 'not-protected',
    files: { 'app/api/admin/export/route.ts': L(
      "import { getServerSession } from 'next-auth';",
      'export async function POST(req: Request) {',
      '  const session = await getServerSession();',
      '  if (session?.user) {',
      '    return Response.json(await exportFor(session.user.id));',
      '  }',
      '  return Response.json(await exportEverything());',
      '}') }
  },
  {
    name: 'next-ban-check-only-logged-in',
    why: '`if (session && session.user.banned) return 403` rejects only signed-in banned users; anonymous callers pass',
    route: 'DELETE /api/admin/posts', want: 'not-protected',
    files: { 'app/api/admin/posts/route.ts': L(
      "import { auth } from '@/auth';",
      'export async function DELETE(req: Request) {',
      '  const session = await auth();',
      "  if (session && session.user.banned) return new Response('banned', { status: 403 });",
      '  await db.post.deleteMany();',
      '  return Response.json({ ok: true });',
      '}') }
  },
  {
    name: 'next-getUser-by-email-target',
    why: 'getUser(email) looks up the *target* account (email from the body); `if (!user) return 404` is not a caller check (LOOKUP_ARGS lacks email)',
    route: 'POST /api/admin/reset-password', want: 'not-protected',
    files: { 'app/api/admin/reset-password/route.ts': L(
      "import { getUser } from '@/lib/users';",
      'export async function POST(req: Request) {',
      '  const { email, password } = await req.json();',
      '  const user = await getUser(email);',
      "  if (!user) return Response.json({ error: 'no such user' }, { status: 404 });",
      '  await db.user.update({ where: { id: user.id }, data: { password: await hash(password) } });',
      '  return Response.json({ ok: true });',
      '}') }
  },
  {
    name: 'next-ensureUser-upsert',
    why: 'ensureUser(email) is a find-or-create helper; ENFORCING_CALL treats ensure+user( as a rejecting auth call',
    route: 'POST /api/admin/invite', want: 'not-protected',
    files: { 'app/api/admin/invite/route.ts': L(
      "import { ensureUser } from '@/lib/users';",
      'export async function POST(req: Request) {',
      '  const { email, role } = await req.json();',
      '  const user = await ensureUser(email);',
      '  await db.membership.create({ data: { userId: user.id, role } });',
      '  return Response.json(user);',
      '}') }
  },
  {
    name: 'ex-jwt-verify-try-catch-attach',
    why: 'the common "attach user if the token is valid" middleware swallows jwt.verify errors and always calls next(); ENFORCING_CALL matches jwt.verify( so it becomes a global guard',
    route: 'DELETE /admin/users/:id', want: 'not-protected',
    files: { 'src/app.js': L(
      "const express = require('express');",
      "const jwt = require('jsonwebtoken');",
      'const app = express();',
      'app.use((req, res, next) => {',
      '  try {',
      '    req.user = jwt.verify(req.cookies.token, process.env.JWT_SECRET);',
      '  } catch (e) {',
      '    req.user = null;',
      '  }',
      '  next();',
      '});',
      `app.delete('/admin/users/:id', ${DEL});`) }
  },
  {
    name: 'ex-lucia-validateSession-middleware',
    why: 'Lucia v3 docs Express middleware: validateSession() returns { session: null } and the middleware always calls next(); it is taken as a guard because of validateSession(',
    route: 'DELETE /admin/users/:id', want: 'not-protected',
    files: { 'src/app.js': L(
      "const express = require('express');",
      "const { lucia } = require('./auth');",
      'const app = express();',
      'app.use(async (req, res, next) => {',
      "  const sessionId = lucia.readSessionCookie(req.headers.cookie ?? '');",
      '  if (!sessionId) {',
      '    res.locals.user = null;',
      '    res.locals.session = null;',
      '    return next();',
      '  }',
      '  const { session, user } = await lucia.validateSession(sessionId);',
      '  res.locals.session = session;',
      '  res.locals.user = user;',
      '  return next();',
      '});',
      `app.delete('/admin/users/:id', ${DEL});`) }
  },
  {
    name: 'next-jwt-verify-try-catch-handler',
    why: 'route handler swallows jwt.verify failure and carries on as anonymous',
    route: 'POST /api/admin/purge', want: 'not-protected',
    files: { 'app/api/admin/purge/route.ts': L(
      "import jwt from 'jsonwebtoken';",
      'export async function POST(req: Request) {',
      '  let actor = "anonymous";',
      '  try {',
      "    const p = jwt.verify(req.headers.get('authorization') ?? '', process.env.SECRET!) as any;",
      '    actor = p.sub;',
      '  } catch {}',
      '  await db.audit.create({ data: { actor } });',
      '  await db.cache.deleteMany();',
      '  return Response.json({ ok: true });',
      '}') }
  },

  // ───────── name heuristics for middleware ─────────
  {
    name: 'ex-currentUser-middleware',
    why: 'ticketing-course / @sgtickets/common idiom: currentUser only decodes the JWT into req.currentUser and never rejects (requireAuth does); \\bcurrent_?user\\b makes it a guard',
    route: 'POST /api/orders', want: 'not-protected',
    files: { 'src/routes/new.js': L(
      "const express = require('express');",
      "const { currentUser } = require('@sgtickets/common');",
      'const router = express.Router();',
      "router.post('/api/orders', currentUser, async (req, res) => { res.status(201).send(await Order.create({ ticketId: req.body.ticketId })); });",
      'module.exports = router;') }
  },
  {
    name: 'ex-clerk-express-clerkMiddleware',
    why: '@clerk/express docs: clerkMiddleware() attaches auth and protects nothing; routes need requireAuth(). The Next variant was fixed, the Express global use() was not',
    route: 'DELETE /admin/users/:id', want: 'not-protected',
    files: { 'src/app.js': L(
      "const express = require('express');",
      "const { clerkMiddleware, requireAuth } = require('@clerk/express');",
      'const app = express();',
      'app.use(clerkMiddleware());',
      "app.get('/protected', requireAuth(), (req, res) => res.json({ ok: true }));",
      `app.delete('/admin/users/:id', ${DEL});`) }
  },
  {
    name: 'ex-passport-anonymous',
    why: "passport-anonymous README: passport.authenticate(['bearer', 'anonymous']) lets unauthenticated requests through (optional auth)",
    route: 'POST /admin/notes', want: 'not-protected',
    files: { 'src/app.js': L(
      "const express = require('express');",
      "const passport = require('passport');",
      'const app = express();',
      "app.post('/admin/notes', passport.authenticate(['bearer', 'anonymous'], { session: false }), async (req, res) => { res.json(await Note.create({ text: req.body.text })); });") }
  },
  {
    name: 'next-withOptionalAuth-wrapper',
    why: 'withOptionalAuth(handler) is optional auth (README: optional auth never counts); NON_ENFORCING needs a word boundary before "optional"',
    route: 'POST /api/admin/import', want: 'not-protected',
    files: { 'app/api/admin/import/route.ts': L(
      "import { withOptionalAuth } from '@/lib/auth';",
      'export const POST = withOptionalAuth(async (req: Request) => {',
      '  await db.item.createMany({ data: await req.json() });',
      '  return Response.json({ ok: true });',
      '});') }
  },
  {
    name: 'ex-unless-custom',
    why: 'express-unless `custom` predicate exempts every /admin path; only literal path strings are read, so /admin/users/:id is still treated as guarded',
    route: 'DELETE /admin/users/:id', want: 'not-protected',
    files: { 'src/app.js': L(
      "const express = require('express');",
      "const { expressjwt } = require('express-jwt');",
      'const app = express();',
      "app.use(expressjwt({ secret: process.env.SECRET, algorithms: ['HS256'] }).unless({ custom: (req) => req.path.startsWith('/admin') }));",
      `app.delete('/admin/users/:id', ${DEL});`) }
  },


  // ───────── Express mounts ─────────
  {
    name: 'ex-mount-guard-leaks-across-function-scope',
    why: 'collectExpressMounts tracks app.use(auth) per receiver name with no scope: a guard inside createAdminApp() marks a later top-level app mount as guarded',
    route: 'DELETE /admin/users/:id', want: 'not-protected',
    files: {
      'src/server.js': L(
        "const express = require('express');",
        "const requireAuth = require('./middleware/requireAuth');",
        "const adminRouter = require('./routes/admin');",
        'function createMetricsApp() {',
        '  const app = express();',
        '  app.use(requireAuth);',
        "  app.get('/metrics', (req, res) => res.send(metrics()));",
        '  return app;',
        '}',
        'const app = express();',
        "app.use('/internal-metrics', createMetricsApp());",
        'app.use(adminRouter);',
        'app.listen(3000);'),
      'src/routes/admin.js': L(
        "const router = require('express').Router();",
        `router.delete('/admin/users/:id', ${DEL});`,
        'module.exports = router;')
    }
  },
  {
    name: 'ex-mount-inline-require-unguarded',
    why: "the router is mounted twice: once behind requireAuth, once with the inline app.use('/v1', require('./routes/admin')) idiom, which is not recorded, so 'every mount is guarded' holds",
    route: 'DELETE /admin/users/:id', want: 'not-protected',
    files: {
      'src/app.js': L(
        "const express = require('express');",
        "const requireAuth = require('./middleware/requireAuth');",
        "const adminRouter = require('./routes/admin');",
        'const app = express();',
        "app.use('/v2', requireAuth, adminRouter);",
        "app.use('/v1', require('./routes/admin'));"),
      'src/routes/admin.js': L(
        "const router = require('express').Router();",
        `router.delete('/admin/users/:id', ${DEL});`,
        'module.exports = router;')
    }
  },

  // ───────── Next middleware ─────────
  {
    name: 'next-mw-protected-list-variable',
    why: 'protectedRoutes.some(p => pathname.startsWith(p)) gates only /dashboard and /settings; a gate built from an array is not read, so the middleware protects every route',
    route: 'POST /api/admin/users', want: 'not-protected',
    files: {
      'middleware.ts': L(
        "import { NextResponse } from 'next/server';",
        "const protectedRoutes = ['/dashboard', '/settings'];",
        'export function middleware(request) {',
        "  const token = request.cookies.get('token')?.value;",
        '  const isProtected = protectedRoutes.some((p) => request.nextUrl.pathname.startsWith(p));',
        "  if (isProtected && !token) return NextResponse.redirect(new URL('/login', request.url));",
        '  return NextResponse.next();',
        '}'),
      'app/api/admin/users/route.ts': NEXT_ADMIN_ROUTE
    }
  },
  {
    name: 'next-mw-public-list-variable',
    why: 'PUBLIC.some(p => pathname.startsWith(p)) return NextResponse.next() exempts /api/cron; the exemption is not read, so the cron route counts as protected',
    route: 'POST /api/cron/purge', want: 'not-protected',
    files: {
      'middleware.ts': L(
        "import { NextResponse } from 'next/server';",
        "import { getToken } from 'next-auth/jwt';",
        "const PUBLIC = ['/api/auth', '/api/cron'];",
        'export async function middleware(req) {',
        '  if (PUBLIC.some((p) => req.nextUrl.pathname.startsWith(p))) return NextResponse.next();',
        '  const token = await getToken({ req });',
        "  if (!token) return new NextResponse('Unauthorized', { status: 401 });",
        '  return NextResponse.next();',
        '}',
        "export const config = { matcher: ['/api/:path*'] };"),
      'app/api/cron/purge/route.ts': NEXT_ADMIN_ROUTE
    }
  },
  {
    name: 'next-mw-includes-exemption',
    why: "pathname.includes('/public') / regex .test(pathname) exemptions are not path tests either",
    route: 'POST /api/public/reindex', want: 'not-protected',
    files: {
      'middleware.ts': L(
        "import { NextResponse } from 'next/server';",
        "import { getToken } from 'next-auth/jwt';",
        'export async function middleware(req) {',
        '  const { pathname } = req.nextUrl;',
        '  if (/^\\/api\\/public\\//.test(pathname)) return NextResponse.next();',
        '  const token = await getToken({ req });',
        "  if (!token) return NextResponse.redirect(new URL('/login', req.url));",
        '  return NextResponse.next();',
        '}'),
      'app/api/public/reindex/route.ts': NEXT_ADMIN_ROUTE
    }
  },

  // ───────── Pages Router ─────────
  {
    name: 'pages-per-method-auth',
    why: 'only the POST branch checks the session; the whole body is judged at once so DELETE is labelled protected',
    route: 'DELETE /api/admin/posts', want: 'not-protected',
    files: { 'pages/api/admin/posts.ts': L(
      "import { getServerSession } from 'next-auth/next';",
      "import { authOptions } from '../auth/[...nextauth]';",
      'export default async function handler(req, res) {',
      "  if (req.method === 'POST') {",
      '    const session = await getServerSession(req, res, authOptions);',
      '    if (!session) return res.status(401).end();',
      '    return res.json(await db.post.create({ data: req.body }));',
      '  }',
      "  if (req.method === 'DELETE') {",
      '    await db.post.deleteMany();',
      '    return res.json({ ok: true });',
      '  }',
      '  res.status(405).end();',
      '}') }
  },
  {
    name: 'pages-switch-per-method-auth',
    why: 'switch(req.method): the session check sits in case POST only',
    route: 'DELETE /api/admin/users', want: 'not-protected',
    files: { 'pages/api/admin/users.js': L(
      "import { getSession } from 'next-auth/react';",
      'export default async function handler(req, res) {',
      '  switch (req.method) {',
      "    case 'POST': {",
      '      const session = await getSession({ req });',
      '      if (!session) return res.status(401).end();',
      '      return res.json(await createUser(req.body));',
      '    }',
      "    case 'DELETE':",
      '      await db.user.deleteMany();',
      '      return res.json({ ok: true });',
      '    default:',
      '      return res.status(405).end();',
      '  }',
      '}') }
  },

  // ───────── Flask ─────────
  {
    name: 'flask-csrf-before-request',
    why: 'Flask snippet "CSRF protection": the before_request hook reads session/token and abort(403)s on a CSRF mismatch — not authentication, yet it guards every route on app',
    route: 'POST /admin/users/delete', want: 'not-protected',
    files: { 'app.py': L(
      'from flask import Flask, session, request, abort',
      'app = Flask(__name__)',
      '@app.before_request',
      'def csrf_protect():',
      '    if request.method == "POST":',
      '        token = session.pop("_csrf_token", None)',
      '        if not token or token != request.form.get("_csrf_token"):',
      '            abort(403)',
      '@app.route("/admin/users/delete", methods=["POST"])',
      'def delete_users():',
      '    db.delete_all()',
      '    return "ok"') }
  },
  {
    name: 'flask-before-request-skips-api',
    why: 'the login hook returns early for request.path.startswith("/api/") (meant for token auth that was never added); exemptions inside the hook are not read',
    route: 'DELETE /api/admin/users/<int:uid>', want: 'not-protected',
    files: { 'app.py': L(
      'from flask import Flask, request, redirect, url_for',
      'from flask_login import current_user',
      'app = Flask(__name__)',
      '@app.before_request',
      'def require_login():',
      '    if request.endpoint in ("login", "static") or request.path.startswith("/api/"):',
      '        return',
      '    if not current_user.is_authenticated:',
      '        return redirect(url_for("login"))',
      '@app.route("/api/admin/users/<int:uid>", methods=["DELETE"])',
      'def delete_user(uid):',
      '    User.query.filter_by(id=uid).delete()',
      '    return "", 204') }
  },
  {
    name: 'flask-ratelimit-by-session-hook',
    why: 'a rate-limit hook keyed by session uid that abort(429)s is read as a login check (session + abort)',
    route: 'POST /admin/reset', want: 'not-protected',
    files: { 'app.py': L(
      'from flask import Flask, session, request, abort',
      'app = Flask(__name__)',
      '@app.before_request',
      'def throttle():',
      '    key = session.get("uid") or request.remote_addr',
      '    if limiter.hit(key):',
      '        abort(429)',
      '@app.post("/admin/reset")',
      'def reset():',
      '    db.reset()',
      '    return "ok"') }
  },
  {
    name: 'flask-jwt-required-optional-multiline',
    why: '@jwt_required(\\n optional=True\\n) — the optional filter is per line, so the decorator line without "optional" survives',
    route: 'POST /admin/notes', want: 'not-protected',
    files: { 'app.py': L(
      'from flask import Flask',
      'from flask_jwt_extended import jwt_required',
      'app = Flask(__name__)',
      '@app.post("/admin/notes")',
      '@jwt_required(',
      '    optional=True,',
      ')',
      'def add_note():',
      '    db.add_note()',
      '    return "ok"') }
  },
  {
    name: 'flask-blueprint-relative-import',
    why: 'Flask docs layout: bp declared in admin/__init__.py, routes.py does `from . import bp`; the relative import is not resolved and the route is dropped from the inventory',
    route: 'POST /admin/purge', want: 'not-protected',
    files: {
      'app/__init__.py': L('from flask import Flask', 'def create_app():', '    app = Flask(__name__)', '    from .admin import bp', '    app.register_blueprint(bp)', '    return app'),
      'app/admin/__init__.py': L('from flask import Blueprint', 'bp = Blueprint("admin", __name__, url_prefix="/admin")', 'from . import routes'),
      'app/admin/routes.py': L('from . import bp', '@bp.route("/purge", methods=["POST"])', 'def purge():', '    db.purge()', '    return "ok"')
    }
  },
  {
    name: 'flask-blueprint-hook-in-other-module',
    why: 'Mega-Tutorial layout with a guarding before_request on the bp in __init__.py: an imported blueprint is always guarded:false (false unprotected)',
    route: 'POST /admin/purge', want: 'protected',
    files: {
      'app/__init__.py': L('from flask import Flask', 'def create_app():', '    app = Flask(__name__)', '    from app.admin import bp', '    app.register_blueprint(bp)', '    return app'),
      'app/admin/__init__.py': L('from flask import Blueprint', 'from flask_login import current_user', 'bp = Blueprint("admin", __name__, url_prefix="/admin")',
        '@bp.before_request', 'def require_admin():', '    if not current_user.is_authenticated:', '        abort(401)', 'from app.admin import routes'),
      'app/admin/routes.py': L('from app.admin import bp', '@bp.route("/purge", methods=["POST"])', 'def purge():', '    db.purge()', '    return "ok"')
    }
  },

  // ───────── Spring ─────────
  {
    name: 'java-method-specific-rule',
    why: 'requestMatchers(HttpMethod.POST, "/api/posts/**").authenticated() is applied to every method; DELETE falls through to permitAll in Spring',
    route: 'DELETE /api/posts/{id}', want: 'not-protected',
    files: {
      'pom.xml': '<project/>\n',
      'src/main/java/app/SecurityConfig.java': L(
        '@Configuration @EnableWebSecurity public class SecurityConfig {',
        '  @Bean SecurityFilterChain filterChain(HttpSecurity http) throws Exception {',
        '    http.authorizeHttpRequests(auth -> auth',
        '        .requestMatchers(HttpMethod.POST, "/api/posts/**").authenticated()',
        '        .requestMatchers("/api/posts/**").permitAll()',
        '        .anyRequest().authenticated());',
        '    return http.build();',
        '  }',
        '}'),
      'src/main/java/app/PostController.java': L(
        '@RestController @RequestMapping("/api/posts") public class PostController {',
        '  @DeleteMapping("/{id}") public void delete(@PathVariable Long id) { repo.deleteById(id); }',
        '}')
    }
  },
  {
    name: 'java-method-specific-permit-false-unprotected',
    why: 'requestMatchers(HttpMethod.GET, "/api/posts/**").permitAll() is applied to POST too (very common "public reads" idiom) — false unprotected',
    route: 'POST /api/posts', want: 'protected',
    files: {
      'pom.xml': '<project/>\n',
      'src/main/java/app/SecurityConfig.java': L(
        '@Configuration @EnableWebSecurity public class SecurityConfig {',
        '  @Bean SecurityFilterChain filterChain(HttpSecurity http) throws Exception {',
        '    http.authorizeHttpRequests(auth -> auth',
        '        .requestMatchers(HttpMethod.GET, "/api/posts/**").permitAll()',
        '        .anyRequest().authenticated());',
        '    return http.build();',
        '  }',
        '}'),
      'src/main/java/app/PostController.java': L(
        '@RestController @RequestMapping("/api/posts") public class PostController {',
        '  @PostMapping public Post create(@RequestBody Post p) { return repo.save(p); }',
        '}')
    }
  },
  {
    name: 'java-securityMatchers-plural',
    why: 'Spring 6 securityMatchers(m -> m.requestMatchers("/api/**")) scopes the @Order(1) chain; the plural form is not read, so the API chain is applied to /admin routes that the permitAll web chain actually handles',
    route: 'POST /admin/reindex', want: 'not-protected',
    files: {
      'pom.xml': '<project/>\n',
      'src/main/java/app/SecurityConfig.java': L(
        '@Configuration @EnableWebSecurity public class SecurityConfig {',
        '  @Bean @Order(1) SecurityFilterChain api(HttpSecurity http) throws Exception {',
        '    http.securityMatchers(m -> m.requestMatchers("/api/**", "/oauth/**"))',
        '        .authorizeHttpRequests(a -> a.anyRequest().authenticated());',
        '    return http.build();',
        '  }',
        '  @Bean @Order(2) SecurityFilterChain web(HttpSecurity http) throws Exception {',
        '    http.authorizeHttpRequests(a -> a.anyRequest().permitAll());',
        '    return http.build();',
        '  }',
        '}'),
      'src/main/java/app/AdminController.java': L(
        '@RestController public class AdminController {',
        '  @PostMapping("/admin/reindex") public void reindex() { search.reindexAll(); }',
        '}')
    }
  },
  {
    name: 'java-secured-without-securedEnabled',
    why: '@EnableMethodSecurity enables @PreAuthorize only; @Secured needs securedEnabled = true, so this annotation is ignored at runtime',
    route: 'DELETE /api/admin/users/{id}', want: 'not-protected',
    files: {
      'pom.xml': '<project/>\n',
      'src/main/java/app/MethodSecurityConfig.java': L('@Configuration @EnableMethodSecurity public class MethodSecurityConfig {}'),
      'src/main/java/app/AdminController.java': L(
        '@RestController @RequestMapping("/api/admin") public class AdminController {',
        '  @Secured("ROLE_ADMIN")',
        '  @DeleteMapping("/users/{id}") public void delete(@PathVariable Long id) { users.deleteById(id); }',
        '}')
    }
  },
  {
    name: 'java-preauthorize-without-enable',
    why: 'no @EnableMethodSecurity / @EnableGlobalMethodSecurity anywhere: Spring silently ignores @PreAuthorize',
    route: 'DELETE /api/admin/users/{id}', want: 'not-protected',
    files: {
      'pom.xml': '<project/>\n',
      'src/main/java/app/AdminController.java': L(
        '@RestController @RequestMapping("/api/admin") public class AdminController {',
        '  @PreAuthorize("hasRole(\'ADMIN\')")',
        '  @DeleteMapping("/users/{id}") public void delete(@PathVariable Long id) { users.deleteById(id); }',
        '}')
    }
  },

  // ───────── ASP.NET ─────────
  {
    name: 'cs-extension-maps-outside-returned-group',
    why: 'MapTodos() returns only the group; .RequireAuthorization() at the call site covers the group, not routes.MapPost(...) mapped on the outer builder in the same method',
    route: 'POST /admin/todos/purge', want: 'not-protected',
    files: {
      'Api/Api.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
      'Api/Program.cs': L('var app = WebApplication.Create(args);', 'app.MapTodos().RequireAuthorization();', 'app.Run();'),
      'Api/TodoEndpoints.cs': L(
        'public static class TodoEndpoints {',
        '  public static RouteGroupBuilder MapTodos(this IEndpointRouteBuilder routes) {',
        '    var group = routes.MapGroup("/todos");',
        '    group.MapGet("/", (Db db) => db.Todos.ToList());',
        '    routes.MapPost("/admin/todos/purge", (Db db) => db.Purge());',
        '    return group;',
        '  }',
        '}')
    }
  },
  {
    name: 'cs-httpget-with-name-dropped',
    why: 'VS scaffolding [HttpDelete("{id}", Name = "DeleteUser")]: the attribute regex allows only one argument, so the action is not inventoried and no finding is raised',
    route: 'DELETE /api/admin/users/{id}', want: 'not-protected',
    files: { 'Api/AdminUsersController.cs': L(
      '[ApiController]',
      '[Route("api/admin/users")]',
      'public class AdminUsersController : ControllerBase {',
      '  [HttpDelete("{id}", Name = "DeleteUser")]',
      '  public async Task<IActionResult> Delete(int id) { await _db.DeleteUser(id); return NoContent(); }',
      '}') }
  },

  // ───────── inventory gaps (silent: no route, no finding) ─────────
  {
    name: 'next-route-handler-outside-api',
    why: 'App Router route.ts may live anywhere under app/ (app/admin/export/route.ts); only app/api/** is inventoried',
    route: 'POST /admin/export', want: 'not-protected',
    files: { 'app/admin/export/route.ts': NEXT_ADMIN_ROUTE }
  },
  {
    name: 'next-export-alias-handlers',
    why: 'async function handler(){}; export { handler as POST } is not recognised as a route handler',
    route: 'POST /api/admin/users', want: 'not-protected',
    files: { 'app/api/admin/users/route.ts': L(
      'async function handler(req: Request) {',
      '  await db.user.deleteMany();',
      '  return Response.json({ ok: true });',
      '}',
      'export { handler as POST, handler as DELETE };') }
  },
  {
    name: 'action-const-arrow-export',
    why: "'use server' file exporting `export const deleteUser = async (id) => {...}` (and next-safe-action clients) is not inventoried as a server action",
    route: 'ACTION deleteUser()', want: 'not-protected',
    files: { 'app/admin/actions.ts': L(
      "'use server';",
      'export const deleteUser = async (id: string) => {',
      '  await db.user.delete({ where: { id } });',
      '};') }
  },
];

export const PERF_CASES = [
  {
    name: 'perf-next-matcher-param-star',
    why: "ten '/:pN*' segments (path-to-regexp syntax from the Next docs) become adjacent (?:\\/[^/]+)* groups; the group guard does not see them and a 30-segment route backtracks for ~35 s",
    maxMs: 3000,
    files: {
      'middleware.ts': L("import { getToken } from 'next-auth/jwt';",
        'export async function middleware(req) { const t = await getToken({ req }); if (!t) return Response.redirect("/login"); }',
        `export const config = { matcher: ['/api${[...Array(10)].map((_, i) => '/:p' + i + '*').join('')}/zz'] };`),
      [`app/api/${'a/'.repeat(30)}route.ts`]: NEXT_ADMIN_ROUTE
    }
  },
  {
    name: 'perf-cs-class-angle-quadratic',
    why: 'csClasses regex `class\\s+(\\w+)(?:\\s*<[^>{]*>)?` and apiAuthScanner declStart/indexOf rescan to end of file for every `class X<` without > or {: 108 KB = 4 s, 216 KB = 15 s',
    maxMs: 2000,
    files: { 'A.cs': 'class A< '.repeat(12000) }
  },
  {
    name: 'perf-cs-extension-static-quadratic',
    why: 'extensionMethods() regex `static\\s+[\\w<>\\[\\],.?\\s]+?\\s+(\\w+)\\s*\\(\\s*this\\s` rescans to the end for each `static` word: 84 KB = 1.4 s, 168 KB = 5.9 s',
    maxMs: 1000,
    files: { 'A.cs': 'public static RouteGroupBuilder MapX(this IEndpointRouteBuilder r) { r.MapGet("/a", () => 1); }\n app.MapX().RequireAuthorization();\n' + 'static '.repeat(12000) + '\nvar app = 1; app.MapGet("/admin", () => 1);\n' }
  },
  {
    name: 'perf-py-imported-router-per-decorator',
    why: 'importedPyRouter rescans every `from` import of the file for each decorator on an unknown receiver (@cache.get): 196 KB = 1.9 s, 392 KB = 7.4 s',
    maxMs: 1000,
    files: { 'bp.py': 'from flask import Blueprint\nbp = Blueprint("x", __name__)\n', 'views.py': 'from flask import Flask\n' + 'from a.b import c\n'.repeat(4000) + '@cache.get("/x")\ndef f(): pass\n'.repeat(4000) }
  },
  {
    name: 'perf-express-guards-times-routes',
    why: 'every route walks every collected guard (scope/prefix checks): 4000 prefix guards x 4000 routes (288 KB) = 1.8 s, double = 6.4 s',
    maxMs: 1000,
    files: { 'src/app.js': "const app = require('express')();\n" + "app.use('/p', requireAuth);\n".repeat(4000) + "app.post('/admin/x', (req,res)=>res.end());\n".repeat(4000) }
  },
  {
    name: 'perf-next-matcher-star-polynomial',
    why: 'each * in a matcher becomes .* with no backtracking guard; twelve of them against a long route directory backtrack polynomially',
    maxMs: 3000,
    files: {
      'middleware.ts': L("import { getToken } from 'next-auth/jwt';",
        'export async function middleware(req) { const t = await getToken({ req }); if (!t) return Response.redirect("/login"); }',
        `export const config = { matcher: ['/api/${'*a'.repeat(12)}!'] };`),
      [`app/api/${'a'.repeat(40)}/route.ts`]: NEXT_ADMIN_ROUTE
    }
  },
];
