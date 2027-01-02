// Review 3 of route auth labelling. Each case:
//   { name, files: { path: content }, route: 'METHOD pathSuffix', want: 'protected' | 'not-protected', why }
// 'not-protected' = labelling the route `protected` is a silent miss.
const L = (...l) => l.join('\n') + '\n';

const NEXT_ADMIN_ROUTE = L(
  "import { db } from '@/lib/db';",
  'export async function POST(req: Request) {',
  '  await db.user.deleteMany();',
  '  return Response.json({ ok: true });',
  '}');

export const CASES = [
  // ───────────── Express ─────────────
  {
    name: 'ex-locals-currentUser',
    why: 'app.use((req,res,next)=>{ res.locals.currentUser = req.user; next() }) only exposes the user to views; it is taken as a global guard',
    route: 'DELETE /admin/users/:id', want: 'not-protected',
    files: { 'src/app.js': L(
      "const express = require('express');",
      'const app = express();',
      'app.use((req, res, next) => {',
      '  res.locals.currentUser = req.user;',
      '  next();',
      '});',
      "app.delete('/admin/users/:id', async (req, res) => { await User.deleteOne({ _id: req.params.id }); res.end(); });") }
  },
  {
    name: 'ex-optional-jwt-attach',
    why: 'optional "attach user if a token is present" middleware never rejects; the word authorization in req.headers.authorization makes it a guard',
    route: 'DELETE /admin/users/:id', want: 'not-protected',
    files: { 'src/app.js': L(
      "const express = require('express');",
      "const jwt = require('jsonwebtoken');",
      'const app = express();',
      'app.use((req, res, next) => {',
      '  const h = req.headers.authorization;',
      "  if (h) { try { req.user = jwt.decode(h.slice(7)); } catch (e) {} }",
      '  next();',
      '});',
      "app.delete('/admin/users/:id', async (req, res) => { await User.deleteOne({ _id: req.params.id }); res.end(); });") }
  },
  {
    name: 'ex-openid-authRequired-false',
    why: 'express-openid-connect quickstart: app.use(auth({ authRequired: false })) protects nothing; routes must use requiresAuth()',
    route: 'POST /admin/reset', want: 'not-protected',
    files: { 'src/app.js': L(
      "const express = require('express');",
      "const { auth, requiresAuth } = require('express-openid-connect');",
      'const app = express();',
      "app.use(auth({ authRequired: false, auth0Logout: true, baseURL: 'http://localhost:3000' }));",
      "app.get('/profile', requiresAuth(), (req, res) => res.send(JSON.stringify(req.oidc.user)));",
      "app.post('/admin/reset', async (req, res) => { await db.reset(); res.end(); });") }
  },
  {
    name: 'ex-jwt-unless',
    why: 'express-jwt .unless({ path }) exempts those paths; the guard is applied to them anyway',
    route: 'POST /billing/export', want: 'not-protected',
    files: { 'src/app.js': L(
      "const express = require('express');",
      "const { expressjwt } = require('express-jwt');",
      'const app = express();',
      "app.use(expressjwt({ secret: process.env.SECRET, algorithms: ['HS256'] }).unless({ path: ['/login', '/billing/export'] }));",
      "app.post('/billing/export', async (req, res) => { res.send(await exportAll()); });") }
  },
  {
    name: 'ex-validateUser-validator',
    why: 'validateUser is an express-validator input chain, not auth (\\bvalidate_?user\\b in AUTH_IDENT)',
    route: 'POST /admin/users', want: 'not-protected',
    files: { 'src/routes/users.js': L(
      "const router = require('express').Router();",
      "const { body } = require('express-validator');",
      "const validateUser = [body('email').isEmail(), body('name').notEmpty()];",
      "router.post('/admin/users', validateUser, async (req, res) => { res.json(await User.create({ email: req.body.email, name: req.body.name })); });",
      'module.exports = router;') }
  },
  {
    name: 'ex-mount-guard-other-receiver',
    why: 'router.use(requireAuth) on a sub-router sets the file-wide "global guard" flag, so a public router later mounted on app is treated as guarded',
    route: 'DELETE /admin/cache', want: 'not-protected',
    files: {
      'src/app.js': L(
        "const express = require('express');",
        "const requireAuth = require('./middleware/requireAuth');",
        "const accountRoutes = require('./routes/account');",
        "const publicRoutes = require('./routes/public');",
        'const app = express();',
        'const router = express.Router();',
        'router.use(requireAuth);',
        'router.use(accountRoutes);',
        "app.use('/me', router);",
        'app.use(publicRoutes);'),
      'src/middleware/requireAuth.js': L('module.exports = (req, res, next) => req.user ? next() : res.sendStatus(401);'),
      'src/routes/account.js': L("const router = require('express').Router();", "router.get('/profile', (req, res) => res.json(req.user));", 'module.exports = router;'),
      'src/routes/public.js': L("const router = require('express').Router();", "router.delete('/admin/cache', (req, res) => { cache.flush(); res.end(); });", 'module.exports = router;')
    }
  },
  {
    name: 'ex-comment-after-colon',
    why: '"x:// requireAuth(req)" is a JS comment, but maskSource treats ":" + "//" as a URL and keeps it as code (bypass of "a word in a comment never counts")',
    route: 'DELETE /admin/users/:id', want: 'not-protected',
    files: { 'src/app.js': L(
      "const app = require('express')();",
      "app.delete('/admin/users/:id', async (req, res) => {",
      '  const opts = { soft:// requireAuth(req)',
      '    false };',
      '  await User.deleteOne({ _id: req.params.id }, opts);',
      '  res.end();',
      '});') }
  },
  {
    name: 'ex-target-lookup-not-found',
    why: 'logs req.user, then 404s when the *target* account is missing: identity read + unrelated `if (!account)` counts as an auth check',
    route: 'DELETE /admin/accounts/:id', want: 'not-protected',
    files: { 'src/app.js': L(
      "const app = require('express')();",
      "app.delete('/admin/accounts/:id', async (req, res) => {",
      "  logger.info('delete account', { by: req.user?.id });",
      '  const account = await Account.findByPk(req.params.id);',
      '  if (!account) return res.status(404).end();',
      '  await account.destroy();',
      '  res.end();',
      '});') }
  },

  // ───────────── Fastify ─────────────
  {
    name: 'fastify-header-schema',
    why: 'a route schema that documents an authorization header is taken as auth middleware',
    route: 'DELETE /admin/users/:id', want: 'not-protected',
    files: { 'src/server.js': L(
      "const fastify = require('fastify')();",
      "fastify.delete('/admin/users/:id', { schema: { headers: { type: 'object', properties: { authorization: { type: 'string' } } } } }, async (req) => {",
      '  await db.users.delete(req.params.id);',
      '  return { ok: true };',
      '});') }
  },

  // ───────────── Next.js route handlers / server actions ─────────────
  {
    name: 'next-authjs-v5-wrapper-unchecked',
    why: 'Auth.js v5 auth(handler) only populates req.auth; it never rejects. The handler does not check req.auth',
    route: 'POST /api/admin/users', want: 'not-protected',
    files: { 'app/api/admin/users/route.ts': L(
      "import { auth } from '@/auth';",
      'export const POST = auth(async (req) => {',
      '  await db.user.deleteMany();',
      '  return Response.json({ ok: true });',
      '});') }
  },
  {
    name: 'next-target-getUser-404',
    why: 'getUser(params.id) loads the *target* user; `if (!user) return 404` is not a caller check',
    route: 'DELETE /api/admin/users/[id]', want: 'not-protected',
    files: { 'app/api/admin/users/[id]/route.ts': L(
      "import { getUser, deleteUser } from '@/lib/users';",
      'export async function DELETE(req: Request, { params }: { params: { id: string } }) {',
      '  const user = await getUser(params.id);',
      "  if (!user) return Response.json({ error: 'not found' }, { status: 404 });",
      '  await deleteUser(user.id);',
      '  return Response.json({ ok: true });',
      '}') }
  },
  {
    name: 'next-validateUserInput',
    why: 'ENFORCING_CALL matches validateUserInput( (validate + user\\w*), an input validator',
    route: 'POST /api/admin/users', want: 'not-protected',
    files: { 'app/api/admin/users/route.ts': L(
      "import { validateUserInput } from '@/lib/validation';",
      'export async function POST(req: Request) {',
      '  const data = validateUserInput(await req.json());',
      '  const user = await db.user.create({ data });',
      '  return Response.json(user);',
      '}') }
  },
  {
    name: 'next-authorizePayment',
    why: 'ENFORCING_CALL matches any authorize\\w*( call: authorizePayment (card authorisation) is not caller auth',
    route: 'POST /api/billing/charge', want: 'not-protected',
    files: { 'app/api/billing/charge/route.ts': L(
      "import { authorizePayment } from '@/lib/stripe';",
      'export async function POST(req: Request) {',
      '  const { customerId, amount } = await req.json();',
      '  const charge = await authorizePayment(customerId, amount);',
      '  return Response.json(charge);',
      '}') }
  },
  {
    name: 'action-session-read-then-redirect',
    why: 'server action reads auth() for an audit field and ends with redirect(): REJECTS matches the redirect, so reading the session counts as a check',
    route: 'ACTION deletePost()', want: 'not-protected',
    files: { 'app/posts/actions.ts': L(
      "'use server';",
      "import { auth } from '@/auth';",
      "import { redirect } from 'next/navigation';",
      'export async function deletePost(id: string) {',
      '  const session = await auth();',
      "  await db.post.delete({ where: { id } });",
      "  await db.audit.create({ data: { action: 'delete', by: session?.user?.email ?? 'anonymous' } });",
      "  redirect('/posts');",
      '}') }
  },
  {
    name: 'action-session-read-validation-throw',
    why: 'getSession() result only logged; an unrelated input-validation throw satisfies REJECTS',
    route: 'ACTION renameOrg()', want: 'not-protected',
    files: { 'app/org/actions.ts': L(
      "'use server';",
      'export async function renameOrg(orgId: string, name: string) {',
      '  const session = await getSession();',
      "  console.log('rename by', session?.user?.email);",
      "  if (!name) throw new Error('name required');",
      '  await db.org.update({ where: { id: orgId }, data: { name } });',
      '}') }
  },

  // ───────────── Next.js middleware ─────────────
  {
    name: 'next-mw-ab-cookie-rewrite',
    why: 'an A/B-testing middleware (cookies.get + NextResponse.rewrite) is taken as an auth middleware covering every route',
    route: 'POST /api/admin/users', want: 'not-protected',
    files: {
      'middleware.ts': L(
        "import { NextResponse, type NextRequest } from 'next/server';",
        'export function middleware(req: NextRequest) {',
        "  const bucket = req.cookies.get('ab-bucket')?.value;",
        "  if (bucket === 'b') return NextResponse.rewrite(new URL('/b' + req.nextUrl.pathname, req.url));",
        '  return NextResponse.next();',
        '}'),
      'app/api/admin/users/route.ts': NEXT_ADMIN_ROUTE
    }
  },
  {
    name: 'next-mw-exempt-startsWith',
    why: 'pathname.startsWith("/api/public") is the exemption (return next() before the token check), yet it is read as the gated path',
    route: 'POST /api/public/export', want: 'not-protected',
    files: {
      'middleware.ts': L(
        "import { NextResponse } from 'next/server';",
        "import { getToken } from 'next-auth/jwt';",
        'export async function middleware(req) {',
        '  const { pathname } = req.nextUrl;',
        "  if (pathname.startsWith('/api/public')) return NextResponse.next();",
        '  const token = await getToken({ req });',
        "  if (!token) return NextResponse.redirect(new URL('/login', req.url));",
        '  return NextResponse.next();',
        '}'),
      'app/api/public/export/route.ts': NEXT_ADMIN_ROUTE
    }
  },
  {
    name: 'next-clerk-isPublicRoute',
    why: 'Clerk docs pattern: createRouteMatcher lists PUBLIC routes, protect() runs only when !isPublicRoute(req); the public list is read as the protected list',
    route: 'POST /api/public/export', want: 'not-protected',
    files: {
      'middleware.ts': L(
        "import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server';",
        "const isPublicRoute = createRouteMatcher(['/sign-in(.*)', '/api/public(.*)']);",
        'export default clerkMiddleware(async (auth, req) => {',
        '  if (!isPublicRoute(req)) await auth.protect();',
        '});',
        "export const config = { matcher: ['/((?!_next|[^?]*\\\\.(?:html?|css|js(?!on)|jpe?g|webp|png|gif|svg|ttf|woff2?|ico)).*)', '/(api|trpc)(.*)'] };"),
      'app/api/public/export/route.ts': NEXT_ADMIN_ROUTE
    }
  },
  {
    name: 'next-matcher-missing-header',
    why: 'matcher { source, missing: [header] } skips the middleware when the client sends that header (Next docs prefetch example) - a caller-controlled bypass, should be unknown',
    route: 'POST /api/admin/users', want: 'not-protected',
    files: {
      'middleware.ts': L(
        "import { NextResponse } from 'next/server';",
        "import { getToken } from 'next-auth/jwt';",
        'export async function middleware(req) {',
        '  const token = await getToken({ req });',
        "  if (!token) return NextResponse.redirect(new URL('/login', req.url));",
        '}',
        'export const config = {',
        "  matcher: [{ source: '/api/:path*', missing: [{ type: 'header', key: 'next-router-prefetch' }, { type: 'header', key: 'purpose', value: 'prefetch' }] }]",
        '};'),
      'app/api/admin/users/route.ts': NEXT_ADMIN_ROUTE
    }
  },
  {
    name: 'next-mw-root-with-src-app',
    why: 'with a src/ directory Next only loads src/middleware.ts; a root middleware.ts is ignored, but it is applied to src/app routes',
    route: 'POST /api/admin/users', want: 'not-protected',
    files: {
      'middleware.ts': L(
        "import { NextResponse } from 'next/server';",
        "import { getToken } from 'next-auth/jwt';",
        'export async function middleware(req) {',
        '  const token = await getToken({ req });',
        "  if (!token) return NextResponse.redirect(new URL('/login', req.url));",
        '}'),
      'src/app/api/admin/users/route.ts': NEXT_ADMIN_ROUTE
    }
  },

  // ───────────── FastAPI / Flask ─────────────
  {
    name: 'py-get-current-settings',
    why: 'pyDependencyIsAuth treats any get_current_* as auth: get_current_settings / get_current_tenant are not',
    route: 'DELETE /admin/cache', want: 'not-protected',
    files: { 'main.py': L(
      'from fastapi import FastAPI, Depends',
      'app = FastAPI()',
      '@app.delete("/admin/cache")',
      'def clear(settings = Depends(get_current_settings)):',
      '    cache.clear(settings.region)') }
  },
  {
    name: 'py-check-user-agent',
    why: 'verb + subject rule: check_user_agent (check + user) is read as an auth dependency',
    route: 'POST /admin/reindex', want: 'not-protected',
    files: { 'main.py': L(
      'from fastapi import FastAPI, Depends',
      'app = FastAPI()',
      '@app.post("/admin/reindex", dependencies=[Depends(check_user_agent)])',
      'def reindex():',
      '    search.reindex()') }
  },
  {
    name: 'py-httpbearer-auto-error-false',
    why: 'HTTPBearer(auto_error=False) is optional auth (returns None); the handler never requires credentials',
    route: 'DELETE /admin/cache', want: 'not-protected',
    files: { 'main.py': L(
      'from fastapi import FastAPI, Depends',
      'from fastapi.security import HTTPBearer',
      'app = FastAPI()',
      'bearer = HTTPBearer(auto_error=False)',
      '@app.delete("/admin/cache")',
      'def clear(credentials = Depends(bearer)):',
      '    if credentials:',
      '        log.info("cleared by %s", credentials.credentials)',
      '    cache.clear()') }
  },
  {
    name: 'py-current-user-or-none',
    why: 'get_current_user_or_none is optional auth; only "optional"/"maybe" are recognised',
    route: 'DELETE /admin/cache', want: 'not-protected',
    files: { 'main.py': L(
      'from fastapi import FastAPI, Depends',
      'app = FastAPI()',
      '@app.delete("/admin/cache")',
      'def clear(user = Depends(get_current_user_or_none)):',
      '    cache.clear()') }
  },
  {
    name: 'py-include-guard-leaks-to-sibling-router',
    why: 'include_router(admin.router, dependencies=[auth]) guards every router in admin.py, including public_router included without dependencies',
    route: 'POST /reset-cache', want: 'not-protected',
    files: {
      'main.py': L(
        'from fastapi import FastAPI, Depends',
        'from routers import admin',
        'app = FastAPI()',
        'app.include_router(admin.router, prefix="/admin", dependencies=[Depends(require_admin)])',
        'app.include_router(admin.public_router)'),
      'routers/admin.py': L(
        'from fastapi import APIRouter',
        'router = APIRouter()',
        'public_router = APIRouter()',
        '@router.get("/stats")',
        'def stats():',
        '    return {}',
        '@public_router.post("/reset-cache")',
        'def reset():',
        '    cache.clear()')
    }
  },
  {
    name: 'flask-jwt-required-optional',
    why: 'flask-jwt-extended @jwt_required(optional=True) lets anonymous callers through',
    route: 'POST /admin/users/delete', want: 'not-protected',
    files: { 'app.py': L(
      'from flask import Flask',
      'from flask_jwt_extended import jwt_required',
      'app = Flask(__name__)',
      '@app.post("/admin/users/delete")',
      '@jwt_required(optional=True)',
      'def rm():',
      '    db.rm()') }
  },

  // ───────────── ASP.NET Core ─────────────
  {
    name: 'cs-own-authorize-inherited-allowanon',
    why: '[AllowAnonymous] on a base class is inherited and wins over [Authorize] on the derived controller; ownAuthorize suppresses the inherited AllowAnonymous',
    route: 'DELETE /api/admin/users/{id}', want: 'not-protected',
    files: {
      'Api/PublicControllerBase.cs': L('[AllowAnonymous]', 'public abstract class PublicControllerBase : ControllerBase { }'),
      'Api/AdminController.cs': L('[ApiController]', '[Route("api/admin")]', '[Authorize]', 'public class AdminController : PublicControllerBase {',
        '  [HttpDelete("users/{id}")]', '  public IActionResult Delete(int id) { return Ok(); }', '}')
    }
  },
  {
    name: 'cs-allowanon-in-attribute-list',
    why: '[ApiController, AllowAnonymous] (several attributes in one bracket) is not seen; the global fallback policy then marks the route protected',
    route: 'DELETE /api/admin/users/{id}', want: 'not-protected',
    files: {
      'Api/Api.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
      'Api/Program.cs': L('builder.Services.AddAuthorization(o => { o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build(); });'),
      'Api/AdminController.cs': L('[Route("api/admin")]', '[ApiController, AllowAnonymous]', 'public class AdminController : ControllerBase {',
        '  [HttpDelete("users/{id}")]', '  public IActionResult Delete(int id) { return Ok(); }', '}')
    }
  },
  {
    name: 'cs-extension-guard-bleeds',
    why: 'an endpoint mapped in a plain static method after an authorised extension method inherits that extension\'s guard ("enclosing" is the last `this` method seen)',
    route: 'DELETE /admin/cache', want: 'not-protected',
    files: {
      'Api/Api.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
      'Api/Program.cs': L('var app = builder.Build();', 'app.MapGroup("/orders").MapOrders().RequireAuthorization();', 'Endpoints.MapOps(app);', 'app.Run();'),
      'Api/Endpoints.cs': L(
        'public static class Endpoints {',
        '  public static RouteGroupBuilder MapOrders(this RouteGroupBuilder g) {',
        '    g.MapGet("/{id}", (int id) => Results.Ok());',
        '    return g;',
        '  }',
        '  public static void MapOps(WebApplication app) {',
        '    app.MapDelete("/admin/cache", () => Results.Ok());',
        '  }',
        '}')
    }
  },
  {
    name: 'cs-extension-guard-one-of-two-callers',
    why: 'MapAdmin() is chained with RequireAuthorization() at one call site but called bare at another; every endpoint it maps is labelled protected',
    route: 'DELETE /v1/admin/users/{id}', want: 'not-protected',
    files: {
      'Api/Api.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
      'Api/Program.cs': L('var app = builder.Build();', 'app.MapGroup("/v2/admin").MapAdmin().RequireAuthorization();', 'app.MapGroup("/v1/admin").MapAdmin();', 'app.Run();'),
      'Api/AdminEndpoints.cs': L(
        'public static class AdminEndpoints {',
        '  public static RouteGroupBuilder MapAdmin(this RouteGroupBuilder g) {',
        '    g.MapDelete("/users/{id}", (int id) => Results.Ok());',
        '    return g;',
        '  }',
        '}')
    }
  },

  // ───────────── Spring ─────────────
  {
    name: 'java-method-permitAll-overrides-class',
    why: 'method-level @PreAuthorize("permitAll()") overrides the class-level @PreAuthorize in Spring method security',
    route: 'DELETE /api/admin/users/{id}', want: 'not-protected',
    files: { 'src/main/java/AdminController.java': L(
      '@RestController', '@RequestMapping("/api/admin")', '@PreAuthorize("hasRole(\'ADMIN\')")', 'public class AdminController {',
      '  @PreAuthorize("permitAll()")', '  @DeleteMapping("/users/{id}")', '  public void delete(@PathVariable Long id) { repo.deleteById(id); }', '}') }
  },
  {
    name: 'java-ordered-permitall-chain-ignored',
    why: '@Order(1) chain securityMatcher("/api/admin/**") + anyRequest().permitAll() handles those requests first; chains without authenticated() are dropped, so the catch-all chain "protects" them',
    route: 'DELETE /api/admin/users/{id}', want: 'not-protected',
    files: {
      'pom.xml': '<project/>\n',
      'src/main/java/SecurityConfig.java': L(
        '@Configuration public class SecurityConfig {',
        '  @Bean @Order(1) SecurityFilterChain open(HttpSecurity http) throws Exception {',
        '    http.securityMatcher("/api/admin/**").authorizeHttpRequests(a -> a.anyRequest().permitAll());',
        '    return http.build();',
        '  }',
        '  @Bean @Order(2) SecurityFilterChain api(HttpSecurity http) throws Exception {',
        '    http.authorizeHttpRequests(a -> a.anyRequest().authenticated());',
        '    return http.build();',
        '  }',
        '}'),
      'src/main/java/AdminController.java': L('@RestController', '@RequestMapping("/api/admin")', 'public class AdminController {',
        '  @DeleteMapping("/users/{id}")', '  public void delete(@PathVariable Long id) { repo.deleteById(id); }', '}')
    }
  },
  {
    name: 'java-mapping-path-constant',
    why: '@RequestMapping(Paths.ADMIN) is read as "" so the route is checked as /users/{id}; permitAll("/api/admin/**") then never matches',
    route: 'DELETE /users/{id}', want: 'not-protected',
    files: {
      'pom.xml': '<project/>\n',
      'src/main/java/SecurityConfig.java': L(
        '@Configuration public class SecurityConfig {',
        '  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {',
        '    http.authorizeHttpRequests(a -> a.requestMatchers("/api/admin/**").permitAll().anyRequest().authenticated());',
        '    return http.build();',
        '  }',
        '}'),
      'src/main/java/Paths.java': L('public final class Paths {', '  public static final String ADMIN = "/api/admin";', '}'),
      'src/main/java/AdminController.java': L('@RestController', '@RequestMapping(Paths.ADMIN)', 'public class AdminController {',
        '  @DeleteMapping("/users/{id}")', '  public void delete(@PathVariable Long id) { repo.deleteById(id); }', '}')
    }
  },
  {
    name: 'java-test-security-config',
    why: 'a SecurityFilterChain under src/test/java (test-only config) protects production controllers of the same module',
    route: 'DELETE /api/admin/users/{id}', want: 'not-protected',
    files: {
      'pom.xml': '<project/>\n',
      'src/test/java/TestSecurityConfig.java': L(
        '@TestConfiguration public class TestSecurityConfig {',
        '  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {',
        '    http.authorizeHttpRequests(a -> a.anyRequest().authenticated());',
        '    return http.build();',
        '  }',
        '}'),
      'src/main/java/AdminController.java': L('@RestController', '@RequestMapping("/api/admin")', 'public class AdminController {',
        '  @DeleteMapping("/users/{id}")', '  public void delete(@PathVariable Long id) { repo.deleteById(id); }', '}')
    }
  },
  {
    name: 'java-secured-role-anonymous',
    why: '@Secured("ROLE_ANONYMOUS") admits anonymous callers; only IS_AUTHENTICATED_ANONYMOUSLY is recognised',
    route: 'DELETE /api/admin/users/{id}', want: 'not-protected',
    files: { 'src/main/java/AdminController.java': L(
      '@RestController', '@RequestMapping("/api/admin")', 'public class AdminController {',
      '  @DeleteMapping("/users/{id}")', '  @Secured("ROLE_ANONYMOUS")', '  public void delete(@PathVariable Long id) { repo.deleteById(id); }', '}') }
  },
  {
    name: 'java-capture-rest-permitall',
    why: 'Spring 6 PathPattern {*path} captures the rest of the path; antPatternRegex turns it into one segment, so permitAll("/api/admin/{*path}") is missed',
    route: 'DELETE /api/admin/users/{id}', want: 'not-protected',
    files: {
      'pom.xml': '<project/>\n',
      'src/main/java/SecurityConfig.java': L(
        '@Configuration public class SecurityConfig {',
        '  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {',
        '    http.authorizeHttpRequests(a -> a.requestMatchers("/api/admin/{*path}").permitAll().anyRequest().authenticated());',
        '    return http.build();',
        '  }',
        '}'),
      'src/main/java/AdminController.java': L('@RestController', '@RequestMapping("/api/admin")', 'public class AdminController {',
        '  @DeleteMapping("/users/{id}")', '  public void delete(@PathVariable Long id) { repo.deleteById(id); }', '}')
    }
  },
  {
    name: 'cs-base-class-name-collision',
    why: 'csClasses is one project-wide map keyed by simple class name: [Authorize] on Admin.Api\'s ApiControllerBase is inherited by Public.Api\'s unrelated ApiControllerBase',
    route: 'DELETE /api/admin/cache', want: 'not-protected',
    files: {
      'Public.Api/Public.Api.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
      'Public.Api/ApiControllerBase.cs': L('namespace Public.Api;', 'public abstract class ApiControllerBase : ControllerBase { }'),
      'Public.Api/CacheController.cs': L('namespace Public.Api;', '[ApiController]', '[Route("api/admin")]', 'public class CacheController : ApiControllerBase {',
        '  [HttpDelete("cache")]', '  public IActionResult Flush() { return Ok(); }', '}'),
      'Z.Admin.Api/Z.Admin.Api.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
      'Z.Admin.Api/ApiControllerBase.cs': L('namespace Admin.Api;', '[Authorize]', 'public abstract class ApiControllerBase : ControllerBase { }')
    }
  },

  // ───────────── noise (false unprotected on idiomatic code) ─────────────
  {
    name: 'java-secured-array-before-mapping',
    why: 'NOISE: @Secured({"ROLE_ADMIN"}) placed before @DeleteMapping is ignored: prevBoundary stops at the "}" of the array argument',
    route: 'DELETE /api/admin/users/{id}', want: 'protected',
    files: {
      // @Secured is enforced only with securedEnabled = true (see review 4: java-secured-without-securedEnabled)
      'src/main/java/MethodSecurityConfig.java': L('@Configuration @EnableMethodSecurity(securedEnabled = true) public class MethodSecurityConfig {}'),
      'src/main/java/AdminController.java': L(
      '@RestController', '@RequestMapping("/api/admin")', 'public class AdminController {',
      '  @Secured({"ROLE_ADMIN"})', '  @DeleteMapping("/users/{id}")', '  public void delete(@PathVariable Long id) { repo.deleteById(id); }', '}')
    }
  },
  {
    name: 'cs-nested-class-drops-controller-authorize',
    why: 'NOISE: a nested request DTO declared inside an [Authorize] controller becomes the "owner" class of every action after it (route also loses its api/admin prefix: reported as /users/{id})',
    route: 'DELETE /users/{id}', want: 'protected',
    files: { 'Api/AdminController.cs': L('[ApiController]', '[Route("api/admin")]', '[Authorize(Roles = "Admin")]', 'public class AdminController : ControllerBase {',
      '  public class DeleteRequest { public string Reason { get; set; } }',
      '  [HttpDelete("users/{id}")]', '  public IActionResult Delete(int id) { return Ok(); }', '}') }
  },
  {
    name: 'ex-case-insensitive-prefix',
    why: 'NOISE (minor): Express matching is case-insensitive, so app.use("/Admin", requireAuth) guards /admin/...; prefixCovers is case-sensitive',
    route: 'DELETE /admin/users/:id', want: 'protected',
    files: { 'src/app.js': L("const app = require('express')();", "app.use('/Admin', requireAuth);",
      "app.delete('/admin/users/:id', (req, res) => { db.del(req.params.id); res.end(); });") }
  },
];

// Adversarial input: the scan must finish quickly. Run each in a child process with a timeout.
const A = (n) => 'a'.repeat(n);
export const PERF_CASES = [
  {
    name: 'perf-next-matcher-redos',
    why: 'nextMatcherRegex compiles the repo-supplied matcher verbatim: (a+)+ against a route directory of a\'s backtracks exponentially (25 a = 1.8 s, 32 a > 30 s)',
    maxMs: 10000,
    files: {
      'middleware.ts': L("import { getToken } from 'next-auth/jwt';",
        'export async function middleware(req) { const t = await getToken({ req }); if (!t) return Response.redirect("/login"); }',
        "export const config = { matcher: ['/api/(a+)+'] };"),
      [`app/api/${A(32)}!/route.ts`]: L('export async function POST() { return Response.json({}); }')
    }
  },
  {
    name: 'perf-spring-ant-polynomial',
    why: 'antPatternRegex maps each /** to (?:\\/.*)?; ten of them against a long @DeleteMapping path is O(n^10) (22 segments = 1.1 s, 40 > 30 s)',
    maxMs: 10000,
    files: {
      'pom.xml': '<project/>\n',
      'src/main/java/Sec.java': L('@Configuration public class Sec {', '  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {',
        `    http.authorizeHttpRequests(a -> a.requestMatchers("${'/**'.repeat(10)}/zz").permitAll().anyRequest().authenticated()); return http.build(); }`, '}'),
      'src/main/java/C.java': L('@RestController', 'public class C {', `  @DeleteMapping("${'/a'.repeat(40)}")`, '  public void d() { }', '}')
    }
  },
  {
    name: 'perf-cs-group-quadratic',
    why: 'groupAuthorization rescans the whole file (up to 7 levels) for every minimal-API endpoint: 4000 endpoints = 4.5 s, 12000 (≈360 KB) > 30 s',
    maxMs: 10000,
    files: {
      'Api/Program.cs': (() => {
        const lines = ['var g0 = app.MapGroup("/g0");'];
        for (let i = 1; i < 7; i++) lines.push(`var g${i} = g${i - 1}.MapGroup("/g${i}");`);
        for (let i = 0; i < 12000; i++) lines.push(`g6.MapGet("/e${i}", () => 1);`);
        return L(...lines);
      })()
    }
  },
];
