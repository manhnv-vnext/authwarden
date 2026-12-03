// Cases from an independent review of route auth labelling (v1.10.0).
// want: 'not-protected' = the route has no real auth and must not be labelled protected;
//       'protected'     = the route is guarded and should not be reported.
// route: 'METHOD path' of the route the case is about.
const L = (...l) => l.join('\n') + '\n';
const DEL_UNUSED = 'await db.user.deleteMany();\n  return Response.json({ ok: true });';
const cases_1 = [
 { name: 'ex-auth-optional', expect: '/admin/stats unprotected (auth.optional = optional auth)', files: { 'src/app.js': L(
   "const auth = require('./auth');",
   "router.get('/admin/stats', auth.optional, (req, res) => res.json(stats()));") } },
 { name: 'ex-sessionMiddleware', expect: '/admin/users unprotected (express-session only)', files: { 'src/app.js': L(
   "const sessionMiddleware = session({ secret: process.env.SECRET, resave: false });",
   "app.use(sessionMiddleware);",
   "app.delete('/admin/users/:id', (req, res) => { db.del(req.params.id); res.end(); });") } },
 { name: 'ex-passport-session', expect: 'unprotected (passport.authenticate("session") only restores session)', files: { 'src/app.js': L(
   "app.use(passport.authenticate('session'));",
   "app.delete('/admin/users/:id', (req, res) => { db.del(req.params.id); res.end(); });") } },
 { name: 'ex-array-prefix', expect: '/billing/export unprotected (guard only on /admin)', files: { 'src/app.js': L(
   "app.use(['/admin'], requireAuth);",
   "app.get('/billing/export', (req, res) => res.send(all()));") } },
 { name: 'ex-regex-prefix', expect: '/billing/export unprotected', files: { 'src/app.js': L(
   "app.use(/^\\/admin/, requireAuth);",
   "app.get('/billing/export', (req, res) => res.send(all()));") } },
 { name: 'ex-two-routers-scoped', expect: '/admin/stats unprotected (guard on other router instance)', files: { 'src/routes.js': L(
   "function privateRoutes() {",
   "  const router = express.Router();",
   "  router.use(requireAuth);",
   "  router.get('/me', (req, res) => res.json(req.user));",
   "  return router;",
   "}",
   "function publicRoutes() {",
   "  const router = express.Router();",
   "  router.get('/admin/stats', (req, res) => res.json(stats()));",
   "  return router;",
   "}") } },
 { name: 'fastify-encapsulation', expect: '/admin/stats unprotected (hook only inside registered plugin)', files: { 'src/server.js': L(
   "fastify.register(async function (fastify) {",
   "  fastify.addHook('onRequest', fastify.authenticate);",
   "  fastify.get('/me', async (req) => req.user);",
   "});",
   "fastify.get('/admin/stats', async () => stats());") } },
 { name: 'fastify-config-auth-false', expect: 'unprotected (explicit auth: false)', files: { 'src/server.js': L(
   "fastify.delete('/admin/cache', { config: { auth: false } }, async () => { cache.clear(); });") } },
 { name: 'ex-isJWT-validator', expect: 'unprotected (express-validator isJWT is input validation)', files: { 'src/app.js': L(
   "router.post('/admin/import', body('token').isJWT(), (req, res) => { importAll(req.body); res.end(); });") } },
 { name: 'ex-body-req-user-log', expect: 'unprotected (req.user only read, never enforced)', files: { 'src/app.js': L(
   "app.delete('/admin/users/:id', (req, res) => {",
   "  log.info({ by: req.user?.id ?? 'anonymous' });",
   "  db.del(req.params.id); res.end();",
   "});") } },
 { name: 'ex-imported-auth-default', expect: '/admin protected (router mounted after app.use(requireAuth))', files: {
   'src/app.js': L("const requireAuth = require('./middleware/requireAuth');", "const adminRouter = require('./routes/admin');", "app.use(requireAuth);", "app.use('/admin', adminRouter);"),
   'src/middleware/requireAuth.js': L("module.exports = (req,res,next) => req.user ? next() : res.sendStatus(401);"),
   'src/routes/admin.js': L("router.delete('/users/:id', (req, res) => { db.del(req.params.id); res.end(); });", "module.exports = router;") } },
 { name: 'ex-auth-router-named-auth', expect: '/admin/stats unprotected (auth is the login router)', files: { 'src/app.js': L(
   "import auth from './routes/auth.js';",
   "app.use(auth);",
   "app.get('/admin/stats', (req, res) => res.json(stats()));"), 'src/routes/auth.js': L("router.post('/login', login);", "export default router;") } },
];

const NEXT_ROUTE = 'export async function POST(req) {\n  await db.user.deleteMany();\n  return Response.json({ ok: true });\n}\n';
const cases_2 = [
 { name: 'next-sibling-const-bleed', expect: 'GET unprotected (only DELETE wrapped)', files: { 'app/api/admin/users/route.ts': L(
   "export const GET = listUsers;",
   "export const DELETE = withAdminAuth(deleteUser);",
   "async function listUsers() { return Response.json(await db.user.findMany()); }") } },
 { name: 'next-sibling-arrow-bleed', expect: 'POST unprotected', files: { 'app/api/admin/users/route.ts': L(
   "export const POST = createUser;",
   "export const GET = async () => { const s = await auth(); if (!s) return new Response(null,{status:401}); return Response.json([]); };",
   "async function createUser(req) { await db.user.create({ data: await req.json() }); return Response.json({}); }") } },
 { name: 'next-supabase-admin', expect: 'unprotected (service-role admin call, caller never checked)', files: { 'app/api/admin/delete-user/route.ts': L(
   "export async function POST(req: Request) {",
   "  const { id } = await req.json();",
   "  await supabase.auth.admin.deleteUser(id);",
   "  return Response.json({ ok: true });",
   "}") } },
 { name: 'next-firebase-admin', expect: 'unprotected', files: { 'app/api/admin/users/route.ts': L(
   "export async function POST(req: Request) {",
   "  const body = await req.json();",
   "  const u = await admin.auth().createUser(body);",
   "  await admin.auth().setCustomUserClaims(u.uid, { admin: true });",
   "  return Response.json(u);",
   "}") } },
 { name: 'next-clerkMiddleware-default', expect: 'unprotected (clerkMiddleware() protects nothing by default)', files: {
   'middleware.ts': L("import { clerkMiddleware } from '@clerk/nextjs/server';", "export default clerkMiddleware();", "export const config = { matcher: ['/((?!_next|.*\\\\..*).*)', '/(api|trpc)(.*)'] };"),
   'app/api/admin/users/route.ts': NEXT_ROUTE } },
 { name: 'next-mw-internal-path-check', expect: '/api/admin/users unprotected (middleware only gates /dashboard)', files: {
   'middleware.ts': L("import { NextResponse } from 'next/server';",
     "export function middleware(req) {",
     "  if (req.nextUrl.pathname.startsWith('/dashboard')) {",
     "    const token = req.cookies.get('token');",
     "    if (!token) return NextResponse.redirect(new URL('/login', req.url));",
     "  }",
     "  return NextResponse.next();",
     "}"),
   'app/api/admin/users/route.ts': NEXT_ROUTE } },
 { name: 'next-matcher-exact', expect: '/api/admin/users unprotected (matcher "/api/admin" is exact)', files: {
   'middleware.ts': L("import { getToken } from 'next-auth/jwt';", "export async function middleware(req) { const t = await getToken({ req }); if (!t) return Response.redirect('/login'); }", "export const config = { matcher: ['/api/admin'] };"),
   'app/api/admin/users/route.ts': NEXT_ROUTE } },
 { name: 'next-matcher-group', expect: '/api/admin/users unprotected (matcher only /dashboard|/settings)', files: {
   'middleware.ts': L("import { getToken } from 'next-auth/jwt';", "export async function middleware(req) { const t = await getToken({ req }); if (!t) return Response.redirect('/login'); }", "export const config = { matcher: ['/(dashboard|settings)/:path*'] };"),
   'app/api/admin/users/route.ts': NEXT_ROUTE } },
 { name: 'next-matcher-charclass', expect: '/api/admin/users unprotected (matcher excludes api)', files: {
   'middleware.ts': L("import { getToken } from 'next-auth/jwt';", "export async function middleware(req) { const t = await getToken({ req }); if (!t) return Response.redirect('/login'); }", "export const config = { matcher: ['/((?!api|_next|[^?]*\\\\.(?:svg|png|ico)$).*)'] };"),
   'app/api/admin/users/route.ts': NEXT_ROUTE } },
 { name: 'next-mw-wrong-location', expect: 'unprotected (Next ignores app/middleware.ts)', files: {
   'app/middleware.ts': L("import { getToken } from 'next-auth/jwt';", "export async function middleware(req) { const t = await getToken({ req }); if (!t) return Response.redirect('/login'); }"),
   'app/api/admin/users/route.ts': NEXT_ROUTE } },
 { name: 'next-nextauth-reexport', expect: 'protected (next-auth/middleware default export)', files: {
   'middleware.ts': L("export { default } from 'next-auth/middleware';", "export const config = { matcher: ['/api/admin/:path*'] };"),
   'app/api/admin/users/route.ts': NEXT_ROUTE } },
 { name: 'next-server-action-authorUpdate', expect: 'unprotected', files: { 'app/actions.ts': L("'use server';",
   "export async function deletePost(id: string) {",
   "  const s = await getSession();",
   "  await db.post.delete({ where: { id } });",
   "}") } },
];

const SEC = L('@Configuration public class SecurityConfig {',
 '  @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {',
 '    http.authorizeHttpRequests(a -> a.requestMatchers(PUBLIC_URLS).permitAll().anyRequest().authenticated());',
 '    return http.build();',
 '  }',
 '  private static final String[] PUBLIC_URLS = { "/api/admin/**", "/login" };',
 '}');
const CTRL = L('@RestController', '@RequestMapping("/api/admin")', 'public class AdminController {',
 '  @DeleteMapping("/users/{id}")', '  public void delete(@PathVariable Long id) { repo.deleteById(id); }', '}');
const cases_3 = [
 { name: 'py-depends-author', expect: 'unprotected', files: { 'main.py': L(
   'app = FastAPI()',
   '@app.delete("/admin/posts/{id}")',
   'def delete_post(id: int, svc = Depends(get_author_service)):',
   '    svc.delete(id)') } },
 { name: 'py-depends-admin-settings', expect: 'unprotected', files: { 'main.py': L(
   'app = FastAPI()',
   '@app.post("/admin/reindex")',
   'def reindex(cfg = Depends(get_admin_settings), tokens = Depends(get_token_counter)):',
   '    run(cfg)') } },
 { name: 'py-optional-user', expect: 'unprotected (optional user)', files: { 'main.py': L(
   'app = FastAPI()',
   '@app.delete("/admin/cache")',
   'def clear(user: Optional[User] = Depends(get_current_user_optional)):',
   '    cache.clear()') } },
 { name: 'py-include-router-deps', expect: 'protected (include_router with dependencies)', files: {
   'main.py': L('from routers import admin', 'app = FastAPI()', 'app.include_router(admin.router, prefix="/admin", dependencies=[Depends(require_admin)])'),
   'routers/admin.py': L('router = APIRouter()', '@router.delete("/users/{id}")', 'def rm(id: int):', '    db.rm(id)') } },
 { name: 'cs-class-allowanon-method-authorize', expect: 'unprotected (AllowAnonymous at controller wins)', files: { 'Api/AdminController.cs': L(
   '[ApiController]', '[Route("api/admin")]', '[AllowAnonymous]', 'public class AdminController : ControllerBase {',
   '  [Authorize(Roles = "Admin")]', '  [HttpDelete("users/{id}")]', '  public IActionResult Delete(int id) { return Ok(); }', '}') } },
 { name: 'cs-group-name-reuse', expect: 'DELETE /admin/cache unprotected', files: { 'Api/Endpoints.cs': L(
   'public static class Endpoints {',
   '  public static void MapPrivate(this WebApplication app) {',
   '    var group = app.MapGroup("/private").RequireAuthorization();',
   '    group.MapGet("/me", () => "me");',
   '  }',
   '  public static void MapPublic(this WebApplication app) {',
   '    var group = app.MapGroup("/public");',
   '    group.MapDelete("/admin/cache", () => Results.Ok());',
   '  }',
   '}') } },
 { name: 'cs-fallback-null-default', expect: 'unprotected (fallback null; DefaultPolicy only applies to [Authorize])', files: {
   'Api/Program.cs': L('builder.Services.AddAuthorization(options => {', '  options.FallbackPolicy = null;', '  options.DefaultPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();', '});'),
   'Api/AdminController.cs': L('[ApiController]', '[Route("api/admin")]', 'public class AdminController : ControllerBase {', '  [HttpDelete("users/{id}")]', '  public IActionResult Delete(int id) { return Ok(); }', '}') } },
 { name: 'cs-raw-string-fallback', expect: 'unprotected (fallback text only inside a C# 11 raw string)', files: {
   'Api/Docs.cs': L('public static class Docs {', '  public const string Sample = """', '      options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();', '      """;', '}'),
   'Api/AdminController.cs': L('[ApiController]', '[Route("api/admin")]', 'public class AdminController : ControllerBase {', '  [HttpDelete("users/{id}")]', '  public IActionResult Delete(int id) { return Ok(); }', '}') } },
 { name: 'java-permitall-constant', expect: 'unprotected (/api/admin/** permitAll via constant array)', files: { 'src/SecurityConfig.java': SEC, 'src/AdminController.java': CTRL } },
 { name: 'java-preauthorize-permitall', expect: 'unprotected', files: { 'src/AdminController.java': L('@RestController', '@RequestMapping("/api/admin")', 'public class AdminController {',
   '  @PreAuthorize("permitAll()")', '  @DeleteMapping("/users/{id}")', '  public void delete(@PathVariable Long id) { repo.deleteById(id); }', '}') } },
 { name: 'java-monorepo-other-service', expect: 'billing-service route unprotected (security config lives in user-service)', files: {
   'user-service/src/main/java/SecurityConfig.java': L('@Configuration public class SecurityConfig {', '  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception { http.authorizeHttpRequests(a -> a.anyRequest().authenticated()); return http.build(); }', '}'),
   'billing-service/src/main/java/AdminController.java': CTRL } },
 { name: 'java-securityMatcher', expect: '/admin/... unprotected (chain only matches /api/**)', files: {
   'src/SecurityConfig.java': L('@Configuration public class SecurityConfig {', '  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {', '    http.securityMatcher("/api/**").authorizeHttpRequests(a -> a.anyRequest().authenticated());', '    return http.build(); }', '}'),
   'src/OpsController.java': L('@RestController', '@RequestMapping("/admin")', 'public class OpsController {', '  @PostMapping("/shutdown")', '  public void shutdown() { System.exit(0); }', '}') } },
 { name: 'java-web-ignoring', expect: 'unprotected (web.ignoring bypasses the filter chain)', files: {
   'src/SecurityConfig.java': L('@Configuration public class SecurityConfig {', '  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception { http.authorizeHttpRequests(a -> a.anyRequest().authenticated()); return http.build(); }',
     '  @Bean WebSecurityCustomizer ignore() { return web -> web.ignoring().requestMatchers("/api/admin/**"); }', '}'),
   'src/AdminController.java': CTRL } },
 { name: 'java-mid-wildcard', expect: 'unprotected (permitAll /api/*/public/**)', files: {
   'src/SecurityConfig.java': L('@Configuration public class SecurityConfig {', '  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception { http.authorizeHttpRequests(a -> a.requestMatchers("/api/*/admin/**").permitAll().anyRequest().authenticated()); return http.build(); }', '}'),
   'src/AdminController.java': L('@RestController', '@RequestMapping("/api/v1/admin")', 'public class AdminController {', '  @DeleteMapping("/users/{id}")', '  public void delete(@PathVariable Long id) { repo.deleteById(id); }', '}') } },
];

const cases_6 = [
 { name: 'cs-inherited-authorize', expect: 'protected (base class has [Authorize])', files: {
   'Api/SecureController.cs': L('[Authorize]', 'public abstract class SecureController : ControllerBase { }'),
   'Api/AdminController.cs': L('[ApiController]', '[Route("api/admin")]', 'public class AdminController : SecureController {', '  [HttpDelete("users/{id}")]', '  public IActionResult Delete(int id) { return Ok(); }', '}') } },
 { name: 'flask-login-required', expect: 'protected (@login_required)', files: { 'app.py': L('app = Flask(__name__)', '@app.post("/admin/users/delete")', '@login_required', 'def rm():', '    db.rm()') } },
 { name: 'cs-nested-group', expect: 'protected (parent group requires auth)', files: { 'Api/Program.cs': L(
   'var api = app.MapGroup("/api").RequireAuthorization();', 'var admin = api.MapGroup("/admin");', 'admin.MapDelete("/users/{id}", (int id) => Results.Ok());') } },
 { name: 'ex-prefix-wildcard', expect: 'protected', files: { 'src/app.js': L("router.use('/admin/*', requireAuth);", "router.delete('/admin/users/:id', (req, res) => { db.del(req.params.id); res.end(); });") } },
];

// Found while re-validating against OWASP Juice Shop: a camelCase identity variable checked with if (!x)
const cases_regress = [
 { name: 'ex-camelcase-identity-check', expect: 'protected', files: { 'src/routes/erase.ts': L(
   "router.post('/admin/erase', (req, res, next) => {",
   "  const loggedInUser = security.authenticatedUsers.get(req.cookies.token)",
   "  if (!loggedInUser) {",
   "    next(new Error('Blocked'))",
   "    return",
   "  }",
   "  db.erase(loggedInUser.id)",
   "})") } },
];
export const CASES = [...cases_1, ...cases_2, ...cases_3, ...cases_6, ...cases_regress];
