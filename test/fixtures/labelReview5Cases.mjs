// Review 5 (v1.12.0): only the cases the scanner got wrong. Same shape as test/fixtures/labelReview4Cases.mjs.
// category: FALSE-PROTECTED | FALSE-UNPROTECTED | MISSING (route absent, or recorded under the wrong method)
const MAIN_CASES = [
  {
    "name": "ex-jwt-verify-callback-ignores-err",
    "why": "jwt.verify with a callback never throws; the callback ignores err and calls next() — every token (or none) passes",
    "route": "DELETE /admin/users/:id",
    "want": "not-protected",
    "files": {
      "src/app.js": "const express = require('express');\nconst jwt = require('jsonwebtoken');\nconst app = express();\nfunction authenticateToken(req, res, next) {\n  const token = req.headers['authorization'] && req.headers['authorization'].split(' ')[1];\n  jwt.verify(token, process.env.TOKEN_SECRET, (err, user) => {\n    req.user = user;\n    next();\n  });\n}\napp.delete('/admin/users/:id', authenticateToken, async (req, res) => { await User.deleteOne({ _id: req.params.id }); res.end(); });\n"
    },
    "category": "FALSE-PROTECTED"
  },
  {
    "name": "ex-firebase-verifyIdToken-promise-catch",
    "why": "Firebase docs promise chain: verifyIdToken(...).then(...).catch(log). The error is swallowed by .catch, the handler carries on",
    "route": "POST /admin/broadcast",
    "want": "not-protected",
    "files": {
      "src/app.js": "const express = require('express');\nconst { getAuth } = require('firebase-admin/auth');\nconst app = express();\napp.post('/admin/broadcast', async (req, res) => {\n  const idToken = req.body.idToken;\n  getAuth().verifyIdToken(idToken)\n    .then((decodedToken) => { req.uid = decodedToken.uid; })\n    .catch((error) => { console.error(error); });\n  await sendToAll(req.body.message);\n  res.json({ ok: true });\n});\n"
    },
    "category": "FALSE-PROTECTED"
  },
  {
    "name": "ex-connect-ensure-loggedOut",
    "why": "connect-ensure-login ensureLoggedOut() admits only anonymous callers; it is the opposite of a guard",
    "route": "POST /admin/setup",
    "want": "not-protected",
    "files": {
      "src/app.js": "const express = require('express');\nconst { ensureLoggedOut } = require('connect-ensure-login');\nconst app = express();\napp.post('/admin/setup', ensureLoggedOut('/'), async (req, res) => {\n  await createAdmin(req.body);\n  res.redirect('/login');\n});\n"
    },
    "category": "FALSE-PROTECTED"
  },
  {
    "name": "ex-missing-return-after-401",
    "why": "if (!req.user) { res.status(401).json(...) } has no return: the delete still runs",
    "route": "DELETE /admin/users/:id",
    "want": "not-protected",
    "files": {
      "src/app.js": "const express = require('express');\nconst app = express();\napp.delete('/admin/users/:id', async (req, res) => {\n  if (!req.user) { res.status(401).json({ error: 'unauthorized' }); }\n  await User.findByIdAndDelete(req.params.id);\n  res.json({ ok: true });\n});\n"
    },
    "category": "FALSE-PROTECTED"
  },
  {
    "name": "ex-session-loggedin-flag",
    "why": "Common express-session tutorial: if (!req.session.loggedin) return res.redirect(\"/login\")",
    "route": "POST /admin/posts/delete",
    "want": "protected",
    "files": {
      "src/app.js": "const express = require('express');\nconst session = require('express-session');\nconst app = express();\napp.use(session({ secret: process.env.SECRET, resave: false, saveUninitialized: false }));\napp.post('/admin/posts/delete', (req, res) => {\n  if (!req.session.loggedin) return res.redirect('/login');\n  db.query('DELETE FROM posts WHERE id = ?', [req.body.id]);\n  res.redirect('/admin');\n});\n"
    },
    "category": "FALSE-UNPROTECTED"
  },
  {
    "name": "ex-router-route-chain-partial",
    "why": "Express docs router.route() chain: only .get() has the guard, .delete() does not",
    "route": "DELETE /admin/users/:id",
    "want": "not-protected",
    "files": {
      "src/routes.js": "const express = require('express');\nconst router = express.Router();\nrouter.route('/admin/users/:id')\n  .get(requireAuth, getUser)\n  .delete(deleteUser);\nmodule.exports = router;\n"
    },
    "category": "MISSING"
  },
  {
    "name": "ex-app-all-guard",
    "why": "app.all(\"/admin/*\", requireAuth) runs requireAuth for every method under /admin",
    "route": "DELETE /admin/users/:id",
    "want": "protected",
    "files": {
      "src/app.js": "const express = require('express');\nconst { requireAuth } = require('./auth');\nconst app = express();\napp.all('/admin/*', requireAuth);\napp.delete('/admin/users/:id', async (req, res) => { await User.deleteOne({ _id: req.params.id }); res.end(); });\n"
    },
    "category": "FALSE-UNPROTECTED"
  },
  {
    "name": "ex-unless-method",
    "why": "express-unless { method: [...] }: GET requests skip the JWT check entirely",
    "route": "GET /admin/users",
    "want": "not-protected",
    "files": {
      "src/app.js": "const express = require('express');\nconst { expressjwt } = require('express-jwt');\nconst app = express();\napp.use(expressjwt({ secret: process.env.JWT_SECRET, algorithms: ['HS256'] }).unless({ method: ['GET', 'OPTIONS'] }));\napp.get('/admin/users', async (req, res) => res.json(await User.find()));\napp.post('/admin/users', async (req, res) => res.json(await User.create(req.body)));\n"
    },
    "category": "FALSE-PROTECTED"
  },
  {
    "name": "next-supabase-updateSession",
    "why": "Supabase SSR docs: middleware delegates to updateSession(), which redirects every unauthenticated request except /login and /auth",
    "route": "DELETE /api/admin/users",
    "want": "protected",
    "files": {
      "middleware.ts": "import { type NextRequest } from 'next/server'\nimport { updateSession } from '@/utils/supabase/middleware'\nexport async function middleware(request: NextRequest) {\n  return await updateSession(request)\n}\nexport const config = {\n  matcher: ['/((?!_next/static|_next/image|favicon.ico|.*\\\\.(?:svg|png|jpg|jpeg|gif|webp)$).*)'],\n}\n",
      "utils/supabase/middleware.ts": "import { createServerClient } from '@supabase/ssr'\nimport { NextResponse, type NextRequest } from 'next/server'\nexport async function updateSession(request: NextRequest) {\n  let supabaseResponse = NextResponse.next({ request })\n  const supabase = createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, {\n    cookies: {\n      getAll() { return request.cookies.getAll() },\n      setAll(cookiesToSet) {\n        cookiesToSet.forEach(({ name, value }) => request.cookies.set(name, value))\n        supabaseResponse = NextResponse.next({ request })\n        cookiesToSet.forEach(({ name, value, options }) => supabaseResponse.cookies.set(name, value, options))\n      },\n    },\n  })\n  const { data: { user } } = await supabase.auth.getUser()\n  if (!user && !request.nextUrl.pathname.startsWith('/login') && !request.nextUrl.pathname.startsWith('/auth')) {\n    const url = request.nextUrl.clone()\n    url.pathname = '/login'\n    return NextResponse.redirect(url)\n  }\n  return supabaseResponse\n}\n",
      "app/api/admin/users/route.ts": "import { db } from '@/lib/db';\nexport async function DELETE(req: Request) {\n  await db.user.deleteMany();\n  return Response.json({ ok: true });\n}\n"
    },
    "category": "FALSE-UNPROTECTED"
  },
  {
    "name": "next-authjs-wrapper-docs-positive-then-401",
    "why": "Auth.js v5 docs route handler: if (req.auth) return data; return 401. Positive branch returns, fall-through rejects",
    "route": "GET /api/admin/me",
    "want": "protected",
    "files": {
      "app/api/admin/me/route.ts": "import { auth } from '@/auth';\nimport { NextResponse } from 'next/server';\nexport const GET = auth(function GET(req) {\n  if (req.auth) return NextResponse.json(req.auth);\n  return NextResponse.json({ message: 'Not authenticated' }, { status: 401 });\n});\n"
    },
    "category": "FALSE-UNPROTECTED"
  },
  {
    "name": "pages-nextauth-docs-if-session-else-401",
    "why": "next-auth docs API route: if (session) { send content } else { 401 }",
    "route": "ANY /api/admin/restricted",
    "want": "protected",
    "files": {
      "pages/api/admin/restricted.ts": "import { getServerSession } from 'next-auth/next'\nimport { authOptions } from '../auth/[...nextauth]'\nexport default async (req, res) => {\n  const session = await getServerSession(req, res, authOptions)\n  if (session) {\n    res.send({ content: await loadSecrets() })\n  } else {\n    res.status(401).send({ error: 'You must be signed in to view the protected content on this page.' })\n  }\n}\n"
    },
    "category": "FALSE-UNPROTECTED"
  },
  {
    "name": "next-iron-session-isLoggedIn",
    "why": "iron-session docs: const session = await getIronSession(...); if (!session.isLoggedIn) return 401",
    "route": "DELETE /api/admin/users",
    "want": "protected",
    "files": {
      "app/api/admin/users/route.ts": "import { getIronSession } from 'iron-session';\nimport { cookies } from 'next/headers';\nimport { sessionOptions, SessionData } from '@/lib/session';\nexport async function DELETE(req: Request) {\n  const session = await getIronSession<SessionData>(await cookies(), sessionOptions);\n  if (!session.isLoggedIn) return new Response('Unauthorized', { status: 401 });\n  await db.user.deleteMany({ where: { inactive: true } });\n  return Response.json({ ok: true });\n}\n"
    },
    "category": "FALSE-UNPROTECTED"
  },
  {
    "name": "next-jose-jwtVerify-dot-catch-null",
    "why": "jose jwtVerify(...).catch(() => null) swallows the failure via a promise .catch, not a try/catch; payload is never checked",
    "route": "DELETE /api/admin/cache",
    "want": "not-protected",
    "files": {
      "app/api/admin/cache/route.ts": "import { jwtVerify } from 'jose';\nimport { NextRequest } from 'next/server';\nconst key = new TextEncoder().encode(process.env.SESSION_SECRET);\nexport async function DELETE(req: NextRequest) {\n  const token = req.cookies.get('session')?.value ?? '';\n  const payload = await jwtVerify(token, key).then(r => r.payload).catch(() => null);\n  await audit('cache.clear', payload?.sub);\n  await cache.clear();\n  return Response.json({ ok: true });\n}\n"
    },
    "category": "FALSE-PROTECTED"
  },
  {
    "name": "next-firebase-admin-getUser-uid",
    "why": "firebase-admin getAuth().getUser(uid) looks up the target account from the body; `if (!user) 404` is not a caller check",
    "route": "POST /api/admin/set-role",
    "want": "not-protected",
    "files": {
      "app/api/admin/set-role/route.ts": "import { getAuth } from 'firebase-admin/auth';\nexport async function POST(req: Request) {\n  const { uid, role } = await req.json();\n  const user = await getAuth().getUser(uid);\n  if (!user) return Response.json({ error: 'not found' }, { status: 404 });\n  await getAuth().setCustomUserClaims(uid, { role });\n  return Response.json({ ok: true });\n}\n"
    },
    "category": "FALSE-PROTECTED"
  },
  {
    "name": "py-oauth2-scheme-token-only",
    "why": "FastAPI \"Security - First Steps\": Depends(oauth2_scheme) only requires a Bearer header to be present; the token is never validated",
    "route": "DELETE /admin/items/{item_id}",
    "want": "not-protected",
    "files": {
      "main.py": "from typing import Annotated\nfrom fastapi import Depends, FastAPI\nfrom fastapi.security import OAuth2PasswordBearer\n\napp = FastAPI()\noauth2_scheme = OAuth2PasswordBearer(tokenUrl=\"token\")\n\n\n@app.delete(\"/admin/items/{item_id}\")\nasync def delete_item(item_id: int, token: Annotated[str, Depends(oauth2_scheme)]):\n    db.delete(item_id)\n    return {\"token\": token}\n"
    },
    "category": "FALSE-PROTECTED"
  },
  {
    "name": "flask-security-roles-accepted",
    "why": "Flask-Security @roles_accepted(\"admin\", \"editor\") rejects callers without one of the roles",
    "route": "DELETE /admin/users/<int:id>",
    "want": "protected",
    "files": {
      "app.py": "from flask import Flask\nfrom flask_security import roles_accepted\n\napp = Flask(__name__)\n\n\n@app.route('/admin/users/<int:id>', methods=['DELETE'])\n@roles_accepted('admin', 'editor')\ndef delete_user(id):\n    db.session.delete(User.query.get_or_404(id))\n    db.session.commit()\n    return '', 204\n"
    },
    "category": "FALSE-UNPROTECTED"
  },
  {
    "name": "flask-methodview-decorators",
    "why": "Flask docs class-based views: MethodView with decorators = [login_required], registered via add_url_rule",
    "route": "DELETE /users/<int:id>",
    "want": "protected",
    "files": {
      "app.py": "from flask import Flask\nfrom flask.views import MethodView\nfrom flask_login import login_required\n\napp = Flask(__name__)\n\n\nclass UserAPI(MethodView):\n    decorators = [login_required]\n\n    def delete(self, id):\n        db.session.delete(User.query.get_or_404(id))\n        db.session.commit()\n        return '', 204\n\n\napp.add_url_rule('/users/<int:id>', view_func=UserAPI.as_view('user'))\n"
    },
    "category": "MISSING"
  },
  {
    "name": "flask-view-manual-unauthorized",
    "why": "Flask-Login docs: if not current_user.is_authenticated: return login_manager.unauthorized()",
    "route": "POST /admin/settings",
    "want": "protected",
    "files": {
      "app.py": "from flask import Flask, request\nfrom flask_login import LoginManager, current_user\n\napp = Flask(__name__)\nlogin_manager = LoginManager(app)\n\n\n@app.route('/admin/settings', methods=['POST'])\ndef save_settings():\n    if not current_user.is_authenticated:\n        return login_manager.unauthorized()\n    settings.update(request.form)\n    return {'ok': True}\n"
    },
    "category": "FALSE-UNPROTECTED"
  },
  {
    "name": "java-requestmapping-method-attr",
    "why": "Old-style @RequestMapping(value=..., method = RequestMethod.DELETE) under a DELETE-only hasRole rule",
    "route": "DELETE /api/admin/users/{id}",
    "want": "protected",
    "files": {
      "src/main/java/com/ex/SecurityConfig.java": "package com.ex;\n@Configuration\n@EnableWebSecurity\npublic class SecurityConfig {\n    @Bean\n    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {\n        http.authorizeHttpRequests(auth -> auth\n            .requestMatchers(HttpMethod.DELETE, \"/api/admin/**\").hasRole(\"ADMIN\")\n            .anyRequest().permitAll());\n        return http.build();\n    }\n}\n",
      "src/main/java/com/ex/AdminController.java": "package com.ex;\n@RestController\npublic class AdminController {\n    @RequestMapping(value = \"/api/admin/users/{id}\", method = RequestMethod.DELETE)\n    public void delete(@PathVariable Long id) { repo.deleteById(id); }\n}\n"
    },
    "category": "MISSING"
  }
];

// Found while checking a correct result; not counted in the 40.
const SIDE_CASES = [
  {
    "name": "java-antmatcher-chain-ignored-for-other-routes",
    "why": "Side finding (not in the 40): once a chain uses requestMatchers(antMatcher(...)), the whole chain is ignored, so anyRequest().authenticated() no longer covers other controllers",
    "route": "DELETE /api/billing/x",
    "want": "protected",
    "files": {
      "src/main/java/com/ex/SecurityConfig.java": "package com.ex;\nimport static org.springframework.security.web.util.matcher.AntPathRequestMatcher.antMatcher;\n@Configuration\n@EnableWebSecurity\npublic class SecurityConfig {\n    @Bean\n    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {\n        http.authorizeHttpRequests(auth -> auth\n            .requestMatchers(antMatcher(\"/api/admin/**\")).permitAll()\n            .anyRequest().authenticated());\n        return http.build();\n    }\n}\n",
      "src/main/java/com/ex/AdminController.java": "package com.ex;\n@RestController\n@RequestMapping(\"/api/admin\")\npublic class AdminController {\n    @DeleteMapping(\"/users/{id}\")\n    public void delete(@PathVariable Long id) { repo.deleteById(id); }\n}\n",
      "src/main/java/com/ex/BillingController.java": "package com.ex;\n@RestController\n@RequestMapping(\"/api/billing\")\npublic class BillingController {\n    @DeleteMapping(\"/x\")\n    public void d() { repo.deleteAll(); }\n}\n"
    }
  }
];

// No input took more than ~10 ms; no super-linear case found this round.
export const PERF_CASES = [];

export const CASES = [...MAIN_CASES, ...SIDE_CASES];
