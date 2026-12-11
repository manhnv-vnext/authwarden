// Code shapes met while scanning open-source projects (Juice Shop, NodeGoat, dvna,
// node-express-boilerplate, RealWorld, full-stack-fastapi-template, microblog, VAmPI).
// Each fixture is a minimal rewrite of the shape, not a copy of the project's code.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { runScan } from '../src/index.js';

async function scan(files, options = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-shapes-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      fs.writeFileSync(path.join(dir, rel), content);
    }
    return await runScan(dir, { untrusted: true, ...options });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
const ids = (res, rule) => res.findings.filter(f => f.ruleId === rule);
const routeMap = (res) => Object.fromEntries(res.routes.map(r => [`${r.method} ${r.path}`, r.auth]));

test('Express: routers mounted from an array of { path, route } inherit every prefix above them', async () => {
  const res = await scan({
    'src/app.js': `const express = require('express');
const routes = require('./routes/v1');
const { authLimiter } = require('./middlewares/rateLimiter');
const app = express();
app.use('/v1/auth', authLimiter);
app.use('/v1', routes);
`,
    'src/routes/v1/index.js': `const express = require('express');
const authRoute = require('./auth.route');
const userRoute = require('./user.route');
const router = express.Router();
const defaultRoutes = [
  { path: '/auth', route: authRoute },
  { path: '/users', route: userRoute },
];
defaultRoutes.forEach((route) => {
  router.use(route.path, route.route);
});
module.exports = router;
`,
    'src/routes/v1/auth.route.js': `const express = require('express');
const router = express.Router();
router.post('/login', validate(schema.login), authController.login);
router.post('/logout', validate(schema.logout), authController.logout);
module.exports = router;
`,
    'src/routes/v1/user.route.js': `const express = require('express');
const auth = require('../../middlewares/auth');
const router = express.Router();
router.route('/:userId').get(auth('getUsers'), userController.getUser);
module.exports = router;
`
  });
  assert.deepEqual(routeMap(res), {
    'POST /v1/auth/login': 'unprotected',
    'POST /v1/auth/logout': 'unprotected',
    'GET /v1/users/:userId': 'protected'
  });
  assert.equal(ids(res, 'AUTH-006').length, 0, 'the limiter on /v1/auth covers the login route');
  assert.equal(ids(res, 'LOGIC-005').length, 0, 'a logout handler defined elsewhere is not judged');
});

test('Express: Router().use(a).use(b) chains and a prefix added by the default export are followed', async () => {
  const res = await scan({
    'src/main.ts': `import express from 'express';
import routes from './app/routes/routes';
const app = express();
app.use(routes);
`,
    'src/app/routes/routes.ts': `import { Router } from 'express';
import tagsController from './tag.controller';
import articlesController from './article.controller';
const api = Router()
  .use(tagsController)
  .use(articlesController);
export default Router().use('/api', api);
`,
    'src/app/routes/tag.controller.ts': `import { Router } from 'express';
import auth from './auth';
const router = Router();
router.get('/tags', auth.optional, async (req, res) => res.json({}));
export default router;
`,
    'src/app/routes/article.controller.ts': `import { Router } from 'express';
import auth from './auth';
const router = Router();
router.delete('/articles/:slug', auth.required, async (req, res) => res.json({}));
export default router;
`
  });
  assert.deepEqual(routeMap(res), { 'GET /api/tags': 'unprotected', 'DELETE /api/articles/:slug': 'protected' });
});

test('Express: guest-only guards, the login strategy and a bare login() handler are not authentication', async () => {
  const res = await scan({
    'routes/main.js': `const express = require('express');
const router = express.Router();
router.get('/login', authHandler.isNotAuthenticated, (req, res) => res.render('login'));
router.post('/login', passport.authenticate('login', { successRedirect: '/home' }));
router.post('/rest/user/login', login());
router.get('/home', authHandler.isAuthenticated, (req, res) => res.render('home'));
module.exports = router;
`
  }, { ignoreRules: ['AUTH-006'] });
  assert.deepEqual(routeMap(res), {
    'GET /login': 'unprotected',
    'POST /login': 'unprotected',
    'POST /rest/user/login': 'unprotected',
    'GET /home': 'protected'
  });
});

test('Express: an imported handler that rejects anonymous callers itself makes the route protected', async () => {
  const res = await scan({
    'server.ts': `import express from 'express';
import * as utils from './lib/utils';
import { updateUserProfile } from './routes/updateUserProfile';
import { checkKeys } from './routes/checkKeys';
const app = express();
app.post('/profile', utils.asyncHandler(updateUserProfile()));
app.post('/keys/submit', utils.asyncHandler(checkKeys()));
`,
    'routes/updateUserProfile.ts': `export function updateUserProfile () {
  return async (req, res, next) => {
    const loggedInUser = security.authenticatedUsers.get(req.cookies.token);
    if (!loggedInUser) {
      res.status(401).send('Not logged in');
      return;
    }
    await save(loggedInUser.data.id, req.body.username);
    res.redirect('/profile');
  };
}
`,
    'routes/checkKeys.ts': `export function checkKeys () {
  return (req, res) => {
    if (req.body.privateKey !== expectedKey()) {
      res.status(401).json({ success: false, message: 'Wrong key' });
      return;
    }
    res.json({ success: true });
  };
}
`
  });
  assert.deepEqual(routeMap(res), { 'POST /profile': 'protected', 'POST /keys/submit': 'unprotected' });
  assert.deepEqual(ids(res, 'AUTH-002').map(f => f.line), [7]);
});

test('FastAPI: include_router prefixes are followed through nested routers and settings constants', async () => {
  const res = await scan({
    'app/main.py': `from fastapi import FastAPI
from app.api.main import api_router
from app.core.config import settings

app = FastAPI()
app.include_router(api_router, prefix=settings.API_V1_STR)
`,
    'app/core/config.py': `class Settings:
    API_V1_STR: str = "/api/v1"

settings = Settings()
`,
    'app/api/main.py': `from fastapi import APIRouter
from app.api.routes import items

api_router = APIRouter()
api_router.include_router(items.router)
`,
    'app/api/routes/items.py': `from fastapi import APIRouter

router = APIRouter(prefix="/items")

@router.get("/{id}")
def read_item(id: int, current_user: CurrentUser):
    return {}
`
  });
  assert.deepEqual(res.routes.map(r => `${r.method} ${r.path}`), ['GET /api/v1/items/{id}']);
});

test('Flask: register_blueprint(url_prefix=...) is part of the route path', async () => {
  const res = await scan({
    'app/__init__.py': `from flask import Flask

def create_app():
    app = Flask(__name__)
    from app.api import bp as api_bp
    app.register_blueprint(api_bp, url_prefix='/api')
    return app
`,
    'app/api/__init__.py': `from flask import Blueprint

bp = Blueprint('api', __name__)

from app.api import users
`,
    'app/api/users.py': `from app.api import bp

@bp.route('/users/<int:id>', methods=['GET'])
@token_auth.login_required
def get_user(id):
    return {}
`
  });
  assert.deepEqual(res.routes.map(r => `${r.method} ${r.path} ${r.auth}`), ['GET /api/users/<int:id> protected']);
});

test('AUTH-003: a lookup whose where clause starts on the next lines is read as one statement', async () => {
  const res = await scan({
    'core/handler.js': `module.exports.userEditSubmit = function (req, res) {
  db.User.find({
    where: {
      'id': req.body.id
    }
  }).then(user => {
    user.email = req.body.email;
    user.save();
  });
};
module.exports.updateReview = function (req, res) {
  db.reviews.update(
    { _id: req.body.id },
    { $set: { message: req.body.message } }
  );
};
`
  });
  assert.deepEqual(ids(res, 'AUTH-003').map(f => f.line), [2, 12]);
});

test('AUTH-003: lookups keyed by the session user are not object references from the client', async () => {
  const res = await scan({
    'core/passport.js': `passport.deserializeUser(function (uid, done) {
  db.User.findOne({
    where: {
      'id': uid
    }
  }).then(user => done(null, user));
});
`,
    'routes/2fa.js': `async function disable (req, res) {
  const user = security.authenticatedUsers.from(req);
  const userModel = await UserModel.findByPk(user.id);
  res.json(userModel);
}
`
  });
  assert.deepEqual(ids(res, 'AUTH-003'), []);
});

test('SEC-011: signing and session secrets written into the code, directly or as an env fallback', async () => {
  const res = await scan({
    'server.js': `app.use(session({\n  secret: 'keyboard cat',\n  resave: false\n}));\n`,
    'auth.ts': `export const required = jwt({ secret: process.env.JWT_SECRET || 'superSecret', algorithms: ['HS256'] });\n`,
    'config.py': `import os\nclass Config:\n    SECRET_KEY = os.environ.get('SECRET_KEY') or 'you-will-never-guess'\n`,
    'settings.py': `app.config['SECRET_KEY'] = 'random'\n`,
    'ok.js': `const a = { secret: process.env.SESSION_SECRET };\nconst b = process.env.JWT_SECRET || fail('JWT_SECRET is required');\n`,
    'src/two-factor.component.spec.ts': `service.status.mockReturnValue(of({ setup: false, secret: 'secret' }));\n`
  });
  const found = ids(res, 'SEC-011').map(f => `${f.file}:${f.line} ${f.severity}`).sort();
  assert.deepEqual(found, ['auth.ts:1 MEDIUM', 'config.py:3 MEDIUM', 'server.js:2 HIGH', 'settings.py:1 HIGH']);
  const all = JSON.stringify(res.findings);
  assert.ok(!all.includes('keyboard cat') && !all.includes('you-will-never-guess'), 'values are redacted');
});

test('findings point at the line that matters: last FROM for IAC-001, the dependency line for SUPPLY-002', async () => {
  const res = await scan({
    'Dockerfile': `# build image\nFROM node:20 AS build\nRUN npm ci\n\nFROM node:20-slim\nCMD ["node", "api"]\n`,
    'package.json': JSON.stringify({ name: 'x', version: '1.0.0', dependencies: { left: '1.0.0', fork: 'https://github.com/org/fork/tarball/master' } }, null, 2)
  });
  assert.equal(ids(res, 'IAC-001')[0].line, 5);
  assert.equal(ids(res, 'SUPPLY-002')[0].line, 6);
});

test('SAST: node-serialize is reported, js-yaml load and an avatar digest are not', async () => {
  const res = await scan({
    'core/handler.js': `const serialize = require('node-serialize');\nexports.bulk = (req, res) => {\n  const products = serialize.unserialize(req.files.products.data.toString('utf8'));\n  res.json(products);\n};\n`,
    'lib/config.js': `const yaml = require('js-yaml');\nconst doc = yaml.load(fs.readFileSync('./swagger.yml', 'utf8'));\n`,
    'app/models.py': `from hashlib import md5\n\ndef avatar(self, size):\n    digest = md5(self.email.lower().encode('utf-8')).hexdigest()\n    return f'https://www.gravatar.com/avatar/{digest}?s={size}'\n`
  });
  assert.deepEqual(ids(res, 'SAST-007').map(f => f.file), ['core/handler.js']);
  assert.deepEqual(ids(res, 'SAST-009'), []);
});

test('LOGIC-005 still reports an inline logout handler that only clears the cookie', async () => {
  const res = await scan({
    'routes.js': `const express = require('express');\nconst router = express.Router();\nrouter.post('/logout', (req, res) => { res.clearCookie('token'); res.end(); });\n`
  });
  assert.equal(ids(res, 'LOGIC-005').length, 1);
});

test('a config/env directory is scanned; a Python virtualenv named env is not', async () => {
  const res = await scan({
    'config/env/all.js': `module.exports = { cookieSecret: 'session_cookie_secret_key_here' };\n`,
    'env/pyvenv.cfg': 'home = /usr/bin\n',
    'env/lib/site.py': `SECRET_KEY = 'inside-a-virtualenv'\n`
  });
  assert.deepEqual(ids(res, 'SEC-011').map(f => f.file), ['config/env/all.js']);
});

test('AUTH-003: a service function is keyed by the caller when every call passes the authenticated user id', async () => {
  const res = await scan({
    'src/auth.service.ts': `export const getCurrentUser = async (id: number) => {
  const user = await prisma.user.findUnique({
    where: {
      id,
    },
  });
  return user;
};
export const getAnyUser = async (id: number) => {
  return prisma.user.findUnique({ where: { id } });
};
`,
    'src/auth.controller.ts': `import { Router } from 'express';
import { getCurrentUser, getAnyUser } from './auth.service';
const router = Router();
router.get('/user', auth.required, async (req, res) => res.json(await getCurrentUser(req.auth?.user?.id)));
router.get('/users/:id', auth.required, async (req, res) => res.json(await getAnyUser(Number(req.params.id))));
export default router;
`
  });
  assert.deepEqual(ids(res, 'AUTH-003').map(f => `${f.file}:${f.line}`), ['src/auth.service.ts:10']);
});

test('Connexion: operations come from the OpenAPI document and are matched to their handlers', async () => {
  const res = await scan({
    'config.py': `import connexion\nvuln_app = connexion.App(__name__, specification_dir='./openapi_specs')\nvuln_app.add_api('openapi3.yml')\n`,
    'openapi_specs/openapi3.yml': `openapi: 3.0.1
paths:
  /users/v1/_debug:
    get:
      operationId: api_views.users.debug
      responses:
        '200':
          description: ok
  /users/v1/register:
    post:
      operationId: api_views.users.register_user
  /books/v1:
    post:
      security:
        - bearerAuth: []
      operationId: api_views.books.add_new_book
  /books/v1/{book_title}:
    delete:
      operationId: api_views.books.delete_book
  /notes/{id}:
    put:
        operationId: api_views.books.update_note
`,
    'api_views/users.py': `def debug():\n    return jsonify(User.get_all_users_debug())\n\ndef register_user():\n    return jsonify({})\n`,
    'api_views/books.py': `def add_new_book():
    return jsonify({})

def delete_book(book_title):
    Book.query.filter_by(book_title=book_title).delete()
    return jsonify({})

def update_note(id):
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    return jsonify({})
`
  });
  assert.deepEqual(routeMap(res), {
    'GET /users/v1/_debug': 'unprotected',
    'POST /users/v1/register': 'unprotected',
    'POST /books/v1': 'protected',
    'DELETE /books/v1/{book_title}': 'unprotected',
    'PUT /notes/{id}': 'protected'
  });
  assert.deepEqual(ids(res, 'AUTH-001').map(f => `${f.file}:${f.line}`), ['api_views/users.py:1']);
  assert.deepEqual(ids(res, 'AUTH-002').map(f => `${f.file}:${f.line}`), ['api_views/books.py:4']);
});

test('Connexion engine stays silent in a project that does not import connexion', async () => {
  const res = await scan({
    'openapi.yml': `openapi: 3.0.1\npaths:\n  /things:\n    post:\n      operationId: views.things.create\n`,
    'views/things.py': `def create():\n    return {}\n`
  });
  assert.deepEqual(res.routes, []);
  assert.equal(ids(res, 'AUTH-002').length, 0);
});

test('Fastify: fastify.route({ method, url, preHandler, handler }) is a route', async () => {
  const res = await scan({
    'server.js': `const fastify = require('fastify')();
fastify.route({ method: 'POST', url: '/orders', handler: async () => ({}) });
fastify.route({ method: ['PUT', 'DELETE'], url: '/orders/:id', preHandler: [fastify.authenticate], handler: async () => ({}) });
fastify.route({
  method: 'PATCH',
  url: '/me',
  handler: async (request, reply) => {
    if (!request.user) return reply.code(401).send();
    return {};
  }
});
`
  });
  assert.deepEqual(routeMap(res), {
    'POST /orders': 'unprotected',
    'PUT /orders/:id': 'protected',
    'DELETE /orders/:id': 'protected',
    'PATCH /me': 'protected'
  });
  assert.deepEqual(ids(res, 'AUTH-002').map(f => f.line), [2]);
});

test('SAST-001: a value interpolated between quotes in a SQL string, without the request on the line', async () => {
  const res = await scan({
    'models/user_model.py': `def get_user(username):\n    user_query = f"SELECT * FROM users WHERE username = '{username}'"\n    return db.session.execute(text(user_query))\n`,
    'repo.js': "async function find(name) {\n  return db.query(`SELECT * FROM users WHERE name = '${name}'`);\n}\n",
    'safe.py': `def get_user(username):\n    return db.session.execute(text("SELECT * FROM users WHERE username = :u"), {"u": username})\n`,
    'safe.js': "const q = `SELECT * FROM ${TABLE} WHERE id = $1`;\n"
  });
  assert.deepEqual(ids(res, 'SAST-001').map(f => f.file).sort(), ['models/user_model.py', 'repo.js']);
});

test('AUTH-003: values handed to res.render are not an ownership check', async () => {
  const res = await scan({
    'handler.js': `module.exports.userEditSubmit = function (req, res) {
  db.User.find({ where: { id: req.body.id } }).then(user => {
    user.email = req.body.email;
    user.save();
    res.render('app/useredit', {
      userId: req.user.id,
      userEmail: req.user.email
    });
  });
};
module.exports.own = function (req, res) {
  db.Note.find({ where: { id: req.body.id } }).then(note => {
    if (note.userId !== req.user.id) return res.status(403).end();
    res.render('note', { note });
  });
};
`
  });
  assert.deepEqual(ids(res, 'AUTH-003').map(f => f.line), [2]);
});

test('AUTH-003: Sequelize update(values, { where: { id } })', async () => {
  const res = await scan({
    'routes.js': `const express = require('express');
const router = express.Router();
router.put('/accounts/:id', requireAuth, async (req, res) => {
  await Account.update({ nickname: req.body.nickname }, { where: { id: req.params.id } });
  res.end();
});
`
  });
  assert.deepEqual(ids(res, 'AUTH-003').map(f => f.line), [4]);
});

test('secrets: more GitHub and Slack token kinds; a local default database URL is a MEDIUM note', async () => {
  const gh = 'gho_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';
  const slack = 'xoxp-' + '907154862231-907154862232-AbCdEfGhIjKlMnOpQrStUvWx';
  const res = await scan({
    'deploy.sh': `export GH=${gh}\nexport SLACK=${slack}\n`,
    // Assembled here so this file does not itself contain a connection string
    'docker-compose.yml': `services:\n  web:\n    environment:\n      DATABASE_URL: ${'postgres://' + 'postgres:postgres'}@db:5432/app\n`,
    'prod.env.txt': `DATABASE_URL=${'postgres://' + 'app:Xk29fLq8Zw71'}@db.internal.acme.io:5432/app\n`
  });
  assert.equal(ids(res, 'SEC-002').length, 1);
  assert.equal(ids(res, 'SEC-005').length, 1);
  const db = Object.fromEntries(ids(res, 'SEC-007').map(f => [f.file, f.severity]));
  assert.deepEqual(db, { 'docker-compose.yml': 'MEDIUM', 'prod.env.txt': 'CRITICAL' });
});
