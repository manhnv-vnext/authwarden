# How routes are judged

AuthWarden labels a route `protected`, `unprotected` or `unknown`. This page says what it takes to be `protected`, how each framework is read, how the labels were checked, and what is known to be missing.

AuthWarden matches patterns; it does not parse or type-check your code. Treat its output as leads for review.

## What makes a route `protected`

A route is `protected` only when all of these hold:

- An auth identifier is found in real code. Comments and the contents of strings are removed first, so a word in a path, a string or a comment never counts.
- The check enforces something:
  - In a handler body, an `if` must test that the caller is **not** allowed (`!session`, `user == null`, `role !== 'admin'`) and turn the request away, or a call such as `requireUser()` must reject on its own and not have its error swallowed by a `try/catch`. Within a Pages Router handler, a check counts only for the method branch it sits in. These do not count:
    - reading `req.user` for a log line;
    - an unchecked `getSession()`;
    - a lookup of some other record (`getUser(params.id)`, `getUser(email)`);
    - a positive branch such as `if (session) { personalise }`, which lets anonymous callers through;
    - checking only that a token is present, then decoding it without verifying;
    - an auth SDK's admin API;
    - a rejection that has nothing to do with the caller.
  - Middleware written inline is judged by what it does, not by the words it contains.
  - In JavaScript and TypeScript handlers the check must run before the first database write that every request reaches.
  - Optional auth does not count: `auth.optional`, `{ auth: false }`, `auth({ authRequired: false })`, `.unless({ path })` for the listed paths, `Depends(get_current_user_optional)`, `HTTPBearer(auto_error=False)`, `@jwt_required(optional=True)`, `@PreAuthorize("permitAll()")`.
- The guard is shown to apply to this route:
  - Next.js middleware:
    - its `matcher`; entries with `has`/`missing` make the result `unknown`;
    - which paths its own conditions protect and which they let through, including Clerk's `isPublicRoute`;
    - where the file sits.
  - Express and Fastify: the receiver, the `app.use` prefix, and the block the guard is declared in.
  - Spring: each `SecurityFilterChain` in `@Order`, with its `securityMatcher` and its rules in order, per module. Test configuration is ignored. With the Security starter in the build and no chain anywhere, Spring Boot's own default counts: a login on every path.
  - Django: the `include()` prefix chain that reaches the view, decorator and mixin order (a mixin behind the view class never runs), and for DRF the class `permission_classes` over the settings default; a custom permission class or missing settings make the route `unknown`.
  - ASP.NET: `[AllowAnonymous]` at any level, base classes in the same project, the minimal-API group chain, and extension methods that are guarded at every call site.

When a guard exists but whether it applies cannot be decided, the route is `unknown`, never `protected`. Findings on `unknown` routes carry `confidence: LOW`. For every framework except Next.js, Spring and ASP.NET Core, `AUTH-002` on an `unknown` route is also `MEDIUM` instead of `HIGH`, so it does not fail a build with `--fail-on high`.

## Framework by framework

- FastAPI: `Depends(...)` and `Security(...)` in a signature, a decorator, a router, the app or `include_router` are followed by name, also into other files: aliases (`CurrentUser = Annotated[User, Depends(get_current_user)]`), nested dependencies and class-based views (`@cbv(router)`). Guards given to a function that builds a router (`build_router(admin_only=admin_only)`) are followed to its callers. The body of a dependency is read too: one that raises for every caller it cannot identify makes the route `protected`, one that may let some through makes it `unknown`. The same goes for an object with `__call__` and for a guard kept in a variable. An object that is told whom to let in, `Gate(allowed={Buyer})`, is judged by the values it was made with. A scheme such as `OAuth2PasswordBearer()` only looks for a credential, so on its own it does not make a route `protected`.
- FastAPI and Flask: a check that the view makes itself, such as comparing a webhook signature, counts when it comes before any work and refuses everybody else.
- Express and Fastify: a function or a class method that registers a route for its caller (`setupRoute(router, 'get', '/x', [auth], handler)`, `this.route({ method, path, permission, handler })`) gives one route for each call, with the path, the middleware and the arguments of that call. `checkPermission(NONE)` counts as no check when the function lets everyone pass for that value; an argument that cannot be read gives `unknown`. Routers of a base class belong to each subclass, a function that adds a check to the app counts for the routes after it, and a parameter such as `module.exports = (app, middleware) => ...` is looked up where the module is called. A middleware that was read in the project is judged by what it does: one that only looks at a credential when it is sent never makes a route `protected`, and one that always goes on makes it `unprotected`; if it might turn somebody away in a form that is not understood, the route is `unknown`. Hooks of a plugin in `fastify-plugin` count for the routes beside it, hooks of any other plugin only for its own. Checked against NodeBB, Unleash, Ghost, Directus and Infisical.
- Flask: `@app.route` / `@bp.route` with `methods=[...]`, `@app.get`-style decorators, blueprints declared in another module, `url_prefix` on the `Blueprint(...)` and a rejecting `before_request` hook are understood. A decorator that the project wrote itself is read: `protected` when its wrapper calls the view only for a signed-in caller, `unknown` when it refuses some callers. A prefix given at `register_blueprint(..., url_prefix=...)` is applied too. Checked against miguelgrinberg/microblog: all 35 routes and their labels match the source.
- Next.js Pages Router (`pages/api/**`): the default-exported handler, auth wrappers such as `withApiAuthRequired`, `req.method` branches, and branches that hand off to a function imported from another file are understood. `next-connect` method chains are reported as a single `ANY` route.
- Auth helpers: a check made in a function the handler calls (`await currentUserId()`) counts when that function throws or redirects without a session, or when the handler rejects its empty result. The helper may be in the same file or reached through relative ES imports (named, default or `import * as user`), `@/` or `~/` aliases, `#` aliases from `imports` in the nearest `package.json` (plain `./` targets, not conditional ones), barrel files and `cache()`, up to three calls away. Helpers from `require()` or from a package are not followed: list them in `authIdentifiers`.
- Handler wrappers: for `export const POST = withTeam(async (req) => { ... })` and `client.action(async () => { ... })`, the body of `withTeam` or the client's `.use()` middleware is read, in Next.js Route Handlers, Pages Router default exports and Server Actions. A wrapper that rejects before it runs the handler makes the route `protected`; one that may let some requests through unchecked makes it `unknown`. In the Pages Router, handlers that the default export dispatches to per method (`if (req.method === 'GET') return getHandler(req, res)`) are followed as well.
- Django: `urlpatterns` with `path()` / `re_path()` and `include()` prefixes, `@login_required` / `@permission_required` function views, `LoginRequiredMixin` / `PermissionRequiredMixin` class-based views (in an order where their dispatch runs), DRF `permission_classes` including `DEFAULT_PERMISSION_CLASSES` in settings, and `LoginRequiredMiddleware` are understood. URL lists are followed however they are put together: sums, names from other modules, loops, comprehensions, `i18n_patterns()`, functions of the project that return patterns, and the registry of NetBox. The middleware of the project, `dispatch()` and `as_view()` of its mixins are read for what they do with a caller who is not signed in; middleware with exceptions is asked for each path and route name. A view that a package exports again in `__init__.py` is found. The routes of a DRF router (`include(router.urls)`) are listed one by one, with the permission classes of the viewset, `get_permissions()` and the actions of `@action`. Permission classes, decorators and mixins the project wrote itself are read and judged by what they do; what cannot be resolved is `unknown`, never `protected`. List your own decorators under `authIdentifiers`; they count on a function, on a method and inside `@method_decorator(...)`.
- Connexion (spec-first Flask): operations come from the OpenAPI document. A route is `protected` when the operation declares `security` or its handler rejects callers without a token.
- Login handlers: one that answers 401 to a wrong password can be labelled `protected`. It is public, and it is meant to be.
- Hono and Koa: routers are followed from file to file with their mounts and path patterns. A middleware of the project is judged by what it does; `jwt()`, `bearerAuth()` and similar packages are known.
- Elysia: instances are followed through `use()`, `group()` and `guard()`. A hook of a plugin counts for the app only when it is `scoped` or `global`; a macro counts for the routes that ask for it, and is judged by what it does. `jwt.verify()` of `@elysiajs/jwt` alone is no check, as it returns `false` for a bad token.
- Bun: the `routes` of `Bun.serve()`. What its `fetch` function answers is not listed.
- Astro, SolidStart, Qwik City and Cloudflare Pages: the files that export a function per method, Astro and Qwik actions, and the middleware that runs before them: `src/middleware`, `createMiddleware()`, the layouts and plugins above, and `_middleware` of the directories above.
- Convex: every exported `query`, `mutation` and `action` is a route, since anybody can call it; `internalMutation` and the like are left out. Functions built with `customMutation()` are judged by the `input` or `customCtx()` they are given. The routes of `httpRouter()` are listed too.
- Firebase Functions: `onCall` and `onRequest` of both generations. A callable has to refuse calls without `request.auth` (`context.auth`); `invoker: 'private'` and an `authPolicy` count.
- Supabase Edge Functions: `supabase/functions/*/index.ts`. The gateway (`verify_jwt`) lets in the public anon key, so without a check in the function a route is `unknown`, and `unprotected` when `config.toml` sets `verify_jwt = false`.
- AdonisJS: route groups with the middleware that is added after them, resources, and the middleware that `start/kernel` names, each judged by its `handle()`. In a controller `auth.authenticate()`, `auth.getUserOrFail()` and `bouncer.authorize()` count; `auth.check()` alone does not.
- routing-controllers, Ts.ED, LoopBack 4, tsoa and inversify-express-utils: the decorators that ask for a caller (`@Authorized`, `@Authenticate`, `@authenticate`, `@Security`), the middleware of `@UseBefore`, `@UseAuth` or `@controller()`, and decorators of the project that are made of these.
- hapi: `auth` of the route, or the strategy that `server.auth.default()` names, with its mode: `try` and `optional` let strangers in, so the handler, `pre` and extensions are read then. A scheme of the project that never refuses gives `unknown`. Route files that are loaded at run time are listed without the prefix of their plugin.
- NestJS: a guard counts for what its `canActivate()` does, not for its name. It may sit on the method, the class, a composed decorator or the whole app (`APP_GUARD`, `useGlobalGuards`), and `@Public()`-style metadata is followed. `AuthGuard('jwt')` counts unless the project's own `handleRequest()` lets everybody in; the Passport strategy behind it is not read.
- tRPC, oRPC and GraphQL: each procedure, query and mutation is listed as a route of its own. A tRPC or oRPC procedure is followed through the middleware it is built with; a resolver through wrappers, graphql-shield rules, `authScopes` / `authorize` and a context that refuses anonymous callers.
- SvelteKit, Nuxt / Nitro, React Router / Remix and TanStack Start: file routes, with the hook or middleware in front of them. A `loader` or `beforeLoad` that guards a page does not protect the actions and server functions below it, and is not counted as if it did.
- Django Ninja: `auth=` of the operation, the router and the API, including `auth=None`. An authenticator that returns whatever it was given does not count.
- aiohttp, Sanic, Litestar, Tornado, Falcon, Bottle and Robyn: the setup code is followed as for Flask. Middlewares, hooks and guards are judged by what they do; conditions on `request.path` and `request.method` are decided for each route when the list of paths can be read, and give `unknown` when it cannot. Backends of Litestar (`JWTAuth`, `SessionAuth`) count with their `exclude` patterns and `exclude_from_auth`.
- Pyramid and Cornice: a view is protected by its `permission` (or the default one) when a security policy is set and no ACL grants it to `Everyone`; a permission without a policy is `unknown`. Flask-AppBuilder: `@protect` and `@has_access` on the methods with `@expose`.
- Go: groups, sub-routers and `Use()` are followed through functions, with the rules of each router (in Gin a middleware covers what is added after it, in gorilla/mux the whole router). A middleware has to stop the request, not only write a 401.
- Laravel and Lumen: route files, groups, resources and middleware aliases, middleware in the controller, form requests and policies. Ruby on Rails: `config/routes.rb`, and `before_action` callbacks with `only`, `except`, `if` and `skip_before_action`, through parents and concerns.
- Slim 3 and 4: every application is followed from where it is made, through required files and functions it is handed to. Middleware on the application covers all of its routes. A route file that two applications load gets the weaker label. The `path` and `ignore` options of `JwtAuthentication` are read.
- CodeIgniter 4: groups, resources, auto-routing, and the filters of `Config/Filters.php` with their exceptions and paths. A filter counts when `before()` returns an answer or throws for somebody who has not signed in. A constructor or `initController()` has to throw or exit: what it returns is dropped.
- Yii 2: the `actionX()` methods of controllers, `actions()` and `ActiveController`, with the paths of `urlManager` and the methods of `VerbFilter`. The rules of `AccessControl` are gone through in order for a guest, `only`, `except` and `optional` included; authenticators, `beforeAction()`, and filters on the module or the application (`'as access'`) count too. In HumHub the rules of `getAccessRules()` decide: without one a route is `unknown`, since guests get in when guest access is switched on. In Craft CMS an action is `protected` unless `$allowAnonymous` names it.
- CakePHP 2 to 5: scopes, prefixes, plugins, `resources()` and `fallbacks()`. Once a controller or its parent loads the `Auth` or `Authentication` component, every action is `protected` except those named in `allow()` or `allowUnauthenticated()`; an action that is only named under a condition is `unknown`. Middlewares of the application and of scopes, and `beforeFilter()`, count when they turn away somebody who has not signed in.
- API Platform 2 to 4 for Symfony: the operations of `#[ApiResource]`, `#[Get]`, `#[Post]` and so on, and of YAML resources. The `security` expression is worked out for a visitor (`object.owner == user` counts when the owner cannot be null), then come `access_control`, the voters, and the processor or provider.
- Laminas MVC and Zend Framework 2 and 3: the `router` tree of the module configuration. `/:controller[/:action]` is filled in with the controllers and actions there are. A listener counts when it answers or throws for somebody without an identity on the route event, or on the dispatch event with a priority above 1; guards of LmcRbac, ZfcRbac and BjyAuthorize and `onDispatch()` count as well.
- Mezzio: `$app->get()`, `route()`, the `routes` of the configuration, and the middleware of the route and of `$app->pipe()`, for every path or for one.
- ThinkPHP 5, 6 and 8: `Route::get()`, groups, resources, annotations, and the address `/module/controller/action` of public controller methods (left out when `url_route_must` is on or a route leads to the action). Middleware counts wherever it is set, with its `only` and `except`. The constructor, `initialize()` and `$beforeActionList` count when they throw, exit, or call `$this->error()` or `$this->redirect()`; what they return is sent to nobody. `$noNeedLogin` of FastAdmin is followed through its `Auth` class, `@auth true` and `@login true` are read for ThinkAdmin.
- Sails: `config/routes.js`, `config/policies.js`, the blueprint routes of models and, where they are turned on, of actions. Only the closest policy entry counts (`orders/create` before `orders/*` before `*`), and each policy is judged by what its function does. Policies do not run for a function or a view that is written in the routes.
- Egg: the routers of `app/router.js` and `app/router/`, with namespaces and `resources()`. Middlewares are found by the names of their files and judged by what they do; those of `config.middleware` count for the paths that their `match` and `ignore` leave in.
- Feathers: the six methods of each service that is added with `app.use()`. The `before` and `around` hooks of the method, of `all` and of the application count; `iff(isProvider('external'), authenticate('jwt'))` guards every call from outside, a hook under another condition gives `unknown`.
- Moleculer: the aliases of a `moleculer-web` gateway and the `rest` of actions for `autoAliases`. `authorize()` and `authenticate()` are judged for each action, with the settings of that action filled in (`req.$action.auth === 'required'`).
- JavaScript in general: a refusal inside of `if (req.user) { ... }` or behind `if (req.user && ...)` only meets callers who have signed in. It does not count as a check; a refusal for everybody else, after it or in its `else`, does.
- WordPress: `register_rest_route()` counts as protected when its `permission_callback`, or the callback itself, refuses somebody who has not signed in; `__return_true` and a missing callback do not. Filters that the project adds are gone through. `wp_ajax_*` and `admin_post_*` run for signed-in users only, whatever their role; `*_nopriv_*` and `wc_ajax_*` for everybody. A nonce alone gives `unknown`.
- Sinatra, Padrino, Grape, Roda and Hanami: `before` filters with their paths and namespaces, conditions, helpers and extensions, `use` middleware, `config.ru`, APIs mounted in one another or in the routes of Rails, the order of the statements in a Grape API and in the routing tree of Roda, and the `before` callbacks of Hanami actions. A Grape API that nothing in the project mounts gives `unknown`.
- Symfony: `#[Route]` attributes and `config/routes*.yaml`, with `#[IsGranted]` and `#[Security]`, the first matching `access_control` rule and firewall of `security.yaml`, and checks in the action. A permission of the project's own counts when its voter refuses callers without a user before anything else. Routes in annotations (`@Route` in a comment), API Platform resources, and security rules written in PHP or XML are not read.
- Phoenix: scopes, pipelines, `resources`, `live_session` with `on_mount`, and plugs of the controller with their `when action in`. A plug has to `halt()` for a caller without a user; one that a setting can switch off makes the route `unknown`. Checks that a LiveView makes in `mount/3` are not read.
- Axum, Actix Web and Rocket: routers and scopes are followed through functions and files. In Axum a layer covers the routes added before it, in Actix Web the whole scope. A middleware, extractor or request guard of the project has to refuse requests without a credential, and verify the credential. Routes and guards made by macros of the project are not seen.
- Poem, Salvo, Warp, Tide and Loco: a Poem middleware covers the routes added before `.with(...)`, a Salvo hoop its whole router. A Warp filter counts when it rejects. A poem-openapi security scheme counts when it has a `checker`.
- Leptos and Dioxus: every server function is a route of its own; only a check inside of it counts.
- JAX-RS: a `ContainerRequestFilter` counts when it refuses whoever was not found, not when it only wants a header to be there. Filters bound by name and filters registered by a `DynamicFeature` count for the methods they are bound to, and conditions on the path or on an annotation of the method (`@PermitAll`) are decided for each route. `@RolesAllowed` gives `unknown` when nothing in the project enforces it (Jersey needs `RolesAllowedDynamicFeature`; Quarkus always enforces it). The HTTP permissions of Quarkus, `security-constraint` in `web.xml` and servlet filters are read too.
- Micronaut: with Micronaut Security a route is `protected` until `@Secured(IS_ANONYMOUS)` or the `intercept-url-map` opens it. Without it, or with it switched off, only filters and the method itself count.
- Javalin and Spark: `before` handlers count for the paths they cover when they throw (or halt); a Javalin handler that only sets 401 does not stop the route and does not count. An access manager is judged with the roles of each route.
- Vert.x: a handler counts for the routes that are added after it, as at runtime.
- http4k: the filters in front of a route count (`ServerFilters.BearerAuth { }.then(...)`), and the `security` of a contract unless the route has its own.
- Ktor: `authenticate { }` with the provider it names, through `Route` functions. A provider that accepts every credential does not count, and neither does `optional = true`. A wrapper of the project's own (`withRole { }`) makes the routes in it `unknown`.
- The engines for Symfony, Phoenix, Rust and Ktor were run on 12 open-source projects while they were written, among them lemmy, vaultwarden, atuin, Plausible, Livebook and wallabag. The other engines of `src/engines/frameworks` were run on 55 open-source projects while they were written, and on 25 others afterwards, which showed more wrong labels; most of them are fixed. Findings and samples of the labels were compared with the source by hand, which is how most of their test cases came about. That is a check, not a measured accuracy: a project with an unusual setup will still show `unknown` routes, and some wrong labels.
- Not covered: routes that are built at run time (in a loop over data, or by a plugin), Sinatra, Micronaut, Quarkus and Play. If a router of your project is missing from `authwarden routes`, please open an issue. If an engine fails on code it has never seen, the scan goes on and the report says which routes are missing.

## How the labels were checked

### Real projects

Each release is also run against eight public projects (OWASP NodeGoat and Juice Shop, the FastAPI full-stack template, Spring PetClinic, Express, Vercel Commerce, dotnet/eShop, and the RealWorld Express app). What that shows today:

- Route inventory: on NodeGoat (20 routes) and the FastAPI template (23 routes) every route's protected / public status matched a manual read of the source. On Juice Shop 1 of 123 application routes comes out as `unknown`: a file upload behind several project-specific checks. (Its folder of coding-challenge snippets, `data/static/codefixes`, adds 155 more routes unless you ignore it.)
- Findings: in our own triage of these projects, roughly half of the non-dependency findings needed no action. Typical noise is server actions that are public by design (a shopping cart) and object lookups on public data.

### Adversarial reviews

This labelling has been through four adversarial reviews. Each was done by a separate AI review agent that had not written the code, and that tested these rules with fixtures it wrote itself:

| Release reviewed | Cases written | Reported `protected` without real auth | Wrongly reported unprotected | Missing from the inventory | Super-linear inputs |
|---|---:|---:|---:|---:|---:|
| v1.9.x → fixed in v1.10.0 | 42 failing | 35 | 7 | — | — |
| v1.10.0 → fixed in v1.11.0 | 43 failing | 37 | 3 | — | 3 |
| v1.11.1 → fixed in v1.12.0 | 42 failing | 29 | 2 | 5 | 6 |
| v1.12.0 → fixed in v1.13.0 | 40 written, 21 right | **8 of 21** | 8 of 19 | 3 | 0 |

Every failing case is a regression test (`test/labelReview*.test.js`).

Two more reviews were run as measurements in December 2026, before the release after v1.22.0, across all framework groups. Again an AI agent without access to the source wrote every case and its expected label before the first run. Half of the cases turn strangers away, half only look as if they did:

| Review | Open routes called `protected` | Guarded routes called `protected` | Guarded, `unknown` | Guarded, `unprotected` |
|---|---:|---:|---:|---:|
| First, 60 cases | **5 of 30** | 21 of 30 | 5 | 4 |
| Second, 80 new cases, after fixing the first | **3 of 40** | 35 of 40 | 2 | 3 |

These are the numbers of the first run. What they showed has been fixed since, and all 140 cases are in `test/shapes/review*.json`, so they no longer measure anything. The samples are small, and written to deceive: they say what kind of mistake to expect, not how often it happens in your project.

**How to read this.** The first three rounds kept only failing cases, and the false-`protected` count did not fall (35, 37, 29). So v1.12.0 changed the rules instead of adding exceptions:
- Checks are tied to control flow: they need the right polarity and must stop the handler.
- Checks are tied to the branch and HTTP method they sit in.

The round on v1.12.0 was run as a measurement. It used the same method (idioms from library documentation, written in one pass), and recorded every case. Routes wrongly reported `protected` fell to 8 of the 21 cases that should not be. Two costs showed up:
- The stricter polarity rule rejected some official "if signed in, return; otherwise 401" examples. v1.13.0 recognises that shape again.
- What still defeats the rules:
  - errors swallowed by promise chains;
  - rejections that don't stop the handler;
  - middleware trusted for its name. Middleware declared in the project is judged by its body (same file since v1.13.0, other files since v1.15.0); middleware from a package is still judged by its name.

`protected` is a much better signal than it was, but still a hint, not a guarantee. When a route matters, read it.

### Regression corpus

The repository ships a labelled corpus (`test/benchmark/corpus.mjs`): 93 small cases, each marked vulnerable or safe for one rule.

```bash
npm run bench
```

The current result is 47 of 47 vulnerable cases detected and 1 false positive in 46 safe cases (an object lookup on public data, which cannot be told apart statically). The cases are written by the maintainers and the scanner is tuned against them, so read the numbers as a regression guard, not as real-world precision or recall. `npm test` fails if any case changes outcome.
