# Case study: AuthWarden on three intentionally vulnerable APIs

This page shows what AuthWarden reports on three public, deliberately vulnerable applications. It compares the findings with the vulnerabilities those projects document, so you can judge what the tool catches and what it misses before you run it on your own code.

Each project was scanned once with `--untrusted`, using AuthWarden 1.20.1, on a laptop. Nothing was tuned per project. The commits are the same as in the first version of this page, which used 1.14.0.

| Project | Stack | Commit | Files | Time | Routes found | Code findings¹ |
|---|---|---|---:|---:|---|---:|
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | Express + TypeScript | `9fdb1f8` | 1364 | 0.9 s | 278 (167 protected, 86 without auth, 25 unknown) | 76 |
| [OWASP crAPI](https://github.com/OWASP/crAPI) | Spring Boot, Django, Go | `b5fc307` | 511 | 0.5 s | 68 (19 protected, 22 without auth, 27 unknown) | 51 |
| [VAmPI](https://github.com/erev0s/VAmPI) | Flask + Connexion | `f16052d` | 18 | 29 ms | 14 (6 protected, 8 without auth) | 4 |

¹ Findings other than known-vulnerable dependency versions (CVE entries).

## OWASP Juice Shop

**Caught.** Each item below matches a documented Juice Shop vulnerability:

| Finding | Where | Juice Shop vulnerability |
|---|---|---|
| SAST-001 SQL injection | `routes/login.ts:34` | Login as admin / Bender / Jim via SQL injection |
| TAINT-002 request input reaches raw SQL | `routes/search.ts:23` (input from line 22) | UNION-based SQL injection in product search |
| AUTH-003 object fetched by id, no owner scope | `routes/basket.ts:19` | View another user's basket |
| TAINT-004 request input reaches outbound HTTP | `routes/profileImageUrlUpload.ts:24` | Server-side request forgery via profile image URL |
| SEC-008 private key in source | `lib/insecurity.ts:21` | Hard-coded RSA key used to sign JWTs |
| SAST-009 weak hash | `lib/insecurity.ts:41` | Unsalted MD5 password hashes |

**Noise.**
- **AUTH-001 on two routes that are public by design.** `/rest/admin/application-version` and `/rest/admin/application-configuration` are flagged because of `admin` in the path, but the frontend reads them without logging in.
- **`data/static/codefixes/*.ts`.** These are vulnerable snippets that Juice Shop shows in its coding challenges. They are data, not application code, and they account for 37 of the 76 findings and 155 of the 278 routes. With `"ignorePaths": ["data/static/codefixes"]`, 39 findings and 123 routes remain (65 protected, 57 without auth, 1 unknown).
- **The "unknown" routes.** 24 of the 25 are in those snippets, behind `security.appendUserId()`, whose code cannot be found from there. In the application itself AuthWarden reads the function: it answers 401 when the token belongs to nobody, so those routes are `protected`. (The first version of this page said that it lets anonymous callers through. That was wrong.)
- **The login route.** `POST /rest/user/login` is labelled `protected`, because its handler answers 401 to a wrong password.

## OWASP crAPI

**Caught.**

| Finding | Where | crAPI challenge |
|---|---|---|
| AUTH-003 | `workshop/crapi/mechanic/views.py:235` | Challenge 2: access mechanic reports of other users |
| AUTH-003 | `identity/.../ProfileServiceImpl.java:186` | Challenge 7: delete a video of another user |
| SAST-008 TLS verification disabled (×10) | workshop and chatbot services | Not a numbered challenge, but real: service-to-service calls skip certificate checks |

**Missed.** These challenges produced no finding:
- **Challenge 1 (another user's vehicle location).** The lookup is not a direct `findById(id)` call.
- **Challenge 11 (SSRF).** The vulnerable call is in Django code, and taint tracking only covers JavaScript/TypeScript.
- **Challenge 15 (forged JWTs).** The weakness is in how keys are configured, not in a single code pattern.

**The "unknown" routes.** All 27 are in the Django service. Its views check the caller with a decorator of their own on each method (`@jwt_auth_required`), which AuthWarden does not recognise, so it does not guess. With that name under `authIdentifiers`, 18 of the 27 become `protected`; the other 9 use a base class or a URL conf from an installed package.

**Noise.** AUTH-003 fires on seed code (`InitialDataConfig.java`) and on several mechanic and shop lookups whose ownership check happens further away than the rule looks. AUTH-003 is marked `LOW` confidence for this reason; treat its hits as leads to review.

## VAmPI

VAmPI uses **Connexion**: its routes live in `openapi_specs/openapi3.yml` and point to Python functions through `operationId`, rather than being declared in Python decorators. AuthWarden reads that document since 1.15.0 and lists all 14 routes.

**Caught.**

| Finding | Where | VAmPI vulnerability |
|---|---|---|
| SAST-001 SQL injection | `models/user_model.py:72` | SQL injection |
| AUTH-001 admin operation without auth | `api_views/users.py:24` (`/users/v1/_debug`) | Excessive data exposure through the debug endpoint |
| SEC-011 signing secret in source | `config.py:13` | JWT authentication bypass through a weak signing key |

**Missed.** The object-level and mass-assignment problems (reading another user's book, changing another user's password, registering as an admin) are not reported.

## Takeaways

- **Strong:** finding routes and how they are protected in Express, Next.js, FastAPI, Flask, Django, ASP.NET Core and Spring; SQL injection and SSRF where request input flows into the call in the same file; secrets and weak crypto.
- **Weak:** object-level authorization is judged from naming and nearby lines, so expect misses and false hits; no cross-file taint; no taint for Python, Java or Go; in Connexion apps only the routes and their auth are read.
- **Workflow:** run `authwarden routes` first. A list of endpoints without detected auth is quick to review, and it is where the high-value findings come from.

## Fixes made while writing the first version

Running the scans exposed three gaps, all fixed with regression tests in `test/realWorldPatterns.test.js`:
- Taint tracking now follows TypeScript-annotated declarations (`let criteria: any = req.query.q`). This is how the Juice Shop search injection was found.
- AUTH-003 recognises Sequelize/TypeORM `findOne({ where: { id } })`. This is how the Juice Shop basket was found.
- AUTH-003 recognises Django `Model.objects.get/filter(id=<variable>)`. This is how crAPI challenge 2 was found.

## Reproduce

```bash
git clone --depth 1 https://github.com/juice-shop/juice-shop
npx authwarden-cli routes juice-shop
npx authwarden-cli scan juice-shop --untrusted --format html --output juice-shop.html
```
