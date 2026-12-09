# Case study: AuthWarden on three intentionally vulnerable APIs

This page shows what AuthWarden reports on three public, deliberately vulnerable applications. It compares the findings with the vulnerabilities those projects document, so you can judge what the tool catches and what it misses before you run it on your own code.

Each project was scanned once with `--untrusted`, using AuthWarden 1.14.0 plus the fixes listed at the end, on a laptop. Nothing was tuned per project.

| Project | Stack | Commit | Files | Time | Routes found | Code findings¹ |
|---|---|---|---:|---:|---|---:|
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | Express + TypeScript | `9fdb1f8` | 795 | 1.4 s | 278 (143 protected, 93 without auth, 42 unknown) | 36 |
| [OWASP crAPI](https://github.com/OWASP/crAPI) | Spring Boot, Django, Go | `b5fc307` | 228 | 0.5 s | 40 (18 protected, 22 without auth) | 37 |
| [VAmPI](https://github.com/erev0s/VAmPI) | Flask + Connexion | `f16052d` | 19 | 18 ms | 0 (see below) | 1 |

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
- **SAST-001 on `data/static/codefixes/*.ts`.** These are vulnerable snippets that Juice Shop shows in its coding challenges. The code really is vulnerable, but it is data, not application code. Add `"ignorePaths": ["data/static/codefixes"]` to skip it.
- **The "unknown" routes.** 35 of the 42 sit behind `security.appendUserId()`, which AuthWarden does not recognise as auth, so it reports them as `unknown` rather than guessing. That is correct here: `appendUserId` copies the caller's id into the request but does not turn anonymous callers away. When your own middleware does enforce auth, list its name under `authIdentifiers` and those routes become `protected`.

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

**Noise.** AUTH-003 fires on seed code (`InitialDataConfig.java`) and on several mechanic and shop lookups whose ownership check happens further away than the rule looks. AUTH-003 is marked `LOW` confidence for this reason; treat its hits as leads to review.

## VAmPI

VAmPI uses **Connexion**: its routes live in `openapi_specs/openapi3.yml` and point to Python functions through `operationId`, rather than being declared in Python decorators. AuthWarden does not read Connexion route tables yet, so the inventory is empty and VAmPI's BOLA, mass-assignment and JWT issues are not reported. Only a Dockerfile misconfiguration and two known-vulnerable Flask versions are found.

Connexion and other spec-first routers are on the roadmap. Until then, AuthWarden is the wrong tool for this kind of project.

## Takeaways

- **Strong:** finding routes and how they are protected in Express, Next.js, FastAPI/Flask decorators, ASP.NET Core and Spring; SQL injection and SSRF where request input flows into the call in the same file; secrets and weak crypto.
- **Weak:** object-level authorization is judged from naming and nearby lines, so expect misses and false hits; no cross-file taint; no taint for Python, Java or Go; spec-first routing (Connexion) is not understood.
- **Workflow:** run `authwarden routes` first. A list of endpoints without detected auth is quick to review, and it is where the high-value findings come from.

## Fixes made while writing this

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
