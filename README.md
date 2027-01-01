<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/lockup-dark.svg">
  <img src="assets/brand/lockup-light.svg" alt="AuthWarden" height="72">
</picture>

### Find the API routes that never check who is calling

[![CI](https://github.com/manhnv-vnext/authwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/manhnv-vnext/authwarden/actions/workflows/ci.yml)
[![npm](https://badgen.net/npm/v/authwarden-cli?color=2346D8&labelColor=141B34)](https://www.npmjs.com/package/authwarden-cli)
[![GitHub Marketplace](assets/badges/marketplace.svg)](https://github.com/marketplace/actions/authwarden-security-scanner)
[![Zero dependencies](assets/badges/dependencies.svg)](package.json)
[![License](assets/badges/license.svg)](LICENSE)

[Quick start](#quick-start) · [The gate](#the-gate) · [Route states](#route-states) · [Frameworks](#supported-frameworks) · [CI](#cicd) · [Accuracy](#how-accurate-is-it) · [Rules](#rule-catalog)

</div>

A forgotten login check is hard to find, because the bug is a line that is *not* there. AuthWarden reads your source code, lists every API route, and tells you which ones let anybody in. It also reports queries that fetch a record by id without asking who owns it (BOLA / IDOR, number one in the [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)).

It is a static scanner without dependencies. It works offline wherever Node.js 18 or later is installed, and never runs your code.

<img src="assets/terminal-demo.svg" alt="Terminal output of AuthWarden on a demo project: four of six routes have no auth check, followed by two critical and four high findings" width="100%">

<a id="-quickstart"></a>
## Quick start

```bash
npx authwarden-cli routes .   # every route, and whether it checks the caller
npx authwarden-cli scan .     # the findings; exits with 1 on high and critical ones
npx authwarden-cli gate       # pass or block: does this change make access worse?
```

There is nothing to set up. To install it for good, use `npm install -g authwarden-cli`; the command is then `authwarden`.

The npm package is [`authwarden-cli`](https://www.npmjs.com/package/authwarden-cli). The package called `authwarden` is a different project.

## Route states

`authwarden routes .` gives each route one of three states, with the reason and the line. `--format json` turns the list into something you can process.

| | State | Meaning |
|:---:|:---|:---|
| <img src="assets/brand/state-protected.svg" alt="Barred gate" width="24"> | `protected` | A check in the route's middleware, in its handler or further up turns strangers away. |
| <img src="assets/brand/state-unprotected.svg" alt="Open gate" width="24"> | `unprotected` | No check was found. Public routes such as login and health checks belong here too. |
| <img src="assets/brand/state-unknown.svg" alt="Gate with a broken bar" width="24"> | `unknown` | Something looks at the caller, but not provably on every path, or it could not be read. Look at these yourself. |

When in doubt, the answer is `unknown`, not `protected`. If a guard of your own does turn strangers away and is not recognised, add its name to [`authIdentifiers`](#configuration).

A Next.js route that is only checked in `proxy.ts` / `middleware.ts` is shown as `PROXY ONLY` (`"proxyOnly": true` in JSON). Next.js does not treat Proxy as an authorization boundary, so check the session in the handler as well.

### What a route asks for

Where a route names a role, permission, scope or policy, the list shows it: `asks for role:admin`, and `"requires": ["role:admin"]` in JSON. It is read from the declaration of the route (decorators, middleware arguments, the groups around it), so a rule that is set somewhere else is not in it. `--format markdown` prints all routes as a table, an access matrix to paste into a review.

`--format openapi` writes the routes as an OpenAPI 3.1 document, for gateways, API clients and dynamic scanners. It has paths, methods, path parameters and whether the caller is checked; bodies and responses are not read from the code.

### What a change does to access

```bash
npx authwarden-cli routes . --diff origin/main
```

This compares the working tree with the commit where the branch began, or with a file saved by `routes --format json`. Settings are read from that commit. It exits with 1 when a route lost its check (`auth-removed`) or still has one but no longer asks for a role, permission, scope or policy (`access-widened`), also for a `GET` route that has no finding of its own. `--fail-on` takes a list to choose others:

| Change | Meaning |
|:---|:---|
| `auth-removed` | Was `protected`, is `unprotected` |
| `access-widened` | Still `protected`, but open to more callers |
| `auth-unclear` | The check that was there can no longer be shown |
| `added-open` | A new route that is `unprotected` or `unknown` |
| `added`, `auth-added`, `removed` | A new protected route, a new check, a route that is gone |

## The gate

```bash
npx authwarden-cli gate
```

```text
AuthWarden gate: BLOCKED, 3 problems in this change
  compared with main (564cfce), 4 routes, 0.1 s

  ✖ POST /api/refunds lost its check
    app.js:7
    before: auth middleware in route chain. Now: no auth middleware found

  ✖ DELETE /api/users/:id no longer asks for role:admin
    app.js:6
    more callers can use it than before

  ✖ new: Express Admin Endpoint Missing Auth Middleware: POST /api/admin/export
    app.js:8
    Add your authentication middleware: router.post('/api/admin/export', requireAuth, requireRole('admin'), handler);

  Meant to be like this? Say so on that line: authwarden-ignore: <reason>
```

One question, one answer: does this change make access worse? It has no levels to choose and no baseline to keep. It blocks (exit code 1) for four reasons:

1. a route lost its check, or no longer asks for a role, permission, scope or policy;
2. a new route changes data or administers something, and nothing checks the caller;
3. a guard no longer refuses anybody, for example because its body was emptied;
4. a new finding is grave and exact, such as a live key, switched-off TLS checks, or your own custom rule of level HIGH or CRITICAL.

Vulnerable packages and most of what stands in tests are left to `scan`: going from one vulnerable version to a better one must not be stopped.

What was there before never blocks. What could not be judged does not block either; the gate says how many routes that are, and lists under `LOOK AT THIS` those that had a check before and changes that somebody should read, such as a new route in a build directory. If it cannot compare, it stops with exit code 2 instead of passing.

It compares with the target branch of the pull request, otherwise with where the branch left `main`, and on `main` with what was there before the push; `--base <ref>` names another commit, and `--staged` checks what is about to be committed. Settings and custom rules are read from the base, so a change cannot loosen its own gate. A route that is meant to be open gets a comment on its line, where a reviewer sees it: `// authwarden-ignore: public form`. For pull requests from forks, `--untrusted` ignores these comments and all settings.

`scan` and `routes` are for the whole picture and write the reports.

## Supported frameworks

| Language | Frameworks |
|:---|:---|
| **JavaScript, TypeScript** | Next.js (App Router, Pages Router, Server Actions), Express, Fastify, NestJS, AdonisJS, Sails, Egg, Feathers, Moleculer, routing-controllers, Ts.ED, LoopBack 4, tsoa, Inversify, Hono, Elysia, Bun, Koa, hapi, SvelteKit, Nuxt / Nitro, Astro, SolidStart, Qwik City, Cloudflare Pages Functions, Convex, Firebase Functions, Supabase Edge Functions, React Router / Remix, TanStack Start, tRPC, oRPC, GraphQL (Apollo Server, GraphQL Yoga, Mercurius, Pothos, Nexus, TypeGraphQL) |
| **Python** | FastAPI, Flask (Flask-RESTful, Flask-RESTX, class-based views), Quart, Starlette, Django, Django REST Framework, Django Ninja, Connexion, aiohttp, Sanic, Litestar, Tornado, Falcon, Bottle, Robyn, Pyramid, Cornice, Flask-AppBuilder |
| **Go** | net/http, Gin, Echo, Fiber, chi, gorilla/mux, httprouter, Hertz, Iris, GoFrame, Beego, go-zero, Huma |
| **PHP** | Laravel, Lumen, Symfony, WordPress plugins and themes, Slim, CodeIgniter 4, Yii 2, HumHub, Craft CMS, CakePHP, API Platform, Laminas MVC, Mezzio, ThinkPHP |
| **Ruby** | Ruby on Rails, Sinatra, Padrino, Grape, Roda, Hanami |
| **Java, Kotlin, C#** | Spring Boot (with Actuator, WebSocket and GraphQL), JAX-RS (Jersey, RESTEasy, Dropwizard), Quarkus, Micronaut, Javalin, Spark, Vert.x Web, http4k, servlets, Ktor, ASP.NET Core (controllers, Minimal APIs, SignalR), ASP.NET MVC and Web API |
| **Rust** | Axum, Actix Web, ntex, Rocket, Poem, Salvo, Warp, Tide, Loco, Leptos and Dioxus server functions |
| **Elixir** | Phoenix, with LiveView |

Guards are followed to where they are declared: `router.use(auth)`, a global NestJS guard, a FastAPI router dependency, a Rails `before_action`, a Spring `SecurityFilterChain`. [How routes are judged](https://github.com/manhnv-vnext/authwarden/blob/main/docs/how-routes-are-judged.md) has the details and the limits of each framework.

## What it finds

**A record fetched by id, whoever owns it** (`AUTH-003`)

```typescript
// Reported: any signed-in user can read any invoice
const invoice = await db.invoice.findById(req.params.id);

// Fine: the query is limited to the caller's organisation
const invoice = await db.invoice.findFirst({
  where: { id: req.params.id, orgId: req.user.orgId }
});
```

**A Server Action without an identity check** (`AUTH-004`). Every exported Server Action is a public HTTP endpoint.

```typescript
'use server';
export async function deleteUserRecord(userId: string) {
  // Reported: nothing asks who is calling
  await db.users.delete({ where: { id: userId } });
}
```

**Trust in what the client sends** (`LOGIC-001`)

```typescript
app.post('/api/checkout/complete', async (req, res) => {
  if (req.body.is_paid) await fulfillOrder(req.body.orderId); // Reported
});
```

It also has smaller sets of checks for what tends to go wrong around an API:

- **Secrets:** keys of AWS, GitHub, Stripe, OpenAI, Anthropic, Slack and Google Cloud, database URIs, private keys and high-entropy tokens. They are masked in every report. `--verify` asks the provider whether a key is live, with a read-only call.
- **Injection:** request input that reaches SQL, a shell, the file system or an outbound request.
- **Dependencies:** known vulnerabilities in npm, PyPI, Go, Composer, NuGet and Maven packages, read from manifests and lock files, and whether your code imports the package. Offline this covers 31 widely used packages; `--online` asks [OSV.dev](https://osv.dev) about all of them and sends only package names and versions.
- **OpenAPI, Swagger and Postman files:** sensitive operations without `security`, credentials in the query string, plain HTTP.
- **Infrastructure files:** Dockerfile, Compose, Terraform and Kubernetes settings such as root containers and open database ports.
- **AI agent and MCP configuration:** shell tools without a sandbox, access to the whole file system, instructions hidden in tool descriptions.

The [rule catalog](#rule-catalog) lists all of them. Every text file is scanned, `.github/` and `.vscode/` included; `.git`, dependency and build folders and binary files are skipped.

<a id="cicd"></a>
## CI and pre-commit

### GitHub Actions

Create `.github/workflows/security.yml`. The findings appear in the Security tab and on the lines of a pull request.

```yaml
name: AuthWarden Security Scan
on:
  push:
    branches: [main]
  pull_request:

jobs:
  authwarden:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v5

      - name: Run AuthWarden
        uses: manhnv-vnext/authwarden@v1
        with:
          format: sarif
          output: results.sarif
          fail-on: high
          # For pull requests from forks: ignore the repository's own config,
          # custom rules, inline suppressions and .gitignore
          untrusted: ${{ github.event.pull_request.head.repo.fork == true }}

      - name: Upload SARIF to the Security tab
        uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: results.sarif
```

For a check that only blocks what a pull request makes worse, use [the gate](#the-gate). The problems appear on the lines of the pull request:

```yaml
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0
      - uses: manhnv-vnext/authwarden@v1
        with:
          gate: true
```

Tags of an action can be moved. For a security check, pin the commit instead: `manhnv-vnext/authwarden@<full commit SHA>`.

`diff: origin/${{ github.base_ref }}` lists every change of access instead, and `fail-on` then takes the names from [the table above](#what-a-change-does-to-access).

Inputs: `path`, `gate`, `diff`, `format` (`terminal`, `html`, `sarif`, `markdown`, `json`), `output`, `fail-on`, `untrusted`, `online`, `verify`, `staged`. `fail-on` and `format` fall back to `.authwardenrc.json`. The job summary always gets a Markdown table of the findings.

### GitLab CI

```yaml
authwarden:
  stage: test
  image: node:20-alpine
  script:
    - npx authwarden-cli scan . --fail-on high
```

### Pre-commit

```bash
npx authwarden-cli init-hook
```

This writes a `pre-commit` hook that scans the staged content. An existing hook is not overwritten; the command prints the line to add. `core.hooksPath` and linked worktrees are respected.

With the [pre-commit](https://pre-commit.com) framework, add this to `.pre-commit-config.yaml` instead:

```yaml
repos:
  - repo: https://github.com/manhnv-vnext/authwarden
    rev: v1.23.0
    hooks:
      - id: authwarden
```

### Start with an existing project

Save today's findings once, then fail only on new ones:

```bash
npx authwarden-cli scan . --save-baseline .authwarden-baseline.json
npx authwarden-cli scan . --baseline .authwarden-baseline.json
```

A finding matches the baseline by rule, file and code, not by line number, so moving code does not bring it back. One entry covers one finding: a second copy of the same line is reported.

### Coding agents

`authwarden mcp` is an [MCP](https://modelcontextprotocol.io) server, so that an agent can check the routes it has just written. It offers `list_routes`, `diff_routes` and `scan_findings`, only reads files below the directory it is started for, and opens no connection.

```json
{
  "mcpServers": {
    "authwarden": { "command": "npx", "args": ["-y", "authwarden-cli", "mcp", "."] }
  }
}
```

## Options

| Option | What it does |
|:---|:---|
| `--fail-on <level>` | Exit with 1 from this severity on: `critical`, `high` (default), `medium`, `low`, or `none` |
| `--diff <ref>` | With `routes`: compare access with a git ref or a saved inventory, see [above](#what-a-change-does-to-access) |
| `--format <type>` | `terminal` (default), `html`, `sarif`, `markdown`, `json`; with `routes` also `openapi`, and no `html` or `sarif` |
| `--output <file>` | Write the report to a file |
| `--baseline <file>`, `--save-baseline <file>` | Leave out known findings; save the current ones |
| `--staged` | Scan what is staged in git, as it would be committed |
| `--watch` | Scan again on every save |
| `--show-all` | List every finding in the terminal, also the many `AUTH-003` with low confidence |
| `--untrusted` | Ignore the settings of the scanned repository, see [below](#scanning-code-you-do-not-trust) |
| `--online` | Look up all dependency versions on OSV.dev |
| `--verify` | Ask GitHub, Stripe, OpenAI, Anthropic and Slack whether a found key is live |
| `--config <file>` | Use this configuration file |

### Configuration

`.authwardenrc.json` in the root of the repository is optional:

```json
{
  "failOn": "high",
  "ignoreRules": ["SAST-009"],
  "ignorePaths": ["legacy/**", "fixtures/**"],
  "allowSecrets": ["^sk_test_", "EXAMPLE_KEY"],
  "authIdentifiers": ["tenantGate", "isAccounting"],
  "baseline": ".authwarden-baseline.json"
}
```

- `authIdentifiers`: names of your own middleware, decorators or dependencies. Only add one that rejects anonymous callers, because every route behind it becomes `protected`.
- `ignorePaths` matches whole path segments: `"test"` skips `test/` and `src/test/`, not `src/latest/`; `"legacy/**"` skips `legacy/` in the root; `"*.spec.ts"` matches the end of the name.
- `allowSecrets`: regular expressions. A secret whose value or line matches is not reported.
- `baseline` is relative to the configuration file.
- `format` works here too. `output`, `watch`, `verify` and `online` only count in a file given with `--config`, not in one found in the scanned directory.

### Confidence

Each finding has a severity, a CWE and a confidence. `HIGH` is an exact pattern or setting; `LOW` is a guess from names or distance that you have to check. `authwarden rules` prints all three for every rule.

`AUTH-003` with `LOW` confidence is a list to review, and most of it turns out fine, because the owner check is often somewhere a static scan cannot see. The terminal shows only their number when there are more than three. They still count for `--fail-on`, and the other report formats contain all of them.

## How accurate is it?

AuthWarden matches patterns. It does not parse or type-check your code, so a finding is something to look at, not proof, and a clean result is not proof either.

- **On vulnerable demo applications:** the [case studies](https://github.com/manhnv-vnext/authwarden/blob/main/docs/case-studies.md) compare its findings on OWASP Juice Shop, OWASP crAPI and VAmPI with the documented vulnerabilities, including what it misses and where it is noisy.
- **On real projects:** about half of the findings needed no action when we went through eight public projects. The engines for the frameworks added last were run on 80 open-source projects; the wrong labels we found by hand are mostly fixed, and a project with an unusual setup will show others.
- **The gate, on real histories:** we ran it over the last 9 or 10 code commits of eight open-source projects that were not used to write its rules. It blocked none in seven of them. In the eighth it stopped updates of a vulnerable package and keys made for tests; it no longer does. In seven projects we also took the guard off 27 routes, one at a time: it blocked 25, and the other two were still guarded by something else. The rules were adjusted with these 27.
- **`protected` is a hint, not a guarantee.** In our last measured review, 3 of 40 open routes that were written to look guarded came out as `protected`, and 35 of 40 guarded ones did. Those three are fixed; a new set of cases would show others. When a route matters, read it.
- **`unknown` is common** in projects with a permission system of their own.

[How routes are judged](https://github.com/manhnv-vnext/authwarden/blob/main/docs/how-routes-are-judged.md) has the rules, the reviews and the known gaps. If a label is wrong, please [open an issue](https://github.com/manhnv-vnext/authwarden/issues/new/choose).

## Next to other tools

AuthWarden is narrow on purpose and meant to run beside them.

| | [Semgrep CE](https://github.com/semgrep/semgrep) | [OWASP Noir](https://github.com/owasp-noir/noir) | [TruffleHog](https://github.com/trufflesecurity/trufflehog) | **AuthWarden** |
|:---|:---:|:---:|:---:|:---:|
| Lists all routes | — | ✓ | — | ✓ |
| Frameworks for routes | — | 294 | — | [about 100](#supported-frameworks) |
| Says whether a route checks the caller | custom rules | ✓ with taggers | — | ✓ |
| Roles that may call a route | — | ✓ | — | ✓ named at the route |
| Access compared between two branches | — | ✓ | — | ✓ |
| OpenAPI export of the routes | — | ✓ | — | ✓ paths only |
| Reports queries without an owner condition | custom rules | — | — | ✓ |
| Understands syntax | ✓ | partly | n/a | — |
| Checks whether a secret is live | paid | — | ✓ | ✓ five providers |
| MCP and AI agent rules | ✓ | — | — | ✓ |
| Needs | Python or Docker | a binary | a binary | Node.js |

`—` means that we found no documented feature for it. The columns are our reading of public documentation in December 2026, not a test of the tools; corrections are welcome.

For injection bugs in depth, use Semgrep, Opengrep or CodeQL. For the widest route inventory, or to feed a dynamic scanner, use Noir. For secrets in the git history, use TruffleHog or Gitleaks, and for infrastructure files Trivy or Checkov.

## Scanning code you do not trust

Like most linters, AuthWarden lets the repository tune it, through `.authwardenrc.json`, `rules/*.json`, `.gitignore` and `authwarden-ignore` comments. For a pull request from a fork that is wrong, because its author controls those files:

```bash
npx authwarden-cli scan . --untrusted
```

`--untrusted` (or `AUTHWARDEN_UNTRUSTED=true`) ignores all four. Give your own settings with `--config /path/outside/the/repo.json`.

These protections are always on:

- A config file found inside the scanned directory can never set `output`, `watch`, `verify` or `online`; those are accepted only on the command line or through `--config`.
- Custom rules run in a worker thread with a time limit, so a catastrophic regex cannot hang the scan. Rule ids and severities are validated.
- Symbolic links are not followed.
- Suppressions are reported: the summary states how many findings were hidden by configuration and by inline comments, and an inline marker only works inside a comment.
- Report text taken from scanned files is escaped in the HTML and Markdown reports.
- Every secret on a reported line is masked, private key bodies are never printed, and connection strings keep the host but not the password.

<a id="-rule-catalog"></a>
## Rule catalog

AuthWarden ships with 69 rules across 10 categories (run `authwarden rules` for severity, confidence and CWE of each):

| Category | Rule ID | Title | Default Severity |
|:---|:---|:---|:---:|
| **API & Auth** | `AUTH-001` | Shadow Admin Route Missing Auth Middleware | `CRITICAL` |
| **API & Auth** | `AUTH-002` | State-Modifying Route Without Authentication | `HIGH` |
| **API & Auth** | `AUTH-003` | Potential BOLA / IDOR Unscoped Object Query | `HIGH` |
| **API & Auth** | `AUTH-004` | Server Action Missing Identity Check | `HIGH` |
| **API & Auth** | `AUTH-005` | Mass Assignment in Request Body Handling | `MEDIUM` |
| **API & Auth** | `AUTH-006` | Unthrottled Auth Endpoint (Brute-Force Risk) | `HIGH` |
| **API & Auth** | `AUTH-007` | Sensitive Data Exposure (Password Hash in Response) | `HIGH` |
| **API & Auth** | `AUTH-008` | Unauthenticated File Upload Endpoint (DoS / Malware Staging) | `HIGH` |
| **API & Auth** | `AUTH-009` | Insecure CORS Policy (Arbitrary / Wildcard Origin with Credentials) | `HIGH` |
| **Business Logic**| `LOGIC-001` | Multi-Step Workflow / Payment Status Evasion via Client Payload | `HIGH` |
| **Business Logic**| `LOGIC-002` | Potential TOCTOU Race Condition on Balance / Coupon State | `HIGH` |
| **Business Logic**| `LOGIC-003` | Unchecked Numeric Input: Negative Price / Quantity Tampering | `HIGH` |
| **Business Logic**| `LOGIC-004` | Insecure JWT Verification: Missing Algorithm Whitelist | `MEDIUM` |
| **Business Logic**| `LOGIC-005` | Client-Only Logout: Missing Server-Side Session Revocation | `MEDIUM` |
| **Business Logic**| `LOGIC-006` | Disabled JWT Signature or Expiration Validation in Token Config | `CRITICAL` |
| **API Contract** | `SPEC-001` | Unprotected Sensitive Operation in API Specification | `HIGH` |
| **API Contract** | `SPEC-002` | Explicit Public Security Override (`security: []`) | `HIGH` |
| **API Contract** | `SPEC-003` | Sensitive Credential Defined as URL Query Parameter | `HIGH` |
| **API Contract** | `SPEC-004` | Insecure Cleartext Transport (HTTP) in Server URL | `MEDIUM` |
| **API Contract** | `SPEC-005` | Unconditional Swagger UI Registration in Production | `MEDIUM` |
| **SAST & Taint** | `TAINT-001` | Taint Flow: Request Input Reaches Command Execution (RCE) | `CRITICAL` |
| **SAST & Taint** | `TAINT-002` | Taint Flow: Request Input Reaches Raw SQL Query | `CRITICAL` |
| **SAST & Taint** | `TAINT-003` | Taint Flow: Request Input Reaches File System Read | `HIGH` |
| **SAST & Taint** | `TAINT-004` | Taint Flow: Request Input Reaches Outbound HTTP Call (SSRF) | `HIGH` |
| **SAST & Taint** | `SAST-001` | SQL Injection: Dynamic Query Construction with User Input | `CRITICAL` |
| **SAST & Taint** | `SAST-002` | Command Injection: Untrusted Input in System Shell Call | `CRITICAL` |
| **SAST & Taint** | `SAST-003` | Dangerous Dynamic Code Execution via `eval()` | `CRITICAL` |
| **SAST & Taint** | `SAST-004` | Server-Side Request Forgery (SSRF) | `HIGH` |
| **SAST & Taint** | `SAST-005` | Path Traversal: Arbitrary File Read / Include | `HIGH` |
| **SAST & Taint** | `SAST-006` | Cross-Site Scripting (XSS): `dangerouslySetInnerHTML` / DOM | `HIGH` |
| **SAST & Taint** | `SAST-007` | Insecure Deserialization (`pickle` / unsafe `yaml`) | `CRITICAL` |
| **SAST & Taint** | `SAST-008` | Disabled TLS Certificate Verification | `HIGH` |
| **SAST & Taint** | `SAST-009` | Weak Cryptographic Hash (MD5 / SHA-1) | `MEDIUM` |
| **SAST & Taint** | `SAST-011` | Open Redirect: Unvalidated URL in Redirect Call | `MEDIUM` |
| **SAST & Taint** | `SAST-012` | Arbitrary File Upload: Unsanitized File Name in Path (CWE-434) | `HIGH` |
| **Secrets** | `SEC-001` | AWS Access Key ID Exposure | `CRITICAL` |
| **Secrets** | `SEC-002` | GitHub Personal Access Token Exposure | `CRITICAL` |
| **Secrets** | `SEC-003` | OpenAI API Secret Key Exposure | `CRITICAL` |
| **Secrets** | `SEC-004` | Stripe Live Secret Key Exposure | `CRITICAL` |
| **Secrets** | `SEC-005` | Slack Bot / Webhook Token Exposure | `HIGH` |
| **Secrets** | `SEC-006` | Google Cloud API Key Exposure | `HIGH` |
| **Secrets** | `SEC-007` | Database Connection URI with Plaintext Password | `CRITICAL` |
| **Secrets** | `SEC-008` | Private Cryptographic Key in Source | `CRITICAL` |
| **Secrets** | `SEC-009` | Anthropic API Key Exposure | `CRITICAL` |
| **Secrets** | `SEC-010` | Generic High-Entropy Secret / Token Exposure | `HIGH` |
| **Secrets** | `SEC-011` | Hardcoded Application Secret (Session / JWT Signing Key) | `HIGH` |
| **IaC & Cloud** | `IAC-001` | Container Default Execution as Root | `MEDIUM` |
| **IaC & Cloud** | `IAC-002` | Insecure Remote Script Pipe (`curl \| sh`) | `HIGH` |
| **IaC & Cloud** | `IAC-003` | Exposed Database Port in Container Manifest | `HIGH` |
| **IaC & Cloud** | `IAC-004` | Docker Daemon Socket Mounted in Container | `CRITICAL` |
| **IaC & Cloud** | `IAC-005` | Privileged Container Mode in Docker Compose | `HIGH` |
| **IaC & Cloud** | `IAC-006` | Public S3 Bucket Configuration in Terraform | `CRITICAL` |
| **IaC & Cloud** | `IAC-007` | Sensitive Port Open to `0.0.0.0/0` in Security Group | `CRITICAL` |
| **IaC & Cloud** | `IAC-008` | Kubernetes Pod Configured with Host Network or Host PID | `HIGH` |
| **IaC & Cloud** | `IAC-009` | Kubernetes Container Allows Privilege Escalation | `HIGH` |
| **IaC & Cloud** | `IAC-010` | Secret Baked into Dockerfile `ENV` Instruction | `CRITICAL` |
| **IaC & Cloud** | `IAC-011` | Unencrypted Storage Volume / Database in Terraform | `MEDIUM` |
| **AI & MCP** | `MCP-001` | Unsandboxed Shell Execution Tool in MCP Config | `CRITICAL` |
| **AI & MCP** | `MCP-002` | Unrestricted Root Filesystem Path in MCP Server | `HIGH` |
| **AI & MCP** | `MCP-003` | Hardcoded Secret in MCP Server Config | `CRITICAL` |
| **AI & MCP** | `MCP-004` | Prompt Injection Risk in Agent System Prompt | `MEDIUM` |
| **AI & MCP** | `MCP-005` | Hidden Instruction in MCP Tool Description (Tool Poisoning) | `HIGH` |
| **SCA & CVE** | `CVE-xxxx` | Known Vulnerable Dependency (npm, PyPI, Go, Composer, NuGet, Maven) | `HIGH` / `CRITICAL` |
| **SCA & CVE** | Reachability | Import-level tag: is the vulnerable package imported in source? | `INFO` |
| **Supply Chain** | `SUPPLY-001`| Suspicious Outbound Script in Package Lifecycle Hook | `CRITICAL` |
| **Supply Chain** | `SUPPLY-002`| Unpinned Git Repository Dependency | `HIGH` |
| **App Config** | `CONF-001` | Disabled Database TLS Certificate Validation (`TrustServerCertificate=True`) | `HIGH` |
| **App Config** | `CONF-002` | DetailedErrors Enabled in Application Configuration | `MEDIUM` |
| **App Config** | `CONF-003` | CustomErrors Mode Set to Off in `Web.config` | `MEDIUM` |
| **Mobile Security** | `MOBILE-001`| Insecure Cleartext HTTP Traffic Allowed (Android / iOS ATS) | `HIGH` |
| **Mobile Security** | `MOBILE-002`| Broad External Storage Permission Requested in AndroidManifest | `MEDIUM` |

## Contributing

Wrong labels, missing frameworks and new rules are all welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains the setup, how to add a framework (one file each) and the sample projects that keep results from changing by accident. For a new rule, start with the [rule request template](.github/ISSUE_TEMPLATE/rule_request.md). Report security problems as described in [SECURITY.md](SECURITY.md).

If AuthWarden found something for you, a star helps others find it.

## License

[Apache 2.0](LICENSE). The name and the logo have [a page of their own](https://github.com/manhnv-vnext/authwarden/blob/main/docs/brand.md).
