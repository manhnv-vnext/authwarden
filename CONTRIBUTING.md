# Contributing to AuthWarden 🛡️

We welcome all contributions! Whether it's adding new vulnerability rules, improving framework detection, or reporting edge cases, your help makes open-source software more secure.

---

## 🚀 How to Add a New Rule

Adding a new rule is straightforward:

1. **Pick the relevant engine:**
   - `src/engines/apiAuthScanner.js`: Route authorization, IDOR/BOLA, shadow routes.
   - `src/engines/secretScanner.js`: High-entropy tokens, credentials, keys.
   - `src/engines/iacScanner.js`: Dockerfile, Docker Compose, Terraform misconfigurations.
   - `src/engines/supplyChainScanner.js`: Malicious scripts, package integrity.
   - `src/engines/mcpAgentScanner.js`: AI agent configs, MCP tool permissions, tool poisoning.
   - `src/engines/sastScanner.js`: Injection, SSRF, path traversal and intra-file taint flows.
   - `src/engines/businessLogicScanner.js`: Workflow, race-condition and JWT logic flaws.
   - `src/engines/apiSpecScanner.js`: OpenAPI / Swagger / Postman contracts.
   - `src/engines/cveScanner.js` and `src/engines/osvScanner.js`: Offline CVE list and opt-in OSV.dev lookup.
   - `src/engines/dependencies.js`: Lockfiles and workspaces, for both of them.
   - `src/engines/authContext.js`: Project-wide auth guards (middleware, router mounts, fallback policies).
   - `src/engines/helperAuth.js`: Auth checks inside helpers, wrappers and middleware, also in other files.
   - `src/engines/fastapiDependencies.js` and `src/engines/fastapiClasses.js`: FastAPI dependencies and class-based views.
   - `src/engines/fastapiScopes.js` and `src/engines/fastapiBodies.js`: Guards defined in or given to functions, and what the body of a dependency, a Flask decorator or a view does.
   - `src/engines/fastapiOptions.js`: The values a guard object was made with, `Gate(allowed={Buyer})`.
   - `src/engines/expressNesting.js`: Express routers mounted on another router of the same file.
   - `src/engines/djangoScanner.js`: Django / DRF URL confs and views.
   - `src/engines/connexionScanner.js`: Connexion routes from an OpenAPI document.
   - `src/engines/frameworks/`: One file for each framework that has an engine of its own (Hono and Koa, NestJS, tRPC, GraphQL, SvelteKit, Nitro, React Router, TanStack Start, Django Ninja, Go, Laravel, Symfony, Rails, Axum / Actix Web / Rocket, Phoenix, Ktor). See "Adding a framework" below.

   Read files through `src/utils/fileContext.js` so content is loaded once per scan. Three aligned views are available: raw (`readText`), `getCode` (comments removed) and `getSkeleton` (comments and the contents of string literals removed). Decide whether auth is present on the skeleton only, so a word in a string or comment can never make a route look protected.

2. **Add a rule entry:**
   Each finding follows this clean format:
   ```javascript
   findings.push({
     ruleId: 'AUTH-006',
     severity: 'HIGH', // CRITICAL | HIGH | MEDIUM | LOW
     title: 'Descriptive Rule Title',
     file: relPath,
     line: lineNumber,
     snippet: codeSnippet,
     description: 'Explain what vulnerability pattern was found and why it is dangerous.',
     remediation: 'Provide actionable code advice on how to fix it.'
   });
   ```

3. **Register the rule in `src/rules/catalog.js`** (category, severity, confidence, CWE) and add a row to the README rule table. `test/catalog.test.js` fails if the engine, catalog and README disagree.

4. **Add a unit test in `test/`** to ensure your rule fires on vulnerable code and ignores safe patterns.

5. **Add a vulnerable and a safe case to `test/benchmark/corpus.mjs`** and check the result with `npm run bench`.

6. **Check that no result changed by accident:** `npm run shapes`. The files in `test/shapes/` hold about 1,500 small projects with the right answer and today's result, and `npm test` fails when a result changes. Add the shapes your change is about (`name`, `want`, `files`), then record them with `npm run shapes -- --update`. A shape that was right and is wrong now is reported as a regression and is not recorded: fix the scanner instead.

7. **Run the test suite:**
   ```bash
   npm test
   ```

8. **Submit a Pull Request** with a brief description and link to any relevant CVE or OWASP category!

## Adding a framework

An engine is one file in `src/engines/frameworks/`; `djangoNinja.js` and `nitro.js` are short ones to start from.

1. Export `scanX(files, ctx)` and add it to the list in `index.js`. Return early when no file imports the framework.
2. For each route call `route({ file, line, framework, method, path, auth, evidence, fix })` from `createReporter(ctx)` in `report.js`. It fills the inventory and writes the findings, the same way for every framework.
3. Judge a guard by what it does, never by its name alone. For JavaScript and TypeScript, `jsGuards.js` reads middleware and handlers; `routerTree.js` works out which guards reach a route when routers are mounted on each other.
4. When you cannot tell, the answer is `unknown`. A wrong `protected` hides a hole and is the worst mistake this tool can make.
5. Add shapes in `test/shapes/<framework>.json`: guarded routes, open ones, and routes that look guarded and are not (the check is not awaited, it writes a 401 and goes on, it runs after the change).
6. Run `authwarden routes` on two or three real projects and compare the result with their source.

---

## 📜 Code of Conduct

AuthWarden is committed to providing a welcoming, inclusive, and harassment-free environment for all contributors.
