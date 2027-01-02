import fs from 'fs';
import path from 'path';
import os from 'os';
import { execFileSync } from 'child_process';
import { runScan } from './index.js';
import { printTerminalReport } from './reporters/terminalReporter.js';
import { generateSarif, generateMarkdown, generateJson } from './reporters/sarifReporter.js';
import { generateHtml } from './reporters/htmlReporter.js';
import { colors, plain } from './utils/colors.js';
import { CHANGES, DEFAULT_FAIL, TITLES, cell, describe, diffMarkdown, diffRoutes } from './routes/diff.js';
import { toOpenApi } from './routes/openapi.js';
import { compareWithRef } from './routes/compare.js';
import { createStagedSnapshot, gitHooksDir } from './utils/git.js';
import { watchTree, isRelevantChange, coalesceRuns } from './utils/watcher.js';
import { loadConfig } from './utils/config.js';
import { saveBaseline, applyBaseline } from './utils/baseline.js';
import { VERSION } from './utils/version.js';
import { serveMcp } from './mcpServer.js';
import { runGate } from './gate.js';
import { getCategories } from './rules/catalog.js';

const SEVERITIES = ['critical', 'high', 'medium', 'low'];

/** An input of the action that is true or false. A word that is neither must not count as "no" in silence. */
function inputIsOn(name) {
  const said = String(process.env[name] ?? '').trim().toLowerCase();
  if (['', 'false', '0', 'no', 'off'].includes(said)) return false;
  if (['true', '1'].includes(said)) return true;
  throw new WrongInput(`${/^INPUT_/.test(name) ? `The input "${name.slice(6).toLowerCase()}"` : name} is "${plain(process.env[name])}": it has to be true or false.`);
}
class WrongInput extends Error {}

export async function cli(args = []) {
  try {
    return await runCli(args);
  } catch (err) {
    if (!(err instanceof WrongInput)) throw err;
    console.error(colors.red(err.message));
    return 2;
  }
}

async function runCli(args) {
  if (args.includes('--help') || args.includes('-h') || args[0] === 'help') {
    printHelp();
    return 0;
  }

  if (args.includes('--version') || args.includes('-v') || args[0] === 'version') {
    console.log(`authwarden v${VERSION}`);
    return 0;
  }

  const command = args[0];

  if (command === 'init-hook') {
    return installPreCommitHook();
  }

  if (command === 'rules') {
    return listRules();
  }

  if (command === 'mcp') {
    const wrong = args.slice(1).find(a => a.startsWith('-') && a !== '--untrusted');
    const root = args.slice(1).find(a => !a.startsWith('-')) || '.';
    if (wrong || !fs.existsSync(root)) {
      console.error(colors.red(wrong ? `Unknown option "${wrong}". Usage: authwarden mcp [path] [--untrusted]` : `There is no directory "${root}".`));
      return 2;
    }
    await serveMcp(root, { untrusted: args.includes('--untrusted') });
    return 0;
  }

  if (command === 'gate') return gateCommand(args.slice(1));
  if (!command && inputIsOn('INPUT_GATE')) return gateCommand(inputIsOn('INPUT_STAGED') ? ['--staged'] : []);

  // The GitHub Action has no commands: its `diff` input asks for the comparison of routes
  const diffBase = getArgValue(args, '--diff') || process.env.INPUT_DIFF || null;
  const routesOnly = command === 'routes' || (!command && Boolean(diffBase));
  if (diffBase && !routesOnly) {
    console.error(colors.red('--diff compares routes: use "authwarden routes --diff <ref>".'));
    return 2;
  }

  // Parse options and positional target argument. A mistyped flag (--stagd) or a flag left
  // without its value must stop the run: ignoring it silently changes what gets scanned or gated.
  const valFlags = new Set(['--format', '--output', '--fail-on', '--baseline', '--save-baseline', '--config', '--diff']);
  const boolFlags = new Set(['--watch', '--staged', '--online', '--untrusted', '--verify', '--show-all']);
  const positionals = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if ((arg === 'scan' || arg === 'routes') && i === 0) continue;
    if (valFlags.has(arg)) {
      const value = args[i + 1];
      if (value === undefined || value.startsWith('-')) {
        console.error(colors.red(`Option ${arg} needs a value. Run "authwarden --help" for usage.`));
        return 2;
      }
      i++; // skip next arg (its value)
      continue;
    }
    if (arg.startsWith('-')) {
      const eq = arg.indexOf('=');
      const name = eq === -1 ? arg : arg.slice(0, eq);
      if (eq !== -1 && valFlags.has(name)) {
        if (eq === arg.length - 1) {
          console.error(colors.red(`Option ${name} needs a value. Run "authwarden --help" for usage.`));
          return 2;
        }
        continue;
      }
      if (eq === -1 && boolFlags.has(arg)) continue;
      console.error(colors.red(`Unknown option "${arg}". Run "authwarden --help" for usage.`));
      return 2;
    }
    positionals.push(arg);
  }

  const isStaged = args.includes('--staged') || inputIsOn('INPUT_STAGED');
  if (diffBase && isStaged) {
    console.error(colors.red('--diff compares the working tree. For what is staged: authwarden gate --staged.'));
    return 2;
  }

  let targetDir = positionals[0] || process.env.INPUT_PATH || '.';
  let tempZipDir = null;

  if (targetDir.toLowerCase().endsWith('.zip') && fs.existsSync(targetDir)) {
    // The history in an archive is as strange as its files, and its settings can name programs for git to run
    if (diffBase || isStaged) {
      console.error(colors.red('--diff and --staged need a checked out repository, not an archive.'));
      return 2;
    }
    try {
      tempZipDir = fs.mkdtempSync(path.join(os.tmpdir(), 'authwarden-unzip-'));
      execFileSync('unzip', ['-q', path.resolve(targetDir), '-d', tempZipDir]);
      targetDir = tempZipDir;
    } catch (err) {
      console.error(colors.red(`Failed to extract zip archive: ${err.message}`));
      return 2;
    }
  }

  // Untrusted mode: the scanned repository is input only (use for pull requests from forks)
  const untrusted = args.includes('--untrusted') || inputIsOn('INPUT_UNTRUSTED') || inputIsOn('AUTHWARDEN_UNTRUSTED');

  const customConfigPath = getArgValue(args, '--config');
  if (customConfigPath && !fs.existsSync(path.resolve(customConfigPath))) {
    console.error(colors.red(`Config file not found: ${customConfigPath}`));
    return 2;
  }
  // loadConfig reads a file path as the config itself, so a single-file target (scan mcp.json)
  // is searched from its directory instead of being parsed as configuration.
  let configSearchDir = targetDir;
  try {
    if (fs.statSync(targetDir).isFile()) configSearchDir = path.dirname(targetDir);
  } catch {
    // a missing target is reported by the scan
  }
  const loaded = customConfigPath || !untrusted ? loadConfig(customConfigPath || configSearchDir) : { config: {}, configPath: null };
  const config = loaded.config;

  // A config discovered inside the scanned repository may tune the scan, but it may not
  // make the tool write files, wait forever or open network connections.
  if (!customConfigPath && loaded.configPath) {
    const refused = ['output', 'watch', 'verify', 'online'].filter(k => config[k] !== undefined && config[k] !== false && config[k] !== null);
    for (const k of refused) delete config[k];
    if (refused.length) {
      console.error(colors.yellow(`[AuthWarden] Ignoring ${refused.map(k => '"' + k + '"').join(', ')} from ${loaded.configPath}: these options are only accepted on the command line or via --config.`));
    }
    const tuned = ['ignoreRules', 'ignorePaths', 'allowSecrets', 'authIdentifiers', 'baseline'].filter(k => Array.isArray(config[k]) ? config[k].length : config[k]);
    if (tuned.length && !(diffBase && !isInventory(diffBase))) {
      console.error(colors.gray(`[AuthWarden] ${loaded.configPath} sets ${tuned.join(', ')}. Use --untrusted to ignore repository configuration.`));
    }
  }

  const isWatch = !routesOnly && (args.includes('--watch') || config.watch === true);

  const options = {
    online: args.includes('--online') || inputIsOn('INPUT_ONLINE') || config.online === true,
    verify: args.includes('--verify') || inputIsOn('INPUT_VERIFY') || config.verify === true,
    staged: isStaged,
    watch: isWatch,
    format: getArgValue(args, '--format') || process.env.INPUT_FORMAT || config.format || 'terminal',
    output: getArgValue(args, '--output') || process.env.INPUT_OUTPUT || config.output || null,
    failOn: getArgValue(args, '--fail-on') || process.env['INPUT_FAIL-ON'] || process.env.INPUT_FAIL_ON || config.failOn || 'high',
    // A baseline named in a config file is relative to that file, not to the working directory
    baseline: getArgValue(args, '--baseline') ||
      (typeof config.baseline === 'string' && config.baseline
        ? (loaded.configPath ? path.resolve(path.dirname(loaded.configPath), config.baseline) : config.baseline)
        : null),
    saveBaseline: getArgValue(args, '--save-baseline') || null,
    allowSecrets: config.allowSecrets || [],
    authIdentifiers: config.authIdentifiers || [],
    ignoreRules: config.ignoreRules || [],
    ignorePaths: config.ignorePaths || [],
    rulesDir: config.rulesDir || null,
    // The configuration of a repository names rules of that repository only
    rulesWithin: !customConfigPath && config.rulesDir ? path.dirname(loaded.configPath) : null,
    showAll: args.includes('--show-all'),
    untrusted
  };

  const FORMATS = diffBase ? ['terminal', 'markdown', 'md', 'json']
    : routesOnly ? ['terminal', 'markdown', 'md', 'json', 'openapi'] : ['terminal', 'html', 'sarif', 'markdown', 'md', 'json'];
  if (!FORMATS.includes(String(options.format).toLowerCase())) {
    console.error(colors.red(`Unknown --format "${options.format}". Use one of: ${FORMATS.filter(f => f !== 'md').join(', ')}.`));
    return 2;
  }
  options.format = String(options.format).toLowerCase();
  if (diffBase) {
    // `fail-on` of the action has a severity as its default, and one in a config file is meant for scan
    const input = [process.env['INPUT_FAIL-ON'], process.env.INPUT_FAIL_ON].find(v => v && !SEVERITIES.includes(v.trim().toLowerCase()));
    const asked = (getArgValue(args, '--fail-on') || input || '').trim();
    const failOn = asked === 'none' ? [] : asked ? asked.split(',').map(s => s.trim()) : DEFAULT_FAIL;
    const wrong = failOn.find(c => !CHANGES.includes(c));
    if (wrong) {
      console.error(colors.red(`Unknown --fail-on "${wrong}". With --diff use: ${CHANGES.join(', ')}, or none.`));
      return 2;
    }
    try {
      return await runDiff(targetDir, diffBase, failOn, options, customConfigPath ? { config } : null);
    } catch (err) {
      console.error(colors.red(`Error during scan: ${err.message}`));
      return 2;
    } finally {
      if (tempZipDir) fs.rmSync(tempZipDir, { recursive: true, force: true });
    }
  }
  if (![...SEVERITIES, 'none'].includes(String(options.failOn).trim().toLowerCase())) {
    console.error(colors.red(`Unknown --fail-on "${options.failOn}". Use one of: critical, high, medium, low, or none.`));
    return 2;
  }
  options.failOn = String(options.failOn).trim().toLowerCase();
  if (options.output && options.format === 'terminal' && !routesOnly) {
    console.error(colors.yellow('[AuthWarden] --output is ignored with the terminal format; add --format html, sarif, markdown or json.'));
  }

  if (options.watch) {
    return startWatchMode(targetDir, options);
  }

  // Staged mode scans a snapshot of the git index: the content that would be committed
  let scanDir = targetDir;
  let stagedSnapshot = null;
  if (isStaged) {
    stagedSnapshot = createStagedSnapshot(targetDir);
    if (!stagedSnapshot) {
      console.error(colors.yellow('[AuthWarden] --staged needs a git repository; scanning the working tree instead.'));
    } else if (stagedSnapshot.onlyFiles.length === 0) {
      console.log(colors.green('✔ No staged git files to scan. Pre-commit check passed.'));
      return 0;
    } else {
      scanDir = stagedSnapshot.scanDir;
      options.onlyFiles = stagedSnapshot.onlyFiles;
      if (options.rulesWithin) options.rulesWithin = stagedSnapshot.root;
    }
  }

  try {
    const scanResult = await runScan(scanDir, options);
    if (stagedSnapshot) scanResult.targetDir = path.resolve(targetDir) + ' (staged changes)';

    // Route inventory mode: list every discovered endpoint and how it is protected
    if (routesOnly) {
      return printRoutes(scanResult, options);
    }

    // Save baseline mode
    if (options.saveBaseline) {
      const savedPath = saveBaseline(options.saveBaseline, scanResult.findings, scanResult.stats);
      console.log(colors.green(`✔ Saved ${scanResult.findings.length} finding(s) to baseline: ${savedPath}`));
      return 0;
    }

    // Apply existing baseline (suppress historical findings)
    if (options.baseline) {
      const { newFindings, suppressedCount } = applyBaseline(scanResult.findings, options.baseline);
      scanResult.findings = newFindings;
      scanResult.suppressedBaselineCount = suppressedCount;
    }

    // Output formatting
    let outputText = '';
    if (options.format === 'sarif') {
      outputText = generateSarif(scanResult);
    } else if (options.format === 'markdown' || options.format === 'md') {
      outputText = generateMarkdown(scanResult);
    } else if (options.format === 'json') {
      outputText = generateJson(scanResult);
    } else if (options.format === 'html') {
      outputText = generateHtml(scanResult);
    } else {
      printTerminalReport(scanResult, options);
    }

    if (options.output && outputText) {
      fs.writeFileSync(path.resolve(options.output), outputText, 'utf8');
      console.log(colors.green(`Report saved to ${options.output}`));
    } else if (options.format !== 'terminal' && outputText) {
      console.log(outputText);
    }

    // Automatic GitHub Step Summary in GitHub Actions
    if (process.env.GITHUB_STEP_SUMMARY) {
      try {
        const summaryText = generateMarkdown(scanResult);
        fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `\n\n${summaryText}\n`, 'utf8');
      } catch {
        // ignore if not writable
      }
    }

    // Exit code evaluation
    const severityLevels = { critical: 4, high: 3, medium: 2, low: 1 };
    const threshold = options.failOn === 'none' ? Infinity : severityLevels[options.failOn] || 3;

    const hasBlockingFinding = scanResult.findings.some(f => {
      const level = severityLevels[f.severity.toLowerCase()] || 0;
      return level >= threshold;
    });

    return hasBlockingFinding ? 1 : 0;
  } catch (err) {
    console.error(colors.red(`Error during scan: ${err.message}`));
    return 2;
  } finally {
    if (stagedSnapshot) stagedSnapshot.cleanup();
    if (tempZipDir && fs.existsSync(tempZipDir)) {
      try {
        fs.rmSync(tempZipDir, { recursive: true, force: true });
      } catch {
        // ignore cleanup error
      }
    }
  }
}

async function startWatchMode(targetDir, options) {
  console.log(colors.cyan(colors.bold(`\n👁️  AuthWarden Watch Mode Active`)));
  console.log(colors.gray(`Watching ${path.resolve(targetDir)} ... (Press Ctrl+C to stop)\n`));

  let debounceTimer = null;

  // A change saved while a scan runs queues one more scan instead of being dropped
  const triggerScan = coalesceRuns(async () => {
    try {
      console.clear();
      console.log(colors.gray(`[${new Date().toLocaleTimeString()}] File change detected, re-scanning...`));
      const res = await runScan(targetDir, options);
      if (options.baseline) {
        const { newFindings, suppressedCount } = applyBaseline(res.findings, options.baseline);
        res.findings = newFindings;
        res.suppressedBaselineCount = suppressedCount;
      }
      printTerminalReport(res, options);
    } catch (e) {
      console.error(colors.red(`Scan error: ${e.message}`));
    }
  });

  // Initial scan
  await triggerScan();

  try {
    const watcher = watchTree(targetDir, (rel) => {
      if (!isRelevantChange(rel, { outputFile: options.output })) return;
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(triggerScan, 150);
    });

    return new Promise(() => {
      process.on('SIGINT', () => {
        watcher.close();
        process.exit(0);
      });
    });
  } catch (err) {
    console.error(colors.red(`Watch mode error: ${err.message}`));
    return 1;
  }
}

/** authwarden gate [path] [--base <ref>] [--staged] [--untrusted] */
function gateCommand(args) {
  const usage = 'Usage: authwarden gate [path] [--base <ref>] [--staged] [--untrusted]';
  const options = { base: null, staged: false, untrusted: inputIsOn('INPUT_UNTRUSTED') || inputIsOn('AUTHWARDEN_UNTRUSTED') };
  const paths = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--staged') options.staged = true;
    else if (a === '--untrusted') options.untrusted = true;
    else if (a === '--base' || a.startsWith('--base=')) {
      options.base = a === '--base' ? args[++i] : a.slice(7);
      if (!options.base || options.base.startsWith('-')) { console.error(colors.red(`--base needs a branch, tag or commit. ${usage}`)); return 2; }
    } else if (a.startsWith('-')) { console.error(colors.red(`Unknown option "${a}". ${usage}`)); return 2; }
    else paths.push(a);
  }
  const target = paths[0] || process.env.INPUT_PATH || '.';
  if (paths.length > 1 || !fs.existsSync(target) || !fs.statSync(target).isDirectory() || (options.staged && options.base)) {
    console.error(colors.red(paths.length > 1 || (options.staged && options.base) ? usage : `There is no directory "${target}".`));
    return 2;
  }
  return runGate(target, options);
}

/** A file saved by `routes --format json`, not a git ref. */
const isInventory = (base) => /\.json$/i.test(base) && fs.existsSync(base);

/** The routes of the working tree next to those of a git ref, or of a saved `routes --format json`. */
async function runDiff(targetDir, base, failOn, options, given) {
  let before;
  let after;
  let from = base;
  if (isInventory(base)) {
    before = JSON.parse(fs.readFileSync(base, 'utf8')).routes;
    if (!Array.isArray(before)) throw new Error(`${base} is not a route inventory: save one with "authwarden routes --format json --output ${base}"`);
    after = await runScan(targetDir, options);
    if (after.unread.length) throw new Error(`the routes of ${after.unread.join(', ')} could not be read. Please open an issue`);
  } else {
    const compared = await compareWithRef(targetDir, base, { untrusted: options.untrusted, given });
    if (compared.error) throw new Error(compared.error);
    before = compared.before.routes;
    after = compared.after;
    from = `${base} (${compared.commit.slice(0, 7)})`;
  }
  const changes = diffRoutes(before, after.routes);
  const failed = changes.filter(d => failOn.includes(d.change));
  const markdown = () => diffMarkdown(changes, from);
  if (options.format === 'terminal') printDiff(changes, from);
  else {
    const text = options.format === 'json' ? JSON.stringify({ base: from, failOn, failed: failed.length > 0, changes }, null, 2) : markdown();
    if (options.output) {
      fs.writeFileSync(path.resolve(options.output), text, 'utf8');
      console.log(colors.green(`Report saved to ${options.output}`));
    } else console.log(text);
  }
  if (process.env.GITHUB_STEP_SUMMARY) {
    try {
      fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `\n\n${markdown()}\n`, 'utf8');
    } catch {
      // ignore if not writable
    }
  }
  return failed.length ? 1 : 0;
}

function printDiff(changes, from) {
  console.log('');
  console.log(colors.bold(changes.length ? `${changes.length} route(s) changed since ${plain(from)}` : `No route changed its access since ${plain(from)}`));
  console.log(colors.gray('─'.repeat(72)));
  let last = null;
  for (const d of changes) {
    const paint = d.change === 'auth-removed' || d.change === 'access-widened' ? colors.red
      : d.change === 'auth-unclear' || d.change === 'added-open' ? colors.yellow : colors.green;
    if (d.change !== last) console.log(paint(`  ${TITLES[d.change]} (${d.change})`));
    last = d.change;
    console.log(`    ${colors.bold(d.method.padEnd(7))}${plain(d.path)}`);
    console.log(colors.gray(plain(`            ${d.file}:${d.line} · ${describe(d)}`)));
  }
  console.log('');
}

/** Routes by what they ask of the caller: the lines of an access matrix. */
function routesMarkdown(routes, summary) {
  const out = ['## Route inventory', '', `${summary.total} routes: ${summary.protected} protected, ${summary.unprotected} without detected auth, ${summary.unknown} unknown.`, '', '| Route | State | Asks for | Where | Why |', '|---|---|---|---|---|'];
  for (const r of routes) out.push(`| ${cell(`${r.method} ${r.path}`)} | ${r.proxyOnly ? 'proxy only' : r.auth} | ${(r.requires || []).map(cell).join(' ')} | ${cell(`${r.file}:${r.line}`)} | ${cell(r.evidence)} |`);
  return [...out, ''].join('\n');
}

function printRoutes(scanResult, options) {
  const routes = scanResult.routes || [];
  const summary = scanResult.stats.routes || { total: 0, protected: 0, unprotected: 0, unknown: 0 };

  if (options.format !== 'terminal') {
    let text;
    if (options.format === 'json') text = JSON.stringify({ summary, routes }, null, 2);
    else if (options.format === 'openapi') {
      const { document, left } = toOpenApi(routes, { title: path.basename(path.resolve(scanResult.targetDir || '.')), version: VERSION });
      text = JSON.stringify(document, null, 2);
      if (left.length) console.error(colors.gray(`${left.length} route(s) without a URL of their own (GraphQL, tRPC, oRPC, server functions) are not in the document.`));
    } else text = routesMarkdown(routes, summary);
    if (options.output) {
      fs.writeFileSync(path.resolve(options.output), text, 'utf8');
      console.log(colors.green(`Route inventory saved to ${options.output}`));
    } else {
      console.log(text);
    }
    return 0;
  }

  console.log('');
  // Proxy-only routes get their own number: counting them as protected makes the total look better than it is
  const proxyOnly = summary.proxyOnly || 0;
  console.log(colors.bold(`Route inventory: ${summary.total} route(s), ${summary.protected - proxyOnly} protected${proxyOnly ? `, ${proxyOnly} Proxy only` : ''}, ${summary.unprotected} without detected auth, ${summary.unknown || 0} unknown`));
  console.log(colors.gray('─'.repeat(72)));
  for (const w of scanResult.stats.warnings || []) console.log(colors.yellow(`  ▲ ${plain(w)}`));
  if (routes.length === 0) {
    console.log(colors.gray('  No routes discovered (supported: Next.js, Express, Fastify, NestJS, AdonisJS, Sails, Egg, Feathers, Moleculer, routing-controllers, Ts.ED, LoopBack 4, tsoa, Inversify, Hono, Elysia, Bun, Koa, hapi, SvelteKit, Nuxt, Astro, SolidStart, Qwik City, Cloudflare Pages, Convex, Firebase Functions, Supabase Edge Functions, React Router, TanStack Start, tRPC, oRPC, GraphQL, FastAPI, Flask, Django, Django Ninja, Connexion, aiohttp, Sanic, Litestar, Tornado, Falcon, Bottle, Pyramid, Flask-AppBuilder, Go, Laravel, Symfony, WordPress, Slim, CodeIgniter, Yii 2, HumHub, Craft CMS, CakePHP, API Platform, Laminas, Mezzio, ThinkPHP, Rails, Sinatra, Grape, Roda, Hanami, Phoenix, Axum, Actix Web, Rocket, Poem, Salvo, Warp, Tide, Loco, Leptos, Dioxus, Ktor, ASP.NET Core, Spring, JAX-RS, Quarkus, Micronaut, Javalin, Spark, Vert.x, http4k).'));
  }
  const rank = (r) => r.auth === 'unprotected' ? 0 : r.auth === 'unknown' ? 1 : r.proxyOnly ? 2 : 3;
  const sorted = [...routes].sort((a, b) => (rank(a) - rank(b)) || a.path.localeCompare(b.path));
  for (const r of sorted) {
    const status = r.proxyOnly ? colors.cyan('PROXY ONLY ')
      : r.auth === 'protected' ? colors.green('PROTECTED  ') : r.auth === 'unknown' ? colors.cyan('UNKNOWN    ') : colors.yellow('UNPROTECTED');
    console.log(`  ${status} ${colors.bold(r.method.padEnd(7))}${plain(r.path)}`);
    console.log(colors.gray(plain(`              ${r.file}:${r.line} · ${r.framework} · ${r.evidence}${r.requires ? ` · asks for ${r.requires.join(', ')}` : ''}`)));
  }
  console.log('');
  console.log(colors.gray('  "Unprotected" means no auth was detected statically; public endpoints such as login or health checks are expected here.'));
  console.log(colors.gray('  "Unknown" means middleware is present but not recognised as auth; name it under "authIdentifiers" in .authwardenrc.json if it is.'));
  if (summary.proxyOnly) {
    console.log(colors.gray('  "Proxy only" means the only check is in Next.js proxy.ts / middleware.ts, which Next.js does not treat as an'));
    console.log(colors.gray('  authorization boundary: a request that gets past it reaches the handler unchecked. Verify the session in the handler.'));
  }
  console.log('');
  return 0;
}

function getArgValue(args, flag) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith('-')) {
    return args[idx + 1];
  }
  const eqArg = args.find(a => a.startsWith(flag + '='));
  // Everything after the first "=": --output=reports/a=b.html keeps its full path
  if (eqArg) return eqArg.slice(flag.length + 1);
  return null;
}

function printHelp() {
  console.log(`
${colors.bold(colors.cyan('AuthWarden'))} - find the API routes that never check who is calling

${colors.bold('USAGE:')}
  authwarden gate [path] [--base <ref>]    Pass or block: does this change make access worse?
  authwarden scan [path] [options]
  authwarden routes [path] [--format json|markdown|openapi]
  authwarden routes [path] --diff <ref> [--fail-on <changes>]
  authwarden mcp [path] [--untrusted]     MCP server for coding agents (stdio)
  authwarden init-hook
  authwarden rules

${colors.bold('OPTIONS:')}
  --watch             Continuous watch mode: re-scans instantly upon file save
  --format <type>     Output format: terminal (default), html, sarif, markdown, json
  --show-all          Terminal: list every finding, also when many AUTH-003 have LOW confidence
  --output <file>     Write report output to specified file
  --fail-on <level>   Threshold to exit with status 1: critical, high (default), medium, low, none
  --baseline <file>   Filter out historical findings from baseline file
  --save-baseline <f> Save current scan findings to baseline snapshot file
  --config <file>     Path to custom configuration file (.authwardenrc.json)
  --diff <ref>        routes: who may call what, compared with a git ref or a saved routes.json.
                      Exits with 1 on auth-removed and access-widened; --fail-on takes a list of
                      auth-removed, access-widened, auth-unclear, added-open, added, auth-added, removed, none
  --staged            Scan only staged git changes (fast for pre-commit hooks)
  --online            Look up dependency versions on OSV.dev (sends package names and versions only)
  --untrusted         Treat the scanned repo as input only: ignore its config, rules/, inline
                      suppressions and .gitignore (use for pull requests from forks)
  --verify            Safely verify detected secrets against live APIs (Stripe, GitHub, OpenAI, Anthropic, Slack)
  -v, --version       Show version number
  -h, --help          Show this help message

${colors.bold('EXAMPLES:')}
  $ npx authwarden-cli gate
  $ npx authwarden-cli scan .
  $ npx authwarden-cli scan . --watch
  $ npx authwarden-cli scan . --format html --output report.html
  $ npx authwarden-cli scan . --save-baseline .authwarden-baseline.json
  $ npx authwarden-cli scan . --baseline .authwarden-baseline.json
  $ npx authwarden-cli scan . --verify
  $ npx authwarden-cli scan . --online
  $ npx authwarden-cli scan --staged
  $ npx authwarden-cli routes . --format json --output routes.json
  $ npx authwarden-cli routes . --format openapi --output openapi.json
  $ npx authwarden-cli routes . --diff origin/main
  $ npx authwarden-cli init-hook
`);
}

function installPreCommitHook() {
  // Ask git where hooks live: core.hooksPath and linked worktrees (.git is a file) both move them
  const hookDir = gitHooksDir(process.cwd());
  if (!hookDir) {
    console.error(colors.red('Error: not inside a git repository. Run this inside the repository you want to protect.'));
    return 1;
  }
  const shownDir = path.relative(process.cwd(), hookDir) || hookDir;
  try {
    fs.mkdirSync(hookDir, { recursive: true }); // a core.hooksPath directory may not exist yet
  } catch (err) {
    console.error(colors.red(`Failed to create hooks directory ${shownDir}: ${err.message}`));
    return 1;
  }

  const hookFile = path.join(hookDir, 'pre-commit');
  const shownFile = path.join(shownDir, 'pre-commit');
  const hookScript = `#!/usr/bin/env sh
# AuthWarden Pre-commit Security Gate
echo "🛡️  Running AuthWarden pre-commit security check..."
npx --yes authwarden-cli scan . --staged --fail-on high
`;

  if (fs.existsSync(hookFile)) {
    console.error(colors.red(`Error: ${shownFile} already exists. Add this line to it instead:`));
    console.error('  npx --yes authwarden-cli scan . --staged --fail-on high');
    return 1;
  }

  try {
    fs.writeFileSync(hookFile, hookScript, { mode: 0o755 });
    console.log(colors.green(`✔ Successfully installed AuthWarden pre-commit hook in ${shownFile}!`));
    return 0;
  } catch (err) {
    console.error(colors.red(`Failed to write pre-commit hook: ${err.message}`));
    return 1;
  }
}

function listRules() {
  const sevColor = { CRITICAL: colors.red, HIGH: colors.yellow, MEDIUM: colors.blue, LOW: colors.gray };
  console.log('');
  console.log(colors.bold('AuthWarden Core Rule Catalog:'));
  console.log('─'.repeat(72));
  for (const { category, rules } of getCategories()) {
    console.log(colors.bold(category.toUpperCase() + ':'));
    for (const r of rules) {
      const paint = sevColor[r.severity] || colors.gray;
      const meta = colors.gray(`[${r.severity} · confidence ${r.confidence} · ${r.cwe}]`);
      console.log(`  • ${paint(r.id.padEnd(11))}${r.title} ${meta}`);
    }
    console.log('');
  }
  console.log(colors.bold('SCA & KNOWN VULNERABILITIES:'));
  console.log(`  • ${colors.red('CVE-xxxx'.padEnd(11))}Known vulnerable dependency (npm, PyPI, Go, Composer, NuGet, Maven)`);
  console.log(`  • ${'Reachability'.padEnd(11)} Import-level check: is the vulnerable package imported in source?`);
  console.log('');
  return 0;
}
