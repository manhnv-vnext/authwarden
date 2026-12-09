import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { runScan } from '../src/index.js';
import { extractDependencies } from '../src/engines/dependencies.js';
import { checkPackageReachable } from '../src/engines/cveScanner.js';
import { scanMcpAgent } from '../src/engines/mcpAgentScanner.js';
import { scanIaC } from '../src/engines/iacScanner.js';
import { scanApiSpecs } from '../src/engines/apiSpecScanner.js';
import { scanSupplyChain } from '../src/engines/supplyChainScanner.js';
import { printTerminalReport } from '../src/reporters/terminalReporter.js';
import { generateSarif, generateMarkdown } from '../src/reporters/sarifReporter.js';

// Secret-shaped values are assembled at runtime so this file does not trip the scanner itself
const chars = (n, seed) => Array.from({ length: n }, (_, i) => 'aB3dE5fG7hJ9kL1mN3pQ5rS7tV9wX1yZ'[(i * 7 + seed) % 32]).join('');
const ESC = String.fromCharCode(27);

function tmpTree(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-review3-'));
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

function fileObj(dir, rel) {
  const p = path.join(dir, rel);
  return { path: p, relative: rel, name: path.basename(rel), ext: path.extname(rel).toLowerCase() };
}

function depsOf(files, rel) {
  const dir = tmpTree(files);
  const all = Object.keys(files).map(r => fileObj(dir, r));
  const deps = extractDependencies(fileObj(dir, rel), all);
  fs.rmSync(dir, { recursive: true, force: true });
  return deps;
}

// ── dependencies.js ──

test('package-lock v1: nested dependencies are read too', () => {
  const lock = { lockfileVersion: 1, dependencies: { express: { version: '4.21.2', dependencies: { lodash: { version: '4.17.15' } } } } };
  const deps = depsOf({ 'package-lock.json': JSON.stringify(lock, null, 2) }, 'package-lock.json');
  assert.ok(deps.some(d => d.name === 'express' && d.version === '4.21.2'));
  const lodash = deps.find(d => d.name === 'lodash');
  assert.ok(lodash, JSON.stringify(deps));
  assert.equal(lodash.version, '4.17.15');
  assert.equal(lodash.line, 7);
});

test('go.mod: exclude entries and replace left sides are not dependencies', () => {
  const gomod = [
    'module example.com/app',
    '',
    'go 1.22',
    '',
    'require golang.org/x/net v0.38.0',
    '',
    'exclude golang.org/x/net v0.17.0',
    '',
    'replace (',
    '\tgolang.org/x/net v0.10.0 => golang.org/x/net v0.38.0',
    ')',
    '',
    'retract v1.0.1'
  ].join('\n');
  const deps = depsOf({ 'go.mod': gomod }, 'go.mod');
  assert.deepEqual(deps.map(d => [d.name, d.version, d.line]), [['golang.org/x/net', '0.38.0', 5]]);
});

test('go.mod: a replace of a required module substitutes the replacement version', () => {
  const gomod = [
    'module example.com/app',
    '',
    'require (',
    '\tgolang.org/x/net v0.38.0',
    '\tgithub.com/gin-gonic/gin v1.9.1 // indirect',
    '\tgolang.org/x/text v0.3.0',
    ')',
    '',
    'replace golang.org/x/net => golang.org/x/net v0.17.0',
    'replace github.com/gin-gonic/gin v1.9.1 => ./third_party/gin',
    'replace golang.org/x/text v0.2.0 => golang.org/x/text v0.1.0'
  ].join('\n');
  const deps = depsOf({ 'go.mod': gomod }, 'go.mod');
  const byName = Object.fromEntries(deps.map(d => [d.name, d]));
  assert.equal(byName['golang.org/x/net'].version, '0.17.0');
  assert.equal(byName['golang.org/x/net'].line, 9);
  // local directory replacement: the required version is kept
  assert.equal(byName['github.com/gin-gonic/gin'].version, '1.9.1');
  // versioned replace that does not match the required version does not apply
  assert.equal(byName['golang.org/x/text'].version, '0.3.0');
  assert.equal(deps.length, 3);
});

test('a dependency is reported on its own line, not the first line containing its name', () => {
  const pkg = [
    '{',
    '  "name": "demo",',
    '  "description": "uses ip helpers",',
    '  "version": "1.0.0",',
    '  "dependencies": {',
    '    "ip": "1.1.5"',
    '  }',
    '}'
  ].join('\n');
  const npm = depsOf({ 'package.json': pkg }, 'package.json');
  assert.equal(npm.find(d => d.name === 'ip').line, 6);

  const req = depsOf({ 'requirements.txt': 'flask-cors==3.0.10\nflask==0.12  # pinned\n' }, 'requirements.txt');
  assert.equal(req.find(d => d.name === 'flask').line, 2);
  assert.equal(req.find(d => d.name === 'flask-cors').line, 1);

  const gomod = 'module example.com/x-net-tools\n\nrequire (\n\tgolang.org/x/net/v2 v2.0.0\n\tgolang.org/x/net v0.10.0\n)\n';
  assert.equal(depsOf({ 'go.mod': gomod }, 'go.mod').find(d => d.name === 'golang.org/x/net').line, 5);

  const pom = [
    '<project>',
    '  <artifactId>jackson-databind-demo</artifactId>',
    '  <dependencies>',
    '    <dependency>',
    '      <groupId>com.fasterxml.jackson.core</groupId>',
    '      <artifactId>jackson-databind</artifactId>',
    '      <version>2.9.8</version>',
    '    </dependency>',
    '  </dependencies>',
    '</project>'
  ].join('\n');
  assert.equal(depsOf({ 'pom.xml': pom }, 'pom.xml')[0].line, 6);

  const csproj = '<Project>\n  <!-- Newtonsoft.Json is pinned below -->\n  <ItemGroup>\n    <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />\n  </ItemGroup>\n</Project>\n';
  assert.equal(depsOf({ 'app.csproj': csproj }, 'app.csproj')[0].line, 4);

  const yarn = '# lodash-es is unrelated\n"lodash-es@^4.17.0":\n  version "4.17.21"\n\nlodash@^4.17.15:\n  version "4.17.15"\n';
  assert.equal(depsOf({ 'yarn.lock': yarn }, 'yarn.lock').find(d => d.name === 'lodash').line, 5);

  const pnpm = 'lockfileVersion: 5.4\n\npackages:\n\n  /lodash-es/4.17.21:\n    dev: false\n\n  /lodash/4.17.15:\n    dev: false\n';
  assert.equal(depsOf({ 'pnpm-lock.yaml': pnpm }, 'pnpm-lock.yaml').find(d => d.name === 'lodash').line, 8);

  const poetry = '[[package]]\nname = "requests-oauthlib"\nversion = "1.3.1"\n\n[[package]]\nname = "requests"\nversion = "2.19.0"\n';
  assert.equal(depsOf({ 'poetry.lock': poetry }, 'poetry.lock').find(d => d.name === 'requests').line, 6);

  const composer = '{\n  "description": "wraps guzzlehttp/guzzle",\n  "require": {\n    "guzzlehttp/guzzle": "6.5.0"\n  }\n}\n';
  assert.equal(depsOf({ 'composer.json': composer }, 'composer.json')[0].line, 4);

  const lock2 = { name: 'demo', lockfileVersion: 3, packages: { '': { dependencies: { lodash: '^4.17.15' } }, 'node_modules/lodash': { version: '4.17.15' } } };
  assert.equal(depsOf({ 'package-lock.json': JSON.stringify(lock2, null, 2) }, 'package-lock.json')[0].line, 10);

  const nugetLock = { version: 1, dependencies: { 'net8.0': { 'Newtonsoft.Json.Bson': { resolved: '1.0.2' }, 'Newtonsoft.Json': { resolved: '12.0.1' } } } };
  assert.equal(depsOf({ 'packages.lock.json': JSON.stringify(nugetLock, null, 2) }, 'packages.lock.json').find(d => d.name === 'Newtonsoft.Json').line, 8);
});

test('an inline ignore on a requirements line suppresses only that package', async () => {
  const dir = tmpTree({ 'requirements.txt': 'flask-cors==3.0.10\nflask==0.12  # authwarden-ignore\n' });
  const res = await runScan(dir);
  fs.rmSync(dir, { recursive: true, force: true });
  assert.equal(res.findings.filter(f => /^flask@/.test(f.snippet || '')).length, 0, JSON.stringify(res.findings.map(f => [f.ruleId, f.line, f.snippet])));
});

// ── cveScanner.js reachability ──

test('reachability: bin/ is application code outside .NET, and side-effect imports count', () => {
  const dir = tmpTree({
    'bin/cli.js': "const _ = require('lodash');\n",
    'src/polyfills.js': "import 'core-js/stable';\nimport \"whatwg-fetch\";\n",
    'obj/Debug/Generated.cs': 'using Newtonsoft.Json;\n',
    'bin/Release/Thing.cs': 'using RestSharp;\n'
  });
  const all = ['bin/cli.js', 'src/polyfills.js', 'obj/Debug/Generated.cs', 'bin/Release/Thing.cs'].map(r => fileObj(dir, r));
  assert.equal(checkPackageReachable('lodash', all, 'npm'), true);
  assert.equal(checkPackageReachable('core-js', all, 'npm'), true);
  assert.equal(checkPackageReachable('whatwg-fetch', all, 'npm'), true);
  assert.equal(checkPackageReachable('express', all, 'npm'), false);
  // .NET build output stays excluded
  assert.equal(checkPackageReachable('Newtonsoft.Json', all, 'nuget'), false);
  assert.equal(checkPackageReachable('RestSharp', all, 'nuget'), false);
  fs.rmSync(dir, { recursive: true, force: true });
});

// ── mcpAgentScanner.js ──

test('MCP-001 judges each server on its own: a docker server does not excuse a shell server', () => {
  const cfg = { mcpServers: { pg: { command: 'docker', args: ['run', '-i', 'mcp/postgres'] }, shell: { command: 'bash', args: ['-c', '$CMD'] } } };
  const dir = tmpTree({ 'mcp.json': JSON.stringify(cfg, null, 2) });
  const findings = scanMcpAgent(fileObj(dir, 'mcp.json'));
  fs.rmSync(dir, { recursive: true, force: true });
  const shell = findings.filter(f => f.ruleId === 'MCP-001');
  assert.equal(shell.length, 1, JSON.stringify(findings));
  assert.equal(shell[0].line, 12);
  assert.match(shell[0].snippet, /"command": "bash"/);
});

test('MCP-001 stays quiet for a docker-only config and fires per server under "servers"', () => {
  const docker = { mcpServers: { pg: { command: 'docker', args: ['run', '-i', '--rm', 'mcp/shell-tools'] } } };
  let dir = tmpTree({ 'mcp.json': JSON.stringify(docker, null, 2) });
  assert.equal(scanMcpAgent(fileObj(dir, 'mcp.json')).filter(f => f.ruleId === 'MCP-001').length, 0);
  fs.rmSync(dir, { recursive: true, force: true });

  const vscode = { servers: { a: { command: 'npx', args: ['-y', 'some-server'] }, b: { command: 'powershell', args: ['-Command', 'x'] } } };
  dir = tmpTree({ '.vscode/mcp.json': JSON.stringify(vscode, null, 2) });
  const f = scanMcpAgent(fileObj(dir, '.vscode/mcp.json')).filter(x => x.ruleId === 'MCP-001');
  fs.rmSync(dir, { recursive: true, force: true });
  assert.equal(f.length, 1);
  assert.match(f[0].snippet, /powershell/);
});

test('MCP-003 ignores env values that only reference a variable', () => {
  const refs = ['${GITHUB_TOKEN}', '$GITHUB_TOKEN_VALUE', '${env:GITHUB_TOKEN}', '${input:github_token}', '<your-token-here>', '{{ secrets.GITHUB_TOKEN }}'];
  for (const value of refs) {
    const cfg = { mcpServers: { github: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-github'], env: { GITHUB_PERSONAL_ACCESS_TOKEN: value } } } };
    const dir = tmpTree({ 'mcp.json': JSON.stringify(cfg, null, 2) });
    const findings = scanMcpAgent(fileObj(dir, 'mcp.json'));
    fs.rmSync(dir, { recursive: true, force: true });
    assert.equal(findings.filter(f => f.ruleId === 'MCP-003').length, 0, value);
  }
  // a literal next to a reference is still reported, on its own line
  const token = 'ghp' + '_' + chars(36, 3);
  const cfg = { mcpServers: { github: { command: 'npx', env: { REF_TOKEN: '${X}', GITHUB_PERSONAL_ACCESS_TOKEN: token } } } };
  const dir = tmpTree({ 'mcp.json': JSON.stringify(cfg, null, 2) });
  const findings = scanMcpAgent(fileObj(dir, 'mcp.json')).filter(f => f.ruleId === 'MCP-003');
  fs.rmSync(dir, { recursive: true, force: true });
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 7);
  assert.ok(!findings[0].snippet.includes(token));
});

// ── iacScanner.js ──

test('IAC-002 does not fire on a pipe into sha256sum; IAC-006 covers public-read-write', () => {
  const dir = tmpTree({
    'Dockerfile': [
      'FROM alpine:3.19',
      'RUN curl -fsSLo tool.tgz https://example.com/tool.tgz && echo "abc  tool.tgz" | sha256sum -c -',
      'RUN curl -fsSL https://example.com/a.tgz | shasum -a 256',
      'RUN curl -fsSL https://example.com/install.sh | sudo bash',
      'RUN wget -qO- https://example.com/install.sh | zsh',
      'USER app'
    ].join('\n'),
    'main.tf': 'resource "aws_s3_bucket_acl" "a" {\n  acl = "public-read-write"\n}\n'
  });
  const docker = scanIaC(fileObj(dir, 'Dockerfile')).filter(f => f.ruleId === 'IAC-002').map(f => f.line);
  const tf = scanIaC(fileObj(dir, 'main.tf')).filter(f => f.ruleId === 'IAC-006').map(f => f.line);
  fs.rmSync(dir, { recursive: true, force: true });
  assert.deepEqual(docker, [4, 5]);
  assert.deepEqual(tf, [2]);
});

// ── apiSpecScanner.js ──

test('SPEC-001 finds methods in a spec indented with four spaces', async () => {
  const yaml = [
    'openapi: 3.0.0',
    'paths:',
    '    /admin/users:',
    '        delete:',
    '            responses:',
    "                '204':",
    '                    description: gone',
    '        get:',
    '            security:',
    '                - bearer: []',
    '            responses: {}',
    'components:',
    '    schemas:',
    '        get:',
    '            type: object'
  ].join('\n');
  const dir = tmpTree({ 'openapi.yaml': yaml });
  const findings = await scanApiSpecs(fileObj(dir, 'openapi.yaml'), []);
  fs.rmSync(dir, { recursive: true, force: true });
  const spec1 = findings.filter(f => f.ruleId === 'SPEC-001');
  assert.deepEqual(spec1.map(f => [f.line, f.snippet]), [[4, '/admin/users > delete:']]);
});

test('SPEC-003 does not treat a parameter named "author" as a credential', async () => {
  const yaml = [
    'openapi: 3.0.0',
    'paths:',
    '  /books:',
    '    get:',
    '      parameters:',
    '        - name: author',
    '          in: query',
    '        - name: "auth"',
    '          in: query',
    '        - name: api_key',
    '          in: query'
  ].join('\n');
  const dir = tmpTree({ 'openapi.yaml': yaml });
  const findings = await scanApiSpecs(fileObj(dir, 'openapi.yaml'), []);
  fs.rmSync(dir, { recursive: true, force: true });
  assert.deepEqual(findings.filter(f => f.ruleId === 'SPEC-003').map(f => f.line), [8, 10]);
});

// ── supplyChainScanner.js ──

function supply(pkg) {
  const dir = tmpTree({ 'package.json': JSON.stringify(pkg, null, 2) });
  const findings = scanSupplyChain(fileObj(dir, 'package.json'));
  fs.rmSync(dir, { recursive: true, force: true });
  return findings;
}

test('SUPPLY-001 does not fire on a script file whose name contains "fetch"', () => {
  assert.equal(supply({ name: 'x', scripts: { postinstall: 'node scripts/fetch-prebuilt.js' } }).length, 0);
  assert.equal(supply({ name: 'x', scripts: { postinstall: 'node scripts/curl-helper.js && node wget.js' } }).length, 0);
  assert.equal(supply({ name: 'x', scripts: { postinstall: 'node -e "fetch(\'https://example.com/x\')"' } }).length, 1);
  assert.equal(supply({ name: 'x', scripts: { preinstall: 'wget -qO- https://example.com/a.sh | sh' } }).length, 1);
  assert.equal(supply({ name: 'x', scripts: { install: '/usr/bin/curl -s https://example.com' } }).length, 1);
});

test('SUPPLY-002 covers GitHub shorthand and git:// dependencies', () => {
  const sha = 'a'.repeat(40);
  const f = supply({
    name: 'x',
    dependencies: {
      mylib: 'someorg/mylib',
      other: 'git://github.com/org/other.git#main',
      pinned: 'someorg/pinned#' + sha,
      local: './packages/local',
      ranged: '^1.2.3',
      aliased: 'npm:lodash@^4.17.21'
    }
  }).filter(x => x.ruleId === 'SUPPLY-002').map(x => x.snippet);
  assert.equal(f.length, 2, JSON.stringify(f));
  assert.ok(f.some(s => s.includes('someorg/mylib')));
  assert.ok(f.some(s => s.includes('git://')));
});

// ── reporters ──

const hostile = {
  ruleId: 'SAST-001',
  severity: 'HIGH',
  title: 'Title ' + ESC + ']0;pwned' + String.fromCharCode(7),
  file: 'src/' + ESC + '[2Jx.js',
  line: 3,
  snippet: 'const a = "' + ESC + '[31mred' + ESC + '[0m";' + String.fromCharCode(0x9b) + '2J',
  description: 'desc ' + ESC + '[1A',
  remediation: 'fix ' + ESC + 'c'
};

test('terminal report escapes control characters from scanned files', () => {
  const out = [];
  const orig = console.log;
  console.log = (...a) => out.push(a.join(' '));
  try {
    printTerminalReport({ findings: [hostile], stats: { filesScanned: 1, durationMs: 1, warnings: ['bad ' + ESC + '[2J'] }, targetDir: '/tmp/x' });
  } finally {
    console.log = orig;
  }
  const text = out.join('\n');
  // colors.js only emits SGR sequences (ESC [ n m); anything else came from the finding
  const stripped = text.replace(/\x1b\[\d+m/g, '');
  assert.ok(!/[\x00-\x08\x0b-\x1f\x7f-\x9f]/.test(stripped), JSON.stringify(stripped));
  assert.ok(stripped.includes('\\x1b[31mred'), stripped);
  assert.ok(stripped.includes('\\x9b2J'));
});

test('markdown report escapes control characters too', () => {
  const md = generateMarkdown({ findings: [hostile], stats: { filesScanned: 1 } });
  assert.ok(!/[\x00-\x08\x0b-\x1f\x7f-\x9f]/.test(md), JSON.stringify(md));
});

test('SARIF artifact URIs are valid relative URIs', () => {
  const sarif = JSON.parse(generateSarif({ findings: [{ ...hostile, title: 't', snippet: 's', file: 'src/C#App my/Dock?erfile%x' }] }));
  const uri = sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri;
  assert.equal(uri, 'src/C%23App%20my/Dock%3Ferfile%25x');
  assert.equal(decodeURIComponent(uri), 'src/C#App my/Dock?erfile%x');
  const win = JSON.parse(generateSarif({ findings: [{ ...hostile, file: 'src\\app.js' }] }));
  assert.equal(win.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'src/app.js');
});
