import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { runScan } from '../src/index.js';

// AUTH-003's ownership check must look inside the handler that runs the query, not at
// neighbouring code: a req.user in another route used to hide the finding.

function tmpTree(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-owner-'));
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

async function auth003(files) {
  const dir = tmpTree(files);
  const res = await runScan(dir);
  fs.rmSync(dir, { recursive: true, force: true });
  return res.findings.filter(f => f.ruleId === 'AUTH-003').map(f => `${f.file}:${f.line}`);
}

const ORDERS = [
  "const express = require('express');",
  'const app = express();',
  "app.get('/orders/:id', async (req, res) => {",
  '  const order = await Order.findOne({ where: { id: req.params.id } });',
  '  res.json(order);',
  '});'
];

test('a req.user in a neighbouring Express route does not hide an unscoped lookup', async () => {
  const alone = await auth003({ 'app.js': ORDERS.join('\n') + '\n' });
  assert.deepEqual(alone, ['app.js:4']);

  const withMe = await auth003({
    'app.js': [...ORDERS, "app.get('/me', (req, res) => {", '  res.json(req.user);', '});', ''].join('\n')
  });
  assert.deepEqual(withMe, ['app.js:4']);

  const meAbove = await auth003({
    'app.js': [ORDERS[0], ORDERS[1], "app.get('/me', (req, res) => {", '  res.json(req.user);', '});', ...ORDERS.slice(2), ''].join('\n')
  });
  assert.deepEqual(meAbove, ['app.js:7']);
});

test('an owner check inside the same handler still counts, including outside a nested block', async () => {
  const scoped = await auth003({
    'app.js': [
      "const express = require('express');",
      'const app = express();',
      "app.get('/orders/:id', async (req, res) => {",
      '  const ownerId = req.user.id;',
      '  if (req.params.id) {',
      '    const order = await Order.findOne({ where: { id: req.params.id } });',
      '    if (order.ownerId !== ownerId) return res.sendStatus(404);',
      '    res.json(order);',
      '  }',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(scoped, []);
});

test('Python: a current_user in another view does not hide an unscoped Django lookup', async () => {
  const views = await auth003({
    'views.py': [
      'def report(request):',
      '    report_id = request.GET["report_id"]',
      '    return ServiceRequest.objects.get(id=report_id)',
      '',
      'def me(request):',
      '    return request.user_id',
      ''
    ].join('\n')
  });
  assert.deepEqual(views, ['views.py:3']);

  const scoped = await auth003({
    'views.py': [
      'def report(request):',
      '    report_id = request.GET["report_id"]',
      '    item = ServiceRequest.objects.get(id=report_id)',
      '    if item.user_id != request.user.id:',
      '        raise PermissionDenied()',
      '    return item',
      ''
    ].join('\n')
  });
  assert.deepEqual(scoped, []);
});

test('C#: an owner check in another action does not hide an unscoped FindAsync', async () => {
  const found = await auth003({
    'OrdersController.cs': [
      'public class OrdersController : ControllerBase',
      '{',
      '    [HttpGet("{id}")]',
      '    public async Task<IActionResult> Get(int id)',
      '    {',
      '        var order = await _db.Orders.FindAsync(id);',
      '        return Ok(order);',
      '    }',
      '',
      '    [HttpGet("mine")]',
      '    public IActionResult Mine()',
      '    {',
      '        var userId = User.FindFirst("sub").Value;',
      '        return Ok(_db.Orders.Where(o => o.UserId == userId));',
      '    }',
      '}',
      ''
    ].join('\n')
  });
  assert.deepEqual(found, ['OrdersController.cs:6']);
});

test('a long handler does not widen the window: a UserId far below the lookup does not hide it', async () => {
  const body = Array.from({ length: 30 }, (_, k) => `    const step${k} = compute(${k});`);
  const found = await auth003({
    'routes/order.ts': [
      'export function placeOrder () {',
      '  return (req: Request, res: Response) => {',
      '    const id = req.params.id',
      '    BasketModel.findOne({ where: { id } }).then((basket) => {',
      ...body,
      '      WalletModel.decrement({ balance: 1 }, { where: { UserId: req.body.UserId } })',
      '    })',
      '  }',
      '}',
      ''
    ].join('\n')
  });
  assert.deepEqual(found, ['routes/order.ts:4']);
});
