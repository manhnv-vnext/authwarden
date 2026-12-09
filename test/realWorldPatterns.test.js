import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { runScan } from '../src/index.js';

// Idioms taken from OWASP Juice Shop that AuthWarden used to miss (see docs/case-studies.md)

function tmpTree(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-realworld-'));
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

test('taint follows a TypeScript-annotated declaration into a raw SQL query', async () => {
  const dir = tmpTree({
    'routes/search.ts': [
      "export function searchProducts () {",
      "  return (req: Request, res: Response) => {",
      "    let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''",
      "    criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)",
      "    models.sequelize.query(`SELECT * FROM Products WHERE name LIKE '%${criteria}%'`).then(([rows]) => res.json(rows))",
      "  }",
      "}",
      ''
    ].join('\n')
  });
  const res = await runScan(dir);
  const f = res.findings.find(x => x.ruleId === 'TAINT-002');
  assert.ok(f, 'TAINT-002 expected');
  assert.equal(f.line, 5);
  // The latest assignment that carries the input: the length-capping reassignment on line 4
  assert.equal(f.dataFlow.sourceLine, 4);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('AUTH-003 covers Sequelize/TypeORM findOne({ where: { id } }) without an owner scope', async () => {
  const dir = tmpTree({
    'routes/basket.ts': [
      "export function retrieveBasket () {",
      "  return async (req: Request, res: Response) => {",
      "    const id = req.params.id",
      "    const basket = await BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, as: 'Products' }] })",
      "    res.json({ data: basket })",
      "  }",
      "}",
      ''
    ].join('\n'),
    'routes/scoped.ts': [
      "export function retrieveOwnBasket () {",
      "  return async (req: Request, res: Response) => {",
      "    const basket = await BasketModel.findOne({ where: { id: req.params.id, UserId: req.user.id } })",
      "    res.json({ data: basket })",
      "  }",
      "}",
      ''
    ].join('\n')
  });
  const res = await runScan(dir);
  const hits = res.findings.filter(x => x.ruleId === 'AUTH-003').map(x => `${x.file}:${x.line}`);
  assert.deepEqual(hits, ['routes/basket.ts:4']);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('AUTH-003 covers Django Model.objects.get/filter(id=<variable>) without an owner scope', async () => {
  const dir = tmpTree({
    'mechanic/views.py': [
      'class ReceiveReportView(APIView):',
      '    def get(self, request):',
      '        report_id = request.GET["report_id"]',
      '        service_request = ServiceRequest.objects.filter(id=report_id).first()',
      '        return Response(ServiceRequestSerializer(service_request).data)',
      ''
    ].join('\n'),
    // The ownership heuristic reads nearby lines, so the scoped variant lives in its own file
    'mechanic/own.py': [
      'class OwnReportView(APIView):',
      '    def get(self, request, user=None):',
      '        report = ServiceRequest.objects.filter(id=request.GET["report_id"], user_id=user.id).first()',
      '        return Response(ServiceRequestSerializer(report).data)',
      ''
    ].join('\n')
  });
  const res = await runScan(dir);
  const hits = res.findings.filter(x => x.ruleId === 'AUTH-003').map(x => `${x.file}:${x.line}`);
  assert.deepEqual(hits, ['mechanic/views.py:4']);
  fs.rmSync(dir, { recursive: true, force: true });
});
