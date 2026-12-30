import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runScan } from '../src/index.js';
import { scanFrameworks } from '../src/engines/frameworks/index.js';

const project = (files) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'authwarden-engines-'));
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), text);
  }
  return dir;
};
const RAILS = {
  Gemfile: 'gem "rails"\n',
  'config/routes.rb': 'Rails.application.routes.draw do\n  resources :orders, only: [:destroy]\nend\n',
  'app/controllers/orders_controller.rb': 'class OrdersController < ActionController::API\n  def destroy\n    Order.find(params[:id]).destroy!\n  end\nend\n'
};

test('an engine that breaks neither ends the scan nor passes for a clean result', () => {
  const dir = project(RAILS);
  const files = Object.keys(RAILS).map(name => ({ path: path.join(dir, name), relative: name, name: path.basename(name), ext: path.extname(name) }));
  const routes = [];
  routes.push = () => { throw new Error('something new'); };
  const ctx = { project: {}, routes };
  assert.deepEqual(scanFrameworks(files, ctx), []);
  assert.deepEqual(ctx.failed.map(f => [f.engine, f.message]), [['Rails', 'something new']]);
});

test('the coverage scorecard says what is read of a Ruby, PHP or Go project', async () => {
  const res = await runScan(project({ ...RAILS, 'routes/web.php': '<?php\n', 'main.go': 'package main\n' }));
  const detail = (target) => res.stats.coverageScorecard.find(c => c.target === target)?.detail;
  assert.match(detail('Ruby'), /Rails/);
  assert.match(detail('PHP'), /Laravel/);
  assert.match(detail('Go'), /Gin/);
  assert.equal(res.routes.length, 1);
  assert.deepEqual(res.stats.warnings, []);
});
