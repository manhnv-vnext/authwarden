import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { runScan } from '../src/index.js';

const VIEWS = `from django.views import View
from django.utils.decorators import method_decorator
from shop.guards import my_gate, other
@my_gate
def on_function(request): return save(request)
@method_decorator(my_gate, name='dispatch')
class OnClass(View):
    def post(self, request): return save(request)
class OnMethod(View):
    @my_gate
    def post(self, request): return save(request)
    def put(self, request): return save(request)
@method_decorator(my_gate(role="x"), name="post")
class OneMethod(View):
    def post(self, request): return save(request)
    def put(self, request): return save(request)
@method_decorator([other, my_gate], name="dispatch")
class InList(View):
    def post(self, request): return save(request)
@method_decorator(other(my_gate=False), name="dispatch")
class OnlyAnArgument(View):
    def post(self, request): return save(request)
`;
const NAMES = ['on_function', 'OnClass', 'OnMethod', 'OneMethod', 'InList', 'OnlyAnArgument'];
const URLS = `from django.urls import path
from shop.views import ${NAMES.join(', ')}
urlpatterns = [
${NAMES.map(n => `    path('${n}/', ${n}${n === 'on_function' ? '' : '.as_view()'}),`).join('\n')}
]
`;

async function labels(options) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-django-ids-'));
  try {
    fs.mkdirSync(path.join(dir, 'shop'));
    fs.writeFileSync(path.join(dir, 'shop/views.py'), VIEWS);
    fs.writeFileSync(path.join(dir, 'shop/urls.py'), URLS);
    const { routes } = await runScan(dir, options);
    return Object.fromEntries(routes.map(r => [`${r.method} ${r.path}`, r.auth]));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('Django: a decorator named in authIdentifiers counts wherever it is applied', async () => {
  assert.deepEqual(await labels({ authIdentifiers: ['my_gate'] }), {
    'ANY /on_function/': 'protected',
    'POST /OnClass/': 'protected',
    'POST /OnMethod/': 'protected',
    'PUT /OnMethod/': 'unprotected',
    'POST /OneMethod/': 'protected',
    'PUT /OneMethod/': 'unknown',
    'POST /InList/': 'protected',
    'POST /OnlyAnArgument/': 'unknown'
  });
});

test('Django: without authIdentifiers the same decorators stay unknown', async () => {
  const seen = await labels({});
  assert.equal(Object.values(seen).includes('protected'), false);
  assert.equal(seen['POST /OnMethod/'], 'unknown');
});
