// Offline dashboard tests: node --test tests/dashboard.test.cjs (Node 18+).
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const { runInNewContext } = require('node:vm');

const html = readFileSync(join(__dirname, '../web/index.html'), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const settle = () => new Promise(resolve => setImmediate(resolve));

function snapshot(version = 'v1', host = 'alpha.example') {
  return {
    generated_at: version,
    countries: {
      XX: { code: 'XX', name: 'Example', count: 2, residential: 1, datacenter: 1, nodes: [
        { host, port: 443, residential: 'residential', exit: { org: 'Test ISP' } },
        { host: 'beta.example', port: 443, residential: 'datacenter' },
      ] },
    },
  };
}

function element(filter) {
  const listeners = {};
  return {
    writes: 0, textContent: '', classList: { add() {}, remove() {} },
    set innerHTML(value) { this.html = value; this.writes++; },
    get innerHTML() { return this.html; },
    getAttribute: () => filter,
    addEventListener(type, fn) { (listeners[type] ??= []).push(fn); },
    emit(type, target) { for (const fn of listeners[type] || []) fn({ target }); },
  };
}

function dashboard() {
  const ids = Object.fromEntries([...html.matchAll(/\bid="([^"]+)"/g)].map(m => [m[1], element()]));
  const filters = ['all', 'residential', 'datacenter', 'unknown'].map(element);
  const pending = [], copies = [];
  let tick, expire;
  runInNewContext(script, {
    document: { getElementById: id => ids[id], querySelectorAll: () => filters },
    location: { origin: 'https://example.invalid', pathname: '/' },
    window: { isSecureContext: true },
    navigator: { clipboard: { writeText: async text => copies.push(text) } },
    setInterval(fn) { tick = fn; },
    setTimeout(fn, ms) { if (ms === 30000) expire = fn; return fn; },
    clearTimeout(fn) { if (expire === fn) expire = null; },
    AbortController,
    fetch: (_, { signal }) => new Promise((resolve, reject) => {
      signal.addEventListener('abort', () => reject(signal.reason));
      pending.push(resolve);
    }),
  });
  return {
    ...ids, pending, copies, tick, expire: () => expire(),
    searchFor(value) { ids.search.emit('input', { value }); },
    filter(i) { filters[i].emit('click'); },
    async respond(data, status = 200) {
      pending.shift()({ ok: status === 200, status, json: async () => data });
      await settle();
    },
  };
}

test('manual and scheduled refresh share one request; only success shows a toast', async () => {
  const page = dashboard();
  await page.respond(snapshot());
  page.refresh.emit('click');
  page.tick();
  assert.equal(page.pending.length, 1);
  assert.equal(page.refresh.disabled, true);
  assert.equal(page.toast.textContent, '');
  await page.respond(null, 503);
  assert.equal(page.toast.textContent, '');
  assert.match(page['refresh-status'].textContent, /503/);
  assert.match(page.list.innerHTML, /alpha\.example/);
  page.refresh.emit('click');
  await page.respond(snapshot());
  assert.equal(page['refresh-status'].textContent, '');
  assert.equal(page.toast.textContent, '已刷新');
  assert.equal(page.list.writes, 1);
});

test('timeout releases the refresh lock; invalid updates preserve the last valid version', async () => {
  const page = dashboard();
  page.expire();
  await settle();
  assert.equal(page.refresh.disabled, false);
  assert.match(page.list.innerHTML, /超时/);
  page.pending.shift(); // Discard the aborted request.
  page.tick();
  await page.respond(snapshot());
  page.tick();
  await page.respond({ generated_at: 'v2' });
  assert.match(page.meta.textContent, /v1/);
  assert.match(page.list.innerHTML, /alpha\.example/);
  page.tick();
  await page.respond(snapshot('v2', 'gamma.example'));
  assert.match(page.list.innerHTML, /gamma\.example/);
  assert.equal(page['refresh-status'].textContent, '');
});

test('skip identical matches, not equal-sized sets; count visible categories only', async () => {
  const page = dashboard();
  await page.respond(snapshot());
  page.searchFor('EXAMPLE');
  assert.equal(page.list.writes, 1);
  page.searchFor('  isp ');
  assert.match(page.list.innerHTML, /共 1 个.*住宅 1.*机房 0/);
  page.searchFor('beta');
  assert.match(page.list.innerHTML, /共 1 个.*住宅 0.*机房 1/);
  page.filter(1);
  assert.match(page.list.innerHTML, /没有匹配/);
  page.searchFor('');
  assert.match(page.list.innerHTML, /住宅 1.*机房 0/);
  page.tick();
  await page.respond(snapshot('v2', 'gamma.example'));
  assert.match(page.list.innerHTML, /gamma\.example/);
  assert.doesNotMatch(page.list.innerHTML, /beta\.example/);
});

test('delegated copy fires once after re-renders; copy all ignores filters', async () => {
  const page = dashboard();
  await page.respond(snapshot());
  page.filter(2);
  page.filter(1);
  const link = page.list.innerHTML.match(/data-link="([^"]+)"/)[1];
  page.list.emit('click', { closest: () => null });
  page.list.emit('click', { closest: () => ({ getAttribute: () => link }) });
  page['copy-all'].emit('click');
  assert.equal(page.copies.length, 2);
  assert.equal(page.copies[0], link);
  assert.match(page.copies[1], /alpha\.example:443\n.*beta\.example:443/);
});
