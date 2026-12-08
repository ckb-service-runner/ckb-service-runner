// Scan group 5: the dashboard page. Runs the real runner/assets/app.js with a small fake DOM.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const read = (...p) => readFileSync(join(root, ...p), 'utf8');

class El {
  constructor(tag) { this.tag = tag; this.children = []; this.attrs = {}; this.style = {}; this.own = ''; this.hidden = false; this.className = ''; }
  set textContent(t) { this.children = []; this.own = String(t); }
  get textContent() { return this.own + this.children.map((c) => c.textContent).join(''); }
  get firstChild() { return this.children[0] || null; }
  get lastChild() { return this.children.at(-1) || null; }
  appendChild(c) { this.children.push(c); return c; }
  insertBefore(c, b) { const i = this.children.indexOf(b); this.children.splice(i < 0 ? this.children.length : i, 0, c); return c; }
  removeChild(c) { this.children = this.children.filter((x) => x !== c); return c; }
  remove() {}
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] ?? null; }
  addEventListener() {}
}

const reply = (body) => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(body) });

/** Opens the services page with these answers of the API and returns the text of the page. */
async function servicesPage(services, items) {
  const ids = { view: new El('main'), 'theme-toggle': new El('button') };
  const listeners = {};
  const location = { hash: '#/services' };
  const ctx = {
    location,
    Node: El,
    document: {
      documentElement: new El('html'),
      getElementById: (id) => ids[id] || null,
      createElement: (t) => new El(t),
      createElementNS: (_, t) => new El(t),
      createTextNode: (t) => { const n = new El('#text'); n.textContent = t; return n; },
      querySelectorAll: () => [],
    },
    sessionStorage: { getItem: () => 'token', setItem() {}, removeItem() {} },
    localStorage: { getItem: () => 'dark', setItem() {} },
    addEventListener: (n, f) => { listeners[n] = f; },
    setInterval: () => 0,
    clearInterval() {},
    setTimeout: () => 0,
    fetch: (url) => {
      if (url === '/api/session') return reply({ password_required: true, authenticated: true });
      if (url === '/api/services') return reply(services);
      if (url === '/api/catalog') return reply({ enabled: true, items, unknown: [], unseen: 0 });
      return new Promise(() => {});
    },
  };
  ctx.window = ctx;
  vm.runInNewContext(read('runner', 'assets', 'svc-detail.js'), ctx);
  vm.runInNewContext(read('runner', 'assets', 'app.js'), ctx);
  for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
  return ids.view.textContent;
}

const SID = '0x' + 'aa'.repeat(32);
const svc = (extra = {}) => ({
  service_id: SID, code_hash: SID, name: 'local-name', language: 'rust', status: 'not_approved',
  storage_bytes: 0, jobs: 0, earned_shannons: 0, manifest_type_id: '0xtype1', ...extra,
});
const item = (type_id, name, extra = {}) => ({
  type_id, service_id: SID, name, version: '1.0', deprecated: false, added: true, publishers: 2,
  publisher_address: 'ckt1q' + name, ...extra,
});

test('scan_c13_added_service_shows_the_approved_manifest_only', async () => {
  // The manifest the operator added (type1) is deprecated; another publisher's manifest for the same code
  // (type2) sorts later and says it is fine.
  const items = [item('0xtype1', 'Genuine', { deprecated: true }), item('0xtype2', 'Impostor')];
  const page = await servicesPage([svc()], items);
  assert.match(page, /Genuine/);
  assert.doesNotMatch(page, /Impostor/);
  // Also when the order of the rows is the other way round.
  const page2 = await servicesPage([svc()], items.slice().reverse());
  assert.match(page2, /Genuine/);
  assert.doesNotMatch(page2, /Impostor/);
});

test('scan_c13_manifest_that_changed_its_service_id_is_not_shown', async () => {
  const other = '0x' + 'bb'.repeat(32);
  const page = await servicesPage([svc()], [item('0xtype1', 'Changed', { service_id: other })]);
  assert.doesNotMatch(page, /Changed/);
});

test('scan_c13_service_without_a_manifest_shows_no_manifest_of_a_stranger', async () => {
  const page = await servicesPage([svc({ manifest_type_id: null })], [item('0xtype2', 'Stranger')]);
  assert.doesNotMatch(page, /Stranger/);
  assert.match(page, /local-name/);
});
