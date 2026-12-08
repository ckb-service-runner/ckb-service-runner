// CodeQL triage (js/unvalidated-dynamic-method-call): the dashboard router only opens its own pages. Runs the real app.js
// with a small fake DOM, starting with the given URL hash.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { read } from './lib.mjs';

class El {
  constructor(tag) { this.tag = tag; this.children = []; this.attrs = {}; this.style = {}; this.own = ''; }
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

async function start(hash) {
  const ids = { view: new El('main'), 'theme-toggle': new El('button') };
  const listeners = {};
  const requests = [];
  const location = { hash };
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
    // The session request answers; the others stay open, so that only the router and the page code run.
    fetch: (url) => {
      requests.push(url);
      return url === '/api/session'
        ? Promise.resolve({ json: () => Promise.resolve({ password_required: true, authenticated: true }) })
        : new Promise(() => {});
    },
  };
  ctx.window = ctx;
  vm.runInNewContext(read('runner', 'assets', 'app.js'), ctx);
  await new Promise((r) => setImmediate(r));
  return { view: ids.view, requests, go: (h) => { location.hash = h; listeners.hashchange(); } };
}

const INHERITED = ['__proto__', 'constructor', 'toString', 'valueOf', 'hasOwnProperty', '__defineGetter__', '__lookupGetter__'];

test('audit_codeql_router_opens_only_own_pages', async () => {
  const want = await start('#/overview');
  assert.ok(want.view.children.length > 0, 'the overview page is drawn');
  assert.ok(want.requests.includes('/api/status'), 'the status poll starts');
  const overview = want.view.textContent;

  // A real page is still opened by its name.
  const other = await start('#/logs');
  assert.ok(other.view.children.length > 0);
  assert.notEqual(other.view.textContent, overview);

  for (const name of INHERITED) {
    // As the first page: an exception here would show "Cannot reach CSR." and the status poll would not start.
    const a = await start(`#/${name}`);
    assert.equal(a.view.textContent, overview, `start with #/${name}`);
    assert.ok(a.view.children.length > 0, `start with #/${name}`);
    assert.ok(a.requests.includes('/api/status'), `status poll after #/${name}`);
    // As a later change of the hash.
    other.go(`#/${name}`);
    assert.equal(other.view.textContent, overview, `change to #/${name}`);
    other.go('#/logs');
  }
});
