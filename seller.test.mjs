// node --test seller.test.mjs
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { b64json, unb64json } from './batch-settlement.mjs';
import { fileBatchStore, listRoutes, loadConfig, matchRoute, parsePrice, sellerHandler } from './seller.mjs';

const SELLER = 'DGNN7aN63MPcjnn5esF1RhKSmFbFDgcSbb';
const TAB = 'A9xDripTabExampleNotARealAddress1';

const base = () => ({
  payTo: SELLER,
  closers: ['https://closer.example'],
  upstream: 'http://127.0.0.1:9',
  serviceName: 'Test bot',
  routes: [
    { method: 'GET', path: '/v1/ask', price: '0.001 DOGE', input: { queryParams: { q: 'hi' } }, output: { type: 'json', example: { a: 1 } } },
    { method: 'POST', path: '/v1/files/*', price: 5 },
  ],
});

test('parsePrice takes koinu or DOGE', () => {
  assert.equal(parsePrice(100000), '100000');
  assert.equal(parsePrice('0.001 DOGE'), '100000');
  assert.equal(parsePrice('2 doge'), '200000000');
  assert.equal(parsePrice('0.00000001 DOGE'), '1');
  assert.throws(() => parsePrice('0'));
  assert.throws(() => parsePrice('0.000000001 DOGE'));
  assert.throws(() => parsePrice('-5'));
});

test('loadConfig explains what is missing', () => {
  assert.throws(() => loadConfig({ ...base(), payTo: '' }), /payTo/);
  assert.throws(() => loadConfig({ ...base(), closers: [] }), /closers/);
  assert.throws(() => loadConfig({ ...base(), upstream: 'ftp://x' }), /upstream/);
  assert.throws(() => loadConfig({ ...base(), list: { directory: 'https://d.example' } }), /publicUrl/);
  const c = loadConfig({ ...base(), publicUrl: 'https://bot.example/', list: { directory: 'https://d.example/' } });
  assert.equal(c.publicUrl, 'https://bot.example');
  assert.deepEqual(c.list.directories, ['https://d.example']);
});

test('matchRoute: exact paths, prefix routes, methods', () => {
  const { routes } = loadConfig(base());
  assert.equal(matchRoute(routes, 'GET', '/v1/ask')?.path, '/v1/ask');
  assert.equal(matchRoute(routes, 'POST', '/v1/ask'), null);
  assert.equal(matchRoute(routes, 'GET', '/v1/ask/more'), null);
  assert.equal(matchRoute(routes, 'POST', '/v1/files/a.png')?.path, '/v1/files/*');
});

test('fileBatchStore survives a restart and never goes below zero', async () => {
  const f = join(mkdtempSync(join(tmpdir(), 'x402-seller-')), 'state.json');
  const s = fileBatchStore(f);
  await s.add(TAB, SELLER, 300n);
  assert.equal(await s.claim('k1', 2_000_000_000, 1), true);
  assert.equal(await s.claim('k1', 2_000_000_000, 1), false);
  const again = fileBatchStore(f);
  assert.equal(await again.charged(TAB, SELLER), 300n);
  assert.equal(await again.isClaimed('k1', 1), true);
  await again.add(TAB, SELLER, -1000n);
  assert.equal(await again.charged(TAB, SELLER), 0n);
  assert.equal(JSON.parse(readFileSync(f, 'utf8')).charged[`${TAB}|${SELLER}`], undefined);
});

/** A facilitator that accepts every payment, and records un-charges. */
function fakeFacilitator() {
  const uncharged = [];
  return {
    uncharged,
    async settle() {
      return { success: true, transaction: `${TAB}:1`, network: 'bip122:1a91e3dace36e2be3bf030a65679fe82', payer: TAB };
    },
    async uncharge(tab, payTo, koinu) {
      uncharged.push([tab, payTo, String(koinu)]);
    },
  };
}

async function withSeller(handler, fn) {
  const srv = createServer(handler);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    return await fn(`http://127.0.0.1:${srv.address().port}`);
  } finally {
    srv.close();
  }
}

async function paidHeader(origin, path) {
  const r = await fetch(`${origin}${path}`);
  const required = unb64json(r.headers.get('payment-required'));
  return b64json({ x402Version: 2, accepted: required.accepts[0], payload: { type: 'voucher' } });
}

test('unlisted paths are 404; listed ones answer 402 with Bazaar discovery info', async () => {
  const h = sellerHandler(base(), { facilitator: fakeFacilitator() });
  await withSeller(h, async (o) => {
    assert.equal((await fetch(`${o}/admin`)).status, 404);
    const r = await fetch(`${o}/v1/ask?q=hi`);
    assert.equal(r.status, 402);
    const body = await r.json();
    assert.equal(body.accepts[0].amount, '100000');
    assert.equal(body.accepts[0].payTo, SELLER);
    assert.equal(body.resource.serviceName, 'Test bot');
    assert.deepEqual(body.extensions.bazaar.info.input, { type: 'http', method: 'GET', queryParams: { q: 'hi' } });
    assert.equal(body.extensions.bazaar.info.output.type, 'json');
  });
});

test('a paid request reaches the bot with payer headers and without the voucher', async () => {
  const fac = fakeFacilitator();
  let seen;
  const upstream = async (url, init) => {
    seen = { url, init };
    return new Response(JSON.stringify({ answer: 42 }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const h = sellerHandler(base(), { facilitator: fac, fetch: upstream });
  await withSeller(h, async (o) => {
    const r = await fetch(`${o}/v1/ask?q=hi`, { headers: { 'PAYMENT-SIGNATURE': await paidHeader(o, '/v1/ask?q=hi'), 'x-x402-payer': 'spoofed' } });
    assert.equal(r.status, 200);
    assert.deepEqual(await r.json(), { answer: 42 });
    assert.ok(r.headers.get('payment-response'));
  });
  assert.equal(seen.url, 'http://127.0.0.1:9/v1/ask?q=hi');
  assert.equal(seen.init.headers['x-x402-payer'], TAB);
  assert.equal(seen.init.headers['x-x402-amount'], '100000');
  assert.equal(seen.init.headers['payment-signature'], undefined);
  assert.equal(fac.uncharged.length, 0);
});

test('a failed bot call is un-charged', async () => {
  for (const upstream of [
    async () => new Response('boom', { status: 503 }),
    async () => {
      throw new Error('ECONNREFUSED');
    },
  ]) {
    const fac = fakeFacilitator();
    const h = sellerHandler(base(), { facilitator: fac, fetch: upstream });
    await withSeller(h, async (o) => {
      const r = await fetch(`${o}/v1/ask`, { headers: { 'PAYMENT-SIGNATURE': await paidHeader(o, '/v1/ask') } });
      assert.equal(r.status, 502);
      assert.equal(r.headers.get('payment-response'), null);
      assert.match((await r.json()).error, /not charged/);
    });
    assert.deepEqual(fac.uncharged, [[TAB, SELLER, '100000']]);
  }
});

test('listRoutes posts each exact route to each directory', async () => {
  const calls = [];
  const fakeFetch = async (url, init) => {
    calls.push([url, JSON.parse(init.body)]);
    return new Response('{}', { status: 200 });
  };
  await listRoutes({ ...base(), publicUrl: 'https://bot.example', list: { directory: 'https://d.example' } }, { fetch: fakeFetch, log: () => {} });
  assert.deepEqual(calls, [['https://d.example/v1/x402/resources', { url: 'https://bot.example/v1/ask', method: 'GET' }]]);
});
