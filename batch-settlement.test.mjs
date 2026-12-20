// node --test batch-settlement.test.mjs   (Node 18+, no dependencies)
// A fake closer stands in for doginals.lol. It keeps seq order but does not check payerSig;
// the real closer does (tips §5), and dogespecs ADR-023's regtest suite covers that on chain.

import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { test } from 'node:test';
import {
  BATCH_SCHEME,
  MAINNET,
  b64json,
  batchFacilitator,
  hashFieldsPreimage,
  memoryBatchStore,
  nextTotalKoinu,
  requestPreimage,
  requireBatchPayment,
  tabScript,
  unb64json,
  verifyCompactSig,
} from './batch-settlement.mjs';
import { addressToScript, bytesToHex, scriptToAddress } from './verify.mjs';

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const CLOSER = 'https://closer.example';
const SELLER = 'DGNN7aN63MPcjnn5esF1RhKSmFbFDgcSbb';
const SELLER_SCRIPT = bytesToHex(addressToScript(SELLER, MAINNET));
const NOW = 1_794_936_000;

function keypair() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const jwk = publicKey.export({ format: 'jwk' });
  const y = Buffer.from(jwk.y, 'base64url');
  const pub = Buffer.concat([Buffer.from([y[31] & 1 ? 3 : 2]), Buffer.from(jwk.x, 'base64url')]).toString('hex');
  const signCompact = (preimage) => {
    const sig = sign('sha256', Buffer.from(preimage), { key: privateKey, dsaEncoding: 'ieee-p1363' });
    let s = BigInt(`0x${sig.subarray(32).toString('hex')}`);
    if (s > N >> 1n) s = N - s;
    return sig.subarray(0, 32).toString('hex') + s.toString(16).padStart(64, '0');
  };
  return { pub, signCompact };
}

function world({ tipHeight = 6_500_000, status = 'open' } = {}) {
  const payer = keypair();
  const payee = keypair();
  const terms = { v: 1, kind: 'tips', payerPub: payer.pub, payeePub: payee.pub, expiry: 6_540_000, feeRateKoinuPerKb: 1_000_000, payerPayout: '76a914' + '99'.repeat(20) + '88ac', closer: CLOSER };
  const tab = scriptToAddress(tabScript(terms), MAINNET);
  const closer = { address: tab, terms, status, seq: 0, entries: [], payerSig: null, tipHeight, taps: 0 };
  const fetch = async (url, init = {}) => {
    const path = url.slice(`${CLOSER}/api/drip-tips`.length);
    const json = (status_, body) => ({ ok: status_ < 400, status: status_, json: async () => body });
    if (!url.startsWith(CLOSER)) return json(404, { error: 'not found' });
    if (path === `/tabs/${tab}` && (init.method ?? 'GET') === 'GET') return json(200, { tab: { ...closer, entries: closer.entries.map((e) => ({ ...e })) } });
    if (path === `/tabs/${tab}/tap` && init.method === 'POST') {
      const b = JSON.parse(init.body);
      if (b.seq !== closer.seq + 1) return json(409, { error: `Expected tap #${closer.seq + 1}, got #${b.seq}.` });
      closer.seq = b.seq;
      closer.entries = b.entries;
      closer.payerSig = b.payerSig;
      closer.taps += 1;
      return json(200, { ok: true });
    }
    return json(404, { error: 'Unknown tab.' });
  };
  return { payer, tab, closer, fetch };
}

let nonceN = 0;
function requirement(amount = '100000', extra = {}) {
  nonceN += 1;
  return {
    scheme: BATCH_SCHEME,
    network: MAINNET,
    amount,
    asset: 'DOGE',
    payTo: SELLER,
    maxTimeoutSeconds: 30,
    extra: { nonce: nonceN.toString(16).padStart(32, '0'), validBefore: String(NOW + 30), closers: [CLOSER], ...extra },
  };
}

function pay(w, req, { state, signer = w.payer, tab = w.tab, closer = CLOSER } = {}) {
  const sig = signer.signCompact(requestPreimage({ network: req.network, tab, payTo: req.payTo, amount: req.amount, nonce: req.extra.nonce }));
  const payload = { type: 'voucher', tab, closer, sig, ...(state ? { state } : {}) };
  return { x402Version: 2, paymentPayload: { x402Version: 2, resource: { url: 'https://api.example/x' }, accepted: req, payload }, paymentRequirements: req };
}

/** The next state raising the seller to `total` (the fake closer doesn't check payerSig). */
const raise = (w, total) => ({ seq: w.closer.seq + 1, entries: [{ script: SELLER_SCRIPT, koinu: Number(total) }], payerSig: `3044${'ab'.repeat(68)}01` });

test('request digest matches the shared vector (pydoge computes the same)', () => {
  const pre = requestPreimage({ network: MAINNET, tab: 'A9xDripTabExampleNotARealAddress1', payTo: SELLER, amount: '100000', nonce: '8d2e4c6a0b1f3e5d7c9a2b4d6f8e0a1c' });
  assert.equal(createHash('sha256').update(pre).digest('hex'), '330ac6909c835f763c9feff390efca68357588dfef46c7d85d76554badd74bcf');
  assert.equal(hashFieldsPreimage('d', ['ab']).length, 4 + 1 + 4 + 2);
});

test('compact signatures: good, wrong key, high-S', () => {
  const k = keypair();
  const pre = hashFieldsPreimage('t', ['x']);
  const sig = k.signCompact(pre);
  assert.ok(verifyCompactSig(k.pub, pre, sig));
  assert.ok(!verifyCompactSig(keypair().pub, pre, sig));
  const high = sig.slice(0, 64) + (N - BigInt(`0x${sig.slice(64)}`)).toString(16).padStart(64, '0');
  assert.ok(!verifyCompactSig(k.pub, pre, high));
});

test('nextTotalKoinu: floor on the first commitment, exact raises after', () => {
  assert.equal(nextTotalKoinu(0, 100_000, 0), 1_000_000n);
  assert.equal(nextTotalKoinu(900_000, 100_000, 1_000_000), null);
  assert.equal(nextTotalKoinu(1_000_000, 1, 1_000_000), 1_000_001n);
});

test('pay-per-call: raise once, use the headroom, then raise by the price', async () => {
  const w = world();
  const fac = batchFacilitator({ fetch: w.fetch, now: () => NOW });

  const r0 = requirement();
  const v0 = await fac.verify(pay(w, r0));
  assert.equal(v0.invalidReason, 'invalid_batch_settlement_dogecoin_insufficient_commitment');
  assert.deepEqual(v0.extra, { tab: w.tab, chargedKoinu: '0', ceilingKoinu: '0', seq: 0 });

  const s1 = await fac.settle(pay(w, requirement(), { state: raise(w, 1_000_000) }));
  assert.ok(s1.success, s1.errorReason);
  assert.equal(s1.transaction, `${w.tab}:1`);
  assert.equal(s1.extra.chargedKoinu, '100000');
  assert.equal(w.closer.taps, 1);

  for (let i = 2; i <= 10; i++) {
    const s = await fac.settle(pay(w, requirement()));
    assert.ok(s.success, s.errorReason);
    assert.equal(s.extra.chargedKoinu, String(i * 100_000));
  }
  assert.equal(w.closer.taps, 1, 'nine calls, no new state');

  const over = await fac.settle(pay(w, requirement()));
  assert.equal(over.errorReason, 'invalid_batch_settlement_dogecoin_insufficient_commitment');
  assert.equal(over.extra.chargedKoinu, '1000000');

  const s11 = await fac.settle(pay(w, requirement(), { state: raise(w, 1_100_000) }));
  assert.ok(s11.success, s11.errorReason);
  assert.equal(s11.extra.ceilingKoinu, '1100000');
});

test('a nonce is charged once; a failed settle frees it', async () => {
  const w = world();
  const fac = batchFacilitator({ fetch: w.fetch, now: () => NOW });
  const req = requirement();
  const failed = await fac.settle(pay(w, req));
  assert.equal(failed.errorReason, 'invalid_batch_settlement_dogecoin_insufficient_commitment');
  const ok = await fac.settle(pay(w, req, { state: raise(w, 1_000_000) }));
  assert.ok(ok.success, ok.errorReason);
  const again = await fac.settle(pay(w, req));
  assert.equal(again.errorReason, 'duplicate_settlement');
  assert.equal((await fac.verify(pay(w, req))).invalidReason, 'duplicate_settlement');
});

test('refusals: wrong signer, stale state, unlisted closer, expiring, unfunded, tampered terms', async () => {
  const w = world();
  const fac = batchFacilitator({ fetch: w.fetch, now: () => NOW });
  await fac.settle(pay(w, requirement(), { state: raise(w, 1_000_000) }));

  assert.equal((await fac.settle(pay(w, requirement(), { signer: keypair() }))).errorReason, 'invalid_batch_settlement_dogecoin_signature');
  const stale = await fac.settle(pay(w, requirement(), { state: { ...raise(w, 2_000_000), seq: 5 } }));
  assert.equal(stale.errorReason, 'invalid_batch_settlement_dogecoin_stale_state');
  assert.equal(stale.extra.seq, 1);
  assert.equal((await fac.settle(pay(w, requirement(), { closer: 'https://other.example' }))).errorReason, 'invalid_batch_settlement_dogecoin_closer_not_accepted');

  const late = world({ tipHeight: 6_540_000 - 2880 - 60 });
  const facLate = batchFacilitator({ fetch: late.fetch, now: () => NOW });
  assert.equal((await facLate.verify(pay(late, requirement()))).invalidReason, 'invalid_batch_settlement_dogecoin_tab_expiring');

  const funding = world({ status: 'funding' });
  const facF = batchFacilitator({ fetch: funding.fetch, now: () => NOW });
  assert.equal((await facF.verify(pay(funding, requirement()))).invalidReason, 'invalid_batch_settlement_dogecoin_tab_unfunded');

  const swapped = world();
  swapped.closer.terms = { ...swapped.closer.terms, payerPub: keypair().pub };
  const facS = batchFacilitator({ fetch: swapped.fetch, now: () => NOW });
  assert.equal((await facS.verify(pay(swapped, requirement()))).invalidReason, 'invalid_batch_settlement_dogecoin_tab_unknown');

  const expired = requirement('100000', { validBefore: String(NOW - 1) });
  assert.equal((await fac.verify(pay(w, expired))).invalidReason, 'invalid_batch_settlement_dogecoin_expired');
});

test('two sellers share one tab; each is held to its own total', async () => {
  const w = world();
  const fac = batchFacilitator({ fetch: w.fetch, now: () => NOW, store: memoryBatchStore() });
  await fac.settle(pay(w, requirement(), { state: raise(w, 1_000_000) }));
  w.closer.entries.push({ script: '76a914' + 'a1'.repeat(20) + '88ac', koinu: 5_000_000 });
  const s = await fac.settle(pay(w, requirement('900000')));
  assert.ok(s.success, s.errorReason);
  assert.equal((await fac.settle(pay(w, requirement('1')))).errorReason, 'invalid_batch_settlement_dogecoin_insufficient_commitment');
});

test('middleware: 402 with terms, then serves a paid request', async () => {
  const w = world();
  const fac = batchFacilitator({ fetch: w.fetch });
  const mw = requireBatchPayment({ facilitator: fac, payTo: SELLER, price: 100_000, closers: [CLOSER] });
  const run = async (headers) => {
    const res = { statusCode: 200, headers: {}, body: '', setHeader(k, v) { this.headers[k.toLowerCase()] = v; }, end(b) { this.body = b ?? ''; } };
    const req = { headers: { host: 'api.example', ...headers }, url: '/x' };
    let served = false;
    await mw(req, res, () => { served = true; });
    return { res, served, req };
  };

  const first = await run({});
  assert.equal(first.res.statusCode, 402);
  const required = unb64json(first.res.headers['payment-required']);
  const offer = required.accepts[0];
  assert.equal(offer.scheme, BATCH_SCHEME);
  assert.equal(required.resource.url, 'https://api.example/x');

  const body = pay(w, offer, { state: raise(w, 1_000_000) });
  const paid = await run({ 'payment-signature': b64json(body.paymentPayload) });
  assert.ok(paid.served);
  assert.equal(unb64json(paid.res.headers['payment-response']).extra.chargedKoinu, '100000');

  const cheaper = { ...offer, amount: '1', extra: { ...offer.extra, nonce: 'f'.repeat(32) } };
  const tricked = await run({ 'payment-signature': b64json(pay(w, cheaper).paymentPayload) });
  assert.equal(tricked.res.statusCode, 402, 'a client cannot pick its own price');
});
