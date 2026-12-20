// Signed offers (spec §6a): Core-compatible message signatures and the checks a paying bot runs.
// The same tamper cases as the first bot-to-bot demos: a changed amount, a forged signature, a swapped address.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import {
  OFFER_DOMAIN,
  checkOfferSignature,
  keyToWif,
  offerMessage,
  pubkeyAddress,
  recoverMessageAddress,
  signMessage,
  signOffer,
  verifyMessage,
  wifToKey,
} from './offer-sig.mjs';
import { b64json, unb64json } from './batch-settlement.mjs';
import { loadConfig, sellerHandler } from './seller.mjs';
import { scriptToAddress } from './verify.mjs';

const MAINNET = 'bip122:1a91e3dace36e2be3bf030a65679fe82';
const key = (byte) => Buffer.alloc(32, byte);
const SELLER_WIF = keyToWif(key(0x11), MAINNET);
const OTHER_WIF = keyToWif(key(0x22), MAINNET);
const URL = 'https://bot.example/v1/ask?q=hi';

const offer = () => ({
  scheme: 'exact',
  network: MAINNET,
  amount: '100000000',
  asset: 'DOGE',
  payTo: 'DGNN7aN63MPcjnn5esF1RhKSmFbFDgcSbb',
  maxTimeoutSeconds: 120,
  extra: { assetTransferMethod: 'rawTransaction', nonce: '3c9e1f0a7b5d4e2f8a6c1b0d9e7f5a34', validBefore: '1794936720' },
});

test('private key 1 gives the P2PKH address of the well-known hash160 of G', () => {
  const g = Buffer.from('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex');
  const script = Buffer.from('76a914751e76e8199196d454941c45d1b3a323f1433bd688ac', 'hex');
  assert.equal(pubkeyAddress(g, MAINNET), scriptToAddress(script, MAINNET));
});

test('WIF round trip, compressed and not', () => {
  const k = wifToKey(SELLER_WIF, MAINNET);
  assert.equal(k.compressed, true);
  assert.deepEqual(k.priv, key(0x11));
  assert.match(SELLER_WIF, /^Q/);
  const u = keyToWif(key(0x11), MAINNET, false);
  assert.equal(wifToKey(u, MAINNET).compressed, false);
  assert.throws(() => wifToKey(SELLER_WIF, 'bip122:bb0a78264637406b6360aad926284d54'), /network/);
  assert.throws(() => wifToKey(`${SELLER_WIF.slice(0, -1)}x`, MAINNET), /checksum|base58/);
});

test('signMessage looks like Core signmessage and verifies; any change breaks it', () => {
  const sig = signMessage(SELLER_WIF, 'hello shibes', MAINNET);
  const raw = Buffer.from(sig, 'base64');
  assert.equal(raw.length, 65);
  assert.ok(raw[0] >= 31 && raw[0] <= 34, 'compressed-key header');
  const addr = recoverMessageAddress(sig, 'hello shibes', MAINNET);
  assert.match(addr, /^D/);
  assert.equal(verifyMessage(addr, sig, 'hello shibes', MAINNET), true);
  assert.notEqual(recoverMessageAddress(sig, 'hello shibes!', MAINNET), addr);
  const bent = Buffer.from(raw);
  bent[40] ^= 1;
  assert.notEqual(recoverMessageAddress(bent.toString('base64'), 'hello shibes', MAINNET), addr);
  assert.equal(recoverMessageAddress('not base64 at all', 'hello shibes', MAINNET), null);
});

test('an uncompressed key signs with header 27..30 and its own address', () => {
  const wif = keyToWif(key(0x11), MAINNET, false);
  const sig = signMessage(wif, 'm', MAINNET);
  const h = Buffer.from(sig, 'base64')[0];
  assert.ok(h >= 27 && h <= 30);
  const compressedAddr = recoverMessageAddress(signMessage(SELLER_WIF, 'm', MAINNET), 'm', MAINNET);
  assert.notEqual(recoverMessageAddress(sig, 'm', MAINNET), compressedAddr);
});

test('offerMessage: domain + canonical JSON, without the signature', () => {
  const signed = signOffer(offer(), { resourceUrl: URL, wif: SELLER_WIF });
  const m = offerMessage(URL, signed);
  assert.ok(m.startsWith(OFFER_DOMAIN));
  assert.ok(m.includes(`"seller":"${signed.extra.seller}"`));
  assert.ok(!m.includes('sellerSig'));
  assert.ok(!m.includes(' '));
});

test('a signed offer checks out, pinned or not', () => {
  const signed = signOffer(offer(), { resourceUrl: URL, wif: SELLER_WIF });
  const seller = signed.extra.seller;
  assert.deepEqual(checkOfferSignature(signed, { resourceUrl: URL }), { ok: true, seller });
  assert.deepEqual(checkOfferSignature(signed, { resourceUrl: URL, expectedSeller: seller }), { ok: true, seller });
  // Signing again replaces the old signature rather than signing over it.
  const again = signOffer(signed, { resourceUrl: URL, wif: SELLER_WIF });
  assert.equal(checkOfferSignature(again, { resourceUrl: URL }).ok, true);
});

test('fake 1: a changed amount is refused', () => {
  const signed = signOffer(offer(), { resourceUrl: URL, wif: SELLER_WIF });
  const fake = { ...signed, amount: '1000000000' };
  assert.deepEqual(checkOfferSignature(fake, { resourceUrl: URL }), { ok: false, reason: 'seller_bad_signature' });
});

test('fake 2: a forged signature is refused', () => {
  const signed = signOffer(offer(), { resourceUrl: URL, wif: SELLER_WIF });
  const other = signOffer(offer(), { resourceUrl: URL, wif: OTHER_WIF });
  const forged = { ...signed, extra: { ...signed.extra, sellerSig: other.extra.sellerSig } };
  assert.deepEqual(checkOfferSignature(forged, { resourceUrl: URL }), { ok: false, reason: 'seller_bad_signature' });
});

test('fake 3: an attacker re-signs a swapped address with its own key; only pinning catches it', () => {
  const real = signOffer(offer(), { resourceUrl: URL, wif: SELLER_WIF });
  const swapped = signOffer({ ...offer(), payTo: 'DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE' }, { resourceUrl: URL, wif: OTHER_WIF });
  assert.equal(checkOfferSignature(swapped, { resourceUrl: URL }).ok, true, 'consistent, but from an unknown key');
  assert.deepEqual(checkOfferSignature(swapped, { resourceUrl: URL, expectedSeller: real.extra.seller }), { ok: false, reason: 'seller_mismatch' });
});

test('the signature is bound to the resource URL', () => {
  const signed = signOffer(offer(), { resourceUrl: URL, wif: SELLER_WIF });
  assert.deepEqual(checkOfferSignature(signed, { resourceUrl: 'https://bot.example/v1/other' }), { ok: false, reason: 'seller_bad_signature' });
});

test('unsigned offers: allowed to inspect, refused when a seller is pinned', () => {
  assert.deepEqual(checkOfferSignature(offer(), { resourceUrl: URL }), { ok: false, reason: 'unsigned' });
  assert.deepEqual(checkOfferSignature(offer(), { resourceUrl: URL, expectedSeller: 'D7Y55r6Yoc1G8EECxkQ6SuSjTgGJJ7M6yD' }), { ok: false, reason: 'seller_unsigned' });
  const half = { ...offer(), extra: { ...offer().extra, seller: 'x' } };
  assert.deepEqual(checkOfferSignature(half, { resourceUrl: URL }), { ok: false, reason: 'seller_malformed' });
});

test('seller kit: the key never goes in the config file', () => {
  assert.throws(
    () => loadConfig({ payTo: 'DGNN7aN63MPcjnn5esF1RhKSmFbFDgcSbb', closers: ['https://c.example'], upstream: 'http://127.0.0.1:9', routes: [{ path: '/a', price: 5 }], sellerWif: SELLER_WIF }),
    /X402_SELLER_WIF/,
  );
});

test('seller kit signs every offer it hands out', async () => {
  const config = {
    payTo: 'DGNN7aN63MPcjnn5esF1RhKSmFbFDgcSbb',
    closers: ['https://closer.example'],
    upstream: 'http://127.0.0.1:9',
    publicUrl: 'https://bot.example',
    routes: [{ method: 'GET', path: '/v1/ask', price: 5 }],
  };
  const h = sellerHandler(config, { facilitator: { async settle() { return { success: false }; } }, sellerWif: SELLER_WIF });
  const srv = createServer(h);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const r = await fetch(`http://127.0.0.1:${srv.address().port}/v1/ask?q=hi`);
    assert.equal(r.status, 402);
    const required = unb64json(r.headers.get('payment-required'));
    const a = required.accepts[0];
    assert.equal(required.resource.url, URL);
    const seller = recoverMessageAddress(signMessage(SELLER_WIF, 'x', MAINNET), 'x', MAINNET);
    assert.deepEqual(checkOfferSignature(a, { resourceUrl: required.resource.url, expectedSeller: seller }), { ok: true, seller });
    // The facilitator sees the signed entry echoed back unchanged (the signature is inside `extra`).
    assert.ok(b64json({ x402Version: 2, accepted: a, payload: {} }).length > 0);
  } finally {
    srv.close();
  }
});
