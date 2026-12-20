// Signed offers (spec §6a, ADR-029): the seller signs each `accepts` entry it hands out, so a
// paying bot can tell the amount and address were not changed on the way, and that they came from
// a seller it already knows.
//
// The signature is Dogecoin Core's own `signmessage` format (65-byte compact, base64), so anyone
// can check one with `dogecoin-cli verifymessage <seller> <sellerSig> "<message>"`. No new crypto.
//
// Node 18+, no dependencies.

import { createECDH, createPrivateKey, createPublicKey, sign as ecSign, verify as ecVerify } from 'node:crypto';
import { addressToScript, bytesToHex, canonicalJson, hash160, NETWORKS, scriptToAddress, sha256 } from './verify.mjs';

/** Prefix of every signed offer message (the domain, so the signature can't be reused elsewhere). */
export const OFFER_DOMAIN = 'x402-doge-offer-v1:';
/** Core's message magic. */
export const MESSAGE_MAGIC = 'Dogecoin Signed Message:\n';

const WIF_VERSION = Object.freeze({ dogecoin: 0x9e, 'dogecoin-testnet': 0xf1 });
const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = [
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
];
const SPKI_COMPRESSED = Buffer.from('3036301006072a8648ce3d020106052b8104000a032200', 'hex');
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

// ---------------------------------------------------------------------------
// small helpers

const mod = (a, m) => ((a % m) + m) % m;

function modPow(b, e, m) {
  let r = 1n;
  b = mod(b, m);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}

const inv = (a, m) => modPow(a, m - 2n, m); // m is prime

function add(a, b) {
  if (!a) return b;
  if (!b) return a;
  if (a[0] === b[0]) {
    if (mod(a[1] + b[1], P) === 0n) return null;
    const l = mod(3n * a[0] * a[0] * inv(2n * a[1], P), P);
    const x = mod(l * l - 2n * a[0], P);
    return [x, mod(l * (a[0] - x) - a[1], P)];
  }
  const l = mod((b[1] - a[1]) * inv(b[0] - a[0], P), P);
  const x = mod(l * l - a[0] - b[0], P);
  return [x, mod(l * (a[0] - x) - a[1], P)];
}

function mul(k, pt) {
  let r = null;
  let q = pt;
  k = mod(k, N);
  while (k > 0n) {
    if (k & 1n) r = add(r, q);
    q = add(q, q);
    k >>= 1n;
  }
  return r;
}

const toBig = (b) => BigInt(`0x${Buffer.from(b).toString('hex') || '0'}`);
const to32 = (n) => Buffer.from(n.toString(16).padStart(64, '0'), 'hex');

function varint(n) {
  if (n < 0xfd) return Buffer.of(n);
  if (n <= 0xffff) return Buffer.of(0xfd, n & 0xff, n >> 8);
  const b = Buffer.alloc(5);
  b[0] = 0xfe;
  b.writeUInt32LE(n, 1);
  return b;
}

const varbytes = (b) => Buffer.concat([varint(b.length), b]);

function b58decode(s) {
  let n = 0n;
  for (const ch of s) {
    const d = B58.indexOf(ch);
    if (d < 0) throw new Error('base58: bad character');
    n = n * 58n + BigInt(d);
  }
  const hex = n.toString(16);
  const body = n === 0n ? Buffer.alloc(0) : Buffer.from(hex.length % 2 ? `0${hex}` : hex, 'hex');
  let zeros = 0;
  while (s[zeros] === '1') zeros += 1;
  return Buffer.concat([Buffer.alloc(zeros), body]);
}

function netName(network) {
  const net = NETWORKS[network];
  if (!net) throw new Error('unknown network');
  return net.name;
}

/** P2PKH address of a pubkey on `network` (CAIP-2). */
export function pubkeyAddress(pubkey, network) {
  const script = Buffer.concat([Buffer.of(0x76, 0xa9, 0x14), hash160(pubkey), Buffer.of(0x88, 0xac)]);
  return scriptToAddress(script, network);
}

// ---------------------------------------------------------------------------
// keys

/** Decode a Dogecoin WIF. Returns { priv: Buffer(32), compressed }. */
export function wifToKey(wif, network) {
  const raw = b58decode(String(wif).trim());
  const body = raw.subarray(0, raw.length - 4);
  if (raw.length < 5 || !Buffer.from(sha256(sha256(body))).subarray(0, 4).equals(raw.subarray(raw.length - 4))) throw new Error('WIF: bad checksum');
  if (body[0] !== WIF_VERSION[netName(network)]) throw new Error('WIF: not a key for this network');
  if (body.length === 34 && body[33] === 0x01) return { priv: Buffer.from(body.subarray(1, 33)), compressed: true };
  if (body.length === 33) return { priv: Buffer.from(body.subarray(1, 33)), compressed: false };
  throw new Error('WIF: wrong length');
}

/** Encode a 32-byte private key as a Dogecoin WIF (compressed by default). */
export function keyToWif(priv, network, compressed = true) {
  const k = Buffer.from(priv);
  if (k.length !== 32) throw new Error('private key must be 32 bytes');
  const body = Buffer.concat([Buffer.of(WIF_VERSION[netName(network)]), k, compressed ? Buffer.of(1) : Buffer.alloc(0)]);
  const full = Buffer.concat([body, Buffer.from(sha256(sha256(body))).subarray(0, 4)]);
  let n = toBig(full);
  let out = '';
  while (n > 0n) {
    out = B58[Number(n % 58n)] + out;
    n /= 58n;
  }
  for (const b of full) {
    if (b !== 0) break;
    out = `1${out}`;
  }
  return out;
}

function keyObjects(priv) {
  const ecdh = createECDH('secp256k1');
  ecdh.setPrivateKey(priv);
  const full = ecdh.getPublicKey(null, 'uncompressed'); // 04 || x || y
  const b64u = (b) => Buffer.from(b).toString('base64url');
  const privateKey = createPrivateKey({
    key: { kty: 'EC', crv: 'secp256k1', d: b64u(priv), x: b64u(full.subarray(1, 33)), y: b64u(full.subarray(33)) },
    format: 'jwk',
  });
  return { privateKey, full, compressed: ecdh.getPublicKey(null, 'compressed') };
}

// ---------------------------------------------------------------------------
// Core-compatible signed messages

/** sha256 of the framed message. Core signs sha256 of this again. */
function framedHash(message) {
  const m = Buffer.from(String(message), 'utf8');
  return Buffer.from(sha256(Buffer.concat([varbytes(Buffer.from(MESSAGE_MAGIC, 'utf8')), varbytes(m)])));
}

/** The 32-byte digest Core's `signmessage` / `verifymessage` sign: sha256d(varbytes(magic) || varbytes(message)). */
export function messageDigest(message) {
  return Buffer.from(sha256(framedHash(message)));
}

/** OpenSSL's own check of (r, s) by `pub` over the message. Node hashes `framedHash` once more → the digest. */
function opensslVerifies(pub, message, r, s) {
  const x = pub.subarray(1, 33);
  const cpub = pub.length === 33 ? pub : Buffer.concat([Buffer.of(pub[64] & 1 ? 3 : 2), x]);
  try {
    const key = createPublicKey({ key: Buffer.concat([SPKI_COMPRESSED, cpub]), format: 'der', type: 'spki' });
    return ecVerify('sha256', framedHash(message), { key, dsaEncoding: 'ieee-p1363' }, Buffer.concat([to32(r), to32(s)]));
  } catch {
    return false;
  }
}

/** Like Core's `signmessage`: base64 65-byte compact signature (header 31..34 for a compressed key). */
export function signMessage(wif, message, network) {
  const { priv, compressed } = wifToKey(wif, network);
  const { privateKey, full, compressed: cpub } = keyObjects(priv);
  const pub = compressed ? cpub : full;
  const digest = messageDigest(message);
  // Node hashes its input once with sha256, so signing framedHash signs sha256(framedHash) = digest.
  const rs = ecSign('sha256', framedHash(message), { key: privateKey, dsaEncoding: 'ieee-p1363' });
  const r = toBig(rs.subarray(0, 32));
  let s = toBig(rs.subarray(32));
  if (s > N >> 1n) s = N - s; // low-S, like libsecp256k1
  for (let recid = 0; recid < 4; recid += 1) {
    const sig = Buffer.concat([Buffer.of(27 + recid + (compressed ? 4 : 0)), to32(r), to32(s)]);
    try {
      if (recoverPubkey(sig, digest).equals(pub)) return sig.toString('base64');
    } catch {
      /* try the next recovery id */
    }
  }
  throw new Error('could not make a recoverable signature');
}

/** Recover the signer's pubkey (compressed or not, per the header) from a 65-byte compact signature. */
export function recoverPubkey(sig, digest) {
  if (sig.length !== 65) throw new Error('signature must be 65 bytes');
  const header = sig[0];
  if (header < 27 || header > 34) throw new Error('bad signature header');
  const compressed = header >= 31;
  const recid = (header - 27) & 3;
  const r = toBig(sig.subarray(1, 33));
  const s = toBig(sig.subarray(33));
  if (r <= 0n || r >= N || s <= 0n || s >= N) throw new Error('signature out of range');
  const x = r + BigInt(recid >> 1) * N;
  if (x >= P) throw new Error('signature out of range');
  const y2 = mod(x * x * x + 7n, P);
  let y = modPow(y2, (P + 1n) / 4n, P);
  if ((y * y) % P !== y2) throw new Error('not on the curve');
  if ((y & 1n) !== BigInt(recid & 1)) y = P - y;
  const e = toBig(digest);
  const ri = inv(r, N);
  const Q = add(mul(mod(s * ri, N), [x, y]), mul(mod(-e * ri, N), G));
  if (!Q) throw new Error('recovered the point at infinity');
  return compressed
    ? Buffer.concat([Buffer.of(Q[1] & 1n ? 3 : 2), to32(Q[0])])
    : Buffer.concat([Buffer.of(4), to32(Q[0]), to32(Q[1])]);
}

/** Like Core's `verifymessage`: the P2PKH address that signed `message`, or null. */
export function recoverMessageAddress(signatureB64, message, network) {
  try {
    const sig = Buffer.from(String(signatureB64), 'base64');
    const pub = recoverPubkey(sig, messageDigest(message));
    // Second, independent check: OpenSSL must accept the signature under the recovered key.
    if (!opensslVerifies(pub, message, toBig(sig.subarray(1, 33)), toBig(sig.subarray(33)))) return null;
    return pubkeyAddress(pub, network);
  } catch {
    return null;
  }
}

/** Like Core's `verifymessage address signature message`. */
export function verifyMessage(address, signatureB64, message, network) {
  return recoverMessageAddress(signatureB64, message, network) === address;
}

// ---------------------------------------------------------------------------
// signed offers (spec §6a)

function unsigned(requirements) {
  const { sellerSig, ...extra } = requirements?.extra ?? {};
  return { ...requirements, extra };
}

/**
 * The exact text the seller signs: the domain, then canonical JSON (sorted keys, no spaces) of
 * `{ resource: <resource.url>, accepted: <the accepts entry without extra.sellerSig> }`.
 * `extra.seller` stays in, so the signature also names its signer.
 */
export function offerMessage(resourceUrl, requirements) {
  if (typeof resourceUrl !== 'string' || !resourceUrl) throw new Error('resource url is required');
  return OFFER_DOMAIN + canonicalJson({ resource: resourceUrl, accepted: unsigned(requirements) });
}

/**
 * Add `extra.seller` (the signing key's P2PKH address) and `extra.sellerSig` to one `accepts` entry.
 * Use a key that holds no coins: it only vouches for requests. It may differ from `payTo`.
 */
export function signOffer(requirements, { resourceUrl, wif }) {
  const { priv, compressed } = wifToKey(wif, requirements.network);
  const k = keyObjects(priv);
  const seller = pubkeyAddress(compressed ? k.compressed : k.full, requirements.network);
  const named = { ...requirements, extra: { ...unsigned(requirements).extra, seller } };
  return { ...named, extra: { ...named.extra, sellerSig: signMessage(wif, offerMessage(resourceUrl, named), requirements.network) } };
}

/**
 * Check one `accepts` entry before paying it. Returns { ok: true, seller } or { ok: false, reason }.
 *
 * - `expectedSeller`: the seller address the client already trusts (config, a directory
 *   listing, a name record, or the first one it saw). With it set, unsigned requests and requests
 *   signed by any other key are refused. Without it, a valid signature only proves the entry was
 *   not changed after `extra.seller` signed it.
 */
export function checkOfferSignature(requirements, { resourceUrl, expectedSeller } = {}) {
  const seller = requirements?.extra?.seller;
  const sellerSig = requirements?.extra?.sellerSig;
  if (seller === undefined && sellerSig === undefined) {
    return expectedSeller ? { ok: false, reason: 'seller_unsigned' } : { ok: false, reason: 'unsigned' };
  }
  if (typeof seller !== 'string' || typeof sellerSig !== 'string') return { ok: false, reason: 'seller_malformed' };
  try {
    const script = addressToScript(seller, requirements.network);
    if (script.length !== 25) return { ok: false, reason: 'seller_not_p2pkh' };
  } catch {
    return { ok: false, reason: 'seller_malformed' };
  }
  let message;
  try {
    message = offerMessage(resourceUrl, requirements);
  } catch {
    return { ok: false, reason: 'seller_malformed' };
  }
  if (recoverMessageAddress(sellerSig, message, requirements.network) !== seller) return { ok: false, reason: 'seller_bad_signature' };
  if (expectedSeller && seller !== expectedSeller) return { ok: false, reason: 'seller_mismatch' };
  return { ok: true, seller };
}

/** Hex of the digest a signed offer commits to (handy for logs and receipts). */
export function offerDigestHex(resourceUrl, requirements) {
  return bytesToHex(messageDigest(offerMessage(resourceUrl, requirements)));
}
