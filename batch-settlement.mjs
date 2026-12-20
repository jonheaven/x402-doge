// x402-doge: reference facilitator and seller middleware for the `batch-settlement` scheme on
// Dogecoin (scheme_batch_settlement_dogecoin.md). Node 18+, no dependencies.
//
// The facilitator holds no keys. It reads the tab from the closer the seller listed, checks the
// tab key's request signature, hands any new tab state to the closer as a tap, and keeps what each
// seller has charged each tab. The closer does the tab-state checks (tips §2, §3, §5) and settles.
//
//   const fac = batchFacilitator();                       // in-process store; see memoryBatchStore
//   app.get('/v1/ask', requireBatchPayment({ facilitator: fac, payTo: 'D…', price: 100000,
//     closers: ['https://doginals.lol'] }), handler);
//   http.createServer(facilitatorHandler(fac));            // or expose /verify /settle /supported

import { createPublicKey, randomBytes, verify as ecVerify } from 'node:crypto';
import {
  NETWORKS,
  addressToScript,
  bytesToHex,
  canonicalJson,
  hash160,
  hexToBytes,
  memoryClaimStore,
  nonceKey,
} from './verify.mjs';
import { signOffer, wifToKey } from './offer-sig.mjs';

export const BATCH_SCHEME = 'batch-settlement';
export const REQUEST_DOMAIN = 'x402-batch-settlement-v1';
export const MIN_TOTAL_KOINU = 1_000_000n; // each settled output ≥ 0.01 DOGE (tips §2)
export const TAP_MARGIN = 2880; // the closer stops taking taps at expiry − 2,880 (tips §5)
export const DEFAULT_MIN_BLOCKS_LEFT = 60;
export const MAINNET = 'bip122:1a91e3dace36e2be3bf030a65679fe82';

const SPKI_COMPRESSED = hexToBytes('3036301006072a8648ce3d020106052b8104000a032200');
const HALF_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n >> 1n;
const ORIGIN = /^(https:\/\/[A-Za-z0-9.-]+(:\d{1,5})?|http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?)$/;
const PREFIX = 'invalid_batch_settlement_dogecoin_';

// ---------------------------------------------------------------------------
// pure pieces

const utf8 = (s) => new TextEncoder().encode(s);

/** The bytes `hashFields` hashes: each string as u32be length + UTF-8. SHA-256 of this is the digest. */
export function hashFieldsPreimage(domain, fields) {
  const parts = [domain, ...fields].map(String).map(utf8);
  const out = new Uint8Array(parts.reduce((n, p) => n + 4 + p.length, 0));
  let o = 0;
  for (const p of parts) {
    new DataView(out.buffer).setUint32(o, p.length);
    out.set(p, o + 4);
    o += 4 + p.length;
  }
  return out;
}

/** What the tab key signs for one charge (§4). */
export function requestPreimage({ network, tab, payTo, amount, nonce }) {
  return hashFieldsPreimage(REQUEST_DOMAIN, [network, tab, payTo, String(amount), nonce]);
}

/** Compact (r ‖ s, low-S) secp256k1 signature check over sha256(preimage). */
export function verifyCompactSig(pubHex, preimage, sigHex) {
  if (!/^0[23][0-9a-f]{64}$/.test(pubHex) || !/^[0-9a-f]{128}$/.test(sigHex)) return false;
  const s = BigInt(`0x${sigHex.slice(64)}`);
  if (s === 0n || s > HALF_N || BigInt(`0x${sigHex.slice(0, 64)}`) === 0n) return false;
  try {
    const key = createPublicKey({ key: Buffer.concat([SPKI_COMPRESSED, hexToBytes(pubHex)]), format: 'der', type: 'spki' });
    return ecVerify('sha256', Buffer.from(preimage), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(hexToBytes(sigHex)));
  } catch {
    return false;
  }
}

function pushData(b) {
  if (b.length > 75) throw new Error('push too long');
  return [b.length, ...b];
}

function scriptNum(n) {
  const out = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) out.push(v & 0xff);
  if (out.length && out[out.length - 1] & 0x80) out.push(0);
  return out;
}

/** Ðrip v1 tab script: IF <payee> CHECKSIGVERIFY ELSE <expiry> CLTV DROP ENDIF <payer> CHECKSIG. */
export function tabRedeemScript(terms) {
  const payer = hexToBytes(String(terms.payerPub));
  const payee = hexToBytes(String(terms.payeePub));
  const expiry = Number(terms.expiry);
  if (payer.length !== 33 || payee.length !== 33 || !Number.isSafeInteger(expiry) || expiry < 17 || expiry >= 500_000_000) {
    throw new Error('bad tab terms');
  }
  return Uint8Array.from([0x63, ...pushData(payee), 0xad, 0x67, ...pushData(Uint8Array.from(scriptNum(expiry))), 0xb1, 0x75, 0x68, ...pushData(payer), 0xac]);
}

/** P2SH output script of a tab, from its terms. */
export function tabScript(terms) {
  return Uint8Array.from([0xa9, 0x14, ...hash160(tabRedeemScript(terms)), 0x87]);
}

/** The total a client should sign for a seller (§6), or null when `ceiling` already covers it. */
export function nextTotalKoinu(charged, amount, ceiling) {
  const need = BigInt(charged) + BigInt(amount);
  if (need <= BigInt(ceiling)) return null;
  return need > MIN_TOTAL_KOINU ? need : MIN_TOTAL_KOINU;
}

export const b64json = (o) => Buffer.from(JSON.stringify(o)).toString('base64');
export const unb64json = (s) => JSON.parse(Buffer.from(String(s), 'base64').toString('utf8'));
const sameOrigin = (a) => String(a).replace(/\/+$/, '');

// ---------------------------------------------------------------------------
// static checks

class Refusal extends Error {
  constructor(code, extra) {
    super(code);
    this.code = code;
    this.extra = extra;
  }
}

function checkStatic(body, now) {
  const pp = body?.paymentPayload;
  const req = body?.paymentRequirements;
  if (!pp || !req) throw new Refusal('invalid_payload');
  if (pp.x402Version !== 2) throw new Refusal('invalid_x402_version');
  if (req.scheme !== BATCH_SCHEME) throw new Refusal('invalid_scheme');
  if (!NETWORKS[req.network]) throw new Refusal('invalid_network');
  if (canonicalJson(pp.accepted) !== canonicalJson(req)) throw new Refusal(`${PREFIX}requirements_mismatch`);
  const x = req.extra ?? {};
  let payToScript;
  try {
    payToScript = bytesToHex(addressToScript(String(req.payTo), req.network));
  } catch {
    throw new Refusal('invalid_payment_requirements');
  }
  const closers = Array.isArray(x.closers) ? x.closers.map(sameOrigin) : [];
  const minBlocksLeft = x.minBlocksLeft ?? DEFAULT_MIN_BLOCKS_LEFT;
  if (
    req.asset !== 'DOGE' ||
    !/^[1-9]\d{0,17}$/.test(String(req.amount)) ||
    !/^[0-9a-f]{32}$/.test(String(x.nonce)) ||
    !/^\d{1,12}$/.test(String(x.validBefore)) ||
    closers.length < 1 ||
    closers.length > 16 ||
    !closers.every((c) => ORIGIN.test(c)) ||
    !Number.isSafeInteger(minBlocksLeft) ||
    minBlocksLeft < 0 ||
    minBlocksLeft > 100_000
  ) {
    throw new Refusal('invalid_payment_requirements');
  }
  if (now > Number(x.validBefore)) throw new Refusal(`${PREFIX}expired`);

  const p = pp.payload ?? {};
  if (p.type !== 'voucher' || typeof p.tab !== 'string' || typeof p.closer !== 'string' || !/^[0-9a-f]{128}$/.test(String(p.sig))) {
    throw new Refusal(`${PREFIX}payload`);
  }
  try {
    if (addressToScript(p.tab, req.network)[0] !== 0xa9) throw new Error('not P2SH');
  } catch {
    throw new Refusal(`${PREFIX}payload`);
  }
  const closer = sameOrigin(p.closer);
  if (!closers.includes(closer)) throw new Refusal(`${PREFIX}closer_not_accepted`);
  let state = null;
  if (p.state != null) {
    const s = p.state;
    const ok =
      Number.isSafeInteger(s.seq) &&
      s.seq >= 1 &&
      Array.isArray(s.entries) &&
      s.entries.length >= 1 &&
      s.entries.length <= 40 &&
      s.entries.every((e) => /^[0-9a-f]{2,100}$/.test(String(e?.script)) && Number.isSafeInteger(e.koinu) && e.koinu >= 1_000_000) &&
      /^[0-9a-f]{16,146}$/.test(String(s.payerSig));
    if (!ok) throw new Refusal(`${PREFIX}payload`);
    state = { seq: s.seq, entries: s.entries.map((e) => ({ script: e.script, koinu: e.koinu })), payerSig: s.payerSig };
  }
  return {
    network: req.network,
    amount: BigInt(req.amount),
    payTo: req.payTo,
    payToScript,
    nonce: x.nonce,
    validBefore: Number(x.validBefore),
    minBlocksLeft,
    tab: p.tab,
    closer,
    sig: p.sig,
    state,
  };
}

// ---------------------------------------------------------------------------
// store

/**
 * In-process store: what each seller has charged each tab, plus a claim per nonce.
 * A facilitator running on more than one process needs a shared store with the same methods,
 * where `add` and `claim` are atomic.
 */
export function memoryBatchStore() {
  const charged = new Map();
  const claims = memoryClaimStore();
  return {
    async charged(tab, payTo) {
      return charged.get(`${tab}|${payTo}`) ?? 0n;
    },
    /** `koinu` may be negative (an un-charge); the total never drops below zero. */
    async add(tab, payTo, koinu) {
      const k = `${tab}|${payTo}`;
      const next = (charged.get(k) ?? 0n) + BigInt(koinu);
      charged.set(k, next > 0n ? next : 0n);
    },
    async isClaimed(key, now) {
      return (await claims.get(key, now)) !== undefined;
    },
    async claim(key, expiresAt, now) {
      return claims.claim(key, true, expiresAt, now);
    },
    async release(key) {
      return claims.release(key);
    },
  };
}

// ---------------------------------------------------------------------------
// facilitator

/**
 * @param {object} [o]
 * @param {ReturnType<typeof memoryBatchStore>} [o.store]
 * @param {typeof fetch} [o.fetch]
 * @param {() => number} [o.now] unix seconds
 * @param {number} [o.timeoutMs] per closer request
 */
export function batchFacilitator(o = {}) {
  const store = o.store ?? memoryBatchStore();
  const doFetch = o.fetch ?? globalThis.fetch;
  const now = o.now ?? (() => Math.floor(Date.now() / 1000));
  const timeoutMs = o.timeoutMs ?? 10_000;
  const locks = new Map();

  async function withLock(key, fn) {
    const prev = locks.get(key) ?? Promise.resolve();
    let release;
    const mine = new Promise((r) => {
      release = r;
    });
    const chain = prev.then(() => mine);
    locks.set(key, chain);
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (locks.get(key) === chain) locks.delete(key);
    }
  }

  async function closerCall(closer, path, body) {
    const res = await doFetch(`${closer}/api/drip-tips${path}`, {
      method: body ? 'POST' : 'GET',
      headers: { Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const j = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, json: j };
  }

  async function readTab(c) {
    const r = await closerCall(c.closer, `/tabs/${encodeURIComponent(c.tab)}`);
    if (r.status === 404) throw new Refusal(`${PREFIX}tab_unknown`);
    if (!r.ok) throw new Error(`closer said ${r.status}`);
    const t = r.json?.tab;
    if (!t?.terms || t.terms.kind !== 'tips') throw new Refusal(`${PREFIX}tab_unknown`);
    let script;
    try {
      script = tabScript(t.terms);
    } catch {
      throw new Refusal(`${PREFIX}tab_unknown`);
    }
    if (bytesToHex(script) !== bytesToHex(addressToScript(c.tab, c.network))) throw new Refusal(`${PREFIX}tab_unknown`);
    return t;
  }

  function ceilingOf(t, c) {
    const e = (t.entries ?? []).find((x) => String(x.script).toLowerCase() === c.payToScript);
    return BigInt(e?.koinu ?? 0);
  }

  async function correction(t, c) {
    return {
      tab: c.tab,
      chargedKoinu: String(await store.charged(c.tab, c.payTo)),
      ceilingKoinu: String(ceilingOf(t, c)),
      seq: Number(t.seq ?? 0),
    };
  }

  /** §5 against the closer. Submits a new state as a tap. Returns the newest tab. */
  async function check(c) {
    let t = await readTab(c);
    if (t.status === 'new' || t.status === 'funding') throw new Refusal(`${PREFIX}tab_unfunded`);
    if (t.status !== 'open') throw new Refusal(`${PREFIX}tab_closed`);
    const tip = Number(t.tipHeight);
    if (!Number.isSafeInteger(tip) || tip <= 0) throw new Error('the closer gave no chain tip');
    if (tip >= Number(t.terms.expiry) - TAP_MARGIN - c.minBlocksLeft) throw new Refusal(`${PREFIX}tab_expiring`);
    if (!verifyCompactSig(String(t.terms.payerPub), requestPreimage(c), c.sig)) throw new Refusal(`${PREFIX}signature`);

    if (c.state && !(c.state.seq === t.seq && c.state.payerSig === t.payerSig)) {
      if (c.state.seq !== Number(t.seq) + 1) throw new Refusal(`${PREFIX}stale_state`, await correction(t, c));
      const r = await closerCall(c.closer, `/tabs/${encodeURIComponent(c.tab)}/tap`, { ...c.state, label: 'x402' });
      if (!r.ok) {
        const msg = String(r.json?.error ?? '');
        if (r.status >= 500) throw new Error(`closer said ${r.status}`);
        if (/expected tap/i.test(msg)) throw new Refusal(`${PREFIX}stale_state`, await correction(await readTab(c), c));
        if (/sig/i.test(msg)) throw new Refusal(`${PREFIX}signature`);
        throw new Refusal(`${PREFIX}state_invalid`);
      }
      t = await readTab(c);
    }
    const ceiling = ceilingOf(t, c);
    const charged = await store.charged(c.tab, c.payTo);
    if (charged + c.amount > ceiling) throw new Refusal(`${PREFIX}insufficient_commitment`, await correction(t, c));
    return t;
  }

  return {
    async verify(body) {
      let c;
      try {
        c = checkStatic(body, now());
        if (await store.isClaimed(nonceKey(c.network, c.payTo, c.nonce), now())) throw new Refusal('duplicate_settlement');
        await withLock(c.tab, () => check(c));
        return { isValid: true, payer: c.tab };
      } catch (e) {
        if (e instanceof Refusal) return { isValid: false, invalidReason: e.code, payer: c?.tab, ...(e.extra ? { extra: e.extra } : {}) };
        return { isValid: false, invalidReason: 'unexpected_verify_error', payer: c?.tab };
      }
    },

    async settle(body) {
      let c;
      const failed = (code, extra) => ({
        success: false,
        errorReason: code,
        payer: c?.tab,
        transaction: '',
        network: body?.paymentRequirements?.network ?? '',
        ...(extra ? { extra } : {}),
      });
      try {
        c = checkStatic(body, now());
      } catch (e) {
        return failed(e instanceof Refusal ? e.code : 'unexpected_settle_error');
      }
      return withLock(c.tab, async () => {
        const key = nonceKey(c.network, c.payTo, c.nonce);
        if (!(await store.claim(key, c.validBefore + 86_400, now()))) return failed('duplicate_settlement');
        try {
          const t = await check(c);
          await store.add(c.tab, c.payTo, c.amount);
          return {
            success: true,
            transaction: `${c.tab}:${t.seq}`,
            network: c.network,
            payer: c.tab,
            extra: {
              chargedKoinu: String(await store.charged(c.tab, c.payTo)),
              ceilingKoinu: String(ceilingOf(t, c)),
              seq: Number(t.seq),
              closer: c.closer,
              expiry: Number(t.terms.expiry),
            },
          };
        } catch (e) {
          await store.release(key);
          if (e instanceof Refusal) return failed(e.code, e.extra);
          return failed('unexpected_settle_error');
        }
      });
    },

    /**
     * Give back a charge the seller could not serve (its handler failed), so the headroom
     * returns to the client. Only call it for a request this facilitator settled.
     */
    async uncharge(tab, payTo, koinu) {
      const k = BigInt(koinu);
      if (k <= 0n) return;
      await withLock(String(tab), () => store.add(String(tab), String(payTo), -k));
    },

    supported() {
      return { kinds: Object.keys(NETWORKS).map((network) => ({ x402Version: 2, scheme: BATCH_SCHEME, network })), extensions: [] };
    },
  };
}

// ---------------------------------------------------------------------------
// seller middleware (Express / Connect / plain node:http)

function remoteFacilitator(url) {
  const base = sameOrigin(url);
  const post = async (path, body) => {
    const r = await fetch(`${base}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(20_000),
    });
    return r.json();
  };
  return { verify: (b) => post('/verify', b), settle: (b) => post('/settle', b) };
}

function send402(res, body) {
  res.statusCode = 402;
  res.setHeader('PAYMENT-REQUIRED', b64json(body));
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
}

/**
 * Charge each request before it is served. Settling moves no coins, so it is one round trip.
 *
 * @param {object} o
 * @param {object|string} o.facilitator a batchFacilitator() or the URL of one
 * @param {string} o.payTo the seller's Dogecoin address
 * @param {number|string|bigint|((req) => number|string|bigint)} o.price koinu per request, ≥ 1
 * @param {string[]} o.closers HTTPS origins of the closers this seller trusts
 * @param {string} [o.network] CAIP-2 id, mainnet by default
 * @param {number} [o.maxTimeoutSeconds] default 30
 * @param {number} [o.minBlocksLeft]
 * @param {string} [o.description]
 * @param {string} [o.mimeType]
 * @param {object[]} [o.alsoAccept] other `accepts[]` entries to advertise (e.g. an `exact` one); not handled here
 * @param {(req) => string} [o.resourceUrl]
 * @param {string} [o.serviceName] short name shown in directories (x402 Bazaar `resource.serviceName`)
 * @param {string[]} [o.tags] directory tags (`resource.tags`)
 * @param {{input?: object, output?: object}} [o.discovery] x402 Bazaar `extensions.bazaar.info`: how to call
 *   this route (`input: {type: 'http', method, queryParams?, body?}`) and what comes back
 *   (`output: {type: 'json', example?, schema?}`), so agents and directories can list it
 * @param {string} [o.sellerWif] WIF of the seller's signing key (spec §6a). Each offered entry is then signed,
 *   so bots can check the price and address came from this seller. Use a key that holds no coins.
 */
export function requireBatchPayment(o) {
  const fac = typeof o.facilitator === 'string' ? remoteFacilitator(o.facilitator) : o.facilitator;
  const network = o.network ?? MAINNET;
  const maxTimeoutSeconds = o.maxTimeoutSeconds ?? 30;
  const closers = o.closers.map(sameOrigin);
  addressToScript(o.payTo, network); // throws early on a bad address
  if (o.sellerWif) wifToKey(o.sellerWif, network); // and on a bad signing key

  const urlOf = (req) => {
    if (o.resourceUrl) return o.resourceUrl(req);
    const proto = String(req.headers['x-forwarded-proto'] ?? 'https').split(',')[0].trim();
    return `${proto}://${req.headers.host}${req.originalUrl ?? req.url}`;
  };
  const fixed = (req) => {
    const amount = String(typeof o.price === 'function' ? o.price(req) : o.price);
    if (!/^[1-9]\d{0,17}$/.test(amount)) throw new Error('price must be a whole number of koinu, at least 1');
    return {
      scheme: BATCH_SCHEME,
      network,
      amount,
      asset: 'DOGE',
      payTo: o.payTo,
      maxTimeoutSeconds,
      extra: { closers, ...(o.minBlocksLeft != null ? { minBlocksLeft: o.minBlocksLeft } : {}) },
    };
  };
  const fresh = (req, more = {}) => {
    const f = fixed(req);
    const validBefore = String(Math.floor(Date.now() / 1000) + maxTimeoutSeconds);
    return { ...f, extra: { nonce: randomBytes(16).toString('hex'), validBefore, ...f.extra, ...more } };
  };
  const required = (req, error, accepts) => ({
    x402Version: 2,
    error,
    resource: {
      url: urlOf(req),
      ...(o.description ? { description: o.description } : {}),
      ...(o.mimeType ? { mimeType: o.mimeType } : {}),
      ...(o.serviceName ? { serviceName: o.serviceName } : {}),
      ...(o.tags?.length ? { tags: o.tags } : {}),
    },
    accepts: [...accepts.map((a) => (o.sellerWif ? signOffer(a, { resourceUrl: urlOf(req), wif: o.sellerWif }) : a)), ...(o.alsoAccept ?? [])],
    ...(o.discovery ? { extensions: { bazaar: { info: o.discovery } } } : {}),
  });

  return async function batchPaywall(req, res, next) {
    try {
      const header = req.headers['payment-signature'];
      if (!header) return send402(res, required(req, 'PAYMENT-SIGNATURE header is required', [fresh(req)]));
      let pp;
      try {
        pp = unb64json(header);
      } catch {
        return send402(res, required(req, 'invalid_payload', [fresh(req)]));
      }
      const a = pp?.accepted;
      const f = fixed(req);
      const nowS = Math.floor(Date.now() / 1000);
      const vb = Number(a?.extra?.validBefore);
      const ours =
        a?.scheme === f.scheme &&
        a.network === f.network &&
        a.amount === f.amount &&
        a.asset === f.asset &&
        a.payTo === f.payTo &&
        a.maxTimeoutSeconds === f.maxTimeoutSeconds &&
        canonicalJson((a.extra?.closers ?? []).map(sameOrigin)) === canonicalJson(closers) &&
        (a.extra?.minBlocksLeft ?? null) === (o.minBlocksLeft ?? null) &&
        Number.isSafeInteger(vb) &&
        vb >= nowS &&
        vb <= nowS + maxTimeoutSeconds + 60;
      if (!ours) return send402(res, required(req, 'invalid_payment_requirements', [fresh(req)]));

      const r = await fac.settle({ x402Version: 2, paymentPayload: pp, paymentRequirements: a });
      if (!r?.success) {
        const fix = r?.extra && typeof r.extra === 'object' ? r.extra : {};
        return send402(res, required(req, r?.errorReason ?? 'unexpected_settle_error', [fresh(req, fix)]));
      }
      res.setHeader('PAYMENT-RESPONSE', b64json(r));
      req.x402 = r;
      return next();
    } catch (e) {
      res.statusCode = 500;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'payment check failed' }));
      return undefined;
    }
  };
}

/** `POST /verify`, `POST /settle`, `GET /supported` for a facilitator, as a node:http handler. */
export function facilitatorHandler(fac) {
  return async (req, res) => {
    const reply = (status, body) => {
      res.statusCode = status;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(body));
    };
    const path = new URL(req.url, 'http://x').pathname.replace(/\/+$/, '');
    if (req.method === 'GET' && path === '/supported') return reply(200, fac.supported());
    if (req.method !== 'POST' || (path !== '/verify' && path !== '/settle')) return reply(404, { error: 'not found' });
    let raw = '';
    for await (const chunk of req) {
      raw += chunk;
      if (raw.length > 65_536) return reply(413, { error: 'body too large' });
    }
    let body;
    try {
      body = JSON.parse(raw);
    } catch {
      return reply(400, { error: 'invalid JSON' });
    }
    return reply(200, path === '/verify' ? await fac.verify(body) : await fac.settle(body));
  };
}
