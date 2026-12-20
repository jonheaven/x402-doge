#!/usr/bin/env node
// x402-doge seller kit: put any bot or API behind a DOGE paywall with one config file.
//
//   node seller.mjs seller.json
//
// It runs a small HTTP server in front of your bot (the "upstream"). Every route you list costs
// a fixed price in koinu, paid per request from the caller's Ðrip tab (`batch-settlement`).
// Paths you don't list answer 404, so the upstream is never reachable for free through it.
//
// - Your keys stay out of it. Money goes from the caller's tab straight to `payTo` when the
//   tab's closer settles. This server only counts what it charged each tab.
// - A request your bot fails (5xx, timeout, unreachable) is un-charged, so callers only pay
//   for answers they got.
// - Charges and spent nonces are saved to a JSON file, so a restart can't double-charge or
//   replay a request.
// - With `list` set, it asks a directory (e.g. https://api.command.dog) to list each route once
//   at start. The directory checks the route's own 402 answer; nothing else is trusted.
//
// Node 18+, no dependencies. See examples/seller/ and the README.

import { createServer } from 'node:http';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { resolve as resolvePath } from 'node:path';
import { pathToFileURL } from 'node:url';
import { batchFacilitator, requireBatchPayment, MAINNET } from './batch-settlement.mjs';

const KOINU_PER_DOGE = 100_000_000n;
const MAX_BODY = 1 << 20; // 1 MiB per request to the upstream
const HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'host',
  'content-length',
  'payment-signature',
]);

// ---------------------------------------------------------------------------
// store

/**
 * File-backed store for `batchFacilitator({ store })`: what each tab was charged, plus a claim per
 * nonce, written to `path` (atomically, via a temp file) after every change. One process only.
 */
export function fileBatchStore(path) {
  const file = resolvePath(path);
  const charged = new Map();
  const claims = new Map(); // key -> expiresAt (unix s)
  if (existsSync(file)) {
    const j = JSON.parse(readFileSync(file, 'utf8'));
    for (const [k, v] of Object.entries(j.charged ?? {})) charged.set(k, BigInt(v));
    for (const [k, v] of Object.entries(j.claims ?? {})) claims.set(k, Number(v));
  }
  const save = () => {
    const now = Math.floor(Date.now() / 1000);
    for (const [k, exp] of claims) if (exp <= now) claims.delete(k);
    const body = {
      charged: Object.fromEntries([...charged].filter(([, v]) => v > 0n).map(([k, v]) => [k, v.toString()])),
      claims: Object.fromEntries(claims),
    };
    writeFileSync(`${file}.tmp`, JSON.stringify(body, null, 1));
    renameSync(`${file}.tmp`, file);
  };
  const live = (k, now) => {
    const exp = claims.get(k);
    if (exp === undefined) return false;
    if (exp <= now) {
      claims.delete(k);
      return false;
    }
    return true;
  };
  return {
    async charged(tab, payTo) {
      return charged.get(`${tab}|${payTo}`) ?? 0n;
    },
    async add(tab, payTo, koinu) {
      const k = `${tab}|${payTo}`;
      const next = (charged.get(k) ?? 0n) + BigInt(koinu);
      charged.set(k, next > 0n ? next : 0n);
      save();
    },
    async isClaimed(key, now) {
      return live(key, now);
    },
    async claim(key, expiresAt, now) {
      if (live(key, now)) return false;
      claims.set(key, Number(expiresAt));
      save();
      return true;
    },
    async release(key) {
      if (claims.delete(key)) save();
    },
  };
}

// ---------------------------------------------------------------------------
// config

/** `100000`, `"100000"` (koinu) or `"0.001 DOGE"` → koinu as a string. */
export function parsePrice(p) {
  const s = String(p).trim();
  const m = /^(\d+)(?:\.(\d{1,8}))?\s*DOGE$/i.exec(s);
  let k;
  if (m) k = BigInt(m[1]) * KOINU_PER_DOGE + BigInt((m[2] ?? '').padEnd(8, '0') || '0');
  else if (/^\d{1,18}$/.test(s)) k = BigInt(s);
  else throw new Error(`price "${s}" must be koinu (e.g. 100000) or DOGE (e.g. "0.001 DOGE")`);
  if (k < 1n) throw new Error('price must be at least 1 koinu');
  return k.toString();
}

const ORIGIN = /^https?:\/\/[^/?#\s]+$/i;

/** Checks a seller config and fills in defaults. Throws a plain-English error. */
export function loadConfig(raw) {
  const c = { ...raw };
  if (!c.payTo) throw new Error('payTo: your Dogecoin address is required');
  if (c.sellerWif !== undefined) throw new Error('sellerWif: keep keys out of the config file; set X402_SELLER_WIF in the environment instead');
  if (!Array.isArray(c.closers) || !c.closers.length) throw new Error('closers: list at least one closer, e.g. ["https://doginals.lol"]');
  if (!c.upstream || !ORIGIN.test(String(c.upstream).replace(/\/+$/, ''))) {
    throw new Error('upstream: the origin of your bot, e.g. "http://127.0.0.1:8000"');
  }
  c.upstream = String(c.upstream).replace(/\/+$/, '');
  c.network ??= MAINNET;
  c.port = Number(c.port ?? 4020);
  c.host ??= '127.0.0.1';
  c.state ??= 'x402-seller-state.json';
  c.timeoutSeconds = Number(c.timeoutSeconds ?? 60);
  if (c.publicUrl) {
    if (!/^https:\/\/[^/?#\s]+$/i.test(String(c.publicUrl).replace(/\/+$/, ''))) {
      throw new Error('publicUrl: the https origin callers use, e.g. "https://mybot.example.com"');
    }
    c.publicUrl = String(c.publicUrl).replace(/\/+$/, '');
  }
  if (!Array.isArray(c.routes) || !c.routes.length) throw new Error('routes: list at least one paid route');
  c.routes = c.routes.map((r, i) => {
    const path = String(r.path ?? '');
    if (!path.startsWith('/')) throw new Error(`routes[${i}].path must start with "/"`);
    const method = String(r.method ?? 'GET').toUpperCase();
    if (!/^(GET|POST|PUT|PATCH|DELETE)$/.test(method)) throw new Error(`routes[${i}].method must be GET, POST, PUT, PATCH or DELETE`);
    return { ...r, path, method, price: parsePrice(r.price) };
  });
  if (c.list) {
    const dirs = [c.list.directory ?? c.list.directories ?? []].flat().map((d) => String(d).replace(/\/+$/, ''));
    if (!dirs.length || dirs.some((d) => !/^https:\/\//i.test(d))) throw new Error('list.directory: an https directory origin');
    if (!c.publicUrl) throw new Error('list needs publicUrl, so the directory knows where to find you');
    c.list = { directories: dirs };
  }
  return c;
}

/** The route a request hits: exact path, or a prefix route ending in `*`. */
export function matchRoute(routes, method, pathname) {
  for (const r of routes) {
    if (r.method !== method) continue;
    if (r.path.endsWith('*') ? pathname.startsWith(r.path.slice(0, -1)) : pathname === r.path) return r;
  }
  return null;
}

// ---------------------------------------------------------------------------
// server

async function readBody(req) {
  const chunks = [];
  let n = 0;
  for await (const c of req) {
    n += c.length;
    if (n > MAX_BODY) return null;
    chunks.push(c);
  }
  return Buffer.concat(chunks);
}

function json(res, status, body) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.end(JSON.stringify(body));
}

/**
 * Builds the request handler (also handy for tests). `fac` is a batchFacilitator; pass
 * `fetch` to stub the upstream.
 */
export function sellerHandler(config, { facilitator, fetch: doFetch = globalThis.fetch, sellerWif = process.env.X402_SELLER_WIF || undefined } = {}) {
  const c = loadConfig(config);
  const fac = facilitator ?? batchFacilitator({ store: fileBatchStore(c.state) });
  const walls = new Map(
    c.routes.map((r) => [
      r,
      requireBatchPayment({
        facilitator: fac,
        payTo: c.payTo,
        price: r.price,
        closers: c.closers,
        network: c.network,
        description: r.description ?? c.description,
        mimeType: r.mimeType,
        serviceName: c.serviceName,
        tags: r.tags ?? c.tags,
        discovery: r.input || r.output ? { ...(r.input ? { input: { type: 'http', method: r.method, ...r.input } } : {}), ...(r.output ? { output: r.output } : {}) } : undefined,
        ...(c.publicUrl ? { resourceUrl: (req) => `${c.publicUrl}${req.url}` } : {}),
        ...(sellerWif ? { sellerWif } : {}),
      }),
    ]),
  );

  async function forward(req, res, route) {
    const paid = req.x402;
    const giveBack = async () => {
      res.removeHeader('PAYMENT-RESPONSE');
      if (paid?.payer && typeof fac.uncharge === 'function') {
        await fac.uncharge(paid.payer, c.payTo, route.price).catch(() => {});
      }
    };
    const body = req.method === 'GET' || req.method === 'DELETE' ? undefined : await readBody(req);
    if (body === null) {
      await giveBack();
      return json(res, 413, { error: 'request body over 1 MiB' });
    }
    const headers = {};
    for (const [k, v] of Object.entries(req.headers)) if (!HOP.has(k) && v !== undefined) headers[k] = v;
    headers['x-x402-payer'] = String(paid?.payer ?? '');
    headers['x-x402-amount'] = route.price;
    let up;
    try {
      up = await doFetch(`${c.upstream}${req.url}`, {
        method: req.method,
        headers,
        body,
        redirect: 'manual',
        signal: AbortSignal.timeout(c.timeoutSeconds * 1000),
      });
    } catch {
      await giveBack();
      return json(res, 502, { error: 'the bot behind this paywall did not answer; you were not charged' });
    }
    if (up.status >= 500) {
      await giveBack();
      return json(res, 502, { error: `the bot behind this paywall failed (${up.status}); you were not charged` });
    }
    res.statusCode = up.status;
    up.headers.forEach((v, k) => {
      if (!HOP.has(k) && k !== 'content-encoding') res.setHeader(k, v);
    });
    res.end(Buffer.from(await up.arrayBuffer()));
    return undefined;
  }

  return async (req, res) => {
    try {
      const { pathname } = new URL(req.url, 'http://x');
      const route = matchRoute(c.routes, req.method, pathname);
      if (!route) return json(res, 404, { error: 'not found' });
      await walls.get(route)(req, res, () => forward(req, res, route));
      return undefined;
    } catch {
      if (!res.headersSent) json(res, 500, { error: 'seller error' });
      return undefined;
    }
  };
}

/** Asks each directory to list each route once. Logs the outcome; never throws. */
export async function listRoutes(config, { fetch: doFetch = globalThis.fetch, log = console.log } = {}) {
  const c = loadConfig(config);
  if (!c.list) return;
  for (const dir of c.list.directories) {
    for (const r of c.routes) {
      if (r.path.endsWith('*') || r.list === false) continue;
      const url = `${c.publicUrl}${r.path}`;
      try {
        const res = await doFetch(`${dir}/v1/x402/resources`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({ url, method: r.method }),
          signal: AbortSignal.timeout(20_000),
        });
        const j = await res.json().catch(() => ({}));
        log(res.ok ? `listed ${r.method} ${url} at ${dir}` : `${dir} did not list ${url}: ${j.error ?? res.status}`);
      } catch (e) {
        log(`${dir} did not answer for ${url}: ${e.message}`);
      }
    }
  }
}

export function startSeller(config) {
  const c = loadConfig(config);
  const server = createServer(sellerHandler(c));
  server.listen(c.port, c.host, () => {
    console.log(`x402-doge seller on http://${c.host}:${c.port} → ${c.upstream}`);
    for (const r of c.routes) console.log(`  ${r.method} ${r.path}  ${r.price} koinu  → ${c.payTo}`);
    console.log(
      process.env.X402_SELLER_WIF
        ? '  offers are signed with X402_SELLER_WIF (publish its address so bots can pin it)'
        : '  offers are unsigned: set X402_SELLER_WIF to a key holding no coins so bots can check them',
    );
    // Listing waits until we answer, since the directory checks our 402 before it lists us.
    if (c.list) setTimeout(() => listRoutes(c), 2_000);
  });
  return server;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const file = process.argv[2] ?? 'seller.json';
  try {
    startSeller(JSON.parse(readFileSync(file, 'utf8')));
  } catch (e) {
    console.error(`x402-doge seller: ${e.message}`);
    process.exit(1);
  }
}
