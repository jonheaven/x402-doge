# x402-doge — the `batch-settlement` scheme on Dogecoin

**Status:** Launch Draft
**Chain:** Dogecoin (Dogecoin Core 1.14.x relay policy)
**x402 version:** 2
**Scheme:** `batch-settlement`
**Networks:** `bip122:1a91e3dace36e2be3bf030a65679fe82` (mainnet), `bip122:bb0a78264637406b6360aad926284d54` (testnet)
**Commitments:** Ðrip tip-tab states ([dogespecs `drip/tips.md`](https://github.com/jonheaven/dogespecs/blob/main/spec/protocols/drip/tips.md), ADR-023)
**Decision:** dogespecs ADR-025

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, MAY and OPTIONAL are used as described in RFC 2119.

---

## 1. Summary

[`exact`](./spec.md) makes every paid request one Dogecoin transaction: at least 0.01 DOGE plus a fee, a
signature from the wallet each time, and a wait for the facilitator to broadcast. That suits a purchase. It
doesn't suit an agent making hundreds of calls at a fraction of a cent each.

This document binds the x402 `batch-settlement` scheme to Dogecoin. The client locks DOGE once in a **Ðrip
tip tab**: a two-key P2SH output it can take back alone after an expiry block. Each paid request then
carries a signature from the tab key. When the seller's running total on the tab doesn't cover the request,
it also carries the next tab state, which raises that total.
No transaction, no fee and no wallet prompt per request. The tab's **closer** settles the newest state on
chain in one transaction that pays every seller (and anyone else the tab tipped) at once.

Nothing here changes Dogecoin consensus, relay policy, `exact`, or the tip-tab rules. A commitment is an
ordinary tip-tab tap (tips §5); a settlement is an ordinary tip-tab close (tips §6).

## 2. Model

| Upstream term | On Dogecoin |
| --- | --- |
| Channel | A tip tab: the funding outpoint of a Ðrip v1 P2SH (tips §1). One tab can pay up to 40 receivers. |
| Deposit | Opening and funding the tab through its closer (tips §4). Out of band for x402: no `deposit` payload here. |
| Voucher / commitment | A request signature by the tab key, plus, when the ceiling must rise, the next tab state `{ seq, entries, payerSig }` (tips §2, §5). The seller's entry in the newest state is the cumulative ceiling. |
| Claim and settle | The closer's close: one transaction paying every entry of the newest state (tips §6). |
| Withdraw | Settling (the client asks; the rest returns to it) or, if the closer is gone, the client's refund after `expiry` (tips §4, §6). |
| Receiver authorizer | The closer. It holds the tab's second key, one key per tab. |

The scheme is **capital-backed**: everything a seller can be paid is already locked in the tab.

## 3. `PaymentRequirements`

Each `accepts[]` entry has the standard v2 fields:

| Field | Rule |
| --- | --- |
| `scheme` | `"batch-settlement"` |
| `network` | a CAIP-2 id above |
| `amount` | the price of this request in koinu, a base-10 integer string, at least `"1"`. Smaller than `exact`'s minimum on purpose (§6). |
| `asset` | `"DOGE"` |
| `payTo` | a Base58Check P2PKH or P2SH address for `network`. Its output script is the seller's entry on the tab. |
| `maxTimeoutSeconds` | how long the server waits for verify and settle. 30 is enough: nothing waits for a block. |
| `extra` | REQUIRED, see below |

`extra`:

| Key | Type | Required | Meaning |
| --- | --- | --- | --- |
| `nonce` | string | yes | 32 lowercase hex characters, unique per issued requirement, as in `exact` §4. The facilitator charges a nonce at most once (§7). |
| `validBefore` | string | yes | unix seconds. The facilitator MUST refuse to verify or settle after it. |
| `closers` | string[] | yes | the HTTPS origins of the closers this seller accepts, 1 to 16. A tab whose closer is not listed is refused. |
| `minBlocksLeft` | number | no | the fewest blocks the tab may have left before `expiry − 2,880` (when the closer stops taking taps). Default `60`. |
| `tab` | string | no | corrective 402 only: the tab this seller has seen from this client. |
| `chargedKoinu` | string | no | corrective 402 only: what the seller has charged that tab so far. |
| `ceilingKoinu` | string | no | corrective 402 only: the newest total for `payTo` the closer holds for that tab. |
| `seq` | number | no | corrective 402 only: the closer's newest accepted `seq` for that tab. |

Unknown `extra` keys MUST be ignored and MUST be echoed unchanged in `accepted`. A server SHOULD list an
`exact` entry beside this one, for clients without a tab.

## 4. `PaymentPayload`

```json
{
  "x402Version": 2,
  "resource": { "url": "https://api.example.com/v1/ask" },
  "accepted": { "...the chosen PaymentRequirements..." },
  "payload": {
    "type": "voucher",
    "tab": "A…",
    "closer": "https://doginals.lol",
    "sig": "<128 hex>",
    "state": {
      "seq": 12,
      "entries": [{ "script": "76a914…88ac", "koinu": 2000000 }],
      "payerSig": "3044…01"
    }
  }
}
```

- `type` MUST be `"voucher"`. `deposit` and `refund` are not used on Dogecoin (§2).
- `sig` is the **request signature**: a compact 64-byte ECDSA signature (r ‖ s, lowercase hex, low-S) by the
  tab key over
  `hashFields("x402-batch-settlement-v1", [network, tab, payTo, amount, nonce])`. `hashFields` is the tips
  close-request hash: SHA-256 of each string as a 4-byte big-endian length and its UTF-8 bytes. It ties this
  one charge to this tab, so nobody else can spend the tab's headroom, even though the closer publishes
  every state.
- `state` is present only when the client raises its commitment. It is a tip-tab tap (tips §5) without its
  `note`: the **whole** next state, because `payerSig` covers every output. Scripts are lowercase hex in
  canonical order. Without `state`, the request is paid from the closer's newest state.
- `accepted` MUST equal the server's requirement for this resource. A server that keeps no state MAY take
  `nonce` and `validBefore` from `accepted.extra` once every other field matches its own price, and
  `validBefore` is no further ahead than `maxTimeoutSeconds` plus a minute. The facilitator's single
  charge per `nonce` (§7) is what stops replays.
- Like every x402 v2 payload, the object travels base64-encoded in the `PAYMENT-SIGNATURE` header.

## 5. Commitment format

A payment is valid for a requirement when all of these hold:

1. **The tab is real.** The tab's terms, from its closer, hash to `tab`: P2SH of the tips §1 redeem script.
   `closer` is in `extra.closers`. The funding output has at least 1 confirmation, and the closer reports
   the tab open.
2. **The tab has time left.** The closer's chain tip is below `expiry − 2,880 − minBlocksLeft`.
3. **`sig` verifies** against the tab's `payerPub` (§4).
4. **Any `state` is the next one.** Its `seq` is the closer's newest `seq + 1` and the closer accepts it as a
   tap (tips §2, §3, §5: valid, signed, every total kept or raised, the sum strictly larger). A `state` equal
   to the closer's newest (same `seq` and `payerSig`) counts as already accepted.
5. **It covers the request.** Let `T` be the `payTo` total in the closer's newest state, after any `state`
   above. Let `charged` be what this seller has already charged the tab (§7). Then `charged + amount ≤ T`.

The facilitator need not check `payerSig` itself: the closer does that before it accepts a tap, and states
only add, so the newest state pays `payTo` at least as much as any earlier one.

## 6. Amounts and the 0.01 DOGE floor

Each settled output must be at least 0.01 DOGE (tips §2), so the Gas Rule's dust add-on stays zero. A single
request can still cost much less, because only the **running total** has a floor:

- When the client must raise its commitment, it SHOULD sign `T' = max(charged + amount, 1,000,000)` for
  `payTo` and SHOULD NOT sign more.
- The first request to a seller on a tab therefore commits 0.01 DOGE. Later requests are covered by that
  headroom until `charged` reaches it. After that, each request raises `T` by its own `amount`, which may be
  as small as 1 koinu.
- A tab state cannot be lowered, so the seller is paid `T` at settlement, not `charged`. The most a client
  can overpay a seller per tab is the unused part of the first 0.01 DOGE. Clients that know they will make
  few calls SHOULD use `exact`.

The settlement fee is the tab's `F(k)` (tips §3), paid from the tab, not by the seller. The seller receives
exactly `T`.

## 7. Verification, settlement and storage

The facilitator keeps `charged` per (`tab`, `payTo`), and a claim per `nonce`. It MAY be the closer itself or
a separate service that talks to closers. Either way it MUST NOT hold any key that can spend the tab.

- **`/verify`:** checks §5 against the closer's published newest state. A `state` is submitted to the closer
  as a tap: that only commits what the client signed, and it makes the answer final.
- **`/settle`:** in one atomic step per tab:
  1. claim the `nonce`, or answer `duplicate_settlement`;
  2. re-check §5;
  3. submit any `state` not yet accepted to the closer as a tap;
  4. add `amount` to `charged`.

  On success it returns:

```json
{
  "success": true,
  "transaction": "A…:12",
  "network": "bip122:1a91e3dace36e2be3bf030a65679fe82",
  "payer": "A…",
  "extra": { "chargedKoinu": "1300000", "ceilingKoinu": "2000000", "closer": "https://doginals.lol", "expiry": 6600000 }
}
```

  - `transaction` is the commitment id: `<tab>:<seq>` of the newest state the closer holds. No transaction
    is broadcast at this point.
  - `chargedKoinu` and `ceilingKoinu` tell the client what to sign next time.
- **Corrective 402:** if the commitment no longer covers the request, the server answers `402` with
  `extra.tab`, `extra.chargedKoinu` and `extra.ceilingKoinu` filled in, and the closer's newest `seq`, so
  the client can sign the next state without guessing.
- **Flow:** settling moves no coins and takes one round trip, so a server SHOULD settle before it serves.
  Verify → serve → settle also works. In that case a request that fails to settle was served for free.

## 8. Double-spend prevention

- **On chain:** a tab is one outpoint. Only one transaction can ever spend it.
- **Between states:** the closer countersigns only its newest accepted state (tips §6). States only add
  (tips §5), so the newest state pays every seller at least as much as any earlier one.
- **Between requests:** the facilitator charges each `nonce` once, each charge carries the tab key's
  signature over that `nonce`, and `charged` never exceeds the seller's total in the closer's newest state.
- **Across sellers:** sellers on one tab share its `value`. The closer refuses any state that would
  overspend it (tips §3 validity), so one seller's commitment cannot eat another's.

## 9. Expiry and redemption

- **Expiry:** the closer stops taking commitments at `expiry − 2,880` and settles by `expiry − 1,440`
  (tips §5, §6). That is about two days and one day before the client's refund becomes valid.
  `minBlocksLeft` lets a seller refuse tabs too close to that.
- **Redemption:** the closer settles when the client asks, when the tab is full or no request fits, or by
  `expiry − 1,440`. A seller cannot force an earlier close. One that wants faster payout SHOULD list only
  closers with short tab terms, or run its own closer.
- **Watching:** a seller SHOULD watch the tab's funding outpoint. When it is spent, the seller checks that
  the spending transaction pays its `payTo` at least the `T` it last verified.

## 10. Trust model

| Party | Trusts | For | Worst case |
| --- | --- | --- | --- |
| Client | nobody | — | it pays a seller the unused part of the first 0.01 DOGE (§6). Every charge needs its signature. |
| Seller | the closers it lists | settling on time with the newest state | the closer closes late, an older state, or not at all. Value then returns to the client, never to the closer, and the published states prove it. The seller loses at most what it served since the state that settled. |
| Closer | — | — | it holds one key per tab and can only countersign states the client signed |

A seller that trusts no closer runs its own and lists only that origin. Then the tab is between the client
and that seller alone, like a classic unidirectional channel.

## 11. Error codes

These follow the convention `invalid_batch_settlement_<network family>_<reason>`. Core x402 codes are used
unchanged where they fit.

| Code | When |
| --- | --- |
| `invalid_scheme` | `scheme ≠ "batch-settlement"` |
| `invalid_payment_requirements` | bad `extra`, `amount`, `payTo` or `closers` |
| `invalid_batch_settlement_dogecoin_requirements_mismatch` | `accepted` ≠ `paymentRequirements` |
| `invalid_batch_settlement_dogecoin_expired` | past `validBefore` |
| `invalid_batch_settlement_dogecoin_payload` | `type ≠ "voucher"` or a malformed field |
| `invalid_batch_settlement_dogecoin_closer_not_accepted` | `closer` not in `extra.closers` |
| `invalid_batch_settlement_dogecoin_tab_unknown` | the closer doesn't know the tab, or its terms don't hash to it |
| `invalid_batch_settlement_dogecoin_tab_unfunded` | the funding has no confirmation yet |
| `invalid_batch_settlement_dogecoin_tab_closed` | settled, settling or refunded |
| `invalid_batch_settlement_dogecoin_tab_expiring` | fewer than `minBlocksLeft` blocks left (§5.2) |
| `invalid_batch_settlement_dogecoin_state_invalid` | the closer refused `state` (tips §2, §3, §5) |
| `invalid_batch_settlement_dogecoin_signature` | `sig` doesn't verify, or the closer refused `state`'s `payerSig` |
| `invalid_batch_settlement_dogecoin_stale_state` | `state.seq` is not the closer's newest `seq + 1`; answer with a corrective 402 |
| `invalid_batch_settlement_dogecoin_insufficient_commitment` | `charged + amount > T`; answer with a corrective 402 |
| `duplicate_settlement` | the `nonce` is already charged |
| `unexpected_verify_error` / `unexpected_settle_error` | the closer or the node is unreachable |

## 12. Security considerations

- **Headroom can't be taken.** Every charge needs the tab key's signature over its `nonce`, `payTo` and
  `amount`. A captured header is good for that one `nonce` only, and the facilitator charges a `nonce` once.
  TLS is still REQUIRED, because a captured header can be raced to the facilitator before the request.
- **The tab key is a hot key for the tab only.** It can sign states, never an ordinary transaction. It can
  never pay out more than the tab holds, or after `expiry`. Agents SHOULD hold it outside the model's context
  and cap spending locally (pydoge `pydoge-mcp`).
- **Privacy:** a commitment shows the seller everyone else the tab pays. Closers publish states anyway
  (tips §5). Clients that care SHOULD use one tab per seller.
- **Prices:** a seller can price a request at anything up to the client's headroom without asking again.
  Clients SHOULD check `amount` against what they expected before signing a new state, and SHOULD keep
  headroom at the §6 minimum.
- **Closer denial of service:** a closer that refuses taps only stops new requests. It can't take funds.

## 13. Non-goals

- **No new on-chain format.** Commitments and settlements are tip-tab taps and closes. Regtest proof:
  dogespecs ADR-023.
- **No deposits or refunds through x402.** Tabs open through a closer and refund through the tab.
- **No tokens.** DOGE only, as in `exact`.
- **No seller-forced settlement.** A seller can't close someone else's tab early (§9).
- **Not part of ÐLand / ÐMaps or any indexer consensus**, as in `exact` §15.

## 14. Upstream

This follows `specs/schemes/batch-settlement/scheme_batch_settlement.md` in x402-foundation/x402 and covers
the seven items every network binding must define:

| Item | Section |
| --- | --- |
| Commitment format | §4 |
| Verification rules | §5, §7 |
| Storage behavior | §7 |
| Double-spend prevention | §8 |
| Commitment expiry | §9 |
| Redemption | §9 |
| Trust model | §10 |

It would go upstream as `scheme_batch_settlement_dogecoin.md`, next to the `exact` proposal (`spec.md` §16).

Reference code (non-normative): [`batch-settlement.mjs`](./batch-settlement.mjs) is a facilitator and seller
middleware. pydoge's `TipTabs.fetch_paid` and its `pay_and_fetch` MCP tool are the paying side.
