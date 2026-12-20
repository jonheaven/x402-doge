# batch-settlement examples

JSON objects for the [`batch-settlement` scheme on Dogecoin](../../scheme_batch_settlement_dogecoin.md) mainnet. Field names follow x402 v2.

| File | What it is |
| --- | --- |
| `payment-required.json` | `PaymentRequired` for a 0.001 DOGE call, offering `batch-settlement` from a tip tab and `exact` beside it. |
| `payment-payload.json` | `PaymentPayload`: the request signature plus the next tab state (#12), raising the seller's total to 0.02 DOGE. The tab also pays someone else 1 DOGE. Requests the total already covers send `sig` alone. |
| `settle-response.json` | `SettleResponse`: the seller has charged 0.013 DOGE of the 0.02 DOGE committed. No transaction is broadcast yet. |
| `payment-required-corrective.json` | Corrective 402: the headroom is used up, so the client signs state #13 raising the seller's total by at least the call's price. |

**These are illustrative.** The seller address and its script are real Base58Check. The tab address, the other entry's script, `sig` and `payerSig` are placeholders, so a facilitator rejects them (`invalid_batch_settlement_dogecoin_tab_unknown`). Nobody holds these keys; do not send DOGE to them.
