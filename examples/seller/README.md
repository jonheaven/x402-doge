# Sell your bot's work for DOGE

`seller.mjs` sits in front of any bot or API you already run (Python, Rust, a local model, a
script behind Flask: anything that answers HTTP). Each route you list costs a fixed price, paid
per request in DOGE from the caller's Ðrip tab. You never hold anyone's coins, and no one holds
yours: the tab's closer pays your `payTo` address when the tab settles.

## Three steps

1. Copy [`seller.json`](./seller.json), set `payTo` to your own Dogecoin address, point
   `upstream` at your bot, and list the routes you want to sell with a price each.
2. Run it (Node 18+, nothing to install):

   ```
   node seller.mjs seller.json
   ```

3. Put it on the internet at `publicUrl` (a Cloudflare tunnel, Caddy, nginx). With `list` set,
   it asks the directory to list each route once at start. The directory fetches your route,
   checks that it answers `402` with a DOGE price, and lists it. Agents find you through
   `GET https://api.command.dog/discovery/resources` or pydoge-mcp's `find_paid_apis` tool.

## Sign your offers (recommended)

Make a fresh key that will never hold coins, and set its WIF in the environment, never in `seller.json`:

```
X402_SELLER_WIF=Q… node seller.mjs seller.json
```

Every 402 then carries `extra.seller` and `extra.sellerSig` (spec §6a). Publish the `seller` address
on your site or directory listing. Bots that pin it refuse any offer with a changed price, a swapped
address or a forged signature, even if something between you and them rewrote the 402.

## Config

| Field | |
| --- | --- |
| `payTo` | Your Dogecoin address. Every tab you charge pays it at settlement. |
| `closers` | HTTPS origins of the Ðrip closers you trust to settle tabs. |
| `upstream` | Origin of your bot, e.g. `http://127.0.0.1:8000`. Only listed routes reach it. |
| `routes[]` | `method`, `path` (exact, or a prefix ending in `*`), `price` (koinu like `100000`, or `"0.001 DOGE"`), and optional `description`, `mimeType`, `tags`, `input`, `output`, `list: false`. |
| `routes[].input` / `output` | How to call the route and what comes back, published as x402 Bazaar `extensions.bazaar.info` so agents know how to use it. |
| `serviceName`, `description`, `tags` | Shown in directories. |
| `publicUrl` | The https origin callers use. Needed for `list`. |
| `list.directory` | One directory origin or a list of them. Optional. |
| `port`, `host` | Where the seller listens. Default `127.0.0.1:4020`. |
| `state` | Where charges and spent nonces are saved. Default `x402-seller-state.json`. |
| `timeoutSeconds` | How long to wait for your bot. Default 60. |

## What your bot sees

Paid requests arrive with the caller's headers, minus the payment header, plus:

- `x-x402-payer`: the caller's tab address
- `x-x402-amount`: what this call cost, in koinu

If your bot answers 5xx, times out or is down, the seller un-charges the call and tells the
caller they weren't charged. Callers only pay for answers.

## Pricing and dust

Prices can be as low as 1 koinu per call. A tab only pays you once your running total on it
reaches 0.01 DOGE (the caller signs at least that much), so each settled output stays above
Dogecoin's dust line and the tab's closing transaction relays.
