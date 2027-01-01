# x402-api-pack1

The first five P0 endpoints of an x402 paid-API spec, implemented as a
pure-stdlib Python prototype with a Guardian-Security anti-replay mock
middleware. The server binds to loopback only, and with `--mock` it is
fully offline; without `--mock`, X01 and X03 fetch the public URL named in
the request. Payments are **mock** credentials, there are **no private keys, no signing keys, no chain
interaction and no order placement** anywhere in this codebase.

## Endpoints (all POST, all paid, all read-only)

| # | Name | Route | Base price (USDC) | Option tier |
|---|------|-------|-------------------|-------------|
| X01 | AgentBrowse-402 | `/v1/browse/extract` | 0.005 | 0.015 with `include_screenshot` |
| X03 | MCP-AuthRelay-402 | `/v1/mcp/inspect` | 0.002 | 0.005 with `full_audit` |
| X05 | ContextTrim-402 | `/v1/context/trim-and-audit` | 0.002 | 0.005 with `multi_agent_audit` |
| X06 | SchemaRepair-402 | `/v1/schema/repair-validate` | 0.001 | — |
| X07 | SandBoxRun-402 | `/v1/security/command-guard` | 0.002 | — |

Free routes: `GET /healthz`, `GET /openapi.json`, `GET /stats`.

Failed work is never billed: responses carry `billable: false` whenever
the work failed (fetch timeout, upstream HTTP error, unreachable MCP
server, JSON that cannot be repaired, replay, rejected input), and
settlement is recorded only on the successful-delivery path. A failed call
still uses up its `(payer, nonce)`, so a retry needs a new nonce.

## Payment flow (x402, mock)

1. Call without an `X-Payment` header → `402` with a standard
   `payment_required` payload (`accepts[0]`: scheme `exact`, network
   `eip155:8453`, asset = Base USDC contract, `payTo` = placeholder).
2. Call with an `X-Payment` header carrying a base64 JSON mock credential
   (`payer`, `nonce`, `amount`, `asset`, `payTo`, `validBefore`,
   `resourceHash`, mock `signature`) → verified, claimed, settled (mock),
   then delivered.
3. Replaying the same `(payer, nonce)` → `409 replay_detected`.

`resourceHash` binds the credential to the exact request:
`sha256(method + path + sha256(body))`. Build demo credentials with
`x402pack.payment.make_mock_payment` (used by `demo_http_run.sh`).

## Guardian anti-replay rules — implementation map

1. **Atomic claim** — `antireplay.ClaimStore`: SQLite table with
   `(payer, nonce)` primary key, `INSERT ... ON CONFLICT DO NOTHING`;
   only the winner executes and settles; `cleanup()` deletes only rows
   whose `validBefore` has fully expired.
2. **Settle-before-deliver** — when the work succeeded,
   `server.Pack.handle_paid` records the mock settlement in the claim
   ledger before the service result is delivered;
   the ledger event order (`claim < settle < deliver`) is unit-tested.
3. **Four-element binding** — `payment.RecordingMockVerifier`: `payTo`
   equals the server address, `amount >=` route price, `asset` is Base
   USDC on `eip155:8453`, and `resourceHash` matches this exact request.
4. **Front rate limiting / cost isolation** — per-IP token bucket runs
   first; the 402 path is a static payload and never touches the transport
   or business code (unit-tested via mock call counts).
5. **Zero-secret server** — configuration holds only the public `payTo`
   placeholder (env `X402_PAY_TO`); a unit test greps the package for
   secret-material markers.
6. **Self-brushing pollution monitoring** — `GET /stats` exposes
   `unique_payers` and `top_payer_share` from the claim ledger, with
   configured test payers filtered out.

## Layout

```
x402pack/
  config.py      prices, network/asset constants, placeholder payTo
  payment.py     mock credential build/parse/verify (recording verifier)
  antireplay.py  SQLite atomic claim store, rate limiter, payer stats
  transport.py   injectable transport (urllib + deterministic mock)
  services.py    the five endpoint implementations (pure, offline-testable)
  server.py      http.server layer + middleware pipeline + OpenAPI doc
  cli.py         `serve` entry point (--mock for offline fixtures)
  samples.py     deterministic mock fixtures (web page, MCP server, OAuth)
tests/                   92 unit tests
demo_http_run.sh         offline HTTP acceptance run (writes logs/http_run.log)
```

## Run

```bash
# tests (clean environment)
env -i /usr/bin/python3 -m unittest discover -s tests

# offline demo server (mock transport), loopback only
python3 -m x402pack.cli serve --port 8895 --mock

# scripted acceptance run: healthz -> 402 -> paid 200 -> replay 409 -> stats
bash demo_http_run.sh
```

## Known prototype simplifications (vs. the production spec)

- The production spec names FastAPI + `x402[evm,svm,fastapi]`; this pack
  is stdlib-only, exposing the same routes, fields and 402 payload.
- Mock signature verification is a deterministic SHA-256 digest check
  with a `MOCK-SIG-` prefix — a stand-in for EIP-3009 verification, not
  a replacement. Settlement is a ledger mark, not an on-chain `/settle`.
- X05 token counts use a deterministic local estimator instead of
  tiktoken (stdlib-only); counts are exact for the estimator and fully
  reproducible.
- X01 screenshot output is a fixed mock byte string; no browser engine.
- SSRF guard: internal hostnames and every spelling of a non-public IP
  address are refused up front. The live transport also resolves the host
  and checks each redirect, but it connects with a second lookup, so a DNS
  server that changes its answer in between is not covered.
- X01's `final_url` repeats the requested URL; redirects are not reported.
- X03 reads plain JSON answers only. A live MCP server that answers with an
  event stream, or that needs a session id, is reported as unreachable.
- X06 checks `type`, `required`, `properties`, `items` and `enum`; any
  other schema keyword it met is listed in `unchecked_keywords`.
- X07 matches a fixed list of patterns. `NONE` means that no pattern
  matched, not that the command is safe to run. `allow` is true below a
  score of 40, so some medium findings are still allowed.
- The claim ledger lives in memory, so a restart forgets used nonces.
- X03's `full_audit` flag and X05's `multi_agent_audit` flag select the
  spec's higher price tiers; the spec request examples do not name these
  flags, so the field names are this pack's choice (documented here).

## Website

This bundle ships **without** a website page. The available landing
pages are per-endpoint pages covering only two of the five endpoints
(X01 and X03); there is no pack-level landing page and no pages for
X05, X06 or X07, so none is included rather than shipping a partial one.

## License

MIT License

## Links & Contact

- **Hosted Cloud Actors (Apify Store)**: https://apify.com/bespoken
- **Updates & Direct Contact (X)**: https://x.com/amberintel
- **GitHub Profile**: https://github.com/rogzd7dev
