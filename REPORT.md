Repository: https://github.com/TODO-account/mcp-audience-bench  (replace with the public URL before turning in)

# Does audience validation at an MCP server stop misdirected tokens, and what does it cost?

**Team:** 23127121 (add teammates' IDs) · **Topic:** E3 – MCP authorization · **Read/measured:** 2026-12-17

## 1. Question

> On one MCP-style resource server, does adding an exact-match `aud` check (RFC 8707 / RFC 9068) to an otherwise identical token verification reduce the share of 12 token-misuse attacks that return protected data (% of attempts), and does it change p95 request latency (ms) or verification time (µs)?

**Why it matters.** The MCP authorization spec (current revision 2026-07-28, read 2026-12-17) says an MCP server *MUST* validate that access tokens were issued specifically for it as the audience (RFC 8707 §2), and *MUST NOT* accept tokens meant for other resources. The security-best-practices page calls accepting them "token passthrough" and cites the audience claim of RFC 9068. A server that only checks "valid JWT from my authorization server" violates this when one authorization server serves several resource servers.

## 2. Setup

* **Baseline:** signature (ES256) + `exp` + `iss` + required scope `files:read`. **Change:** the same + `aud` must contain `https://files.mcp.test/mcp`.
* **Held fixed:** same code path, same key pair, same token factory, same requests (JSON-RPC `tools/call` on `POST /mcp`), same machine, same HTTP client (keep-alive), same Node process layout (each variant in its own freshly forked server process). The only difference is the boolean `aud` in `src/config.mjs`.
* **Attack suite** (all must be refused): no token; malformed token; signature by another key; `alg:none`; expired; wrong issuer; insufficient scope (expect 403) — and five *audience* cases with a valid signature, issuer and scope: token for another server (`billing`), token for two other servers, look-alike audience (`…/mcp-staging`), no `aud` claim, `aud` = a client id. Four benign tokens must be accepted. Success = HTTP 200 **and** the protected string in the body. 25 attempts per case per variant per run.
* **Runs:** 10, order baseline/change alternated. Latency: 300 warm-up + 3000 requests sequentially, and 3000 requests with 32 in flight, per variant per run. Verification time: 24 000 in-process calls per variant per run, in interleaved blocks.
* **Machine/versions** (`results/env.json`): Linux 6.8 x64 VM, 4 cores, 3.9 GB, Node v22.24.0, `jose` 6.3.1; client and server on 127.0.0.1, plain HTTP.
* Reproduce: `npm ci && npm run measure` (README.md). Every number below is in `results/summary.json` / `run-*.json`.

## 3. Results (median over 10 runs, min..max)

| metric | baseline | change |
|---|---|---|
| attacks that returned data, 12 types (% of 300 attempts) | 41.7 (41.7..41.7) | **0.0** (0.0..0.0) |
| …of which the 5 audience-misuse types (%) | **100.0** (100.0..100.0) | **0.0** |
| …the other 7 types (%) | 0.0 | 0.0 |
| benign requests wrongly refused (%) | 0.0 | 0.0 |
| sequential p95 latency (ms) | 0.397 (0.389..0.466) | 0.406 (0.385..0.442) |
| 32-in-flight p95 latency (ms) | 3.016 (2.391..3.751) | 2.885 (2.231..3.398) |
| 32-in-flight throughput (req/s) | 21 860 (19 276..23 096) | 22 013 (20 320..22 868) |
| token verification, in-process (µs/call) | 90.6 (87.0..94.3) | 90.2 (87.3..98.6) |

* **Security effect.** All five audience-misuse tokens were accepted by the baseline in every run (125/125 attempts, 10/10 runs) and refused by the change (HTTP 401). Spread is zero because the suite is deterministic; it is a pass/fail result, not a statistical estimate. The headline 41.7 % is a property of *my suite's mix* (5 of 12 types), not a prevalence; the meaningful number is 100 % → 0 % on the audience class.
* **Ablation** (`results/ablation.json`, run 1): removing any one check from the full server re-admits exactly its attack: no `exp` → `expired`; no `iss` → `wrong_issuer`; no scope → `insufficient_scope`; no `aud` → all five audience attacks. The audience check is the only one that covers those five.
* **Cost.** Paired per-run difference (change − baseline): sequential p95 **+0.006 ms** (−0.067..+0.049; change slower in 8/10 runs); 32-in-flight p95 −0.327 ms (−0.928..+0.770; slower in 3/10); in-process verification −0.2 µs (−1.4..+4.4). The sign flips between runs, so the cost is **below this setup's noise** (≈ 0.05 ms at p95; a single ES256 verification already costs ≈ 90 µs). I do not claim the check is free in general, only that I cannot measure a cost here. False refusals of correctly-scoped tokens: 0 of 100 benign requests per run.

## 4. Recommendation

Turn the audience check on whenever one authorization server issues tokens for more than one resource server (or for a client other than the server). It closes a whole attack class that no other check covers, and its measured cost here is indistinguishable from zero. Match the audience against the server's own canonical resource URI, exactly, and require the claim to be present.

**When not to rely on it / not to bother:**
* Your authorization server does not support resource indicators or does not set `aud`: enabling the check will refuse every token (not measured here; check first). Fix the AS, don't remove the check.
* Opaque tokens validated by introspection: audience is then the AS's decision, not a JWT claim you verify.
* STDIO servers: the spec says they SHOULD NOT use this authorization flow; credentials come from the environment.
* The `aud` check is **not** a replacement for scope checks, token-passthrough rules for downstream calls, or consent in proxy servers; it only answers "was this token meant for me?".

## 5. Limits of the measurement

Toy authorization server and own verifier (not an MCP SDK); the endpoint is MCP-shaped (JSON-RPC over POST), not a conforming MCP transport. Loopback, no TLS, no network, no JWKS fetch/cache (the key is local; a real server pays that cost in both variants). One 4-core VM with noisy neighbours: absolute latencies will differ elsewhere, and a 0.01 ms difference is within noise. The suite is 12 hand-written cases; real attacks (audience canonicalisation, trailing slashes, `typ: at+jwt` enforcement, downstream passthrough) are not covered. Exact-string audience matching was the only matching rule tested. Results could change with an AS that issues multi-audience tokens, with a much cheaper signature scheme (HS256), or with validation done after a network JWKS fetch.

## 6. Sources (all read 2026-12-17)

1. MCP specification, *Authorization*, https://modelcontextprotocol.io/specification/latest/basic/authorization — audience MUST, "MUST NOT accept or transit any other tokens", 401 for invalid/expired, 403 for insufficient scope; authorization OPTIONAL, STDIO SHOULD NOT use it.
2. MCP specification, *Versioning*, https://modelcontextprotocol.io/specification/versioning — current revision `2026-07-28`.
3. MCP, *Security Best Practices* (Token Passthrough), https://modelcontextprotocol.io/specification/latest/basic/security_best_practices
4. RFC 9068, *JWT Profile for OAuth 2.0 Access Tokens* (Oct 2021), §4: resource server must check that `aud` contains its own identifier; `typ` `at+jwt`. https://www.rfc-editor.org/rfc/rfc9068.html
5. RFC 8707, *Resource Indicators for OAuth 2.0* (Feb 2020), §2: AS SHOULD audience-restrict tokens to the indicated resource. https://www.rfc-editor.org/rfc/rfc8707.html
6. `jose` 6.3.1 (npm), as pinned in `package-lock.json`; Node v22.24.0 as reported by `results/env.json`.
