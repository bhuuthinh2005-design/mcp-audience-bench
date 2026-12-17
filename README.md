# mcp-audience-bench

Does checking the token **audience** (`aud`) at an MCP resource server stop tokens issued for *another* server, and what does the check cost?
Study for CSC13114 · 23KTPM1 seminar, topic **E3 – MCP authorization (OAuth 2.1 resource server)**. Findings are in [REPORT.md](REPORT.md).

## From a fresh clone to the numbers

Requirements: Node.js 20 or newer (the reported run used v22.24.0), npm, internet access only for `npm ci` (one dependency: `jose` 6.3.1, pinned in `package-lock.json`). No API key, no paid service, nothing leaves `127.0.0.1`.

```bash
git clone <this repository>
cd mcp-audience-bench
npm ci
npm test            # 1 s: checks that every attack token contains what its name says
npm run measure     # ≈ 2 min: the whole study
```

`npm run measure` prints a summary table and writes the raw output of **every** run to `results/`:

| file | content |
|---|---|
| `results/run-01.json` … `run-10.json` | per run: per-attack counts and HTTP statuses, latency percentiles, in-process verification time |
| `results/ablation.json` | leave-one-check-out attack matrix (run 1) |
| `results/summary.json`, `results/summary.md` | median and min..max over runs, paired differences |
| `results/env.json`, `results/measure.log` | machine, versions, parameters; console log |

Knobs (environment variables): `RUNS` (default 10, minimum 5), `ATTEMPTS` per test case (25), `REQS` latency requests per variant per run (3000). Example quick check: `RUNS=5 REQS=500 ATTEMPTS=5 npm run measure`.
Running it overwrites `results/`; the committed copy is the run reported in REPORT.md.

## What is measured

* **Baseline** (`src/config.mjs: BASELINE`): the server verifies the ES256 signature, `exp`, `iss` and scope. No audience check.
* **Change** (`CHANGE`): identical, plus exact-match audience check (`aud` must contain the server's resource URI). Nothing else differs.
* **Attack suite** (`src/tokens.mjs`): 12 token types that should be refused (5 audience misuse, 7 others), 4 benign types that must be accepted; each sent 25 times per variant per run. An attack counts as successful only if the server returns HTTP 200 *and* the protected content.
* **Cost**: HTTP latency (sequential and 32 in flight) and in-process verification time, baseline and change run in alternating order each run, in separate server processes.

Layout: `src/` server and token factory, `scripts/measure.mjs` the harness, `scripts/selfcheck.mjs` the harness self-test.
