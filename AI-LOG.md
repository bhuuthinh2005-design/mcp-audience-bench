# AI-LOG

**Tool:** Claude (Sonnet 5.5) in the Claude desktop app, one working session on 2026-12-17, with access to a shell on the team's machine, web fetch and file tools.
**Used for:** choosing the topic (E3 was unclaimed in the registration sheet), writing the benchmark (`src/`, `scripts/`), running it, drafting README/REPORT/TALK/slides, reading the official sources. A team member must read, run and confirm everything before turning in (human review line at the bottom).

## What the assistant did, by part

| Part | Assistant's work | Check |
|---|---|---|
| Topic and question | Proposed E3, the question, baseline = "valid JWT from my AS", change = + `aud` | Reviewed against the rubric criterion 1 |
| Server, tokens, harness | Wrote `src/*.mjs`, `scripts/measure.mjs` | `npm test`, ablation, reading `results/run-*.json` |
| Facts about MCP / RFCs | Fetched the spec pages and RFCs 9068, 8707 | Sources listed with read date in REPORT.md §6 |
| Slides, docs | Drafted | Numbers cross-checked against `results/summary.md` |

## Changed

* **Benchmark measured the wrong thing (caught).** First full run: the change variant still let 1 of 12 attacks through (8.3 %). The attack was `aud_missing`. Cause: `sign(key, { aud = RESOURCE })` used a default parameter, so `aud: undefined` silently became the correct audience, and the "token without audience" attack carried a valid audience. Caught because a correct audience check must give 0 %. Fixed with `'aud' in opts`, and added `scripts/selfcheck.mjs` (`npm test`) that decodes every attack token and asserts it contains what its name claims.
* **Spec revision.** The assistant's own background knowledge of the MCP spec pointed to older revisions (2025-06-18 / 2025-11-25). Fetching the *Versioning* page showed the current revision is **2026-07-28**, with a restructured authorization section (Client ID Metadata Documents preferred, Dynamic Client Registration deprecated). REPORT.md cites the pages, not memory.
* The first latency comparison put client and server in one process; changed to a forked server per variant and alternating order per run to cancel drift.

## Rejected

* Using `jose.jwtVerify({ audience })` for the change: hides the check inside a library call and cannot be toggled per check, so I wrote explicit claim checks (signature stays `compactVerify`).
* Reporting "the check adds N µs": paired differences flip sign (−1.4..+4.4 µs), so REPORT.md says the cost is below noise instead of quoting a number.
* Presenting 41.7 % as "share of tokens that are exploitable": it only reflects the 5-of-12 composition of my suite; the report leads with 100 % → 0 % on the audience class.
* Claiming spread for the attack result: it is deterministic (zero spread), so the report says it is pass/fail.
* Running anything against third-party servers: everything is on 127.0.0.1.

## Not done by the assistant

The recorded talk, the public GitHub repository, the Facebook post and the red-team issue are for the team.

**Human review:** ______ (name / student ID) read the code, ran `npm run measure` from a fresh clone and confirms the log above — date: ______
