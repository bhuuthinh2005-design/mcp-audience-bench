# Self-assessment

Team: 23127001-23127121. Topic: E3 – MCP authorization. Criterion 4 is scored on the recording (see TALK.md).

| # | Criterion | Max | Claimed | Evidence |
|---|---|---|---|---|
| 1 | Question and baseline | 15 | 13 | REPORT.md §1 (change, metrics with units) and §2 ("Held fixed"); the only difference is `aud` in `src/config.mjs` |
| 2 | The measurement re-runs | 30 | 27 | README.md steps; `npm run measure` writes `results/run-01..10.json`, `summary.json`; 10 runs with median and min..max in REPORT.md §3; all numbers traced to `results/summary.md`; verified from a fresh local clone (not yet from the public GitHub URL) |
| 3 | Findings and recommendation | 20 | 17 | REPORT.md §3 (effect, cost below noise), §4 (when not to use), §5 (limits); `results/ablation.json` |
| 4 | The talk | 15 | 11 | Recording linked in TALK.md; opens with the question, shows the log, gives the headline number, ends with the recommendation, both members present. It runs over the 8-minute limit, so we claim the 8–12 band, not 13–15. Slides: `slides.pdf` |
| 5 | Sources and facts | 10 | 9 | REPORT.md §6: spec pages, RFC 9068, RFC 8707 with read date 2026-12-17; versions from `results/env.json` |
| 6 | AI-LOG.md | 10 | 9 | AI-LOG.md "Changed": the `aud_missing` benchmark bug and spec revision; "Rejected" list. Human-review line must be filled in |
| | **Total** | 100 | **86** | |

## What we did not manage

* The recorded talk is over the 8-minute limit; no live presentation.
* Toy authorization server and own verifier; no real MCP SDK, TLS, JWKS fetching or downstream token passthrough.
* The attack suite is 12 hand-written cases; no canonicalisation, trailing-slash or `typ: at+jwt` tests.
* Latency differences are inside the noise of one 4-core VM, so the cost claim is "not measurable here", not "zero".
* The GitHub URL and the Facebook post still need to be filled in by the team.
