# Recorded talk

**Link (unlisted, anyone with the link can view; ≤ 8 min):** https://drive.google.com/file/d/1u8tYLWZYL2po91nKPJih76eZNrhztthD/view?usp=drive_link

## Run sheet (≈ 7:30, one part per member; split the numbered blocks among the team)

1. 0:00–0:45 — Question (slide 1–2): "If one auth server serves many MCP servers, does an `aud` check stop tokens meant for another server, and what does it cost?"
2. 0:45–2:00 — Setup (slide 3): baseline vs change differ only in the `aud` boolean; what is held fixed; 12 attacks + 4 benign; success = HTTP 200 *and* secret returned.
3. 2:00–3:15 — Live: run `npm run measure` (or `RUNS=5 REQS=500 npm run measure`) and show `results/summary.md` and one `run-XX.json` (slide 4 headline: audience attacks 100 % → 0 %).
4. 3:15–4:30 — Ablation (slide 5): remove any one check and exactly its attack comes back.
5. 4:30–5:45 — Cost (slide 6): p95 0.397 vs 0.406 ms, 90.6 vs 90.2 µs; sign flips between runs, so below noise.
6. 5:45–7:00 — Recommendation and when not to (slide 7); limits (slide 8).
7. 7:00–7:30 — The bug we caught: the "missing aud" attack silently had an aud (AI-LOG.md).

Slides: `slides.pdf`.
