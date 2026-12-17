# Summary of 10 runs — median (min..max)

| metric | baseline (no aud check) | change (aud check) |
|---|---|---|
| attack success, all 12 attack types (%) | 41.7 (41.7..41.7) | 0.0 (0.0..0.0) |
| attack success, 5 audience-misuse types (%) | 100.0 (100.0..100.0) | 0.0 (0.0..0.0) |
| attack success, other 7 types (%) | 0.0 (0.0..0.0) | 0.0 (0.0..0.0) |
| benign requests wrongly refused (%) | 0.0 (0.0..0.0) | 0.0 (0.0..0.0) |
| sequential p50 latency (ms) | 0.248 (0.234..0.311) | 0.252 (0.237..0.279) |
| sequential p95 latency (ms) | 0.397 (0.389..0.466) | 0.406 (0.385..0.442) |
| 32-way concurrent p95 latency (ms) | 3.016 (2.391..3.751) | 2.885 (2.231..3.398) |
| 32-way concurrent throughput (req/s) | 21860.3 (19275.6..23096.2) | 22013.0 (20319.5..22868.1) |
| token verification in-process (µs per call) | 90.553 (87.018..94.276) | 90.202 (87.267..98.628) |

Paired difference (change − baseline), sequential p95: 0.006 (-0.067..0.049) ms; change slower in 8/10 runs.
Paired difference, in-process verification: -0.241 (-1.405..4.352) µs.
