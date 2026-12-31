# Gateway-only latency

Written by `scripts/bench_overhead.py summary --set main` from the 102 raw files in `main/`; don't edit it.

Commit 95dfeeb. AMD Ryzen 9 9955HX3D 16-Core Processor, 32 logical CPUs, WSL2, Python 3.12.3, governor not visible. The gateway is uvicorn with 1 worker and limits in Redis server v=7.4.12. Upstream: a fake that answers after 50 ms; streams are 100 pieces, 5 ms apart. Prompt 2,000 characters, answer 500, nothing in them to redact.

Repeats per row: 3. Each run: 5 s of warm-up, then whole answers 45 s with 1 client, 20 s with more; streams 60 s with 1 client, 30 s with more.

Times in ms: the median of the repeats. *Added* is the gateway's run minus the direct run of the same repeat: median (lowest to highest). *Gateway CPU* near 100% means that the one worker is saturated: what is added there is mostly waiting for it, not the cost of a request. The load is a closed loop.

## Whole answers

| Clients | Setting | p50 | p99 | mean | added p50 | added p99 | added mean | req/s | gateway CPU | errors | requests per run |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Direct, no gateway | 51.5 | 52.2 | 51.4 | - | - | - | 19 | - | 0 | 875 |
| 1 | Inspection off | 54.4 | 55.8 | 54.5 | 2.9 (2.4 to 3.0) | 3.6 (3.1 to 3.6) | 3.0 (2.4 to 3.0) | 18 | 5% | 0 | 826 |
| 1 | Everything on, as deployed | 56.4 | 64.1 | 56.6 | 4.9 (4.0 to 5.0) | 11.9 (10.2 to 14.1) | 5.1 (4.2 to 5.3) | 18 | 8% | 0 | 794 |
| 8 | Direct, no gateway | 51.7 | 52.8 | 51.7 | - | - | - | 155 | - | 0 | 3092 |
| 8 | Inspection off | 55.3 | 60.5 | 55.5 | 3.6 (2.9 to 3.8) | 7.7 (5.3 to 8.8) | 3.8 (3.1 to 4.0) | 144 | 26% | 0 | 2883 |
| 8 | Input only | 55.8 | 62.8 | 56.1 | 4.1 (3.8 to 4.5) | 10.0 (9.8 to 12.5) | 4.5 (4.1 to 4.8) | 143 | 41% | 0 | 2853 |
| 8 | Input + output | 56.9 | 62.2 | 57.0 | 5.2 (3.5 to 5.5) | 9.5 (6.4 to 14.5) | 5.4 (3.7 to 5.7) | 140 | 42% | 0 | 2806 |
| 8 | Input + output + tracing | 57.1 | 72.8 | 57.8 | 5.4 (4.4 to 5.5) | 20.0 (13.2 to 20.7) | 6.1 (5.0 to 6.1) | 138 | 47% | 0 | 2766 |
| 8 | Input + output + audit log | 57.1 | 66.4 | 57.3 | 5.4 (3.7 to 5.6) | 13.6 (7.9 to 14.1) | 5.6 (4.0 to 5.9) | 140 | 43% | 0 | 2790 |
| 8 | Everything on, as deployed | 57.3 | 70.1 | 58.0 | 5.6 (4.4 to 5.8) | 17.5 (17.3 to 19.8) | 6.3 (5.1 to 6.5) | 138 | 46% | 0 | 2758 |
| 32 | Direct, no gateway | 51.4 | 53.3 | 51.5 | - | - | - | 622 | - | 0 | 12439 |
| 32 | Inspection off | 67.9 | 96.6 | 68.4 | 16.4 (14.4 to 17.1) | 43.3 (37.5 to 47.0) | 16.9 (14.5 to 17.5) | 468 | 84% | 0 | 9356 |
| 32 | Input only | 84.1 | 149.0 | 90.6 | 32.6 (30.2 to 32.7) | 95.8 (90.9 to 98.1) | 39.1 (37.7 to 39.8) | 354 | 96% | 0 | 7071 |
| 32 | Input + output | 84.7 | 159.2 | 93.3 | 33.3 (31.4 to 34.0) | 105.8 (102.5 to 109.0) | 41.8 (39.5 to 42.3) | 343 | 98% | 0 | 6859 |
| 32 | Input + output + tracing | 97.4 | 189.5 | 108.6 | 46.0 (42.6 to 47.3) | 136.2 (125.5 to 140.0) | 57.1 (52.2 to 57.1) | 295 | 97% | 0 | 5897 |
| 32 | Input + output + audit log | 88.0 | 167.7 | 97.2 | 36.5 (33.1 to 37.1) | 114.4 (106.9 to 123.1) | 45.7 (42.3 to 46.9) | 329 | 97% | 0 | 6585 |
| 32 | Everything on, as deployed | 100.5 | 196.9 | 111.7 | 49.1 (48.5 to 51.5) | 143.6 (141.3 to 156.8) | 60.2 (59.5 to 63.1) | 287 | 97% | 0 | 5738 |
| 64 | Direct, no gateway | 51.4 | 53.7 | 51.5 | - | - | - | 1242 | - | 0 | 24845 |
| 64 | Inspection off | 112.6 | 160.8 | 114.2 | 61.1 (59.6 to 62.7) | 106.7 (106.4 to 110.7) | 62.7 (62.0 to 63.8) | 561 | 95% | 0 | 11222 |
| 64 | Everything on, as deployed | 176.3 | 236.5 | 184.8 | 124.8 (123.1 to 129.8) | 182.4 (181.9 to 276.0) | 133.3 (131.4 to 143.4) | 347 | 100% | 0 | 6945 |

## Streams: time to the first byte

| Clients | Setting | p50 | p99 | mean | added p50 | added p99 | added mean | req/s | gateway CPU | errors | requests per run |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Direct, no gateway | 51.4 | 52.2 | 51.4 | - | - | - | 2 | - | 0 | 110 |
| 1 | Inspection off | 53.9 | 55.0 | 53.9 | 2.5 (2.4 to 2.5) | 2.8 (2.7 to 3.0) | 2.5 (2.4 to 2.5) | 2 | 5% | 0 | 109 |
| 1 | Everything on, as deployed | 55.0 | 56.3 | 55.1 | 3.7 (3.6 to 3.7) | 4.2 (3.9 to 4.3) | 3.7 (3.7 to 3.8) | 2 | 6% | 0 | 109 |
| 8 | Direct, no gateway | 51.3 | 52.3 | 51.3 | - | - | - | 15 | - | 0 | 436 |
| 8 | Inspection off | 54.6 | 59.6 | 54.8 | 3.3 (3.2 to 3.3) | 7.3 (5.8 to 16.9) | 3.5 (3.4 to 3.6) | 14 | 25% | 0 | 432 |
| 8 | Input + output | 56.7 | 62.5 | 56.7 | 5.3 (5.0 to 5.5) | 9.9 (9.7 to 10.3) | 5.4 (5.4 to 5.6) | 15 | 34% | 0 | 437 |
| 8 | Everything on, as deployed | 57.4 | 62.8 | 57.5 | 6.1 (4.7 to 6.6) | 10.4 (10.2 to 11.8) | 6.2 (5.0 to 6.6) | 15 | 35% | 0 | 438 |
| 32 | Direct, no gateway | 51.3 | 52.8 | 51.4 | - | - | - | 58 | - | 0 | 1730 |
| 32 | Inspection off | 68.1 | 101.0 | 67.9 | 16.7 (16.1 to 17.6) | 48.2 (33.4 to 52.7) | 16.5 (15.6 to 17.1) | 57 | 71% | 0 | 1705 |
| 32 | Input + output | 112.2 | 145.3 | 113.5 | 60.9 (60.6 to 61.3) | 92.6 (91.2 to 103.9) | 62.1 (61.6 to 63.2) | 51 | 82% | 0 | 1536 |
| 32 | Everything on, as deployed | 122.7 | 167.8 | 124.7 | 71.3 (71.2 to 71.8) | 114.7 (111.3 to 125.4) | 73.3 (73.2 to 73.8) | 50 | 82% | 0 | 1504 |
| 64 | Direct, no gateway | 51.5 | 54.8 | 51.6 | - | - | - | 115 | - | 0 | 3456 |
| 64 | Inspection off | 120.0 | 188.7 | 122.5 | 68.4 (67.9 to 68.5) | 134.4 (129.1 to 136.2) | 70.9 (70.6 to 71.1) | 100 | 97% | 0 | 3007 |
| 64 | Everything on, as deployed | 203.6 | 270.6 | 204.6 | 152.0 (150.9 to 154.0) | 214.9 (194.5 to 219.4) | 152.8 (152.5 to 156.9) | 75 | 97% | 0 | 2240 |

## Streams: time to the first text

| Clients | Setting | p50 | p99 | mean | added p50 | added p99 | added mean | req/s | gateway CPU | errors | requests per run |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Direct, no gateway | 51.4 | 52.2 | 51.4 | - | - | - | 2 | - | 0 | 110 |
| 1 | Inspection off | 53.9 | 55.0 | 53.9 | 2.5 (2.4 to 2.5) | 2.8 (2.7 to 3.0) | 2.5 (2.4 to 2.5) | 2 | 5% | 0 | 109 |
| 1 | Everything on, as deployed | 309.2 | 310.5 | 309.1 | 257.8 (257.8 to 257.8) | 258.2 (258.1 to 258.3) | 257.8 (257.7 to 257.8) | 2 | 6% | 0 | 109 |
| 8 | Direct, no gateway | 51.3 | 52.3 | 51.3 | - | - | - | 15 | - | 0 | 436 |
| 8 | Inspection off | 54.6 | 59.6 | 54.8 | 3.3 (3.2 to 3.3) | 7.3 (5.8 to 16.9) | 3.5 (3.4 to 3.6) | 14 | 25% | 0 | 432 |
| 8 | Input + output | 310.8 | 316.5 | 310.9 | 259.5 (259.1 to 259.8) | 264.2 (264.2 to 264.2) | 259.6 (259.5 to 259.8) | 15 | 34% | 0 | 437 |
| 8 | Everything on, as deployed | 311.5 | 317.1 | 311.6 | 260.2 (258.7 to 260.6) | 265.0 (261.6 to 265.6) | 260.3 (258.9 to 260.7) | 15 | 35% | 0 | 438 |
| 32 | Direct, no gateway | 51.3 | 52.8 | 51.4 | - | - | - | 58 | - | 0 | 1730 |
| 32 | Inspection off | 68.1 | 101.0 | 67.9 | 16.7 (16.1 to 17.6) | 48.2 (33.4 to 52.7) | 16.5 (15.6 to 17.1) | 57 | 71% | 0 | 1705 |
| 32 | Input + output | 366.3 | 388.4 | 366.4 | 315.0 (314.8 to 315.8) | 335.6 (334.4 to 355.9) | 315.0 (315.0 to 317.2) | 51 | 82% | 0 | 1536 |
| 32 | Everything on, as deployed | 376.2 | 418.2 | 378.5 | 324.9 (324.8 to 325.6) | 365.2 (364.3 to 376.5) | 327.2 (326.8 to 327.6) | 50 | 82% | 0 | 1504 |
| 64 | Direct, no gateway | 51.5 | 54.8 | 51.6 | - | - | - | 115 | - | 0 | 3456 |
| 64 | Inspection off | 120.0 | 188.7 | 122.5 | 68.4 (67.9 to 68.5) | 134.4 (129.1 to 136.2) | 70.9 (70.6 to 71.1) | 100 | 97% | 0 | 3007 |
| 64 | Everything on, as deployed | 462.7 | 532.3 | 464.4 | 411.1 (411.0 to 413.8) | 476.6 (466.2 to 492.4) | 412.6 (411.9 to 418.4) | 75 | 97% | 0 | 2240 |

## Streams: total time

| Clients | Setting | p50 | p99 | mean | added p50 | added p99 | added mean | req/s | gateway CPU | errors | requests per run |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Direct, no gateway | 546.1 | 547.1 | 546.1 | - | - | - | 2 | - | 0 | 110 |
| 1 | Inspection off | 549.0 | 550.3 | 549.0 | 2.9 (2.8 to 3.0) | 3.2 (1.5 to 3.6) | 2.9 (2.8 to 2.9) | 2 | 5% | 0 | 109 |
| 1 | Everything on, as deployed | 550.5 | 557.1 | 550.7 | 4.4 (4.2 to 4.6) | 10.1 (3.2 to 13.7) | 4.6 (4.4 to 4.7) | 2 | 6% | 0 | 109 |
| 8 | Direct, no gateway | 546.2 | 547.5 | 546.2 | - | - | - | 15 | - | 0 | 436 |
| 8 | Inspection off | 550.2 | 555.8 | 550.3 | 4.0 (3.9 to 4.0) | 8.2 (6.9 to 11.3) | 4.1 (4.1 to 4.1) | 14 | 25% | 0 | 432 |
| 8 | Input + output | 552.8 | 559.3 | 552.8 | 6.6 (5.6 to 6.7) | 11.8 (11.7 to 12.1) | 6.6 (6.3 to 6.9) | 15 | 34% | 0 | 437 |
| 8 | Everything on, as deployed | 553.6 | 561.4 | 553.6 | 7.4 (5.5 to 7.9) | 13.9 (12.6 to 15.9) | 7.4 (5.7 to 8.0) | 15 | 35% | 0 | 438 |
| 32 | Direct, no gateway | 546.4 | 548.3 | 546.4 | - | - | - | 58 | - | 0 | 1730 |
| 32 | Inspection off | 566.5 | 598.6 | 565.2 | 20.1 (18.7 to 20.8) | 50.5 (35.8 to 56.7) | 18.8 (18.3 to 19.6) | 57 | 71% | 0 | 1705 |
| 32 | Input + output | 629.1 | 648.8 | 629.5 | 82.8 (82.5 to 83.2) | 100.8 (95.8 to 118.5) | 83.1 (82.6 to 85.2) | 51 | 82% | 0 | 1536 |
| 32 | Everything on, as deployed | 639.8 | 684.5 | 643.6 | 93.4 (93.3 to 95.2) | 136.2 (130.4 to 140.9) | 97.2 (96.9 to 97.3) | 50 | 82% | 0 | 1504 |
| 64 | Direct, no gateway | 546.5 | 549.6 | 546.6 | - | - | - | 115 | - | 0 | 3456 |
| 64 | Inspection off | 634.8 | 694.7 | 638.0 | 88.3 (88.3 to 88.3) | 145.4 (143.3 to 151.9) | 91.3 (91.2 to 91.9) | 100 | 97% | 0 | 3007 |
| 64 | Everything on, as deployed | 866.2 | 927.6 | 868.1 | 319.6 (310.8 to 322.8) | 377.0 (352.2 to 387.1) | 321.3 (315.4 to 328.5) | 75 | 97% | 0 | 2240 |

## The machine during the runs

- start 2026-12-31T05:28:03+0000: load average 0.99, 0.69, 0.61; power plan Balanced, on AC; most CPU: k3s-server 8%, MainThread 4%, containerd 2%, envoy 2%, containerd-shim 1%
- end 2026-12-31T06:28:43+0000: load average 1.67, 1.33, 1.24; power plan Balanced, on AC; most CPU: k3s-server 9%, MainThread 8%, containerd 2%, grafana 2%, envoy 2%
- 0 failed runs, 60.7 minutes
