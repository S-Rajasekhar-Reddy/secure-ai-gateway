# Gateway-only latency (diagnostic, not for publishing)

Written by `scripts/bench_overhead.py summary --set diagnostic` from the 18 raw files in `diagnostic/`; don't edit it.

Commit 097e274. AMD Ryzen 9 9955HX3D 16-Core Processor, 32 logical CPUs, WSL2, Python 3.12.3, governor not visible. The gateway is uvicorn with 1 worker and limits in Redis server v=7.4.12. Upstream: a fake that answers after 50 ms; streams are 100 pieces, 5 ms apart. Prompt 2,000 characters, answer 500, nothing in them to redact.

Repeats per row: 3. Each run: 5 s of warm-up, then whole answers 45 s with 1 client, 20 s with more; streams 60 s with 1 client, 30 s with more.

Times in ms: the median of the repeats. *Added* is the gateway's run minus the direct run of the same repeat: median (lowest to highest). *Gateway CPU* near 100% means that the one worker is saturated: what is added there is mostly waiting for it, not the cost of a request. The load is a closed loop.

## Whole answers

| Clients | Setting | p50 | p99 | mean | added p50 | added p99 | added mean | req/s | gateway CPU | errors | requests per run |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 32 | Direct, no gateway | 51.5 | 53.5 | 51.5 | - | - | - | 621 | - | 0 | 12425 |
| 32 | Everything on, as deployed | 101.0 | 202.5 | 112.4 | 49.5 (49.2 to 50.2) | 149.0 (142.2 to 149.6) | 60.9 (59.4 to 61.0) | 285 | 96% | 0 | 5695 |
| 32 | Everything on, 100 kept-alive upstream connections | 102.4 | 236.1 | 116.7 | 50.9 (50.5 to 51.3) | 182.6 (182.6 to 186.5) | 65.2 (64.5 to 65.8) | 274 | 99% | 0 | 5489 |
| 64 | Direct, no gateway | 51.5 | 53.6 | 51.5 | - | - | - | 1242 | - | 0 | 24847 |
| 64 | Everything on, as deployed | 178.2 | 306.8 | 188.8 | 126.8 (125.8 to 144.6) | 253.3 (187.0 to 295.2) | 137.3 (134.7 to 158.7) | 339 | 100% | 0 | 6787 |
| 64 | Everything on, 100 kept-alive upstream connections | 243.6 | 1938.6 | 421.4 | 192.2 (177.1 to 215.6) | 1885.0 (1740.4 to 1989.0) | 369.9 (328.1 to 380.0) | 151 | 100% | 0 | 3023 |

## The machine during the runs

- start 2026-12-31T06:28:57+0000: load average 1.71, 1.36, 1.25; power plan Balanced, on AC; most CPU: k3s-server 8%, MainThread 4%, containerd 2%, claude 2%, envoy 2%
- end 2026-12-31T06:36:59+0000: load average 1.70, 1.89, 1.59; power plan Balanced, on AC; most CPU: k3s-server 8%, MainThread 8%, containerd 3%, envoy 2%, grafana 2%
- 0 failed runs, 8.0 minutes
