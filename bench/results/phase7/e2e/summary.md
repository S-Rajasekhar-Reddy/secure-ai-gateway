# End-to-end latency with vLLM

Written by `scripts/bench_e2e.py summary` from the 63 raw files in this folder; don't edit it.

Gateway secure-ai-gateway:49eb045 (Helm revision 10), scripts of commit c4ee4a8. vllm/vllm-openai:v0.33.0 with `--model Qwen/Qwen3-8B-FP8 --max-model-len 8192 --gpu-memory-utilization 0.85 --otlp-traces-endpoint http://otel-collector.monitoring.svc.cluster.local:4317`. AMD Ryzen 9 9955HX3D 16-Core Processor, 32 logical CPUs, one laptop with everything on it: vLLM, the gateway (1 worker), its Redis, the Collector and the load.

Every request: the same prompt of 2,000 characters, temperature 0, exactly 128 output tokens (`ignore_eos`). vLLM has the prompt in its prefix cache, so the times to the first text are a best case. Tracing, the audit log and the rate limits are on in every setting with the gateway.

Repeats per row: 3. Each run: 8 s of warm-up, then 80 s with 1 client, 40 s with more; closed loop, from a Job in the cluster.

Times in ms: the median of the repeats, for direct rows with the lowest and highest. *Added* is the gateway's run minus the direct run of the same repeat: median (lowest to highest). If that range includes 0, or is no wider than the range of the direct runs, the difference can't be told from vLLM's own variation. With 1 client a run has so few requests that its p99 is its slowest one.

## Whole answers

| Clients | Setting | p50 | p99 | added p50 | added p99 | output tokens/s | gateway CPU | errors | requests per run |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Direct, no gateway | 2078 (1990 to 2084) | 2112 (2010 to 2115) | - | - | 62 (62 to 64) | - | 0 | 39 |
| 1 | Inspection off | 2077 | 2130 | -0.5 (-6.8 to 5.0) | 14.9 (14.8 to 35.4) | 62 (61 to 64) | 0% | 0 | 39 |
| 1 | Input only | 2079 | 2110 | 2.1 (-5.1 to 6.5) | 1.3 (-5.5 to 27.5) | 62 (62 to 64) | 0% | 0 | 39 |
| 1 | Input + output, as deployed | 2080 | 2118 | 1.0 (0.6 to 2.1) | 15.2 (3.0 to 25.6) | 62 (62 to 64) | 0% | 0 | 39 |
| 8 | Direct, no gateway | 2206 (2112 to 2206) | 2244 (2238 to 2247) | - | - | 464 (464 to 481) | - | 0 | 145 |
| 8 | Inspection off | 2198 | 2245 | -1.3 (-8.1 to -0.5) | 1.5 (-126.3 to 33.7) | 465 (465 to 486) | 2% | 0 | 146 |
| 8 | Input only | 2202 | 2240 | -1.6 (-4.3 to -0.1) | -3.3 (-120.6 to 8.6) | 466 (464 to 486) | 2% | 0 | 146 |
| 8 | Input + output, as deployed | 2200 | 2227 | -2.5 (-6.3 to 0.4) | -11.0 (-118.4 to 4.1) | 465 (465 to 487) | 2% | 0 | 145 |
| 32 | Direct, no gateway | 2799 (2662 to 2807) | 2844 (2675 to 2860) | - | - | 1467 (1462 to 1544) | - | 0 | 457 |
| 32 | Inspection off | 2793 | 2830 | -2.2 (-14.1 to 7.0) | -11.5 (-13.6 to 6.5) | 1469 (1468 to 1540) | 7% | 0 | 459 |
| 32 | Input only | 2801 | 2837 | 2.0 (-5.9 to 5.2) | -7.0 (-22.1 to 15.9) | 1466 (1464 to 1545) | 8% | 0 | 457 |
| 32 | Input + output, as deployed | 2794 | 2831 | -1.1 (-13.4 to 2.6) | -9.1 (-29.8 to 23.0) | 1472 (1471 to 1542) | 9% | 0 | 460 |

## Streams: time to the first text

| Clients | Setting | p50 | p99 | added p50 | added p99 | output tokens/s | gateway CPU | errors | requests per run |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Direct, no gateway | 25 (23 to 25) | 27 (25 to 28) | - | - | 62 (62 to 64) | - | 0 | 39 |
| 1 | Inspection off | 27 | 31 | 2.3 (2.3 to 2.7) | 3.7 (2.7 to 5.9) | 62 (61 to 64) | 2% | 0 | 39 |
| 1 | Input + output, as deployed | 898 | 919 | 873.4 (836.2 to 873.8) | 892.5 (850.0 to 895.8) | 62 (61 to 64) | 3% | 0 | 39 |
| 8 | Direct, no gateway | 53 (51 to 54) | 56 (53 to 57) | - | - | 466 (466 to 486) | - | 0 | 146 |
| 8 | Inspection off | 52 | 55 | -1.3 (-1.4 to -1.3) | -1.5 (-1.6 to -1.0) | 465 (465 to 486) | 7% | 0 | 146 |
| 8 | Input + output, as deployed | 961 | 984 | 908.1 (872.7 to 913.6) | 927.5 (879.7 to 928.9) | 466 (465 to 485) | 12% | 0 | 146 |
| 32 | Direct, no gateway | 69 (66 to 70) | 84 (70 to 84) | - | - | 1471 (1468 to 1542) | - | 0 | 459 |
| 32 | Inspection off | 68 | 83 | -1.9 (-2.1 to -1.9) | -0.4 (-0.6 to 11.3) | 1470 (1467 to 1542) | 19% | 0 | 459 |
| 32 | Input + output, as deployed | 1190 | 1281 | 1120.5 (1088.3 to 1129.5) | 1196.2 (1145.5 to 1213.2) | 1501 (1497 to 1559) | 37% | 0 | 472 |

## Streams: total time

| Clients | Setting | p50 | p99 | added p50 | added p99 | output tokens/s | gateway CPU | errors | requests per run |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Direct, no gateway | 2081 (1991 to 2082) | 2104 (2004 to 2133) | - | - | 62 (62 to 64) | - | 0 | 39 |
| 1 | Inspection off | 2079 | 2123 | -2.2 (-3.2 to 0.8) | 18.6 (13.5 to 25.5) | 62 (61 to 64) | 2% | 0 | 39 |
| 1 | Input + output, as deployed | 2080 | 2121 | 1.4 (-0.9 to 2.8) | 12.4 (2.2 to 17.1) | 62 (61 to 64) | 3% | 0 | 39 |
| 8 | Direct, no gateway | 2199 (2110 to 2200) | 2231 (2123 to 2236) | - | - | 466 (466 to 486) | - | 0 | 146 |
| 8 | Inspection off | 2201 | 2240 | 1.1 (0.1 to 4.7) | 6.3 (-0.7 to 8.9) | 465 (465 to 486) | 7% | 0 | 146 |
| 8 | Input + output, as deployed | 2197 | 2232 | 2.6 (-2.1 to 6.4) | -2.2 (-2.5 to 0.7) | 466 (465 to 485) | 12% | 0 | 146 |
| 32 | Direct, no gateway | 2795 (2665 to 2799) | 2829 (2675 to 2831) | - | - | 1471 (1468 to 1542) | - | 0 | 459 |
| 32 | Inspection off | 2790 | 2829 | 1.5 (-5.1 to 5.1) | -0.2 (-1.0 to 15.3) | 1470 (1467 to 1542) | 19% | 0 | 459 |
| 32 | Input + output, as deployed | 2725 | 2806 | -52.3 (-74.4 to -35.6) | -6.1 (-23.0 to 16.1) | 1501 (1497 to 1559) | 37% | 0 | 472 |

## The machine during the runs

- GPU, lowest to highest median of a run: clock 1931 to 2318 MHz, power 114 to 147 W, temperature 66 to 79 °C
- CPU of the load generator: at most 15% of one core
- start 2026-12-31T08:00:35+0000: load average 1.05, 0.73, 0.62; GPU 442 MHz, 17 W, 55 °C; power plan Balanced, on AC; 26 pods running, 365 restarts in all; most CPU: k3s-server 13%, MainThread 4%, prometheus 3%, containerd 2%, containerd-shim 2%
- end 2026-12-31T09:08:04+0000: load average 1.92, 1.87, 1.78; GPU 1335 MHz, 25 W, 67 °C; power plan Balanced, on AC; 26 pods running, 365 restarts in all; most CPU: k3s-server 12%, tempo 6%, prometheus 4%, containerd 3%, envoy 3%
- 0 failed runs, 67.5 minutes. The gateway's access log: 11,812 requests of the bench tenants, 3 without status 200 (the probes are 3), 0 with something to redact, 0 cut off
