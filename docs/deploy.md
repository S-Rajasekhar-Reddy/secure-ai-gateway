# Deploying the gateway

What has been run: one replica on a single-node k3s (v1.37.2, WSL2), next to the vLLM release of
[llm-inference-platform](https://github.com/S-Rajasekhar-Reddy/llm-inference-platform) (P1). Parts that haven't been run
anywhere are marked **untested**.

- [On k3s, next to P1](#on-k3s-next-to-p1)
- [What the chart's values do](#what-the-charts-values-do)
- [One replica while the audit log is on](#one-replica-while-the-audit-log-is-on)
- [Behind an ingress or another proxy](#behind-an-ingress-or-another-proxy)
- [How long streams are held back](#how-long-streams-are-held-back)
- [The audit log: verify it, look up an address, watch the disk](#the-audit-log)
- [Roll back or remove](#roll-back-or-remove)
- [Locally, in front of a real model](#locally-in-front-of-a-real-model)

## On k3s, next to P1

You need Docker, Helm, k3s and `sudo` (to import images into k3s), and a running P1 release named `vllm` in the namespace `default`.
In the P1 repo: `make up-local MODEL=Qwen/Qwen3-8B-FP8`.

```bash
make deploy           # lints the chart, builds the image, imports it into k3s, helm upgrade --install, waits until it is ready
make status           # release, pods, services, network policies
make live-check-k3s   # OpenAI SDK through the gateway: limits, usage, 400 and 429
make live-check-inspection-k3s   # secrets and personal data, in both directions
```

The image's tag is the git commit. Uncommitted changes get a tag of their own, so k3s never runs an old image under a new name.

`make deploy` uses [values-local.yaml](../charts/secure-ai-gateway/values-local.yaml), which is for one laptop:

- **Its API keys are public**, because they are in this repo. For anything else, make your own with `.venv/bin/python -m gateway.keys new`: it
  prints a key once, and the hash that goes into `config.tenants`.
- It sends traces and audit checkpoints to an OpenTelemetry Collector, and has a tenant rule for an MCP test server. Both are optional:

```bash
make observability-up   # Collector and Tempo in the namespace monitoring, and a data source for P1's Grafana
make mcp-demo-deploy    # a small MCP server with harmless tools that only the gateway can reach
make trace-check-k3s audit-check-k3s mcp-check-k3s
```

Without the Collector, spans are dropped and requests are unaffected. Without the MCP server, calls to it get a 502.

## What the chart's values do

The defaults and their comments are in [values.yaml](../charts/secure-ai-gateway/values.yaml).

| Value | What it does |
|---|---|
| `image.repository`, `image.tag`, `image.pullPolicy` | The image. The tag is required; `make deploy` sets it |
| `replicaCount` | More than 1 needs `redis.enabled` and the audit log off; the chart refuses anything else |
| `service.type`, `service.port` | How the gateway is reached in the cluster (ClusterIP, 8080) |
| `resources` | CPU and memory of the gateway |
| `config` | The gateway's own config, in the format of [gateway.example.yaml](../config/gateway.example.yaml), which explains every key: upstreams, models, tenants, limits, inspection, tracing, audit log, MCP servers. A change restarts the pod. Only hashes of keys belong here, never keys |
| `audit.persistence.*` | The volume behind `config.audit.directory`. Without `enabled`, the log is lost with the pod |
| `audit.alerts.*` | Prometheus alerts for a disk that is filling up. `auto` creates them only if the cluster has the Prometheus Operator |
| `upstreamSecrets` | Existing Secrets as environment variables, for a model server or an MCP server that needs a credential (`api_key_env`) |
| `redis.*` | The Redis that holds the rate limits. Nothing is stored on disk, the password is generated, and only the gateway can reach it. Disabled, the limits are in the gateway's memory |
| `ingress.*` | An Ingress, with a limit per client address in front of the gateway (**untested**; it needs Traefik's CRDs) |
| `proxy.forwardedAllowIps` | Which proxies may say who the client is; see [below](#who-the-client-is) |
| `upstreamLockdown.*` | A NetworkPolicy that lets only the gateway, and what you list, reach the model server. Off by default, because it blocks everything else that calls it. On in `values-local.yaml`; `make lockdown-test` shows who gets through |

The container runs as a non-root user with a read-only filesystem, no capabilities and no service-account token. These aren't options.

## One replica while the audit log is on

The chart refuses `replicaCount` above 1 when `config.audit.directory` is set. Every start of the gateway writes a file of its own, with
its own hash chain, on a volume that one pod mounts. Several pods would need a volume each, or a shared log, and neither is built.

This matters for load, because one worker process is the ceiling: with everything on, it answered 347 requests per second against a
fake model ([measured](../bench/results/phase7/overhead/summary.md)). With P1's model the GPU was the limit long before that.
Without the audit log you can run more replicas; Redis keeps the limits common to all. That setup is allowed by the chart but **untested**.

## Behind an ingress or another proxy

This cluster has no ingress controller, so the snippets in this section come from the documentation of Traefik and nginx and are
**untested here**.

### A time limit for headers

The gateway gives up on a request *body* after 30 seconds (`config.limits.body_read_timeout_seconds`). Its web server, uvicorn, has no such
limit for *headers*: a client that never finishes them keeps a connection open, without a key. That is known gap B14, and the
proxy in front has to close it.

**nginx** has a limit for headers alone ([docs](https://nginx.org/en/docs/http/ngx_http_core_module.html#client_header_timeout),
default 60 s):

```nginx
server {
    listen 443 ssl;
    client_header_timeout 10s;    # for the whole header; then 408
    client_body_timeout   30s;    # between two reads, not for the whole body
    location / {
        proxy_pass http://secure-ai-gateway.default.svc.cluster.local:8080;
        proxy_buffering off;                          # or streams arrive in one piece
        proxy_read_timeout 300s;                      # as long as the gateway waits for the model
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
```

With ingress-nginx the same setting is `client-header-timeout` (seconds) in the controller's ConfigMap.

**Traefik** has no limit for headers alone. Its `readTimeout` is for the whole request, body included
([docs](https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/), default 60 s), so its default already ends such
connections after a minute. Keep it at or above the gateway's 30 seconds for a body. On k3s, for the Traefik that k3s installs:

```yaml
# /var/lib/rancher/k3s/server/manifests/k3s-traefik-config.yaml
apiVersion: helm.cattle.io/v1
kind: HelmChartConfig
metadata:
  name: traefik
  namespace: kube-system
spec:
  valuesContent: |-
    ports:
      websecure:
        transport:
          respondingTimeouts:
            readTimeout: 30s
```

### Who the client is

By default the gateway ignores `X-Forwarded-For`, because anybody can send it. Behind a proxy that means all clients share the proxy's
address: one count of refused keys, and one address hash in the audit log. To change that, name the proxies:

```yaml
proxy:
  forwardedAllowIps: "10.42.0.0/24"   # addresses or networks, separated by commas
```

- From these addresses the header is believed. The client is the last address in it that isn't one of the proxies, so what a client puts
  in front of the list has no effect.
- **List only the proxies.** Whoever has one of these addresses can claim to be any client. On k3s a whole pod network, as in the example,
  includes every pod on that node; the proxy's own address is better if it is stable.
- The chart refuses `*`, `/0` and anything that isn't an address: with `*`, the client could choose its own address.
- Behind k3s's built-in load balancer the client's address may already be lost before the ingress sees it. Check what the access log shows before
  you rely on it, or on the chart's limit per client address.
- Write a network with its first address (`10.42.0.0/24`, not `10.42.0.7/24`), or it matches nothing.

## How long streams are held back

With output inspection on, the gateway holds back the last 256 characters of a stream, so that a value split over several pieces is
found before its first half is gone. Users notice this as a later first text; the total time stays the same.

| `stream_holdback_chars` | First text comes later by (1 client, P1's model) | What gets through in red-team case D24 |
|---|---|---|
| 64 | 185 ms | A fine-grained GitHub token, whole; the start of a very long email address; an `sk-proj-` key glued to a word |
| 128 | 402 ms | Only the glued key, a made-up case |
| **256 (default)** | 837 ms | Nothing |

Numbers: [bench/results/phase8/holdback](../bench/results/phase8/holdback/summary.md). A tenant that needs its streams sooner can have its
own value, and everybody else keeps the default:

```yaml
config:
  tenants:
    - name: chat-ui
      inspection: {stream_holdback_chars: 128}
```

## The audit log

### Verify it

```bash
make audit-check-k3s   # copies the log and the checkpoints, verifies them, then shows that changed copies fail
```

It sends about 100 requests of its own first. To verify without that, copy the log out of the pod and check the copy:

```bash
mkdir -p /tmp/audit
kubectl exec deploy/secure-ai-gateway -- tar cf - -C /var/lib/gateway/audit . | tar xf - -C /tmp/audit
.venv/bin/python scripts/verify_audit.py /tmp/audit    # OK per file, or FAIL and the first bad line
```

The hash chain alone shows a line that was edited, deleted or moved. It can't show lines cut off at the end, or a log rewritten from start
to end. For that, add `--checkpoints FILE`: the Collector keeps them on a volume the gateway can't reach.
[k3s-audit-check.sh](../scripts/k3s-audit-check.sh) shows how to read it (the Collector's image has no shell, so it takes a small pod).

Don't delete audit files that have checkpoints: from then on the verifier reports a chain without a file.

### Look up an address

A request with a bad key has no tenant, so the audit log records where it came from, but only as a keyed hash (`client_ref`). The key is in the
Secret `secure-ai-gateway-audit`. To see whether a suspect address is in the log, let the gateway hash it, then search for the result:

```bash
kubectl exec deploy/secure-ai-gateway -- python -m gateway.client_ref 203.0.113.7   # prints 16 hex characters
grep '"client_ref":"<those characters>"' /tmp/audit/*.jsonl
```

IPv6 addresses count per /64 network. The unhashed address is only in the container's log. Behind a proxy, set
[`proxy.forwardedAllowIps`](#who-the-client-is) first, or every lookup finds the proxy.

### Watch the disk

If an event can't be written, requests get a 503 (`config.audit.on_write_error: closed`), so a full disk stops the gateway. There is no
rotation. Repeated refusals and model lists are counted once a minute instead of written one by one. Two alerts:

| Alert | Fires when |
|---|---|
| `GatewayAuditVolumeFillingUp` | less than 20% of the volume is free for 5 minutes (`audit.alerts.volumeFreeBelow`) |
| `GatewayNodeDiskFillingUp` | less than 10% of a node's disk is free for 5 minutes (`audit.alerts.nodeFreeBelow`) |

**On k3s's local-path both watch the same thing.** A volume there is a directory on the node's disk: Kubernetes reports the size of
that disk (about 1 TB on this laptop) for the 1 GiB claim, and nothing enforces the claim. Storage that has real volumes reports, and
enforces, the claim's own size.

## Roll back or remove

```bash
helm history secure-ai-gateway                      # find the revision that worked
helm rollback secure-ai-gateway <revision> --wait   # its image has to be in k3s still
make undeploy                                       # removes the release
```

The audit volume and the Secret for the address hashes stay after `make undeploy`, so the log is still there. A new start always begins a new
file and a new chain.

## Locally, in front of a real model

`make quickstart` ([README](../README.md#quickstart)) uses a fake model. For a real one:

```bash
cp config/gateway.example.yaml config/gateway.yaml   # git-ignored
.venv/bin/python -m gateway.keys new                 # prints a key once, and its hash for the config
kubectl port-forward svc/vllm 8000:8000 &            # P1's vLLM, or any OpenAI-compatible server
# in config/gateway.yaml set base_url: http://localhost:8000
make run                                             # serves on 127.0.0.1:8080
```

The limits are in memory unless `rate_limit.backend` is `redis`:

```bash
docker run -d --name redis -p 6379:6379 redis:7-alpine    # or any Redis 5+
REDIS_URL=redis://localhost:6379/0 make run
```

Clients only change the base URL and the key:

```python
from openai import OpenAI
client = OpenAI(base_url="http://localhost:8080/v1", api_key=GATEWAY_KEY)
```
