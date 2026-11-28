#!/usr/bin/env bash
# Install agent-router v1.3.0 + Envoy Gateway v1.10.0 (their supported pair) with the token
# rate-limit example, next to P1's vLLM on k3s. Run 00-preflight.sh first.
#   MODEL=Qwen/Qwen3-8B-FP8 ./01-install.sh     (MODEL = what P1's /v1/models shows)
set -euo pipefail
AIGW=v1.3.0
EG=v1.10.0
MODEL=${MODEL:?set MODEL to the id from P1 /v1/models}
SAG_CHART=${SAG_CHART:-$HOME/secure-ai-gateway/charts/secure-ai-gateway}
# Unmodified files from the agent-router $AIGW tag, bundled with this kit (see SOURCE.txt).
UP="$(cd "$(dirname "$0")" && pwd)/upstream-$AIGW"
HERE=$(cd "$(dirname "$0")" && pwd)

# Envoy Gateway's chart skips Gateway API CRDs that already exist (k3s ships its own via the
# gateway-api-crd Helm release). agent-router v1.3.0 is tested with Gateway API v1.6.1, so accept an
# existing v1.6.x (patch releases are compatible) and stop on any other minor version.
GWAPI=$(kubectl get crd gateways.gateway.networking.k8s.io \
  -o jsonpath='{.metadata.annotations.gateway\.networking\.k8s\.io/bundle-version}' 2>/dev/null || true)
if [ -n "$GWAPI" ]; then
  case "$GWAPI" in
    v1.6.*) echo "Using existing Gateway API CRDs $GWAPI (tested: v1.6.1)";;
    *) echo "Existing Gateway API CRDs are $GWAPI; agent-router $AIGW is tested with v1.6.1. Stopping."; exit 1;;
  esac
fi

echo "== Redis for the rate-limit service"
kubectl apply -f "$UP/redis.yaml"

echo "== Envoy Gateway $EG (+ agent-router extension hooks + rate limiting)"
helm upgrade -i eg oci://docker.io/envoyproxy/gateway-helm --version "$EG" \
  -n envoy-gateway-system --create-namespace \
  -f "$UP/envoy-gateway-values.yaml" \
  -f "$UP/envoy-gateway-values-addon.yaml"
kubectl -n envoy-gateway-system wait deploy/envoy-gateway --for=condition=Available --timeout=3m

echo "== agent-router $AIGW"
helm upgrade -i aieg-crd oci://docker.io/envoyproxy/ai-gateway-crds-helm --version "$AIGW" \
  -n envoy-ai-gateway-system --create-namespace
helm upgrade -i aieg oci://docker.io/envoyproxy/ai-gateway-helm --version "$AIGW" \
  -n envoy-ai-gateway-system --create-namespace
kubectl -n envoy-ai-gateway-system wait deploy/ai-gateway-controller --for=condition=Available --timeout=3m

echo "== Token rate-limit example (unchanged, from the $AIGW tag)"
kubectl apply -f "$UP/token_ratelimit.yaml"
# ClusterIP instead of LoadBalancer: k3s's ServiceLB would compete with Traefik for port 80.
kubectl -n default patch envoyproxy envoy-ai-gateway-token-ratelimit --type merge \
  -p '{"spec":{"provider":{"kubernetes":{"envoyService":{"type":"ClusterIP"}}}}}'
kubectl -n default rollout status deploy/envoy-ai-gateway-token-ratelimit-tesetupstream --timeout=3m

echo "== Let Envoy's proxy pods reach vLLM through the P2 lockdown policy"
helm upgrade secure-ai-gateway "$SAG_CHART" -n default --reuse-values \
  --set 'upstreamLockdown.allowNamespaces={monitoring,envoy-gateway-system}'

echo "== Repro backends (FQDN vs IP, vLLM vs fake)"
VLLM_IP=$(kubectl -n default get endpointslice -l kubernetes.io/service-name=vllm -o jsonpath='{.items[0].endpoints[0].addresses[0]}')
FAKE_IP=$(kubectl -n default get endpointslice -l kubernetes.io/service-name=envoy-ai-gateway-token-ratelimit-tesetupstream -o jsonpath='{.items[0].endpoints[0].addresses[0]}')
echo "vLLM pod IP: $VLLM_IP   test upstream pod IP: $FAKE_IP"
sed -e "s/__VLLM_IP__/$VLLM_IP/" -e "s/__FAKE_IP__/$FAKE_IP/" -e "s#__MODEL__#$MODEL#" \
  "$HERE/repro-1754.yaml.tmpl" | kubectl apply -f -

echo "== Waiting for the Gateway"
kubectl -n default wait gateway/envoy-ai-gateway-token-ratelimit --for=condition=Programmed --timeout=3m || true
kubectl -n default get gateway,aigatewayroute,backend,aiservicebackend
kubectl -n envoy-gateway-system get pods
