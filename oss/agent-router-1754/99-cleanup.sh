#!/usr/bin/env bash
# Remove the repro and restore the P2 lockdown allow-list. CRDs are left in place (helm never deletes them).
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
kubectl -n default delete aigatewayroute repro-1754 --ignore-not-found
kubectl -n default delete backend,aiservicebackend repro-vllm-fqdn repro-vllm-ip repro-fake-ip --ignore-not-found
kubectl delete -f "$HERE"/upstream-v1.3.0/token_ratelimit.yaml --ignore-not-found
helm uninstall aieg aieg-crd -n envoy-ai-gateway-system
helm uninstall eg -n envoy-gateway-system
kubectl delete -f "$HERE"/upstream-v1.3.0/redis.yaml --ignore-not-found
echo "Restore the lockdown allow-list: cd ~/secure-ai-gateway && make deploy"
