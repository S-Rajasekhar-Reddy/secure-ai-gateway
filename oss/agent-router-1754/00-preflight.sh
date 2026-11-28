#!/usr/bin/env bash
# Read-only checks before installing agent-router on the P1/P2 k3s cluster. Changes nothing.
set -uo pipefail
echo "== k3s"
kubectl version -o json | python3 -c 'import json,sys;print(json.load(sys.stdin)["serverVersion"]["gitVersion"])'

echo; echo "== Gateway API CRDs already present? (name | bundle-version | channel | helm release | managed-by)"
kubectl get crd -o json | python3 -c '
import json, sys
found = False
for c in json.load(sys.stdin)["items"]:
    n, m = c["metadata"]["name"], c["metadata"]
    if n.endswith(".gateway.networking.k8s.io") or n.endswith(".gateway.networking.x-k8s.io"):
        found = True
        a, l = m.get("annotations", {}), m.get("labels", {})
        print(" ", n, "|", a.get("gateway.networking.k8s.io/bundle-version", "?"), "|",
              a.get("gateway.networking.k8s.io/channel", "?"), "|", a.get("meta.helm.sh/release-name", "-"),
              "|", l.get("app.kubernetes.io/managed-by", "-"))
print("  none" if not found else "")'

echo "== Traefik (k3s bundled): gateway provider flags"
kubectl -n kube-system get deploy traefik -o jsonpath='{.spec.template.spec.containers[0].args}' 2>/dev/null | tr ',' '\n' | grep -i gateway || echo "  no gateway flags"

echo; echo "== Existing Envoy Gateway / agent-router installs"
helm list -A | grep -Ei '^(eg|aieg)|envoy' || echo "  none"

echo; echo "== vLLM service and endpoint (repro targets)"
kubectl -n default get svc vllm -o wide
kubectl -n default get endpointslice -l kubernetes.io/service-name=vllm -o jsonpath='{range .items[*].endpoints[*]}{.addresses[0]} ready={.conditions.ready}{"\n"}{end}'

echo; echo "== Node resources"
kubectl top node 2>/dev/null || echo "  (metrics-server not available)"
free -g | head -2
