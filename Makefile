.PHONY: install quickstart lock lock-check test redteam redteam-holdback eval run key image image-import chart-lint deploy undeploy status live-check-k3s live-check-inspection-k3s trace-check-k3s audit-check-k3s mcp-check-k3s demo-k3s lockdown-test vllm-forms-k3s \
        bench-overhead bench-smoke bench-e2e-check-k3s bench-e2e-k3s bench-holdback-k3s \
        mcp-demo-image mcp-demo-import mcp-demo-deploy \
        observability-up observability-down observability-status

# The repo's virtualenv if there is one, activated or not; else python3. Exported for scripts/*.sh.
export PY ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

# Local k3s (same cluster as the P1 vLLM platform)
export KUBECONFIG ?= /etc/rancher/k3s/k3s.yaml
RELEASE   ?= secure-ai-gateway
NAMESPACE ?= default
CHART     := charts/secure-ai-gateway
# Image tag = git commit; uncommitted changes get a unique suffix so k3s never runs a stale image.
TAG       ?= $(shell git rev-parse --short HEAD)$(shell git diff --quiet HEAD -- gateway requirements.lock Dockerfile || echo "-dirty-$$(date +%s)")
# Evaluate once, so image and deploy use the same tag.
TAG       := $(TAG)
IMAGE     := secure-ai-gateway:$(TAG)

# The MCP test server. Its tag is the last commit that changed it, so not every gateway commit needs a new import.
MCP_DIR   := deploy/mcp-demo
MCP_TAG   := $(shell git log -1 --format=%h -- $(MCP_DIR))$(shell test -z "$$(git status --porcelain -- $(MCP_DIR))" || echo "-dirty-$$(date +%s)")
MCP_IMAGE ?= mcp-demo:$(MCP_TAG)

install:  ## Install the locked versions (run inside a virtualenv)
	$(PY) -m pip install --require-hashes -r requirements-dev.lock
	$(PY) -m pip install --no-deps --no-build-isolation -e .

quickstart:  ## The gateway on this machine in front of a fake model; prints a demo key and three requests to try
	@$(PY) scripts/quickstart.py

# Python version the locks are resolved for: the image's (Dockerfile). UPGRADE=1 moves to the newest
# versions; without it, versions already in the locks are kept.
LOCK_FLAGS := --quiet --generate-hashes --python-version 3.12 --custom-compile-command 'make lock' $(if $(UPGRADE),--upgrade)

lock:  ## Resolve pyproject.toml into two hashed lock files, and the MCP test server's from the second
	$(PY) -m uv pip compile $(LOCK_FLAGS) pyproject.toml -o requirements.lock
	$(PY) -m uv pip compile $(LOCK_FLAGS) pyproject.toml --extra dev -c requirements.lock -o requirements-dev.lock
	$(PY) -m uv pip compile $(LOCK_FLAGS) $(MCP_DIR)/requirements.in -c requirements-dev.lock -o $(MCP_DIR)/requirements.lock

lock-check:  ## This environment and both images have exactly the locked versions (build the images first)
	$(PY) scripts/lock_check.py requirements-dev.lock
	docker run --rm -i $(IMAGE) python - requirements.lock < scripts/lock_check.py
	docker run --rm -i $(MCP_IMAGE) python - requirements.lock < scripts/lock_check.py

test:
	$(PY) -m pytest -q

redteam:  ## Attack the gateway's controls; rewrites redteam/results/scorecard.md (and the untracked measured.json)
	$(PY) -m pytest redteam -q --scorecard

HOLDBACK := bench/results/phase8/holdback
redteam-holdback:  ## The same attacks with a stream holdback of 64, 128 and 256 characters, side by side; cases may fail, that is the result
	rm -f $(HOLDBACK)/redteam-*.json
	@for n in 64 128 256; do $(PY) -m pytest redteam -q -p no:cacheprovider --holdback $$n --outcomes $(HOLDBACK)/redteam-$$n.json | tail -1 & done; wait
	@ls $(HOLDBACK)/redteam-64.json $(HOLDBACK)/redteam-128.json $(HOLDBACK)/redteam-256.json

run:
	GATEWAY_CONFIG=$${GATEWAY_CONFIG:-config/gateway.yaml} $(PY) -m uvicorn gateway.app:app --host 127.0.0.1 --port $${PORT:-8080} --no-proxy-headers

key:
	$(PY) -m gateway.keys new

image:  ## Build the container image
	docker build -t $(IMAGE) .

image-import: image  ## Copy the image from Docker into k3s's containerd
	docker save $(IMAGE) | sudo k3s ctr -n k8s.io images import -

chart-lint:  ## Lint and render the chart with the local values
	helm lint $(CHART) -f $(CHART)/values-local.yaml --set image.tag=lint
	helm template $(RELEASE) $(CHART) -n $(NAMESPACE) -f $(CHART)/values-local.yaml --set image.tag=lint >/dev/null
	@helm template $(RELEASE) $(CHART) -f $(CHART)/values-local.yaml --set image.tag=lint --set replicaCount=2 2>&1 \
	  | grep -q "not supported with config.audit.directory" || { echo "chart accepts 2 replicas with the audit log on"; exit 1; }
	@# The alerts: not without the Prometheus Operator's API, there with it, and not if switched off.
	@t() { helm template $(RELEASE) $(CHART) -f $(CHART)/values-local.yaml --set image.tag=lint "$$@" 2>&1; }; \
	  api="--api-versions monitoring.coreos.com/v1"; \
	  ! t | grep -q "kind: PrometheusRule" && t $$api | grep -q "kind: PrometheusRule" \
	  && ! t $$api --set audit.alerts.enabled=false | grep -q "kind: PrometheusRule" \
	  && t --set audit.alerts.enabled=true | grep -q "needs the Prometheus Operator" \
	  || { echo "chart: wrong handling of audit.alerts.enabled"; exit 1; }
	@# Trusted proxies: nobody by default, and nothing that would trust everybody.
	@t() { helm template $(RELEASE) $(CHART) -f $(CHART)/values-local.yaml --set image.tag=lint "$$@" 2>&1; }; \
	  has() { grep -A1 "name: FORWARDED_ALLOW_IPS" | grep -qF "value: \"$$1\""; }; \
	  t | has "" && t --set-string 'proxy.forwardedAllowIps=10.42.0.7\, 10.43.0.0/16\,fd00::/8' | has "10.42.0.7,10.43.0.0/16,fd00::/8" \
	  && for bad in '*' 0.0.0.0/0 ::/0 10.42.0.300 traefik '10.42.0.7\,*'; do \
	       t --set-string "proxy.forwardedAllowIps=$$bad" | grep -q "is not an IP address or a network" || exit 1; done \
	  || { echo "chart: wrong handling of proxy.forwardedAllowIps"; exit 1; }
	@echo "chart OK"

deploy: chart-lint image-import  ## Build, import and install/upgrade the gateway on k3s
	helm upgrade --install $(RELEASE) $(CHART) -n $(NAMESPACE) -f $(CHART)/values-local.yaml \
	  --set image.tag=$(TAG) --wait --timeout 3m
	kubectl -n $(NAMESPACE) get pods -l app.kubernetes.io/instance=$(RELEASE)

mcp-demo-image:  ## Build the MCP test server's image
	docker build -t $(MCP_IMAGE) $(MCP_DIR)

mcp-demo-import: mcp-demo-image  ## Copy it from Docker into k3s's containerd
	docker save $(MCP_IMAGE) | sudo k3s ctr -n k8s.io images import -

mcp-demo-deploy: mcp-demo-import  ## Build, import and start the MCP test server, reachable only from the gateway
	sed -e 's|$${IMAGE}|$(MCP_IMAGE)|' -e 's|$${RELEASE}|$(RELEASE)|' -e 's|$${NAMESPACE}|$(NAMESPACE)|' \
	  $(MCP_DIR)/k8s.yaml | kubectl -n $(NAMESPACE) apply -f -
	kubectl -n $(NAMESPACE) rollout status deployment/mcp-demo --timeout 2m

undeploy:
	helm uninstall $(RELEASE) -n $(NAMESPACE) --wait || echo "release $(RELEASE) not installed"

status:
	helm list -n $(NAMESPACE)
	kubectl -n $(NAMESPACE) get pods,svc,networkpolicy -l app.kubernetes.io/instance=$(RELEASE)

eval:  ## Measure the detectors: PII/secrets (seeded synthetic) and injection (deepset); writes evals/results/
	$(PY) -m evals.pii_eval
	$(PY) -m evals.injection_eval

live-check-k3s:  ## OpenAI SDK check against the deployed gateway (phase 4 done criterion)
	RELEASE=$(RELEASE) NAMESPACE=$(NAMESPACE) scripts/k3s-live-check.sh

live-check-inspection-k3s:  ## Input/output inspection check against the deployed gateway (phase 5)
	RELEASE=$(RELEASE) NAMESPACE=$(NAMESPACE) scripts/k3s-live-check-inspection.sh

trace-check-k3s:  ## One request = one trace in Tempo, gateway spans plus vLLM's (phase 6)
	RELEASE=$(RELEASE) NAMESPACE=$(NAMESPACE) OBS_NS=$(OBS_NS) scripts/k3s-trace-check.sh

audit-check-k3s:  ## The deployed audit log verifies against its checkpoints; tampered copies don't (phase 6)
	RELEASE=$(RELEASE) NAMESPACE=$(NAMESPACE) OBS_NS=$(OBS_NS) scripts/k3s-audit-check.sh

mcp-check-k3s:  ## MCP tool rules on the deployed gateway, with their audit events and traces (phase 6)
	RELEASE=$(RELEASE) NAMESPACE=$(NAMESPACE) OBS_NS=$(OBS_NS) scripts/k3s-mcp-check.sh

demo-k3s:  ## The demo of docs/demo.md, scene by scene (SCENE=n: one of them; DEMO_AUTO=1: without waiting for Enter)
	@RELEASE=$(RELEASE) NAMESPACE=$(NAMESPACE) OBS_NS=$(OBS_NS) scripts/k3s-demo.sh

lockdown-test:  ## Who can reach vLLM directly (MODE=on|off, default on)
	RELEASE=$(RELEASE) NAMESPACE=$(NAMESPACE) scripts/lockdown-test.sh $${MODE:-on}

vllm-forms-k3s:  ## Which request forms of C11 and C12 vLLM itself accepts; writes redteam/results/vllm-forms.md
	RELEASE=$(RELEASE) NAMESPACE=$(NAMESPACE) $(PY) scripts/vllm_forms.py

# Both need Redis: REDIS_URL, or localhost (database 15).
bench-overhead:  ## Gateway-only latency, about an hour; go on after an interruption by running it again
	$(PY) scripts/bench_overhead.py run
	$(PY) scripts/bench_overhead.py summary

bench-smoke:  ## The same in under 20 seconds: p50 direct and through the gateway; fails above 30 ms added
	@$(PY) scripts/bench_overhead.py smoke

# The same requests to vLLM on k3s, directly and through the deployed gateway. The bench tenants are in values-local.yaml.
bench-e2e-check-k3s:  ## Every setting for a few seconds, about 90 seconds; keeps no results
	$(PY) scripts/bench_e2e.py check

bench-e2e-k3s:  ## End-to-end latency, over an hour; go on after an interruption by running it again
	$(PY) scripts/bench_e2e.py run
	$(PY) scripts/bench_e2e.py summary

bench-holdback-k3s:  ## Streams with a holdback of 64, 128 and 256 characters, about 30 minutes; its summary includes make redteam-holdback
	$(PY) scripts/bench_e2e.py run --set holdback
	$(PY) scripts/bench_e2e.py summary --set holdback

# Tracing backend: OpenTelemetry Collector -> Tempo, shown in P1's Grafana (namespace monitoring). The Collector
# also writes the gateway's audit checkpoints to its own volume.
# Charts are pinned and fetched with --repo, so nothing is added to `helm repo list`.
OBS_NS                := monitoring
OBS_DIR               := deploy/observability
TEMPO_CHART_REPO      := https://grafana-community.github.io/helm-charts
TEMPO_CHART_VERSION   := 3.2.2
OTELCOL_CHART_REPO    := https://open-telemetry.github.io/opentelemetry-helm-charts
OTELCOL_CHART_VERSION := 0.185.0

observability-up:  ## Install or upgrade Tempo, the OpenTelemetry Collector and the Grafana data source
	helm upgrade --install tempo tempo --repo $(TEMPO_CHART_REPO) --version $(TEMPO_CHART_VERSION) \
	  -n $(OBS_NS) -f $(OBS_DIR)/tempo-values.yaml --wait --timeout 5m
	kubectl apply -f $(OBS_DIR)/audit-checkpoints-pvc.yaml
	helm upgrade --install otel-collector opentelemetry-collector --repo $(OTELCOL_CHART_REPO) \
	  --version $(OTELCOL_CHART_VERSION) -n $(OBS_NS) -f $(OBS_DIR)/otel-collector-values.yaml --wait --timeout 5m
	kubectl apply -f $(OBS_DIR)/grafana-datasource-tempo.yaml

observability-down:  ## Remove the tracing backend; the volumes (stored traces, audit checkpoints) are kept
	kubectl delete -f $(OBS_DIR)/grafana-datasource-tempo.yaml --ignore-not-found
	helm uninstall otel-collector -n $(OBS_NS) --wait || echo "release otel-collector not installed"
	helm uninstall tempo -n $(OBS_NS) --wait || echo "release tempo not installed"

observability-status:  ## Show the tracing releases, pods, services, volume and data source
	helm list -n $(OBS_NS) --filter '^(tempo|otel-collector)$$'
	kubectl -n $(OBS_NS) get pods,svc,pvc -l 'app.kubernetes.io/instance in (tempo,otel-collector)'
	kubectl -n $(OBS_NS) get pvc audit-checkpoints --ignore-not-found
	kubectl -n $(OBS_NS) get configmap tempo-grafana-datasource --ignore-not-found
