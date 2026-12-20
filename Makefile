.PHONY: install test eval run key image image-import chart-lint deploy undeploy status live-check-k3s live-check-inspection-k3s lockdown-test

# Local k3s (same cluster as the P1 vLLM platform)
export KUBECONFIG ?= /etc/rancher/k3s/k3s.yaml
RELEASE   ?= secure-ai-gateway
NAMESPACE ?= default
CHART     := charts/secure-ai-gateway
# Image tag = git commit; uncommitted changes get a unique suffix so k3s never runs a stale image.
TAG       ?= $(shell git rev-parse --short HEAD)$(shell git diff --quiet HEAD -- gateway pyproject.toml Dockerfile || echo "-dirty-$$(date +%s)")
# Evaluate once, so image and deploy use the same tag.
TAG       := $(TAG)
IMAGE     := secure-ai-gateway:$(TAG)

install:
	python -m pip install -e '.[dev]'

test:
	python -m pytest -q

run:
	GATEWAY_CONFIG=$${GATEWAY_CONFIG:-config/gateway.yaml} python -m uvicorn gateway.app:app --host 127.0.0.1 --port $${PORT:-8080}

key:
	python -m gateway.keys new

image:  ## Build the container image
	docker build -t $(IMAGE) .

image-import: image  ## Copy the image from Docker into k3s's containerd
	docker save $(IMAGE) | sudo k3s ctr -n k8s.io images import -

chart-lint:  ## Lint and render the chart with the local values
	helm lint $(CHART) -f $(CHART)/values-local.yaml --set image.tag=lint
	helm template $(RELEASE) $(CHART) -n $(NAMESPACE) -f $(CHART)/values-local.yaml --set image.tag=lint >/dev/null
	@echo "chart OK"

deploy: chart-lint image-import  ## Build, import and install/upgrade the gateway on k3s
	helm upgrade --install $(RELEASE) $(CHART) -n $(NAMESPACE) -f $(CHART)/values-local.yaml \
	  --set image.tag=$(TAG) --wait --timeout 3m
	kubectl -n $(NAMESPACE) get pods -l app.kubernetes.io/instance=$(RELEASE)

undeploy:
	helm uninstall $(RELEASE) -n $(NAMESPACE) --wait || echo "release $(RELEASE) not installed"

status:
	helm list -n $(NAMESPACE)
	kubectl -n $(NAMESPACE) get pods,svc,networkpolicy -l app.kubernetes.io/instance=$(RELEASE)

eval:  ## Measure the detectors: PII/secrets (seeded synthetic) and injection (deepset); writes evals/results/
	python -m evals.pii_eval
	python -m evals.injection_eval

live-check-k3s:  ## OpenAI SDK check against the deployed gateway (phase 4 done criterion)
	RELEASE=$(RELEASE) NAMESPACE=$(NAMESPACE) scripts/k3s-live-check.sh

live-check-inspection-k3s:  ## Input/output inspection check against the deployed gateway (phase 5)
	RELEASE=$(RELEASE) NAMESPACE=$(NAMESPACE) scripts/k3s-live-check-inspection.sh

lockdown-test:  ## Who can reach vLLM directly (MODE=on|off, default on)
	RELEASE=$(RELEASE) NAMESPACE=$(NAMESPACE) scripts/lockdown-test.sh $${MODE:-on}
