.PHONY: install test run key

install:
	python -m pip install -e '.[dev]'

test:
	python -m pytest -q

run:
	GATEWAY_CONFIG=$${GATEWAY_CONFIG:-config/gateway.yaml} python -m uvicorn gateway.app:app --host 127.0.0.1 --port $${PORT:-8080}

key:
	python -m gateway.keys new
