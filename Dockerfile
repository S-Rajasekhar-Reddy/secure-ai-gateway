# secure-ai-gateway image: slim, non-root, read-only friendly.
#   make image            # builds secure-ai-gateway:<git sha>
# The config is not baked in: mount it at /etc/gateway/gateway.yaml (the Helm chart uses a ConfigMap).

FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml LICENSE ./
COPY gateway ./gateway
# Build wheels for the gateway and every dependency, so the runtime stage needs no compiler or cache.
RUN pip wheel --no-cache-dir --wheel-dir /wheels .

FROM python:3.12-slim
RUN useradd --system --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin gateway
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-compile /wheels/* && rm -rf /wheels
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    GATEWAY_CONFIG=/etc/gateway/gateway.yaml
USER 10001:10001
EXPOSE 8080
# --no-access-log: the gateway writes its own access log (one JSON line per request, no prompts or keys).
CMD ["python", "-m", "uvicorn", "gateway.app:app", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"]
