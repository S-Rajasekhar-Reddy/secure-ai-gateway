# secure-ai-gateway image: slim, non-root, read-only friendly.
#   make image            # builds secure-ai-gateway:<git sha>
# The config is not baked in: mount it at /etc/gateway/gateway.yaml (the Helm chart uses a ConfigMap).

# Pinned by digest, so a rebuild gets the same base. It gets no security fixes until this is updated:
#   docker buildx imagetools inspect python:3.12-slim
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
RUN useradd --system --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin gateway
WORKDIR /app
# Exactly the versions the tests ran with (`make lock`), each file checked against its hash. Wheels only,
# so nothing is compiled and no unlocked build tool is fetched.
COPY requirements.lock ./
RUN pip install --no-cache-dir --no-compile --require-hashes --only-binary :all: -r requirements.lock
# The gateway is copied, not built into a package, for the same reason.
COPY LICENSE ./
COPY gateway ./gateway
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app \
    GATEWAY_CONFIG=/etc/gateway/gateway.yaml \
    FORWARDED_ALLOW_IPS=""
USER 10001:10001
EXPOSE 8080
# --no-access-log: the gateway writes its own access log (one JSON line per request, no prompts or keys).
# FORWARDED_ALLOW_IPS (above) names the proxies whose X-Forwarded-For header uvicorn believes. Empty: nobody's, the client's address is
# the connection's. It must stay set: without it, uvicorn believes 127.0.0.1. The chart sets it from proxy.forwardedAllowIps.
CMD ["python", "-m", "uvicorn", "gateway.app:app", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"]
