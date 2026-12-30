# The MCP server that `make mcp-check-k3s` tests the gateway's tool rules with. Not part of the gateway's image.
#   make mcp-demo-image

# The same pinned base as the gateway's Dockerfile (tests/test_mcp_sdk.py compares them).
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
RUN useradd --system --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin mcp
WORKDIR /app
COPY requirements.lock ./
RUN pip install --no-cache-dir --no-compile --require-hashes --only-binary :all: -r requirements.lock
COPY server.py ./
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HOST=0.0.0.0
USER 10001:10001
EXPOSE 8000
CMD ["python", "server.py"]
