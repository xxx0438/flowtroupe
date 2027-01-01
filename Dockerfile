# FlowTroupe container: MCP stdio by default, or `quickstart` for the console.
#
# flowtroupe-mcp refuses to start unless it is bound to a registered principal's
# Ed25519 key. When FLOWTROUPE_PRINCIPAL_ID / FLOWTROUPE_KEY_FILE are not
# provided, the entrypoint creates a local inspection ledger with a throwaway
# agent identity so initialize and tools/list work. Mount your own ledger and
# key for real use.
#
# Console:
#   docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/xxx0438/flowtroupe quickstart

FROM python:3.12-slim

LABEL org.opencontainers.image.title="FlowTroupe" \
      org.opencontainers.image.description="Ed25519-signed, hash-chained run ledger for multi-agent handoffs, permissions, and approvals." \
      org.opencontainers.image.source="https://github.com/xxx0438/flowtroupe" \
      org.opencontainers.image.licenses="AGPL-3.0-only AND Apache-2.0" \
      org.opencontainers.image.authors="Yizhi Liu" \
      org.opencontainers.image.vendor="Yizhi Liu"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FLOWTROUPE_DATA_DIR=/data \
    FLOWTROUPE_HOME=/data \
    FLOWTROUPE_IN_DOCKER=1

WORKDIR /app
COPY . /app
RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 flowtroupe \
    && mkdir -p /data \
    && chown flowtroupe:flowtroupe /data \
    && chmod 755 /app/docker/entrypoint.sh

USER flowtroupe
WORKDIR /data
EXPOSE 8080

ENTRYPOINT ["/app/docker/entrypoint.sh"]
CMD []
