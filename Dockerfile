# MCP server image for FlowTroupe (used by Glama and other directories that
# build a container to inspect the stdio server).
#
# flowtroupe-mcp refuses to start unless it is bound to a registered principal's
# Ed25519 key. When FLOWTROUPE_PRINCIPAL_ID / FLOWTROUPE_KEY_FILE are not
# provided, the entrypoint creates a local inspection ledger with a throwaway
# agent identity so tools/list works. Mount your own ledger and key for real use.

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FLOWTROUPE_DATA_DIR=/data

WORKDIR /app
COPY . /app
RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 flowtroupe \
    && mkdir -p /data \
    && chown flowtroupe:flowtroupe /data \
    && chmod 755 /app/docker/entrypoint.sh

USER flowtroupe
WORKDIR /data

ENTRYPOINT ["/app/docker/entrypoint.sh"]
