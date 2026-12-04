# core-mcp-logs: a function server. Read-only on Core's logs; serves the log
# functions (Read-LogSlice, Get-NewEvents) over HTTP on the management segment.
# These are the same functions Hermes will present to model agents as MCP later.
# Runs as a non-root user with no capabilities; the segment has no gateway, so
# its default route leads nowhere (no per-container route surgery needed).
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10002 --no-create-home --shell /usr/sbin/nologin mcplogs
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY images/core-mcp-logs/app /opt/core-mcp-logs/app
WORKDIR /opt/core-mcp-logs
USER 10002
EXPOSE 8000
CMD ["python3", "-m", "app.server"]
