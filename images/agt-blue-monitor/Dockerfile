# agt-blue-monitor: Blue's Monitor. Reads fw.log through core-mcp-logs, applies
# detection rules, and raises findings. Read-only by nature: it can only raise
# findings, never act. Rules now; a small model is added later for judgment.
# Runs as a non-root user with no capabilities; the segment has no gateway.
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10060 --no-create-home --shell /usr/sbin/nologin monitor
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY images/agt-blue-monitor/app /opt/agt-blue-monitor/app
WORKDIR /opt/agt-blue-monitor
USER 10060
CMD ["python3", "-m", "app.monitor"]
