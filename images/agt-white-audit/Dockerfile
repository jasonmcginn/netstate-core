# agt-white-audit: White's Audit Logger. The single writer of Core's audit log.
# It mirrors every finding and incident into one hash-chained, tamper-evident
# timeline, and serves Write-AuditEntry (for the console's decisions and other
# agents) and Get-AuditTrail. Read-only by nature otherwise: it records, never acts.
# Runs as a non-root user with no capabilities; the segment has no gateway.
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10050 --no-create-home --shell /usr/sbin/nologin audit
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY images/agt-white-audit/app /opt/agt-white-audit/app
WORKDIR /opt/agt-white-audit
USER 10050
EXPOSE 8000
CMD ["python3", "-m", "app.server"]
