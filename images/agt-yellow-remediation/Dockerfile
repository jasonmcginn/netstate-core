# agt-yellow-remediation: Yellow's Remediation Proposer. For each incident routed to
# Yellow it fetches the matching runbook (Get-Runbook from core-mcp-runbooks), fills
# it from the incident, and writes a proposal: the exact steps, each with its undo,
# UNRUN. It proposes; it never runs anything (Framework Spec 4.5: a person runs it).
# Runs as a non-root user with no capabilities; the segment has no gateway.
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-yaml \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10071 --no-create-home --shell /usr/sbin/nologin remediation
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY images/agt-yellow-remediation/app /opt/agt-yellow-remediation/app
WORKDIR /opt/agt-yellow-remediation
USER 10071
CMD ["python3", "-m", "app.remediation"]
