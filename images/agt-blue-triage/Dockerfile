# agt-blue-triage: Blue's Triage. Reads the Monitor's findings and supporting log
# summaries (Get-FirewallDrops, Find-AuthFailures via core-mcp-logs), correlates them
# by source, rates severity, and routes. It writes incidents; it never acts.
# Rules now; a small model is added later for the judgment rules can't make.
# Runs as a non-root user with no capabilities; the segment has no gateway.
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10061 --no-create-home --shell /usr/sbin/nologin triage
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY images/agt-blue-triage/app /opt/agt-blue-triage/app
WORKDIR /opt/agt-blue-triage
USER 10061
CMD ["python3", "-m", "app.triage"]
