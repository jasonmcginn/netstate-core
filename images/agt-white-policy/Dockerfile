# agt-white-policy: White's Policy Checker. Gates a proposal before it can be
# approved: it must be reversible, built from an approved runbook, and actually do
# something. It reads the proposal and the policy; it decides nothing on its own and
# never acts. Serves Test-PolicyCompliance.
# Runs as a non-root user with no capabilities; the segment has no gateway.
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-yaml \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10051 --no-create-home --shell /usr/sbin/nologin policy
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY images/agt-white-policy/app /opt/agt-white-policy/app
WORKDIR /opt/agt-white-policy
USER 10051
EXPOSE 8000
CMD ["python3", "-m", "app.server"]
