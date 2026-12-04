# core-orchestrator-stub: a placeholder orchestrator that answers Core's Orchestrator
# contract (GET /health, POST /chat) with no model, so the console's chat seam is real
# and testable before a thinking engine is connected. Swapping in Hermes (or another)
# means pointing orchestrator_container at that engine; the console does not change.
# Non-root, read-only root filesystem, all capabilities dropped; core-mgmt only.
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10011 --no-create-home --shell /usr/sbin/nologin orch
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY images/core-orchestrator-stub/app /opt/core-orchestrator-stub/app
WORKDIR /opt/core-orchestrator-stub
USER 10011
CMD ["python3", "-m", "app.server"]
