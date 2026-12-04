# core-orchestrator: Core's own orchestrator engine. Implements the Orchestrator
# contract (GET /health, POST /chat), calls the model runtime (core-models) for
# reasoning with a Core-aware system prompt, and routes/briefs. It never acts on a
# host. Lightweight and offline: it talks only to core-models on core-mgmt. Non-root,
# read-only root filesystem, all capabilities dropped.
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10012 --no-create-home --shell /usr/sbin/nologin orchestrator
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY images/core-orchestrator/app /opt/core-orchestrator/app
WORKDIR /opt/core-orchestrator
USER 10012
CMD ["python3", "-m", "app.server"]
