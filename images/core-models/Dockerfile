# core-models: Core's model runtime (Ollama) with the orchestrator's model already inside,
# so a fresh install can answer "Talk to Core" with no download step and no internet.
#
# The model is baked into /opt/models-baked at build time. At start-up the entrypoint
# copies it once into the models volume (/root/.ollama/models), which is where Ollama
# reads from, so models added later with Deploy-Core.ps1 -Action PullModel sit beside it
# and survive a rebuild.
#
# Baked model: qwen2.5:1.5b (Alibaba Cloud, Apache License 2.0). Ollama is MIT licensed.
# To bake a different one: docker build --build-arg MODEL=<name> ... and set
# rules.orchestrator_model in the manifest to match. Check the model's licence first:
# baking it into an image you publish is redistributing it.
ARG OLLAMA=ollama/ollama:0.40.11
FROM ${OLLAMA}
ARG MODEL=qwen2.5:1.5b
RUN set -e; export OLLAMA_MODELS=/opt/models-baked; \
    ollama serve >/tmp/serve.log 2>&1 & \
    for i in $(seq 1 60); do ollama list >/dev/null 2>&1 && break; sleep 1; done; \
    ollama pull "${MODEL}"; \
    test -n "$(ls /opt/models-baked/manifests 2>/dev/null)"; \
    rm -f /tmp/serve.log
COPY images/core-models/entrypoint.sh /usr/local/bin/core-models-entrypoint
RUN chmod 0755 /usr/local/bin/core-models-entrypoint
LABEL org.opencontainers.image.title="core-models" \
      org.opencontainers.image.description="Ollama with ${MODEL} baked in, for NetStateData Systems - Core" \
      org.opencontainers.image.licenses="MIT AND Apache-2.0"
ENTRYPOINT ["/usr/local/bin/core-models-entrypoint"]
CMD ["serve"]
