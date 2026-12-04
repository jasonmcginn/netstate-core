#!/bin/sh
# core-models entrypoint: put the baked model where Ollama reads from, then serve.
# cp -n never overwrites, so this copies once on a new volume and is a quick no-op after.
set -e
if [ -d /opt/models-baked/manifests ]; then
  mkdir -p /root/.ollama/models
  cp -rn /opt/models-baked/. /root/.ollama/models/ 2>/dev/null || echo "[core-models] could not seed the baked model into the volume; pull one with -Action PullModel" >&2
fi
exec /bin/ollama "$@"
