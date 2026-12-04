# core-dockerproxy: the only container that touches the Docker socket.
# Answers GET /containers (Core's containers, filtered) and nothing else.
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY images/core-dockerproxy/proxy.py /opt/core-dockerproxy/proxy.py
EXPOSE 8000
CMD ["python3", "/opt/core-dockerproxy/proxy.py"]
