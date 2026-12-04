# core-console: Core's management web shell. The only thing you open in a browser.
# Reads Core's state and shows it; never acts on systems itself.
# Starts as root only to remove its default route, then runs as user 10001 with no capabilities.
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-fastapi python3-uvicorn python3-jinja2 python3-yaml iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin console
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY images/core-console/app /opt/core-console/app
COPY images/core-console/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh
WORKDIR /opt/core-console
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
