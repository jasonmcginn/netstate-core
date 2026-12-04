# net-client: a demo user machine on Core's managed network.
# Also the image Test-CoreNetwork.ps1 uses for its test containers.
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iputils-ping traceroute curl nmap netcat-openbsd \
 && rm -rf /var/lib/apt/lists/*
COPY images/shared/core-routes.sh /usr/local/bin/core-routes
COPY images/net-client/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/core-routes
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
