# agt-yellow-health: Yellow's Health Checker. On a timer it connects to the services
# the firewall allows it to reach (SSH, web on the managed hosts) and records up/down
# and latency, raising a finding when a service that should be up stops answering and
# a note when it comes back. It is the one agent allowed to reach the managed network,
# and only through the probes the firewall permits. It connects; it never changes a
# host. Non-root, read-only root filesystem, all capabilities dropped except NET_ADMIN
# (its route to the managed segments via core-fw, added at start-up).
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 iproute2 util-linux \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10070 --no-create-home --shell /usr/sbin/nologin health
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY images/agt-yellow-health/app /opt/agt-yellow-health/app
COPY images/agt-yellow-health/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh
WORKDIR /opt/agt-yellow-health
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
