# core-fw: Core's own firewall and router.
# Sits on every Core segment; every packet between them crosses it, and is logged.
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iptables ulogd2 conntrack procps iputils-ping tcpdump \
 && rm -rf /var/lib/apt/lists/* \
 && ln -sf "$(dirname "$(find /usr/lib -name ulogd_inppkt_NFLOG.so | head -1)")" /usr/lib/ulogd
COPY images/core-fw/ulogd.conf /etc/ulogd.conf
COPY images/core-fw/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY images/core-fw/load-rules.sh /usr/local/bin/load-rules
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/load-rules
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
