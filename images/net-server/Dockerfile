# net-server: a demo server on Core's managed network (web and SSH).
# Stands in for the services a real network runs, so agents have something to watch.
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iputils-ping python3 openssh-server \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /srv/www /run/sshd \
 && printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n' > /etc/ssh/sshd_config.d/core.conf
COPY images/net-server/index.html /srv/www/index.html
COPY images/shared/core-routes.sh /usr/local/bin/core-routes
COPY images/net-server/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/core-routes
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
