# agt-red-emulator: Red's baseline watcher. It probes the managed hosts lightly on a
# timer, keeps a baseline of what each host exposes (accepted by the manager), and
# raises a finding when what it sees drifts from that baseline (a new "leaking" port,
# a port that closed). Recon only: it scans and pings, it never changes a target.
# It runs with just NET_ADMIN (its route via core-fw) and NET_RAW (nmap), granted in
# the manifest; everything else is dropped, the root filesystem is read-only, and the
# segment has no way out.
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 nmap iproute2 iputils-ping \
 && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY images/agt-red-emulator/app /opt/agt-red-emulator/app
COPY images/agt-red-emulator/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh
WORKDIR /opt/agt-red-emulator
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
