# agt-white-briefer: White's Decision Briefer. For each of Yellow's proposals it
# writes a short brief, the incident, the proposed fix, and the Policy Checker's
# verdict in plain language, which the console shows beside the Approve / Reject.
# It reads proposals and incidents (read-only) and asks the Policy Checker; it writes
# only briefs and never acts. Rules now (a template); a model writes the prose later.
# Runs as a non-root user with no capabilities; core-mgmt only, no route to anywhere.
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10053 --no-create-home --shell /usr/sbin/nologin briefer
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY images/agt-white-briefer/app /opt/agt-white-briefer/app
WORKDIR /opt/agt-white-briefer
USER 10053
CMD ["python3", "-m", "app.briefer"]
