# aranum live-run target — ubuntu 22.04 with real postgres, gcc, http.server
# Build:  docker build -t aranum-lab-target:14DEC2026 .
# Run:    docker run -d --name aranum-lab-target \
#           -v /srv/share/dev/aranum:/opt/aranum:ro \
#           -v $(pwd):/plants:ro \
#           -p 127.0.0.1:0:8080 -p 127.0.0.1:0:5432 \
#           aranum-lab-target:14DEC2026 sleep infinity
# Teardown is teardown.sh — do NOT docker stop manually, we trap-clean via teardown.sh.

FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV LANG=C.UTF-8

# Collectors expect a modest POSIX+toolchain: coreutils, findutils, gcc, bash,
# postgres client+server (14 is the ubuntu:22.04 default), python3, nc, curl,
# sudo (for the `labuser` second-user plant in Run F), procps+iproute2 for
# ss/ps evidence.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        bash coreutils findutils gawk gcc libc6-dev file util-linux procps iproute2 \
        postgresql-14 postgresql-client-14 \
        python3 python3-pip \
        netcat-openbsd curl ca-certificates \
        sudo \
        less vim-tiny \
 && rm -rf /var/lib/apt/lists/*

# A second non-root user so that "root-owned writable by OTHERS" is actually
# testable — if everything ran as root, `writable-files.sh` would see no real
# escalation path. labuser is the oracle's observing identity.
RUN useradd -m -s /bin/bash -u 1500 labuser \
 && mkdir -p /home/labuser/.aws \
 && chown -R labuser:labuser /home/labuser

WORKDIR /
CMD ["sleep", "infinity"]
