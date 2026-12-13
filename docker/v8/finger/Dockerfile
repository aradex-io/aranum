FROM debian:bookworm-slim
# Real upstream finger daemon:
#  - fingerd (inetutils)       → the in.fingerd implementation RFC 1288 clients hit
#  - inetutils-inetd           → the super-server that accepts on TCP/79 and execs fingerd
# Both are real Debian-stable binaries from the inetutils source tree, not a
# stdlib Python mimic. The container ships one labelled test user so the
# dispatcher's "finger user@host" probe lands on a real .plan file.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      fingerd inetutils-inetd \
 && rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /bin/bash aranumlab && echo "AranumLab test user" > /home/aranumlab/.plan
RUN echo 'finger stream tcp nowait nobody /usr/sbin/in.fingerd in.fingerd -w' > /etc/inetd.conf
EXPOSE 79/tcp
CMD ["/usr/sbin/inetutils-inetd", "-d", "/etc/inetd.conf"]
