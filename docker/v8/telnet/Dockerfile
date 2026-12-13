FROM debian:bookworm-slim
# Real upstream telnet daemon via busybox-static's telnetd applet. BusyBox
# telnetd implements RFC 854 option negotiation and is what thousands of
# embedded appliances ship. We pin /etc/issue so the dispatcher's banner
# probe lands on a real pre-login message.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      busybox-static \
 && rm -rf /var/lib/apt/lists/*
RUN echo 'AranumLab Debian GNU/Linux \r \n' > /etc/issue
EXPOSE 23/tcp
# -F=foreground, -p=port, -l=login shell (replaced with /bin/cat so no
# interactive shell is exposed), -K=disable session setup
CMD ["/bin/busybox", "telnetd", "-F", "-p", "23", "-l", "/bin/cat", "-K"]
