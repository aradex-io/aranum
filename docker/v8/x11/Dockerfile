FROM debian:bookworm-slim
# Real upstream X11 server via Xvfb, which is the same X.Org server built for
# virtual framebuffers — it speaks the real X protocol on TCP/6000, so
# xdpyinfo / X probes from the dispatcher observe genuine Vendor / Release /
# screen strings, not a Python mimic of the protocol.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      xvfb x11-utils xauth \
 && rm -rf /var/lib/apt/lists/*
EXPOSE 6000/tcp
# -ac disables access control so the dispatcher's probe can connect without
# an MIT-MAGIC-COOKIE; -listen tcp makes :0 reachable over the network.
CMD ["Xvfb", ":0", "-ac", "-listen", "tcp", "-screen", "0", "800x600x24"]
