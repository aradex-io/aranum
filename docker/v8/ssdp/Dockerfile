FROM debian:bookworm-slim
# Real upstream SSDP daemon via minissdpd (the companion daemon shipped with
# miniupnpd). It joins the SSDP multicast group on 239.255.255.250 and
# answers M-SEARCH queries over UDP/1900 just like a real UPnP root device.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      minissdpd iproute2 \
 && rm -rf /var/lib/apt/lists/*
EXPOSE 1900/udp
# -d = foreground + log to stderr. Interface detection notes:
#  - the `--internal` Docker network has no default route, so `ip route`
#    returns nothing — pick the interface via `ip -o link show` instead.
#  - minissdpd rejects a veth name with an `@ifN` peer suffix, so strip it
#    with `split($2,a,"@")` before passing with `-i`.
CMD ["sh", "-c", "iface=$(ip -o link show | awk -F': ' '$2 != \"lo\" {split($2,a,\"@\"); print a[1]; exit}'); exec /usr/sbin/minissdpd -d -i \"$iface\""]
