FROM debian:bookworm-slim
# Real upstream mDNS / DNS-SD responder via avahi-daemon — the same stack
# Linux desktops use to publish _http._tcp / .local names. It speaks
# multicast DNS over UDP/5353 exactly as a printer, NAS, or AirPlay device
# would on a real LAN.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      avahi-daemon avahi-utils dbus \
 && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /var/run/avahi-daemon /var/run/dbus \
 && echo '[server]\nuse-ipv4=yes\nuse-ipv6=no\nenable-dbus=no\n[publish]\npublish-hinfo=yes\npublish-workstation=yes\n[reflector]\nenable-reflector=no\n' > /etc/avahi/avahi-daemon.conf
# Publish one labelled service so the dispatcher's mDNS probe lands on a
# real PTR record for _http._tcp.local.
RUN mkdir -p /etc/avahi/services && printf '<?xml version="1.0" standalone=%cno%c?>\n<!DOCTYPE service-group SYSTEM "avahi-service.dtd">\n<service-group>\n  <name replace-wildcards="yes">%%h</name>\n  <service>\n    <type>_http._tcp</type>\n    <port>80</port>\n    <txt-record>path=/</txt-record>\n  </service>\n</service-group>\n' "'" "'" > /etc/avahi/services/aranumlab.service
EXPOSE 5353/udp
CMD ["avahi-daemon", "--no-drop-root", "--no-chroot", "--debug"]
