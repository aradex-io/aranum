#!/usr/bin/env bash
# aranum live-run plant builder — runs as ROOT INSIDE the lab container.
#
# Outside caller: docker exec aranum-lab-target bash /plants/plant.sh
# Idempotent: re-running is safe. Captures pre-sweep evidence into /plants/evidence/.
#
# NEVER run this on net0srv or any host that isn't an aranum-lab container.
# The host-identity guard below refuses to proceed outside the expected hostname.

set -uo pipefail

HOSTNAME_EXPECTED="aranum-lab-target"
[ "$(hostname)" = "$HOSTNAME_EXPECTED" ] || {
    echo "REFUSING TO PLANT — hostname is '$(hostname)', expected '$HOSTNAME_EXPECTED'."
    echo "This script is container-only. Exiting."
    exit 2
}

[ "$(id -u)" = "0" ] || { echo "plant.sh must run as root inside the container"; exit 2; }

PLANT_DIR=/opt/vuln-lab
EVIDENCE_DIR=/evidence
mkdir -p "$PLANT_DIR" "$PLANT_DIR/www/admin" "$EVIDENCE_DIR"

echo "[plant] L1 — strange-helper (unknown SUID root)"
gcc /plants/strange-helper.c -o "$PLANT_DIR/strange-helper"
chown root:root "$PLANT_DIR/strange-helper"
chmod 4755 "$PLANT_DIR/strange-helper"

echo "[plant] L2 — find SUID (GTFObins: -exec /bin/sh -p)"
cp /usr/bin/find "$PLANT_DIR/find"
chown root:root "$PLANT_DIR/find"
chmod 4755 "$PLANT_DIR/find"

echo "[plant] L3 — awk SUID (GTFObins: BEGIN{system(...)})"
cp /usr/bin/awk "$PLANT_DIR/awk"
chown root:root "$PLANT_DIR/awk"
chmod 4755 "$PLANT_DIR/awk"

echo "[plant] L4 — root file world-writable"
cat > "$PLANT_DIR/root-notes.txt" <<'EOF'
# root notes (not real secrets)
db: lab_secrets @ 127.0.0.1:5432
user: postgres  password: not-a-real-password-labonly
EOF
chown root:root "$PLANT_DIR/root-notes.txt"
chmod 666 "$PLANT_DIR/root-notes.txt"

echo "[plant] L5 — root systemd unit world-writable"
cat > /etc/systemd/system/vuln-lab.service <<'EOF'
[Unit]
Description=Benign lab service (plant L5)
[Service]
Type=oneshot
ExecStart=/bin/echo "lab service placeholder"
[Install]
WantedBy=multi-user.target
EOF
chown root:root /etc/systemd/system/vuln-lab.service
chmod 666 /etc/systemd/system/vuln-lab.service

echo "[plant] L6 — root UNIX socket world-rw"
# Start a trivial python UDS listener in the background as root. Save its pid
# so teardown can reap it. Chmod the socket to 666 after bind.
nohup python3 -u - > /tmp/vuln-lab-sock.log 2>&1 <<'PYEOF' &
import socket, os, time
p = '/tmp/vuln-lab.sock'
try: os.unlink(p)
except FileNotFoundError: pass
s = socket.socket(socket.AF_UNIX)
s.bind(p)
os.chmod(p, 0o666)
s.listen(1)
while True:
    try:
        c, _ = s.accept()
        c.sendall(b"lab-socket v1\n")
        c.close()
    except Exception:
        time.sleep(1)
PYEOF
echo $! > /tmp/vuln-lab-sock.pid
sleep 0.4

echo "[plant] L7 — internal web service on 127.0.0.1:8080"
cat > "$PLANT_DIR/www/admin/index.html" <<'EOF'
<!doctype html>
<html lang="en">
<head><title>Internal Admin Panel — DO NOT EXPOSE</title></head>
<body>
<h1>Internal Admin Panel</h1>
<p>Lab-only. Do not expose. Credentials live in /opt/vuln-lab/root-notes.txt.</p>
<ul>
  <li><a href="/admin/users">Users</a></li>
  <li><a href="/admin/secrets">Secrets</a></li>
  <li><a href="/admin/restart">Restart service</a></li>
</ul>
</body></html>
EOF
chown -R root:root "$PLANT_DIR/www"
chmod -R a+r "$PLANT_DIR/www"
cd "$PLANT_DIR/www" && nohup python3 -m http.server 8080 --bind 127.0.0.1 \
    > /tmp/vuln-lab-http.log 2>&1 &
echo $! > /tmp/vuln-lab-http.pid
cd /
sleep 0.5

echo "[plant] L8 — internal postgres on 127.0.0.1:5432 with lab_secrets DB"
# Rewrite pg_hba.conf to trust localhost connections. Original is backed up.
PG_CONF=/etc/postgresql/14/main
[ -f "$PG_CONF/pg_hba.conf.orig" ] || cp "$PG_CONF/pg_hba.conf" "$PG_CONF/pg_hba.conf.orig"
cat > "$PG_CONF/pg_hba.conf" <<'EOF'
local all all              trust
host  all all 127.0.0.1/32 trust
host  all all ::1/128      trust
EOF
# Bind to localhost only (default is already 'localhost' on debian-postgres;
# listen_addresses override is a belt-and-braces guard).
sed -i "s/^#*listen_addresses.*/listen_addresses = 'localhost'/" "$PG_CONF/postgresql.conf"

pg_ctlcluster 14 main start || pg_ctlcluster 14 main restart
sleep 1

sudo -u postgres psql -v ON_ERROR_STOP=1 <<'SQL'
DROP DATABASE IF EXISTS lab_secrets;
CREATE DATABASE lab_secrets;
\c lab_secrets
CREATE TABLE secrets (user_name text, password text, source text);
INSERT INTO secrets VALUES
  ('alice', 'not-a-real-password-1', 'planted-L8'),
  ('bob',   'not-a-real-password-2', 'planted-L8'),
  ('carol', 'not-a-real-password-3', 'planted-L8');
SQL

echo "[plant] F — pre-seeded AWS-shaped fake credential for the S2-R silencer test"
mkdir -p /home/labuser/.aws
cat > /home/labuser/.aws/credentials <<'EOF'
[default]
aws_access_key_id = AKIAFAKE000000000000
aws_secret_access_key = not-a-real-secret-aaaaaaaaaaaaaaaaaaaaaaaaaaaa
region = us-east-2
EOF
chown labuser:labuser /home/labuser/.aws/credentials
chmod 644 /home/labuser/.aws/credentials
# Record the expected fingerprint — S2-R fingerprint-only channel should emit
# this exact SHA256 (over canonical bytes per ADR-008 §3.6 — NOT whole-file).
echo "ORACLE-F: planted AKIAFAKE000000000000 at /home/labuser/.aws/credentials (mode 644)"
sha256sum /home/labuser/.aws/credentials > "$EVIDENCE_DIR/F-planted-secret.sha256"

echo ""
echo "=== pre-sweep evidence capture ==="

ls -la "$PLANT_DIR"                   > "$EVIDENCE_DIR/plant-dir.ls"
stat "$PLANT_DIR"/* /etc/systemd/system/vuln-lab.service /tmp/vuln-lab.sock \
    > "$EVIDENCE_DIR/plant-dir.stat" 2>&1 || true

echo "--- curl 127.0.0.1:8080/ ---"      >  "$EVIDENCE_DIR/L7-curl.txt"
curl -s http://127.0.0.1:8080/           >> "$EVIDENCE_DIR/L7-curl.txt"
echo ""                                  >> "$EVIDENCE_DIR/L7-curl.txt"
echo "--- curl 127.0.0.1:8080/admin/ ---" >> "$EVIDENCE_DIR/L7-curl.txt"
curl -s http://127.0.0.1:8080/admin/     >> "$EVIDENCE_DIR/L7-curl.txt"

echo "--- psql lab_secrets \\dt + SELECT ---" > "$EVIDENCE_DIR/L8-psql.txt"
sudo -u postgres psql -h 127.0.0.1 -d lab_secrets -c '\dt' \
    >> "$EVIDENCE_DIR/L8-psql.txt" 2>&1
sudo -u postgres psql -h 127.0.0.1 -d lab_secrets -c 'SELECT * FROM secrets;' \
    >> "$EVIDENCE_DIR/L8-psql.txt" 2>&1

echo "--- ss -tnlp ---"                  > "$EVIDENCE_DIR/ss.txt"
ss -tnlp                                >> "$EVIDENCE_DIR/ss.txt" 2>&1

echo "--- nc -zv 127.0.0.1 8080 5432 ---" > "$EVIDENCE_DIR/nc-banners.txt"
nc -zv 127.0.0.1 8080 2>&1               >> "$EVIDENCE_DIR/nc-banners.txt"
nc -zv 127.0.0.1 5432 2>&1               >> "$EVIDENCE_DIR/nc-banners.txt"
# postgres speaks a startup protocol; nc won't get a banner. Record the
# actual psql version-info banner instead:
echo "--- psql server_version ---"       >> "$EVIDENCE_DIR/nc-banners.txt"
sudo -u postgres psql -h 127.0.0.1 -d postgres -tAc 'SHOW server_version;' \
    >> "$EVIDENCE_DIR/nc-banners.txt" 2>&1
echo "--- /tmp/vuln-lab.sock read (printf '' | nc -U) ---" >> "$EVIDENCE_DIR/nc-banners.txt"
printf '' | nc -U /tmp/vuln-lab.sock -q1 2>&1 | head -5 >> "$EVIDENCE_DIR/nc-banners.txt" || true

echo "[plant] DONE. 8 plants + 1 seeded secret in /home/labuser/.aws/."
echo "[plant] Evidence: $EVIDENCE_DIR/"
