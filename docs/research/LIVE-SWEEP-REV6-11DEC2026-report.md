# Live-sweep rev6 — gap-closure validation (2026-12-11)

## Scope

Rev6 is a **narrow, scope-honest campaign**: it does NOT re-run all 37
dispatchers. It validates **only the four rev5 open gaps** against
disposable Docker containers on `127.0.0.1`, plus the regex bug the
rev6 run surfaced in the snmp dispatcher patch. The four gaps carried
from `LIVE-SWEEP-REV5-11DEC2026-report.md`:

| # | Dispatcher | Rev5 state | Rev6 outcome |
|---|---|---|---|
| 1 | `enum-giop.sh` | zero-body probe → silent on Payara | **FIXED**: CDR-aligned `_non_existent` probe elicits 3128-byte Reply; `[+] GIOP 1.0 Reply bytes=3128 — IDL:omg.org/CORBA/BAD_PARAM:1.0` |
| 2 | `enum-mqtt.sh` | gated on `mosquitto_sub` + sudo-password | **FIXED**: stdlib `_mqtt_probe.py`; anon broker → `[+] MQTT UNAUTH broker: 127.0.0.1:1883` + `[+] MQTT broker version: mosquitto version 2.1.4`; auth-required → `[i] MQTT broker reached … but rejected anon CONNECT (connack-reject code=5)` |
| 3 | `enum-snmp.sh` | silent on accepted-community-only reach | **FIXED** (after regex fix): polinux/snmpd on `127.0.0.1:161` → `[i] onesixtyone: 1 community-string response(s) seen` + `[+] SNMP accepted community 'public' on 127.0.0.1:161 — default/common string, info-disclosure` |
| 4 | `enum-ftp.sh` | silent on 220-greeting-only reach | **FIXED**: fauria/vsftpd on `127.0.0.1:21` → `[i] FTP greeting reached on 127.0.0.1:21 — 220 (vsFTPd 3.0.2)` |

## Rev6-only defect caught by live validation

**`enum-snmp.sh` info-line regex pattern was wrong.** The initial patch
in commit `04f8a07` (snmp+ftp info-line sprint) assumed onesixtyone
emitted `[community] ip sysDescr` lines and matched `^\[`. onesixtyone
actually emits `<ip> [<community>] <sysDescr>` (IP first). Under the
wrong regex, the dispatcher kept parking accepted communities silently
in `onesixtyone.txt` — the exact bug the rev5 patch was supposed to
fix. The regex is now `^([0-9]{1,3}\.){3}[0-9]{1,3} \[[^]]+\]`, which
matches onesixtyone's real output; `accept_ip` reads from `$1` (not
`$2`). Live-validated against polinux/snmpd on `127.0.0.1:161` — the
fix ships in v0.36.4.

This is a lesson worth keeping: **a dispatcher patch landed without a
live run is a hope, not a fix**. Future info-line / reach-marker
patches should include a live-validation step before the CHANGELOG
entry claims closure.

## Containers used

| Dispatcher | Image | Port | Config | Teardown |
|---|---|---|---|---|
| mqtt | `eclipse-mosquitto:2` (pre-rev6, kept as reference) | 1883 | `allow_anonymous true` / `allow_anonymous false + password_file` | `docker rm -f` |
| giop | `payara/server-full:latest` (pre-rev6, kept as reference) | 3700 | default IIOP | `docker rm -f` |
| snmp | `polinux/snmpd` | 161/udp | default `public` community | `docker rm -f aranum-rev6-snmp` |
| ftp  | `fauria/vsftpd` | 21 | named-user + anon | `docker rm -f aranum-rev6-ftp` |

All containers torn down at report time.

## What rev6 is NOT

- NOT a re-sweep of the full 37-dispatcher fleet. Rev4 + rev5 remain
  the reference campaigns for broad coverage.
- NOT a regression check against hosts the sweep has never touched.
  Each dispatcher was pointed at exactly the container stood up for
  its gap.
- NOT a fitness check on the dashboard's scoring pipeline (rev4-era
  dual-pass scoring stands).

## Rev6 outcome vs rev5 tally

Rev5: `LIVE-CONTAINER = 11 / 20`, `probed-reached-info = 2`,
`probed-no-hit = 4`, `no-fixture = 3`. Of the 4 `probed-no-hit` +
no-fixture rev5 rows, **4 / 4** now emit at minimum an `[i]`
reach marker on live containers in the targeted rev6 bench, and
**3 / 4** emit a scoring `[+]` hit (snmp accepted-community, mqtt
anon UNAUTH + version, ftp anon-listing when the server is truly
anon-enabled). Giop is `[+]`-scoring against Payara with its
BAD_PARAM Reply.

## Open items still outside rev6 scope

- `M-14` dashboard audit item (clickable evidence paths) still needs
  an `--evidence-base` CLI flag. Tracked separately.
- A broader re-sweep against the full rev4-shape container fleet
  would be useful to verify the giop + mqtt + snmp + ftp patches
  don't regress sibling dispatchers; deferred to a future rev7.
- M-15 virtualized inbox, M-16 ATT&CK rollup, M-18 print stylesheet,
  H-8 full path tooltip remain "Later" scope deferrals.

## Reproducibility

The exact commands used:

```sh
# snmp
docker run -d --rm --name aranum-rev6-snmp -p 161:161/udp polinux/snmpd
mkdir -p /tmp/aranum-rev6-snmp-out && echo '127.0.0.1:161' > /tmp/aranum-rev6-snmp-out/targets.txt
bash aranumtoolkit/network/enum-snmp.sh --targets /tmp/aranum-rev6-snmp-out/targets.txt --output /tmp/aranum-rev6-snmp-out

# ftp
docker run -d --rm --name aranum-rev6-ftp -p 21:21 \
    -e FTP_USER_NAME=anonymous -e FTP_USER_PASS=anon \
    -e FTP_USER_HOME=/home/vsftpd/anonymous -e PASV_ADDRESS=127.0.0.1 \
    fauria/vsftpd
mkdir -p /tmp/aranum-rev6-ftp-out && echo '127.0.0.1:21' > /tmp/aranum-rev6-ftp-out/targets.txt
bash aranumtoolkit/network/enum-ftp.sh --targets /tmp/aranum-rev6-ftp-out/targets.txt --output /tmp/aranum-rev6-ftp-out
```

Expected output (both dispatchers, post-v0.36.4):

```
[i] onesixtyone: 1 community-string response(s) seen in /tmp/aranum-rev6-snmp-out/onesixtyone.txt
[+] SNMP accepted community 'public' on 127.0.0.1:161 — default/common string, info-disclosure
[i] FTP greeting reached on 127.0.0.1:21 — 220 (vsFTPd 3.0.2)
```

Giop + mqtt validations are documented in the v0.36.3 release notes
and the CHANGELOG `[v0.36.3]` block; both dispatchers were validated
against `payara/server-full:latest` (3700/tcp) and `eclipse-mosquitto:2`
(1883/tcp, anon + auth) in the session that produced v0.36.3.
