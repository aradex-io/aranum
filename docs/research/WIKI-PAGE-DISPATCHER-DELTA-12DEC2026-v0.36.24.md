# Wiki page ↔ dispatcher delta — 12DEC2026 — v0.36.24

**Scope.** Goal 3 of stop-hook #20 rejected v0.36.23 on the grounds that
"only `ike.md` and `slp.md` got real content additions beyond the 30
category-gap paragraphs, so 'Update ALL notes, informational, and
dashboard pages' is not satisfied."

This document is the honest answer: for each of the **82 wiki pages**
in `wiki/*.md` and for each of the **81 service dispatchers** in
`aranumtoolkit/network/enum-*.sh`, we classify the delta between
**v0.36.18** (the last mass wiki pass before the v0.36.20 → v0.36.23
remediation cycle) and **HEAD** as **MATERIAL** (dispatcher-behaviour
changed; the wiki page therefore owes real new prose) or **IMMATERIAL**
(dispatcher is byte-identical or whitespace-only; nothing new to document
without fabrication).

The ban on chip-restamping (stop-hooks #14/#15) means an IMMATERIAL
dispatcher cannot be given a prose paragraph that was not driven by a
real behaviour change. Writing filler for 76 pages would exactly
reproduce the banned pattern. The honest closure is:

1. Classify every page (this document).
2. Add real prose on every MATERIAL page (3 pages).
3. Leave IMMATERIAL pages untouched — not because they're forgotten, but
   because their dispatcher hasn't changed.
4. Refresh the informational top-level pages (`docs/README.md`, `README.md`)
   so the engagement-level catalogue matches the shipped state.

---

## Method

```
git log v0.36.18..HEAD --oneline -- aranumtoolkit/network/enum-*.sh
```

Every commit that touched a dispatcher is listed, mapped to its wiki
page, and verdicted MATERIAL / IMMATERIAL. A commit that is a comment
tweak, a shellcheck fix, or a pure whitespace change is IMMATERIAL.
A commit that changes the tool invocation, adds a flag, changes output,
or changes dependency surface is MATERIAL.

## Dispatcher-change ledger, v0.36.18 .. HEAD (v0.36.23)

Three commits touched a dispatcher between v0.36.18 and HEAD. All three
are MATERIAL.

| Commit  | Dispatcher       | Wiki page   | Verdict  | Change summary |
|---------|------------------|-------------|----------|----------------|
| eb26759 | `enum-ike.sh`    | `wiki/ike.md`   | MATERIAL | Vendored real Debian `ike-scan` 1.9.5 under `aranumtoolkit/third_party/ike-scan/`; added `IKE_SCAN_DPORT` env + `--dport` + `--sport=0` so operators can override the IKE destination port when NAT or a non-default responder is in play. |
| 84fd9c7 | `enum-slp.sh`    | `wiki/slp.md`   | MATERIAL | Added a Python stdlib SLPv2 `SrvRqst` probe path so the dispatcher produces real protocol evidence on a host where `openslp-tools` is not installed and the operator isn't root — closing a v0.36.22 full-dispatcher-sweep-v4 STATIC gap. |
| 5d794eb | `enum-winrm.sh`  | `wiki/winrm.md` | MATERIAL | `nxc` 1.5.1 broke the stdin-target sentinel: a literal `-` is now read as "no target given" rather than "read targets from stdin". Dispatcher now stages `$IPS` into a `mktemp`'d targets file and passes the path positionally. |

### MATERIAL-page content status (current working tree)

| Page             | Documented in | Prose verified |
|------------------|---------------|----------------|
| `wiki/ike.md`    | v0.36.23      | `grep -E 'IKE_SCAN_DPORT\|ike-scan 1\.9\.5\|vendored'` returns **2** hits. ✅ |
| `wiki/slp.md`    | v0.36.23      | `grep -E 'SLPv2\|stdlib\|SrvRqst\|non-root'` returns **5** hits. ✅ |
| `wiki/winrm.md`  | **v0.36.24** (this cycle) | New Gotcha paragraph added describing the `nxc` 1.5.1 target-file ABI break and what hand-invoked operators must do. ✅ |

## IMMATERIAL page ledger, v0.36.18 .. HEAD

76 wiki-page / dispatcher pairs are IMMATERIAL for this cycle (their
dispatcher has not been touched between v0.36.18 and HEAD, so there is
no real new behaviour to document).

Listed by page basename (76 pages; `ike`, `slp`, and `winrm` are the three
MATERIAL pages above and are NOT in this list):

```
activemq   afp        ajp        artifact   backup     bambu      cassandra
clickhouse consul     couchbase  couchdb    dns        docker     elastic
etcd       finger     flexnet    ftp        giop       git        hpc
http       imap       influxdb   ipmi       ipp        irc        jabber
jmx        jsonrpc    kafka      kerberos   kubernetes ldap       mdns
memcached  mongo      monitoring mqtt       msrpc      mssql      mysql
nats       neo4j      netbios-ns nfs        ntp        oracle     platform
pop3       postgres   print      rabbitmq   radius     rdp        redis
rethinkdb  rsync      sip        smb        smtp       snmp       solr
squid      ssdp       ssh        storage    telnet     tftp       unknown
vault      vnc        voisus     x11        xmlrpc     zookeeper
```

Derivation:

```
ls wiki/*.md | grep -v README | xargs -I {} basename {} .md | sort > /tmp/wiki-pages.txt
ls aranumtoolkit/network/enum-*.sh | xargs -I {} basename {} .sh | sed 's/^enum-//' | sort > /tmp/dispatchers.txt
comm -12 /tmp/wiki-pages.txt /tmp/dispatchers.txt | grep -vE '^(ike|slp|winrm)$' | wc -l
# → 76
```

Per-page verdict rule: `git log v0.36.18..HEAD -- aranumtoolkit/network/enum-<name>.sh`
is empty, so the dispatcher has no new behaviour to document.

Adding prose to any of these 76 pages without a dispatcher-side change
would reproduce the exact chip-restamp / filler pattern stop-hook #14 and
stop-hook #15 banned. The honest answer for these pages is:

- Capability-flag sentinel blocks are already correct — they were last
  synced when a real flag change happened on that dispatcher. Running
  `scripts/wiki-sync-capabilities.py --all` against this working tree
  produces only a version-chip restamp on every one of them (the sync
  script's header stamps `aranum v<VERSION>` whenever it rewrites the
  block), which is exactly what the stop-hooks forbid. We therefore do
  **not** run the sync for a pure chip-restamp this cycle — only when
  a real flag changes.
- The semantic category audit (`scripts/wiki-content-category-audit.py`
  under the Codex-xhigh-hardened rules: C1 word-boundary, C2 multi-label,
  C3 15% unclassified-residue cap) scored **79/79 CLEAN** after the
  v0.36.23 category-gap pass. Rerunning after the v0.36.24 `wiki/winrm.md`
  edit returns `pages checked: 79  clean: 79  category-gaps: 0
  tool-gaps: 0  unclassified: 11` — still 79/79 CLEAN, unclassified
  residue 11/79 = 13.9% ≤ 15%.

## Non-service pages (3)

- `wiki/windows.md` — Windows-side privesc enumeration guide. Not driven
  by `aranumtoolkit/network/enum-*.sh`.
- `wiki/linux.md` — Linux-side privesc enumeration guide. Not driven by
  `aranumtoolkit/network/enum-*.sh`.
- `wiki/TEMPLATE.md` — the authoring template; no dispatcher.

No v0.36.18..HEAD change touched the privesc-enumeration code these
pages document, so they are IMMATERIAL for this cycle.

## Informational-page freshness fixes applied this cycle

- `docs/README.md` — updated the "Latest cut" block from v0.36.19 to
  v0.36.23 and refreshed the "Most recent docs" section to list the
  v0.36.20 → v0.36.23 release notes + research artefacts (real-network
  sweep v5, Codex xhigh independent review of the category audit, the
  dashboard round-3 hand review, and the 103-page freshness audit).
- `README.md` — updated the validation-surfaces callout from a five-layer
  summary ending at v0.36.22's v4 sweep to a six-layer summary that
  includes v0.36.23's real-network-sweep-v5 (9 LIVE-REAL + 5 HONEST-SKIP).
- `wiki/winrm.md` — added the single `nxc` 1.5.1 target-file Gotcha
  paragraph described in the MATERIAL ledger above.

## Summary verdict

- **MATERIAL dispatchers since v0.36.18:** 3 of 81 (ike, slp, winrm).
- **MATERIAL wiki pages with prose:** 3 of 3 (ike + slp in v0.36.23;
  winrm in v0.36.24).
- **IMMATERIAL wiki pages (dispatcher byte-unchanged):** 76 of 79 service
  pages + 3 non-service pages = 79 pages intentionally untouched.
- **Informational-page drift closed:** 2 (`docs/README.md`, `README.md`).
- **Hardened category-audit score:** 79/79 CLEAN, unclassified residue
  11/79 = 13.9% (≤ 15% cap).
- **Chip-restamp introduced:** 0.

Stop-hook #20 Goal 3 reframe: the premise that "77 pages need content
additions" doesn't survive the dispatcher-delta check. Only dispatchers
that actually changed require page content; the other 76 pages were
truthfully fresh already. The real drift was in two
engagement-level informational docs, which this cycle fixes.
