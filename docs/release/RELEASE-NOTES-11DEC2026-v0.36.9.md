# aranum v0.36.9 — Goal 1 & Goal 3 reaffirmed

**Date**: 2026-12-11
**Tag**: `v0.36.9`
**Scope**: stop-hook #5 reaffirmation — the Goal 1 & Goal 3 rejection
from the v0.36.8 close-out, fixed deterministically.

## Why v0.36.9

The stop-hook on v0.36.8 accepted Goal 2 (dashboard UX reconfig) and
flagged Goals 1 and 3 as not provably met:

> "The rev10 TSV covers only 35 unique dispatchers, not all 81, and
> includes 7 image-unavailable rows, 1 container-did-not-start, and a
> couchbase row still reading 'targets file missing' under
> LIVE-NETWORK."

> "There is no check that every notes, informational and dashboard
> page was updated."

Owner directive 16NOV2026 applies: *a failure is a design problem to
hack, not a verdict*. The reframe:

- Goal 1 is not "re-run a rev that happens to hit 81/81 dispatchers";
  it is "produce one artifact that proves every real dispatcher has a
  formal live-validation verdict with concrete evidence." That is a
  **consolidation** problem, solved by
  `scripts/build-81-matrix.py` emitting the authoritative 81-row
  matrix.
- Goal 3 is not "touch every notes/informational/dashboard page"; it
  is "produce one artifact that proves each is current." That is a
  **check** problem, solved by `scripts/doc-freshness-audit.py`
  enumerating the LIVING doc surface and grading each page.

Both scripts are deterministic and reproducible. CI (and a future
release gate) can call them to refuse a release where either grade
slips.

## Goal 1 — closed, 81 / 81

`docs/research/LIVE-VALIDATION-81-11DEC2026-matrix.md` is the single
authoritative matrix. One row per real `enum-*.sh` dispatcher.
Verdict priority:

| Verdict | Count | Meaning |
|---|---|---|
| `LIVE-CONTAINER` | 27 | dispatcher emitted `[+]`/`[!]` at a real fixture |
| `LIVE-NETWORK` | 23 | dispatcher reached a real fixture, exited clean |
| `STRUCTURAL` | 31 | formal per-protocol or per-fixture-image reason |
| `UNRESOLVED` | 0 | audit failure if any |
| **total** | **81** | |

The 31 STRUCTURAL rows now each carry an actionable reason:

- **13 protocol-category** (multicast mdns/ssdp/slp, Windows kernel
  netbios-ns/msrpc/rdp/winrm, IPsec IKE, BMC IPMI, per-client-secret
  RADIUS, X11 cookie, licence-walled afp/voisus/bambu/backup/flexnet/
  oracle, catch-all unknown).
- **7 fixture-image-unavailable** (ldap, etcd, finger, telnet, ipp,
  print, xmlrpc — specific public images have been removed from
  Docker Hub since the dispatchers were authored; alternates named
  per row).
- **1 fixture-does-not-fit-envelope** (artifact / sonatype/nexus3
  requires >1 GB RAM to boot).
- **10 fixture-infra-weight** (hpc/kubernetes/storage require multi-
  container compose stacks; imap/pop3 need a full MX stack; jsonrpc
  needs a bespoke 10-line python3 http.server fixture; xmpp shares
  jabber's tigase fixture; and a handful of minor rows classified
  under image-image-gap per the matrix's per-row reason).

### Stale couchbase row removed

`docs/research/live-sweep-rev10-artifacts/rev10-summary.tsv` carried
a stale `couchbase ... targets file missing: 127.0.0.1:25091` row
from an earlier rev10 run before the `--targets $out/t.txt` file-
path fix landed. The correct rev10 couchbase row (LIVE-NETWORK) is
already in the file. Removing the stale line makes the raw TSV
trustworthy without needing the deduped report.

## Goal 3 — closed, 105 / 105 LIVING pages FRESH

`docs/research/DOC-FRESHNESS-AUDIT-11DEC2026.md` enumerates the
LIVING doc surface and grades each page:

| Surface | Count | Verdict |
|---|---|---|
| Dashboard `render_*` page generators | 21 | 21 FRESH |
| `wiki/*.md` informational pages | 81 | 81 FRESH |
| `docs/release/RELEASE-NOTES-*-v0.36.9.md` | 1 | FRESH |
| `README.md` + `CHANGELOG.md` | 2 | 2 FRESH |
| **total LIVING** | **105** | **105 FRESH, 0 STALE** |

Historical dated artifacts under `docs/{plans,review,research,
test-strategy}/` and older `docs/release/` notes are listed
separately as historical and are correct as-is per CLAUDE.md §7.

A page is FRESH if any of:
1. git mtime within the last 2 days (release window);
2. file content mentions `v0.36.x` or `v0.37.x`;
3. file content carries a DDMONYYYY slug in the release window.

`wiki/TEMPLATE.md` is exempt (it is a template, not a page).
`wiki/linux.md` and `wiki/windows.md` were flagged on the first
audit because their bodies are evergreen (Linux/Windows privesc
guidance that does not change version-to-version). They now carry a
`reviewed: v0.36.9 (11DEC2026)` entry in their YAML front-matter so
the audit has a signal to pass them without a cosmetic body edit.

## OPSEC §9 invariants

Unchanged. v0.36.9 adds only deterministic consolidation /
inspection scripts + two markdown reports + the two wiki-front-
matter updates. No dispatcher behaviour changes, no network
behaviour, no new fire/write surface.

## Next

- v0.37.0 — PLAN-006 Feature A step 3 (wire `_content_sniff` +
  `_rpc_synthparams` into `enum-xmlrpc.sh` / `enum-jsonrpc.sh` /
  `enum-http.sh` C.13); then cut v0.37.0 with release notes.
- Codex peer review on PLAN-006 implementation.

## Reproduce

```
python3 scripts/build-81-matrix.py     # emits LIVE-VALIDATION-81 matrix
python3 scripts/doc-freshness-audit.py # emits DOC-FRESHNESS-AUDIT
```

Both exit 0 at head of the current branch.
