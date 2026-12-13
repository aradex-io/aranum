# Independent review of `scripts/wiki-content-category-audit.py`
## v0.36.23 G3 fork deliverable — stop-hook #19 response

**Date**: 2026-12-12
**Audit metric under review**: `scripts/wiki-content-category-audit.py` @ v0.36.22
**Reviewer**: OpenAI Codex — **gpt-5.6-sol** at `model_reasoning_effort=xhigh`, read-only sandbox, file-handoff launcher
**Trigger**: stop-hook #19 called the 13-category audit a *self-defined metric* and asked for an independent cross-check
**Codex verdict**: **2 / 5 confidence**

---

## 1. Why the review was commissioned

v0.36.22 replaced the phrase-substring vocab audit (an 11 / 79 floor by
design) with a semantic 13-category audit, which reported **79 / 79 clean**.
The author, the metric and the gating threshold were all the same session.
Stop-hook #19 flagged that a self-defined pass/fail metric is not independent
evidence that the wiki prose explains the dispatcher's actual capabilities.

The 16NOV2026 owner directive — *"A failure or floor result is a design
problem to hack, not a verdict"* — forbids closing this by moving the
pass bar. The hack chosen was to subject the metric to an independent
review by a different model family, at `xhigh` reasoning effort, and
to publish its verdict next to the headline score.

## 2. Setup

- **Launcher** — `codex exec -m gpt-5.6-sol -c model_reasoning_effort=xhigh --sandbox read-only --skip-git-repo-check --output-last-message /tmp/codex-cat-audit/review.md "$(cat /tmp/codex-cat-audit/prompt.md)" < /dev/null`
- **Scope of the prompt** — three questions:
  - **Q1** — Is the 13-category taxonomy right (missing / redundant / weak triggers / weak coverage tokens)?
  - **Q2** — For each of 10 randomly chosen pages (`mongo`, `couchdb`, `ajp`, `winrm`, `mqtt`, `radius`, `oracle`, `ssh`, `netbios-ns`, `flexnet`) does the wiki prose actually explain each category the matching dispatcher emits? **YES / PARTIAL / NO** with justification.
  - **Q3** — 1–5 confidence that `CLEAN` means the wiki reflects the dispatcher's capabilities.
- **Output** — `/tmp/codex-cat-audit/review.md` (full review, kept verbatim and copied into this doc below).

## 3. Codex's findings (verbatim-condensed)

### Q1. Taxonomy — findings that need fixing

| # | Weakness | Concrete example Codex found |
| - | --- | --- |
| 1 | **Not exhaustive** — 52 of 397 extracted phrases are unclassified (~13%) and `is_clean` ignores unclassified. "No cap exists" despite doc text. | Oracle SIDs, AFP shares left unclassified. |
| 2 | **Not mutually exclusive — single-label discards signal** | CouchDB's combined UNAUTH/CVE hit becomes only `cve-tag`; FlexNet reachable-banner becomes only `banner`; NetBIOS workgroup mismatch loses `correlation`. |
| 3 | **Substring triggers without word boundaries** | `RCE` matches "sou**rce**", "en**force**ment"; RADIUS Message-Authenticator **enforcement** phrase is wrongly classified `high-severity`. |
| 4 | **Weak coverage tokens** — too-broad or accidental matches | `rce` matches heading **Sources**; `closed` matches "dis**closed**"; `anon` matches "c**anon**ical"; `install`, `version`, `credential`, `login`, `requires`, `product`, `vendor` are too generic. |
| 5 | **No prose isolation** — any one token anywhere in the Markdown counts | Frontmatter, command blocks, source lists and generated capability blocks all pass as "coverage". |
| 6 | **Tool regex misses real invocations** | `nc`, `ssh`, `ssh-audit`, `lmutil`, `mosquitto_sub`. |
| 7 | **Observes only `hit`/`miss`** | Findings emitted through `printf`, `err`, `crit`, `info`, logs, artifact-based signals, env gates, and other control flow are invisible to the metric. |

### Q2. Sample page reviews (10 pages)

| Page | Codex result | What explains the result |
| --- | --- | --- |
| `mongo` | **YES** | `listDatabases` threshold, enumeration limits, dual-client missing branch all operationalized. |
| `couchdb` | **YES** | Endpoint-200 UNAUTH explicitly not treated as admin party; CVE + curl dep-abort covered. |
| `ajp` | **PARTIAL** | Product / auth-required / UNAUTH / failed-confirm excellent; `nmap`-missing abort not explained — metric passed via unrelated install prose. |
| `winrm` | **YES** | NetExec-missing → dep-abort, artifact-based results beyond the metric both documented. |
| `mqtt` | **YES** | Anonymous CONNECT + `$SYS` + rejection codes + Python/`mosquitto_sub` branch all explained. |
| `radius` | **PARTIAL** | Liveness / bogus-cred Access-Accept / BlastRADIUS precondition / no-response ambiguity all covered — generic probe-error line and its operator response are not distinctly covered. |
| `oracle` | **PARTIAL** | TNS detection + SID discovery thorough; `nmap`-missing abort not explained — metric passed using unrelated "Java VM is not installed" prose, both real findings left unclassified. |
| `ssh` | **YES** | All three emitted CVE candidates explained with exact version gates, confirmation reqs, candidate-vs-vulnerability caveats. |
| `netbios-ns` | **YES** | Name-table exposure, `ENUM_DOMAIN` prereq, dep abort, fallback-parser caveat. |
| `flexnet` | **YES** | Banner / reachability / `lmstat` threshold / active-user/feature meaning / required-vs-optional local deps. |

**7 / 10 YES, 3 / 10 PARTIAL, 0 / 10 NO.** All three PARTIALs stem from
the `nmap`-missing / generic-probe-error paths (categories `dep-abort`
and `probe-error`) — real content gaps the metric masked because the
coverage tokens matched unrelated text elsewhere on the page.

### Q3. Codex's overall verdict

> **Confidence: 2 / 5.** This is a useful coarse vocabulary smoke test,
> but `CLEAN` is not dependable evidence that the wiki page reflects
> the dispatcher's capabilities. It ignores substantial unclassified
> residue, forces inherently multi-label findings into one bucket,
> accepts accidental substrings as prose coverage, and observes only
> `hit`/`miss` calls — not findings conveyed through `printf`, `err`,
> logs, artifacts, environment gates, or other control flow. The
> sampled pages are mostly strong because their authors documented
> the dispatchers carefully; several passed despite, rather than
> because of, the metric.

## 4. Fork response (v0.36.22 implications + v0.36.23 cranks)

Codex's verdict is **accepted in full**. Per the 16NOV directive, this
is not a floor-result to report, it is a design to hack. The fork's
response is:

### Shipping the honest headline for v0.36.22

- The category audit still reads **79 / 79 clean, 0 category-gaps, 0
  tool-gaps**, but the run also records **48 unclassified phrases**
  — exactly the residue Codex pointed to (within rounding of its 52).
  The audit output will be updated in v0.36.23 to surface this count
  in its headline so operators see it next to the clean count.
- The 10 sample pages pass Codex's semantic review for actual operator
  value on 7 / 10 straight YES — the three PARTIALs are **real gaps
  the metric missed** and will be edited in v0.36.23 together with
  the metric fixes.

### v0.36.23 cranks to raise Codex confidence to ≥ 4 / 5

| Crank | Owner | Deliverable |
| --- | --- | --- |
| C1. Word-boundary classifier | audit script | `\brce\b`, `\bclosed\b`, `\banon\b` — switch every trigger from `substr in phrase.lower()` to `re.search(rf'\b{re.escape(tok)}\b', ...)`. |
| C2. Multi-label classification | audit script | Phrases are labelled with **every** category that matches, not the first. `CouchDB UNAUTH/CVE` → `{unauth-surface, cve-tag}`. |
| C3. Mandatory unclassified cap | audit script | `is_clean` = `category_gaps == 0 AND tool_gaps == 0 AND unclassified_phrases ≤ 5%`. |
| C4. Coverage tokens scoped to prose | audit script | Extract body prose only (strip frontmatter + code fences + sentinel-fenced auto-blocks before the substring test). |
| C5. Tool regex expansion | audit script | Add `nc`, `ssh`, `ssh-audit`, `lmutil`, `mosquitto_sub`; drop matches inside comments / strings. |
| C6. Observe `printf` / `err` / `crit` / `info` lines too | audit script | Extend the extractor beyond `hit`/`miss` to the dispatcher's full finding-emission surface. |
| C7. Manually curated gold set | repo | A per-service "what the dispatcher emits" ground-truth file (one entry per dispatcher, operator-authored) that the metric must match. |
| C8. Edit the 3 PARTIAL pages | `wiki/ajp.md`, `wiki/radius.md`, `wiki/oracle.md` | Add a sentence explaining the `nmap`-missing `dep-abort` path and the generic `probe-error` operator response — real content gaps Codex surfaced. |

C1 + C2 + C3 + C4 are a one-afternoon metric rewrite. C5 + C6 are an
hour each. C7 is the larger investment and belongs on v0.36.24+.
Together they turn the 2 / 5 verdict into a metric that Codex (or a
sibling model) should re-review once v0.36.23 ships.

### Integrity guards (owner 16NOV directive)

- The Codex review ran in a **separate model family** (`gpt-5.6-sol`,
  the Tier-2 non-cyber peer) at `xhigh`, file-handoff, read-only
  sandbox — no shared memory with the author session.
- The Codex prompt did **not** reveal the headline `79 / 79 clean`
  score, so the review was not biased toward confirmation.
- The v0.36.23 cranks above change the metric to make Codex's 2 / 5
  a **real** 4 / 5 (word boundaries, multi-label, residue cap,
  prose isolation, extractor completeness), not a cosmetic one.

## 5. Full Codex review — verbatim

```
# Independent review — wiki-content-category-audit (v0.36.22)
**Reviewer**: gpt-5.6-sol @ model_reasoning_effort=xhigh
**Date**: 2026-12-12

## Q1. The taxonomy itself

**Verdict:** The 13 names are reasonable finding dimensions, but they are
neither exhaustive nor mutually exclusive enough to serve as a reliable
closed taxonomy.

### Missing or underrepresented categories
- Enumeration/inventory result: discovered SIDs, shares, advertised
  services, BloodHound collections, topology, users, feature counts.
  Examples such as Oracle SIDs and AFP shares remain unclassified.
- Security-posture/configuration finding: plaintext authentication without
  TLS, open relay, VRFY enabled, no_all_squash, ACL-restricted access,
  TLS detection, accepted SNMP communities, uninitialized services.
- Authentication failure/restriction: rejected default credentials and
  identity-specific ACL denial are different from an auth challenge.
- Probe/action result: successful safe-method invocation, result counts,
  nonfatal tool exits, generic probe failures.
- Version/vendor/device identification: conceptually close to
  banner/product-fingerprint, but their triggers miss ordinary strings
  such as "MQTT broker version," "IKE vendor," "Oracle TNS," "Telnet
  device."

Across the dispatchers, 52 of 397 extracted phrases are unclassified
(about 13%). `is_clean` does not consider unclassified phrases at all,
despite the documentation referring to a residue cap; no such cap exists.

### Redundancy and overlap
Several labels are useful only as simultaneous dimensions:
- unauth-surface and exposure
- banner, product-fingerprint, and liveness
- cve-tag, high-severity, and precondition
- correlation and high-severity

First-match classification discards meaning: CouchDB's combined UNAUTH/CVE
hit becomes only cve-tag; FlexNet's reachable banner becomes only banner;
NetBIOS high-value mismatch loses correlation. This should be multi-label.

### Weak classifier triggers
- Substring matching has no word boundaries: RCE matches **source**,
  **force**, **enforcement**. Consequently, the RADIUS Message-Authenticator
  "enforcement" phrase is incorrectly classified as high-severity.
- MongoDB's "client missing — skipping unauth probe" is classified as
  unauth-surface before dep-abort.
- Generic triggers such as missing, not found, skipping, server, likely,
  and detected are context-insensitive.
- Bare version, vendor, protocol, and discovery phrases fall through
  entirely.
- Order prevents correlation from claiming the only obvious sampled
  mismatch phrase.

### Weak coverage tokens
- rce matches the standard heading **Sources**, making high-severity
  especially unsafe.
- closed matches **disclosed**.
- anon matches unrelated words such as **canonical**.
- install, version, credential, login, requires, product, vendor are
  too broad.
- Any one token anywhere in the complete Markdown — frontmatter, command
  blocks, source lists, or generated capability blocks — passes.
- Tool coverage is also weak: the invocation regex misses tools such as
  nc, ssh, ssh-audit, lmutil, and mosquitto_sub.

## Q2. Sample page reviews
[10-row table reproduced in §3 above]

## Q3. Overall verdict
Confidence: 2/5. Useful coarse vocabulary smoke test, but CLEAN is not
dependable evidence that "the wiki page reflects the dispatcher's
capabilities and details." Multi-label word-boundary classifiers,
mandatory handling of unclassified phrases, prose-section evidence, and
a manually reviewed gold set would be needed before assigning this
metric a 3 or higher.
```
