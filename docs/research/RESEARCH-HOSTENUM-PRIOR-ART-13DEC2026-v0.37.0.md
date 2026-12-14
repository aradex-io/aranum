# Phase 3 — prior-art research (host-enum v0.37.0)

**Date:** 13DEC2026
**Cycle:** aranum v0.37.0 host-enum
**Scope.** Six focused questions informing PLAN-007 S2/S3/S4/S6. Not a tooling survey. Every recommendation ends with the concrete one-line change to make in v0.37.0.

Citation convention: `[n]` references in-section; the full list is at the bottom. Anything marked *community* is secondary; Microsoft Learn / MS-DTYP / SpecterOps whitepaper / vendor source is primary.

---

## Q1 — Verdict / severity / confidence in existing privesc enumerators

**LinPEAS / WinPEAS (PEASS-ng).** The canonical repo is `peass-ng/PEASS-ng` on GitHub [1]. The stated legend (printed by the tool at run-start, and described in the README):
- **Red-on-yellow** — 95%+ confidence that a configuration leads to privilege escalation.
- **Red** — suspicious configurations that *could* lead to escalation (e.g. exploitable kernel version, vulnerable sudo version). No execution verification.
- **Blue** — users without a shell, mounted devices.
- **Light cyan** — users with a shell.
- **Green** — common processes run by root (low-risk inventory).

PEASS-ng has no explicit `confirmed | candidate` axis. Its red-on-yellow ≈ confirmed; plain red ≈ candidate. Confidence is baked into the color, not emitted as a separate field, so downstream tooling must parse the color or re-infer confidence.

**PrivescCheck (@itm4n)** [2]. Output records in CSV mode expose the columns `Id, File, Command, Params, Category, DisplayName, Type, Severity, Description, Format, Extended, RunIfAdmin`. There is a `Severity` field; no documented `Confidence` field. Severity values in the source tree are strings (`High`, `Medium`, `Low`, `None`). The `-Extended` flag adds opportunistic checks that are not surfaced in the default run. Confidence is implicit in which check emits the finding.

**GhostPack suite (PowerUp / SharpUp / Seatbelt).** No formal severity schema per the public repos; each check emits its own finding object with a free-form message. Downstream normalization is up to the operator.

**CVSS v3.1 + EPSS.** CVSS v3.1 base score is the industry neutral severity axis [3]. The `Environmental` metric group is where `Confidentiality/Integrity/Availability Requirement` and `Modified Attack Vector` live — this is the axis that moves a version-match finding from Critical (worst-case) to Medium (local attacker only, patch applied, etc.). EPSS [4] is the probabilistic "will this be exploited in the wild" score — relevant for ordering `candidate` findings by priority, not for the `confirmed/candidate` boundary itself.

**Recommendation for aranum.** Adopt a **three-field triplet**:

- `verdict ∈ {confirmed, candidate, informational}` — orthogonal to severity. `confirmed` means "all exploit prerequisites met and verified locally"; `candidate` means "version/presence/policy signal only — exploit not verified"; `informational` means "inventory, no privesc claim."
- `severity ∈ {critical, high, medium, low, info}` — CVSS v3.1 base-aligned. Cap at serialization: `confirmed` can carry `critical..info`; `candidate` caps at `high` (never `critical`); `informational` caps at `low`.
- `confidence ∈ {high, medium, low}` — the detector's own estimate of oracle quality, independent of severity.

This is strictly a superset of PEASS-ng's color legend (red-on-yellow → `confirmed high/critical`; plain red → `candidate high`) and of PrivescCheck's severity field (just add `verdict` + `confidence`). Supports ADR-005 schema in S6.

---

## Q2 — Effective-rights ACL evaluation on Windows

**Authoritative algorithm.** MS-DTYP §2.5.3.2 "Access Check Algorithm Pseudocode" [5] is the normative pseudocode. Core behavior:

1. Walk ACEs in listed order; skip inherit-only ACEs.
2. For each ACE whose `Trustee SID ∈ Token's Groups+User`, apply its bits to the request mask.
3. A matching allow ACE **grants** its bits only if not already **denied**; a matching deny ACE denies **only bits not already granted** by an earlier allow ACE. Hence ACE order matters — Microsoft explicitly notes ordering can flip the outcome [6, 7].
4. If, at DACL exhaustion, any requested bit remains unresolved, access is **implicitly denied**.
5. Special cases: `NULL DACL` → full access; `empty DACL` → owner-only.

Canonical/preferred ordering per Microsoft [7]: explicit deny ACEs, explicit allow ACEs, inherited deny, inherited allow — this makes explicit denies effective. But raw DACLs on arbitrary objects **can be out of canonical order**, which is where allow-only substring checks (aranum's current Windows ACL approach — Codex §1 M5) get the wrong answer.

**BloodHound ACL edges.** The authoritative edge docs live under `bloodhound.specterops.io/resources/edges/` [8–10]. Each edge (`GenericAll`, `WriteDacl`, `WriteOwner`, `AddSelf`, etc.) has an "Abuse Info" section and crucially an **effective-rights traversal rule**: BloodHound ingests the raw DACL, expands group SIDs to their effective members at collection time, then emits one edge per `(principal → target)` pair where the walker's AccessCheck decides the pair is actually allowed. BloodHound does **not** short-circuit on substring matches; its graph is only useful because of the real walk.

**AccessCheck (the Win32 API).** `AccessCheck()` in `advapi32.dll` is the primitive the kernel uses. From PowerShell, the practical options are:

- `.NET System.Security.AccessControl` — specifically `FileSystemSecurity`, `RegistrySecurity`, `CommonObjectSecurity.GetAccessRules()`. Convenient but **does not evaluate against an impersonation token** out of the box; it returns the rules, and you implement the walk yourself.
- `Get-Acl` + token-aware extension via `AuthorizationRuleCollection` — same gap.
- P/Invoke `AccessCheck()` — the correct primitive if you need "would *this* caller get *this* access" evaluated by the kernel itself.

**Recommendation.** `aranumtoolkit/lib/EffectiveRights.psm1` (S3) MUST:

1. Call `AccessCheck()` via P/Invoke against the current process token (or an impersonation token when evaluating for another principal). Do **not** rely on `.GetAccessRules().Access == Allow` substring scans — that is what every allow-only script in the current tree does, and it is what Codex §1 M5 flagged.
2. Expand group SIDs in the ACL via `LookupAccountSid` / `NTAccount.Translate` before deciding which ACEs apply.
3. Honor canonical and non-canonical ACE order per MS-DTYP §2.5.3.2.
4. Produce per-principal effective-rights records so the caller can render `(principal, target, right-set)` tuples for the finding provenance.

BloodHound's CollectionMethods already encode (2)+(3); porting the Go routine from `SharpHoundCommon` is a shorter path than re-deriving. The S3 sprint should reference BloodHound's `ACLProcessor.cs` as the baseline.

---

## Q3 — ADCS ESC1-8 exploit prerequisites

Primary source: **"Certified Pre-Owned: Abusing Active Directory Certificate Services"** — SpecterOps whitepaper (Will Schroeder + Lee Christensen, 2021) [11]. Companion Black Hat 2021 handout [12]. Certify toolkit docs under GhostPack [13].

Prerequisites per class (summarizing the whitepaper; abbreviated for the subset Codex §1 M6 flagged):

| ESC | Core misconfiguration | Must-verify prerequisites (NOT currently checked by aranum) |
|---|---|---|
| **ESC1** | Low-privileged enrollment + `ENROLLEE_SUPPLIES_SUBJECT` (`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` on `msPKI-Certificate-Name-Flag`) | Template **Published** on at least one CA (`certificateTemplates` on `pKIEnrollmentService` CA object); EKU includes Client Authentication (`1.3.6.1.5.5.7.3.2`), Smart Card Logon, PKINIT Client Authentication, or Any Purpose (`2.5.29.37.0`); current-user has `Certificate-Enrollment` extended right on the template; manager-approval **off**; RA-signature count = 0. |
| **ESC2** | Any Purpose / no EKU + enrollee enroll rights | Same template-published + enrollment-reachable checks as ESC1; must verify manager-approval **off** and signature-count = 0 (else candidate not confirmed). |
| **ESC4** | Writable template permissions (attacker can convert the template to ESC1) | Current user has `WRITE_DACL`, `WRITE_OWNER`, `GenericAll`, or `Certificate-Enrollment` grant + `WriteProperty` on the template object — **with effective-rights evaluation**, not substring. Template need not currently be published; attacker can publish it. |
| **ESC8** | NTLM relay to ADCS HTTP Web Enrollment | Web Enrollment role installed (`certsrv` virtual directory on the CA host); endpoint served over HTTP (or HTTPS *without* Extended Protection for Authentication); NTLM allowed on the IIS endpoint; no channel-binding tokens enforced. |

Certipy's `find` module [14] filters with `-enabled` (template published on at least one CA) and `-vulnerable` (ESC-match heuristics); community docs confirm `-enabled` prunes the "template exists but no CA publishes it" case — a precondition aranum's `Get-ADCSMisconfig.ps1` currently skips per Codex §1 M6.

**Recommendation.** `Get-ADCSMisconfig.ps1` (S3) MUST evaluate before emitting `confirmed`:

1. Template **Published** flag — enumerate `pKIEnrollmentService` objects under `CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=...` and intersect with the template DN.
2. Current-user **effective rights** on the template (needs S3 `EffectiveRights.psm1`); without `Certificate-Enrollment`, the finding is `candidate` not `confirmed`.
3. Manager-approval gate (`PEND_ALL_REQUESTS` in `msPKI-Enrollment-Flag`) — if set, cap at `candidate`.
4. RA-signature count (`msPKI-RA-Signature`) — if `>0`, cap at `candidate`.
5. For ESC8: HTTP vs HTTPS + EPA detection on the `certsrv` endpoint (reachability probe, no auth attempt).

---

## Q4 — Named-pipe impersonation (confirms Codex M7 inversion)

**Authoritative mechanic.** `ImpersonateNamedPipeClient()` in `namedpipeapi.h` [15]: "the named-pipe file system changes the thread of the calling process to start impersonating the security context of the last message read from the pipe." The companion conceptual doc [16] states: "only the **server end** of the pipe can call this function."

The threat model **inversion** in Codex §1 M7 is confirmed real:

- A privileged server with `SeImpersonatePrivilege` [17] that reads from a client → can impersonate that client. The server is the attacker in that direction only.
- A client with write access to an **existing server-owned pipe** cannot impersonate the server — Windows provides no such primitive. The client's handle to the server pipe gives them *write* on the pipe, nothing more.
- The real attack path is: **attacker owns the server end** of a new pipe + coerces a privileged client (SYSTEM service, authenticated user with a valuable token) to connect; now the attacker's server-side thread can call `ImpersonateNamedPipeClient` and ride the privileged client's token.

This is the Potato-family pattern (RottenPotato → JuicyPotato → RoguePotato → PrintSpoofer → PetitPotam-chained-to-NamedPipe). The pattern requires `SeImpersonatePrivilege` **in the attacker process**, not the victim.

**Recommendation.** `Get-NamedPipes.ps1` (S3) should split into three finding classes (ADR-005 to formalize names):

- `WIN-PIPE-INVENTORY` — pipe list + ACLs + current-token effective rights. `verdict: informational`.
- `WIN-PIPE-WRITABLE-SERVER-CANDIDATE` — the current principal can **create** a server pipe (always true for interactive users on the pipe namespace) AND holds or can gain `SeImpersonatePrivilege`. `verdict: candidate` — the coercion vector is not verified.
- `WIN-COERCION-CHAIN-COMPLETE` — the three prerequisites (current-user `SeImpersonatePrivilege` + reachable coercion vector + writable server-pipe namespace) all verified by local checks. `verdict: confirmed`.

The current `Get-NamedPipes.ps1` "writable client pipe = escalation" claim is removed outright.

---

## Q5 — PrintNightmare (CVE-2021-34527 / 34481) current state

**Authoritative registry pin.** KB5005652 [18] documents the **`RestrictDriverInstallationToAdministrators`** DWORD under `HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint`. Behavior:

- **Value = 1 OR absent OR blank** → admin-only driver install enforced (default on patched systems since the August 2021 updates). This overrides any Point-and-Print Restrictions GPOs.
- **Value = 0** → non-admin install re-enabled; Microsoft explicitly says this does not fully address CVE-2021-34481.
- Policy delivery: **after the October 2021 updates**, the "Limits print driver installation to Administrators" GPO writes the value; before that, deploy via Group Policy Preferences registry items. MSRC post confirms the behavioral flip [19].
- KB5005010 [20] is the earlier (July 2021) pass; the default was tightened progressively across these three KBs (5005010 → 5005033 → 5005652).

Patched-floor builds (per Microsoft's CVE mitigation table — operator should re-check for current patched-floor values before relying):

- Windows 10 1809+ and Server 2019+: patched after 2021-07-13 updates.
- Windows 11 / Server 2022: shipped already patched.
- Server Core: same KBs apply.

**Recommendation.** `Get-PrintNightmare.ps1` (S4) must read:

1. `[Environment]::OSVersion.Version.Build` → map to the 2021-07-13-or-later patched floor.
2. `HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint\RestrictDriverInstallationToAdministrators`.
3. `UpdatePromptSettings` + `NoWarningNoElevationOnInstall` (both signal downgrade of the prompt).

Emit `confirmed high/critical` **only** when `(build < patched-floor) OR (value == 0 explicitly set on a patched build)`. Everything else is `candidate` — missing policy on a patched build is **not** vulnerable (default is restrict). Current `Get-PrintNightmare.ps1` emits confirmed on missing policy regardless of build; Codex §1 M10 is correct.

---

## Q6 — Windows LAPS v2 encryption (CNG DPAPI / DPAPI-NG + GKDI)

**Authoritative docs.** Microsoft Learn "Windows LAPS concepts overview" [21], "Windows LAPS schema extensions reference" [22], and MS-ADA2 §2.66 "Attribute ms-LAPS-EncryptedPassword" [23].

Three attributes to distinguish (what `Get-LAPSPassword.ps1` must discriminate):

1. **Legacy LAPS** — `ms-Mcs-AdmPwd`. Cleartext in AD. Readable by any principal with the `All Extended Rights` control-access right on the OU. This is the pre-2023 Microsoft LAPS and its community predecessor. Still widely deployed.
2. **Windows LAPS (post-April 2023) — unencrypted.** `msLAPS-Password` — cleartext in AD. Protected by the standard confidential-attribute mechanism; readable by principals granted `Read` on the attribute via the LAPS policy ("Authorized to retrieve").
3. **Windows LAPS — encrypted.** `msLAPS-EncryptedPassword`. The payload is an opaque byte string: header (timestamp + size + reserved field, per MS-ADA2 §2.66) + a key-wrapped payload. The wrapping key is a **group key issued via the Group Key Distribution Protocol** (MS-GKDI) and the decryptor side uses **DPAPI-NG** (`NCryptUnprotectSecret`) to unwrap. The authorized decryptor is the principal configured in the LAPS policy ("Encrypted password principal"); the DC itself does NOT hold a DPAPI "backup master key" for the AD-side decryption — the AD side is a GKDI group key, bound to the configured authorized principal.

**Codex §8.3 wording.** Codex said "DPAPI backup key at the DC" is wrong — confirmed. The correct wording is: **CNG DPAPI (DPAPI-NG) against a GKDI-issued group key, keyed to the configured authorized security principal.** The DC participates in GKDI distribution; it is not the keyholder.

**Recommendation.** `Get-LAPSPassword.ps1` (S3/S4) must enumerate all three attributes and emit three distinct result-kinds:

- `WIN-LAPS-LEGACY-CLEARTEXT` — `ms-Mcs-AdmPwd` present + current user has extended-right read → `confirmed`.
- `WIN-LAPS-V2-CLEARTEXT` — `msLAPS-Password` present + current user authorized → `confirmed`.
- `WIN-LAPS-V2-ENCRYPTED` — `msLAPS-EncryptedPassword` present; decryption requires GKDI-bound principal. If current user is the authorized principal AND DPAPI-NG unwrap succeeds → `confirmed`. Otherwise → `candidate` (blob present, wrapping-key not available).

An LDAP-bind failure MUST be `error`, not `confirmed-clean` (Codex §1 M9 — `Get-LAPSPassword.ps1` currently converts the exception to "no LAPS-readable"). An authentication-reachable LDAP search that returns zero results is `completed` with `result_count: 0`, not `skipped`.

---

## Design impacts on PLAN-007 S2 / S3 / S4 / S6

- **S2 (OPSEC).** No research-driven changes; Q5 confirms missing LAPS policy on a patched build is default-safe — unrelated to OPSEC.
- **S3 (effective-rights ACL + named pipes + ADCS).** `EffectiveRights.psm1` must call `AccessCheck()` via P/Invoke (Q2). `Get-NamedPipes.ps1` threat-model split into three classes (Q4). `Get-ADCSMisconfig.ps1` must verify Published + enroll rights + manager-approval + RA-signature before `confirmed` (Q3).
- **S4 (candidate/confirmed semantics).** Adopt the three-field triplet `verdict + severity + confidence` (Q1). `Get-PrintNightmare.ps1` must build-gate the verdict (Q5).
- **S6 (ADR-005 contract).** Codify (Q1 triplet) + (Q2 effective-rights provenance in `evidence_public`) + (Q3 ADCS precondition list) + (Q4 three-class pipe schema) + (Q6 three-attribute LAPS schema) in the ADR.

Phase 3 complete. No open blockers for Phase 4.

---

## References

- [1] PEASS-ng: https://github.com/peass-ng/PEASS-ng
- [2] PrivescCheck: https://github.com/itm4n/PrivescCheck
- [3] CVSS v3.1 spec: https://www.first.org/cvss/v3.1/specification-document
- [4] EPSS model: https://www.first.org/epss
- [5] MS-DTYP §2.5.3.2 Access Check Algorithm: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/4f1bbcbb-814a-4c70-a11e-2a5b8779a6f9
- [6] How DACLs Control Access: https://learn.microsoft.com/en-us/windows/win32/secauthz/how-dacls-control-access-to-an-object
- [7] Order of ACEs in a DACL: https://learn.microsoft.com/en-us/windows/win32/secauthz/order-of-aces-in-a-dacl
- [8] BloodHound GenericAll: https://bloodhound.specterops.io/resources/edges/generic-all
- [9] BloodHound WriteDacl: https://bloodhound.specterops.io/resources/edges/write-dacl
- [10] BloodHound WriteOwner: https://bloodhound.specterops.io/resources/edges/write-owner
- [11] Certified Pre-Owned (whitepaper PDF): https://specterops.io/assets/resources/Certified_Pre-Owned.pdf
- [12] Black Hat USA 2021 handout: https://i.blackhat.com/USA21/Wednesday-Handouts/us-21-Certified-Pre-Owned-Abusing-Active-Directory-Certificate-Services.pdf
- [13] GhostPack Certify docs: https://docs.specterops.io/ghostpack-docs/Certify.wik-mdx/4-escalation-techniques
- [14] Certipy (ly4k): https://github.com/ly4k/Certipy
- [15] ImpersonateNamedPipeClient API: https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient
- [16] Impersonating a Named Pipe Client: https://learn.microsoft.com/en-us/windows/win32/ipc/impersonating-a-named-pipe-client
- [17] Impersonate a client after authentication (policy): https://learn.microsoft.com/en-us/windows/device-security/security-policy-settings/impersonate-a-client-after-authentication
- [18] KB5005652 (RestrictDriverInstallationToAdministrators): https://support.microsoft.com/en-us/topic/kb5005652-manage-new-point-and-print-default-driver-installation-behavior-cve-2021-34481-873642bf-2634-49c5-a23b-6d8e9a302872
- [19] MSRC Point-and-Print default-behavior change: https://msrc.microsoft.com/blog/2021/08/point-and-print-default-behavior-change
- [20] KB5005010 (restricting driver install): https://support.microsoft.com/en-us/help/5005010
- [21] Windows LAPS concepts overview: https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview
- [22] Windows LAPS technical reference: https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-technical-reference
- [23] MS-ADA2 §2.66 ms-LAPS-EncryptedPassword: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada2/b6ea7b78-64da-48d3-87cb-2cff378e4597
