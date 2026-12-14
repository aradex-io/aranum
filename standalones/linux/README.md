# Linux standalone enumeration helpers

The scripts in this directory are read-only enumeration helpers for authorized
testing. Most can still be run directly; the recursive sweep reuses selected helpers
through the Linux battery rather than changing their standalone defaults.

## Sweep credential-evidence producers

`creds-hunt.sh` identifies credential-like content in readable artifacts, and
`key-harvest.sh` performs bounded extraction of complete readable private-key blobs.
Inside the battery they feed structured records to the sweep harvester. The harvester
validates those records, stores secret material in the local mode-600 store, redacts it
from ordinary artifacts, and treats every host-sourced credential as untrusted evidence
by default.

Use `--with-battery` on `aranum sweep`, `aranum local`, or
`aranumtoolkit/network/bulk-enum-linux.sh`; it is the intended entry point for this
integrated battery. The flag is opt-in, and the scripts do not write harvested material
to the enumerated host.

## Exit codes

When a collector runs under `standalones/wrap-collector.sh`, its exit code decides the `status` in
the `[RESULT]` record: `0` is `completed` (including "nothing found" and a measured negative such as
"user namespaces are blocked"), `77` is `skipped_not_applicable` (the check does not apply to this
host, so no verdict was produced), and any other code is `error`.

Collectors that exit `77`, and when:

| Collector | Exits 77 when |
| --- | --- |
| `apt-source-check.sh` | `apt-get` is absent (not a Debian-family host) and no `ARANUM_APT_ROOT` is given |
| `capabilities-enum.sh` | `getcap` is not installed (it used to exit `1`, which the wrapper would record as `error`) |
| `container-detect.sh` | no container marker is found |
| `io-uring-check.sh` | the kernel is older than 5.1 (no io_uring) |
| `namespaces-check.sh` | `unshare` is missing, so the userns probe cannot run |
| `overlayfs-check.sh` | the kernel is not an Ubuntu `5.15.0-*-generic` or `6.2.0-*-generic` build, the only series the check can judge, so there is no verdict |
| `proc-hardening-check.sh` | no sysctl under `/proc/sys` is readable |
| `looney-check.sh` | the glibc version cannot be determined |
| `pwnkit-check.sh` | `pkexec` is absent, or present without the setuid bit |

`creds-hunt.sh` (bare mode), `juicy-files-hunt.sh`, `sudo-enum.sh` and `imds-check.sh` end in an
explicit `exit 0`: a clean run is `completed` even when the last test or `grep` in the script found
nothing (they used to exit `1` in that case, which the wrapper would record as `error`).
