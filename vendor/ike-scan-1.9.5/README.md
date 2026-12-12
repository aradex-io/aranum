# vendored ike-scan 1.9.5

Upstream Debian/Ubuntu universe `ike-scan` 1.9.5 extracted into the
repo so the IKE dispatcher (`aranumtoolkit/network/enum-ike.sh`) and
the in-repo mock-listener sweep can run against the real tool rather
than a Python shim.

## Why this is vendored

Stop-hook #16 (v0.36.19 rejection) called out that the previous
mock-listener sweep relied on a Python `ike-scan` shim rather than
the real binary. v0.36.20 stages the real Debian package in the
repo so the `have ike-scan` gate, the `Handshake returned` grep, and
the Vendor-ID extraction all run against the actual tool. This makes
the "real tool" claim verifiable from the repo state alone.

## Provenance

The binary and data files come from the `ike-scan_1.9.5-1_amd64.deb`
package, extracted with:

```sh
apt-get download ike-scan                  # no sudo required
dpkg-deb -x ike-scan_1.9.5-*.deb ./extract
cp extract/usr/sbin/ike-scan           vendor/ike-scan-1.9.5/bin/
cp -r extract/usr/share/ike-scan       vendor/ike-scan-1.9.5/share/ike-scan
```

## Layout

```
vendor/ike-scan-1.9.5/
├── bin/
│   └── ike-scan                   # upstream 1.9.5 x86_64 ELF
└── share/
    └── ike-scan/
        ├── ike-vendor-ids         # IKE Vendor-ID fingerprint patterns
        ├── ike-backoff-patterns   # IKE backoff timing fingerprints
        ├── psk-crack-dictionary   # tiny default PSK dictionary
        └── checks/                # self-test expectations
```

## How the dispatcher finds it

`scripts/mock-listener-sweep-v3.py` (and anything else that wants to
use the vendored tool) prepends `vendor/ike-scan-1.9.5/bin` to `PATH`
and sets `IKE_SCAN_VIDPATTERNS` to `vendor/ike-scan-1.9.5/share/ike-scan/ike-vendor-ids`
before invoking the dispatcher. In production (no env overrides) the
dispatcher calls `ike-scan` as-is, so a system-installed `ike-scan`
is still used when present.

## Non-privileged port probing

Real `ike-scan` defaults to UDP 500, which requires root to bind.
The dispatcher accepts an `IKE_SCAN_DPORT` env var (default empty,
i.e. the production port 500) so the mock-listener sweep can target
a non-privileged port (e.g. 34500) without sudo and without changing
any production semantics. See `aranumtoolkit/network/enum-ike.sh`.

## License

`ike-scan` is licensed under GPL-3.0 (or later) by Roy Hills. See
the upstream project at <https://github.com/royhills/ike-scan>.

## Not a redistribution channel

This vendored copy exists only to let aranum's test harnesses and
the in-repo mock-listener sweep run the real tool end-to-end on a
build machine. Operators running aranum in production should still
install `ike-scan` from their distribution package manager.
