#!/usr/bin/env bash
# enum-winrm.sh — WinRM enumeration / cred validation.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/_lib.sh"
parse_common_args "$@" || exit 1
log "winrm: $(wc -l < "$TARGETS") targets -> $OUT"

IPS=$(ips_only "$TARGETS")

if have nxc || have netexec; then
    NXC=$(command -v nxc || command -v netexec)
    NXC_ARGS=()
    nxc_creds_array NXC_ARGS

    # nxc 1.5.1+ no longer accepts `-` for stdin — it reads a file-of-targets
    # as a positional arg, and a `-` literal is treated as "no target given".
    # Stage IPS to a temp targets file and pass that.
    nxc_ips_file="$(mktemp)"
    printf '%s\n' "$IPS" > "$nxc_ips_file"

    log "nxc winrm (cred check)"
    "$NXC" winrm "$nxc_ips_file" "${NXC_ARGS[@]}" > "$OUT/nxc_winrm.txt" 2>&1 || true

    if [ -n "${ENUM_USER:-}" ]; then
        log "nxc winrm -x 'whoami /priv' (priv enumeration on accepting hosts)"
        "$NXC" winrm "$nxc_ips_file" "${NXC_ARGS[@]}" \
            -x 'whoami /priv && whoami /groups && hostname' \
            > "$OUT/nxc_winrm_whoami.txt" 2>&1 || true
    fi

    rm -f "$nxc_ips_file"
else
    miss "nxc/netexec not installed"
fi

# evil-winrm test for hosts that NXC reports +
if have evil-winrm && [ -n "${ENUM_USER:-}" ]; then
    log "evil-winrm: skipping auto-spawn (interactive). Successful hosts in $OUT/nxc_winrm.txt"
    echo "Hint: evil-winrm -i <ip> -u $ENUM_USER -p $ENUM_PASS" >> "$OUT/_hints.txt"
fi

log "winrm dispatcher done."
