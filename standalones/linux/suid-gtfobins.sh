#!/usr/bin/env bash
# suid-gtfobins.sh — find SUID/SGID binaries and flag known-exploitable ones.
# Uses an offline GTFOBins list (subset, kept current as of 2026-05).

set -u

# Curated subset of GTFOBins SUID-exploitable binaries.
# DATA-PROVENANCE (see aranumtoolkit/docs/DATA-SOURCES.md):
#   dataset: gtfobins-suid-subset
#   source:  https://gtfobins.github.io/ (function=suid)
#   updated: 2026-05
GTFO_SUID="aa-exec ash awk base32 base64 bash busybox bzip2 cat chmod chown chroot cp csh cut date dash dd diff dmsetup docker easy_install ed emacs env eqn expand expect file find flock fmt fold gawk gdb git grep gzip head ionice jjs jq journalctl ksh ksshell ld.so less ln logsave lualatex luatex lwp-download make man mawk more mount mv nano nice nmap node nohup numfmt openvpn paste perl pico pip pr ptx pwsh python rbash readelf rev rlwrap rpm rsync rtorrent run-mailcap rvim screen script sed setarch setfacl setlock sftp shuf socat soelim sort split ssh ssh-keygen ssh-keyscan start-stop-daemon stdbuf strace strings sysctl systemctl tac tail taskset tclsh tdbtool tee telnet tftp tic time timeout tmux top ul unexpand uniq unshare update-alternatives uudecode uuencode vi view vigr vim vimdiff w3m watch wget whois wish xargs xelatex xetex xmodmap xmore xxd xz yash zip zsoelim zsh zstd"

echo "Scanning for SUID/SGID binaries (excluding common safe paths)..."
echo
echo "=== SUID binaries ==="
# F-02: SUID lane — surfaces -perm -4000 only, so SGID binaries don't contaminate
# the GTFObins SUID checklist (GTFObins has a separate function=sgid namespace).
find / -xdev -perm -4000 -type f \
    -not -path '/snap/*' \
    -not -path '/usr/lib/snapd/*' \
    -printf '%M %u %g %p\n' 2>/dev/null | sort -u | while read -r line; do
    BIN_PATH=$(echo "$line" | awk '{print $NF}')
    OWNER=$(echo "$line" | awk '{print $2}')
    NAME=$(basename "$BIN_PATH")
    if echo " $GTFO_SUID " | grep -qiw "$NAME"; then
        printf "\033[1;32m[+] %s\033[0m  -> https://gtfobins.github.io/gtfobins/%s/#suid\n" "$line" "$NAME"
    elif [[ "$OWNER" = "root" ]]; then
        # F-01: unknown-SUID callout. A root-owned SUID binary not on any
        # GTFObins list is still a privesc candidate: it's often a custom in-
        # house tool whose argument handling, env trust, or exec() paths have
        # never been audited. Surface it so the operator inspects it.
        printf "\033[1;33m[?] unknown-SUID (root-owned): %s\033[0m  -> inspect: file %s; ltrace -f %s; strings %s | grep -E 'system|exec|setuid'\n" \
            "$line" "$BIN_PATH" "$BIN_PATH" "$BIN_PATH"
    else
        echo "    $line"
    fi
done

echo
echo "=== SGID binaries ==="
# F-02: SGID lane. GTFObins SUID lookups are not valid here; some binaries
# overlap (e.g. awk via SGID+GTFObins SUID path) but the exploit primitive is
# different, so operator triages these separately.
find / -xdev -perm -2000 -type f \
    -not -perm -4000 \
    -not -path '/snap/*' \
    -not -path '/usr/lib/snapd/*' \
    -printf '%M %u %g %p\n' 2>/dev/null | sort -u | while read -r line; do
    echo "    $line"
done

echo
echo "Note: also check the binary's resolved target (file <path>) — sometimes a"
echo "      shell wrapper around a vulnerable interpreter is the actual sink."
