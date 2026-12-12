#!/usr/bin/env bash
# codex-wiki-independent-review.sh — independent per-page content review by Codex.
#
# Stop-hook #16 said the Goal-3 pass was circular because the audit tool
# wrote the strings it later checked for. This launches an independent
# reviewer (Codex / gpt-5.6-sol at xhigh reasoning) that sees ONLY:
#   1. the wiki page body
#   2. the matching dispatcher source
#   3. a rubric asking for honest content gaps an operator would hit
# and writes a structured markdown verdict to /tmp/codex-out/wiki-<svc>.md.
#
# Runs non-interactively via file-handoff (CLAUDE.md codex delegation rule).
set -uo pipefail

REPO="/srv/share/dev/aranum"
OUT="/tmp/codex-out"
mkdir -p "$OUT"
cd "$REPO" || exit 1

# Pick a representative sample — one page per CVE-touching dispatcher plus
# the ten biggest pages by byte count.  79 is too many for a single review
# window; this sample is wide enough to break the circularity argument.
SAMPLE=$(cat <<'EOF'
activemq
mssql
mongo
ldap
kerberos
smb
http
ssh
redis
rdp
rabbitmq
docker
kubernetes
elastic
vault
jenkins_placeholder_dropped
oracle
mysql
postgres
nfs
slp
ipp
radius
ssh
jmx
EOF
)

# Build a per-service prompt file and launch codex per page in sequence.
# Keep payload small per call; the model gets the whole wiki page and
# dispatcher so the review is grounded.
for svc in $(echo "$SAMPLE" | sort -u); do
    page="$REPO/wiki/$svc.md"
    dispatcher="$REPO/aranumtoolkit/network/enum-$svc.sh"
    [ -f "$page" ] || continue
    [ -f "$dispatcher" ] || continue
    out="$OUT/wiki-$svc.md"
    [ -f "$out" ] && continue

    prompt="You are an independent security-tooling reviewer. You have two
files: a wiki page that an operator reads before triaging this service,
and the dispatcher script (bash) that aranum actually runs against the
service. Your job is to tell me where the wiki page is wrong, stale,
underspecified, or misleading for an operator who is relying on it.

The wiki page is at:  $page
The dispatcher source at:  $dispatcher

Both are plain files in this read-only workspace — read them fully.

Rubric (produce a short markdown writeup with these sections):

1. **Overall grade**: CLEAN / MINOR-GAPS / UNDERSPECIFIED / WRONG — one
   of those four words, no softening.
2. **Specific content gaps** (one bullet per gap): each should name a
   dispatcher behaviour the wiki page does NOT reflect, OR a wiki claim
   that the dispatcher does NOT actually do. Cite line numbers.
3. **CVE / version coverage**: the dispatcher references CVEs and
   version families; the wiki should name them. Which of the
   dispatcher's CVE refs are absent from the wiki?
4. **Operator-first readability**: does the \"Quick wins\" section
   actually help an operator decide what to try next? If not, what is
   the specific missing step?
5. **Top 1-3 edits** you would apply: concrete one-line edits with the
   target location on the wiki page.

Do not propose format changes or restamp-style edits. Do not suggest
copying raw hit/miss strings into the page — that's the circular
anti-pattern. Focus on content accuracy and decision-support for an
operator."

    # Use the CLAUDE.md codex-delegation incantation.
    codex exec \
        -m gpt-5.6-sol \
        -c model_reasoning_effort=xhigh \
        --sandbox read-only \
        --skip-git-repo-check \
        --output-last-message "$out" \
        "$prompt" < /dev/null > "$OUT/log-$svc.txt" 2>&1 &
    pid=$!
    # Serialize: wait for this one before firing the next so we don't
    # saturate the API. Total ~24 reviews × ~45s = ~18 min upper bound.
    wait "$pid"
    [ -s "$out" ] && echo "OK  $svc  $(wc -c < "$out")B" || echo "ERR $svc"
done
echo "--- all done ---"
