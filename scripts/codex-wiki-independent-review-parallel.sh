#!/usr/bin/env bash
# codex-wiki-independent-review-parallel.sh — parallel-batch per-page content
# review by Codex (independent reviewer). Fans codex exec 8-wide so the full
# 57-page queue for v0.36.21 completes in roughly 10-15 wall-clock minutes
# instead of the ~45min a serialized run would take.
#
# Rubric and prompt match scripts/codex-wiki-independent-review.sh (the
# in-repo stop-hook-16 baseline). Output lands at /tmp/codex-out/wiki-<svc>.md.
set -uo pipefail

REPO="/srv/share/dev/aranum"
OUT="/tmp/codex-out"
QUEUE_FILE="${1:-/tmp/wiki-queue.txt}"
CONCURRENCY="${CONCURRENCY:-8}"

mkdir -p "$OUT"
cd "$REPO" || exit 1

run_one() {
    local svc="$1"
    local page="$REPO/wiki/$svc.md"
    local dispatcher="$REPO/aranumtoolkit/network/enum-$svc.sh"
    local out="$OUT/wiki-$svc.md"
    [ -f "$page" ]       || { echo "SKIP $svc (no page)"; return; }
    [ -f "$dispatcher" ] || { echo "SKIP $svc (no dispatcher)"; return; }
    [ -s "$out" ]        && { echo "DONE $svc  $(wc -c < "$out")B"; return; }

    local prompt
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

    codex exec \
        -m gpt-5.6-sol \
        -c model_reasoning_effort=xhigh \
        --sandbox read-only \
        --skip-git-repo-check \
        --output-last-message "$out" \
        "$prompt" < /dev/null > "$OUT/log-$svc.txt" 2>&1
    if [ -s "$out" ]; then
        echo "OK   $svc  $(wc -c < "$out")B"
    else
        echo "ERR  $svc"
    fi
}
export -f run_one
export REPO OUT

cat "$QUEUE_FILE" | xargs -I {} -P "$CONCURRENCY" bash -c 'run_one "$@"' _ {}
echo "--- all done ---"
