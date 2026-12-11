# Usage

Use the top-level CLI:

```bash
python3 ./aranum.py run scan.xml --session-name acme -report
python3 ./aranum.py iter --session-name acme
python3 ./aranum.py dashboard --session-name acme
python3 ./aranum.py sweep 10.10.0.0/24 --creds creds.txt --with-battery --output ./sweep-out
python3 ./aranum.py sweep hosts.txt --input-kind list --creds creds.txt --propagate --lockout-threshold 5 --max-waves 4 --output ./sweep-out
```

For a live run with keyboard control, pass `--interactive` through to
`auto-enum.sh` (see **README → Interactive run UX**): `<Enter>` prints the
current task, `s` skips to the next task, `q` stops the reader, `h`/`?`
prints the keybinding reminder. A machine-readable snapshot lives at
`$output/.aranum-status.json` at every state transition.

The first sweep performs discovery, OS-aware credentialed access, the read-only
Linux battery, and the shared report chain. The second opts into lockout-aware,
wave-based propagation of operator-supplied credentials; harvested credentials
remain evidence-only unless the separate `--propagate-harvested` gate is added.

If `--session-name` is omitted, `aranum.py` creates a date-based session under:

```text
outputs/<session>/
  raw/       raw scanner, dispatcher, and service output
  inputs/    derived inputs: etc-hosts entries, usernames, loot, Burp scope
  reports/   report.md/html/json plus dashboard files
```

Framework code lives in `aranumtoolkit/`. Self-contained tools live in
`standalones/`.
