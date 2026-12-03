# CLI walkthrough + UX findings — aranum (03DEC2026)  [PLAN-003 S5]

Manual walkthrough of every `aranum` subcommand on `main` @ `919ff52` (post S1–S4).
Raw captures: `docs/test-strategy/raw/cli-walkthrough/`. Method: ran top-level help,
`version`/`--version`, every `<subcmd> --help`, `sweep --dry-run`, and error cases.

## What's already good (no change)
- `aranum sweep --help` is cleanly grouped (credentials / access controls / **gated
  recursion off-by-default**); every documented flag is real (S4 cross-check).
- Error UX is clear: `[!] unknown command: frobnicate` + usage; `[!] --propagate cannot
  be combined with --dry-run`; argparse usage on bad `--input-kind`.
- `aranum version` and `aranum --version` agree (`aranum 0.34.0 (v0.34.0-41-g919ff52)`).
- Subcommands all have help; the sweep is listed with a one-line description.

## Findings (Phase-1 inventory)
| ID | Type | Evidence (measured) | Relevance | Lane |
|----|------|---------------------|-----------|------|
| **W-1** | UX + minor info-leak | `aranum <subcmd> --help` is inconsistent: bash-backed `run`/`iter`/`bulk-linux`/`ssh-triage` print `Usage: /srv/share/dev/aranum/aranumtoolkit/network/<script>.sh …` (absolute install path + raw script name), while builtins show `Usage: aranum dashboard …`. Leaks the local layout; inconsistent program name. | 3 | now S5 |
| **W-2** | UX / discoverability | Top-level `aranum`/`--help` **Examples** list `run`/`iter`/`dashboard` but omit the new flagship **`sweep`**; a new user doesn't see the one-command path in the examples. | 3 | now S5 |
| **W-3** | expected (not S5) | `VERSION` is `0.34.0`; a minor's worth of new capability (sweep S1–S4) is unreleased. | — | release (goal item 4): bump to `0.35.0` |
| **W-4** | cosmetic (document-and-move-on) | `--creds /dev/null` reports `creds file not found` though the special file exists; only affects a non-regular-file path an operator is unlikely to pass. | 1 | document-and-move-on |

**Out of scope (declared):** reorganizing the whole top-level help layout, renaming
flags, or adding new enumeration capability — cosmetic churn / scope creep (VALUE GATE).

## Triage → S5 implementation (W-1, W-2)
- **W-1:** give every `aranum <subcmd> --help` a consistent `aranum <subcmd>` program
  name and **no absolute path**. For the bash dispatch scripts, their `usage()` should
  use `${ARANUM_PROG:-aranum <name>}` (or basename), and `aranum.py` sets
  `ARANUM_PROG="aranum <subcmd>"` when forwarding. For the python-backed ones, set
  argparse `prog="aranum <subcmd>"` where the wrapper controls it. No behavior change.
- **W-2:** add a `sweep` example to the top-level help Examples, e.g.
  `aranum sweep 10.0.0.0/24 --creds creds.txt -o out   # discover → enumerate → report`,
  and note it is the recommended one-command path.
- Exit: both fixed, `aranum <subcmd> --help` shows no absolute path and a consistent
  prog name; the top-level help shows a sweep example; `make test` green. Then PR/merge.
