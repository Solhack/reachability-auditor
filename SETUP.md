# Reachability Auditor — Setup & Usage

This is the operator's guide: prerequisites, every configuration key, how to run
the offline demo, how to run it in GitHub Actions, the full
CLI reference, and troubleshooting.

For *what it is and why*, see [README.md](README.md). For *how the pieces fit*,
see [ARCHITECTURE](#architecture) at the bottom of this file.

---

## 1. Prerequisites

- **Python 3.10+** (uses `X | None` type syntax and `match`-free stdlib only).
- **Zero third-party dependencies.** The whole project (and the shared
  `freehold/` package) is stdlib-only by design, so it runs in GitHub Actions
  with nothing installed.
- **Optional, for real verdicts:** a headless LLM CLI (`claude` or `gemini`)
  on `PATH`. Without one you must pass `--dry-run` (deterministic verdicts) or
  the verifier returns `UNCERTAIN`.
- **Optional, for real filings:** a GitHub token (see
  [GitHub authentication](#6-github-authentication--permissions)).

> The offline demo needs **no network and no API key**. That's the fastest way
> to see it work.

---

## 2. Install

No install step. Clone/copy the repo and run from the project directory:

```bash
cd reachability-auditor
cp config.example.txt config.yaml
```

If you omit `config.yaml`, the project falls back to `config.example.txt`, but
copying it lets you edit settings without touching the template.

`main.py` bootstraps `sys.path` so it works from anywhere:

```bash
python reachability-auditor/main.py demo --offline --dry-run   # run from repo root
```

---

## 3. Quick start (offline demo)

```bash
cd reachability-auditor
python main.py demo --offline --dry-run
```

What you'll see:

```
auditor owner/shop-service: 3 deps from requirements.txt
auditor owner/shop-service: 2 candidate advisories >= floor
auditor GHSA-demo-1111-aaaa: 3 symbols -> 3 call sites, 4 entrypoints
notify filing issue: [REACHABLE] GHSA-demo-1111-aaaa in pyaml-lite — ...
auditor GHSA-demo-2222-bbbb: 1 symbols -> 2 call sites, 4 entrypoints
auditor GHSA-demo-2222-bbbb: NOT_REACHABLE (not filed)
auditor owner/analytics-api: 2 deps from requirements.txt
auditor owner/analytics-api: 0 candidate advisories >= floor
auditor poll complete: 2 advisories, 1 issues filed
```

**The money shot:** of two advisories, exactly one is filed — the one whose
vulnerable symbol is reachable from an HTTP route. The other is suppressed as
dead code. Inspect the filed issue:

```bash
# the only connector write, recorded for replay:
cat state/github-outbox.jsonl | python -m json.tool   # (one JSON object per line)
```

To wipe demo state and start clean:

```bash
rm -rf state
```

---

## 4. CLI reference

```
python main.py <command> [options]

Commands:
  poll        One full cycle: dep-map -> OSV -> prefilter -> verify -> file.
  sweep       Daily: re-scan open findings, comment if a verdict changed.
  verify-one  Verify a single advisory against a single repo checkout.
  demo        Offline, dry-run replay of the whole pipeline on fixtures.

Options:
  --config PATH     Use a specific config file (default: ./config.yaml or
                    ./config.example.txt).
  --offline         No network. Connector calls are recorded to
                    state/github-outbox.jsonl instead of sent.
  --dry-run         No LLM. Deterministic, rule-based verdicts (no key needed).
  --repo PATH       (verify-one) Path to the repo checkout to scan.
  --advisory ID     (verify-one) Advisory id from fixtures to verify.
```

`demo` implies both `--offline` and `--dry-run`.

### Examples

```bash
# offline replay (no network, no key)
python main.py demo --offline --dry-run

# hourly cron, real network + real LLM + real filings
python main.py poll

# dry-run a real poll (real OSV, real repo, but deterministic verdicts)
python main.py poll --offline --dry-run

# verify one advisory against one checkout and print the verdict JSON
# (add --dry-run for a deterministic verdict with no LLM; add --offline to
#  avoid an OSV call when the advisory is taken from fixtures)
python main.py verify-one \
    --repo fixtures/owner__shop-service \
    --advisory GHSA-demo-1111-aaaa \
    --dry-run --offline
```

`verify-one` prints the machine-readable verdict to stdout and exits; it does not
file anything. Example output:

```json
{
  "advisory_id": "GHSA-demo-1111-aaaa",
  "verdict": "REACHABLE",
  "confidence": 0.86,
  "call_chain": [
    {"file": "app.py", "line": 15, "symbol": "http route", "role": "entrypoint"},
    {"file": "app.py", "line": 19, "symbol": "load_payload", "role": "sink"}
  ],
  "missing_information": [],
  "one_paragraph_reasoning": "The vulnerable symbol is invoked at app.py:19 ...",
  "exploitability": {
    "exploit_maturity": "unknown",
    "in_kev": false,
    "epss_score": null,
    "public_poc": false,
    "cvss_score": null,
    "cwe_ids": [],
    "matched_cves": []
  }
}
```

---

## 5. Configuration reference (`config.yaml`)

The loader is a **safe YAML subset** (no PyYAML): top-level keys, one level of
nesting, `#` comments, scalars (`str`/`int`/`float`/`bool`/`null`), inline lists
`[a, b]`, and block lists (`- item`). Tabs are rejected as indentation. Values of
the form `${ENV_VAR}` are expanded from the environment, so secret-adjacent
values can stay out of the file. Anything more exotic fails loudly rather than
being silently misread.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `state_dir` | str | `state` | Where `advisories.db`, `findings.db`, logs, and the offline outbox live. Resolved relative to the project dir. |
| `repo_cache_dir` | str | `state/lockfiles` | *Reserved.* Present in the template for cached dep graphs; not yet read by the code. |
| `checkout_dir` | str | `/repo` | Where target repos are checked out. In dev, falls back to `fixtures/<owner__repo>` when this path doesn't exist. |
| `watch.repos` | list | `[]` | Repos to audit (`owner/name`). **Only these are ever touched.** |
| `watch.ecosystems` | list | `[py, npm, go]` | Which dependency ecosystems to poll. |
| `watch.severity_floor` | str | `high` | Minimum severity to consider: `low` < `medium`/`moderate` < `high` < `critical`. |
| `watch.max_repos_per_run` | int | `3` | *Reserved/informational.* In the template; not yet enforced in code. |
| `poll.osv_api` | str | `https://api.osv.dev/v1` | OSV endpoint. |
| `poll.window_hours` | int | `6` | *Reserved.* OSV per-package queries currently rely on OSV's own freshness rather than this window. |
| `poll.max_advisories_per_run` | int | `40` | Cap on advisories processed per run (**enforced**). |
| `exploitability.enabled` | bool | `true` | Enables live EPSS/KEV enrichment outside offline mode. |
| `exploitability.epss` | bool | `true` | Queries FIRST EPSS for matched CVEs. |
| `exploitability.cisa_kev` | bool | `true` | Queries CISA Known Exploited Vulnerabilities. |
| `exploitability.timeout_s` | int | `12` | Timeout for each exploitability source. |
| `reach.source_globs` | list | `[*.py, *.js, *.ts, *.go]` | File patterns treated as source for the call-site scan. |
| `reach.ignore_dirs` | list | `[node_modules, .git, ...]` | Directories never scanned. |
| `verify.backend` | str | `auto` | `auto` \| `claude` \| `gemini`. `auto` uses whichever CLI is on `PATH`. |
| `verify.model` | str/null | `null` | Optional model override for the CLI. |
| `verify.timeout_s` | int | `180` | LLM call timeout. |
| `verify.min_confidence_to_file` | float | `0.55` | A `REACHABLE` verdict below this confidence is downgraded to `UNCERTAIN` (and not filed). |
| `connector.github.base_url` | str | `https://api.github.com` | GitHub REST API URL. `--offline` ignores it and uses the outbox. |
| `connector.github.repo` | str | *(required)* | The one triage repo issues are filed into. |
| `connector.github.scopes` | list | `[issues:write]` | Deny-by-default allowlist of connector scopes. |

---

## 6. GitHub authentication & permissions

The agent reads `GITHUB_TOKEN` or `GH_TOKEN` from the environment and never
accepts credentials as function arguments. In GitHub Actions, grant only the
permissions needed by the workflow. Calls requesting a scope outside the
configuration allowlist raise `ScopeDenied` before network I/O.

This project holds exactly one scope:

```yaml
connector:
  github:
    scopes:
      - issues:write
```

- **Read-only against the scanned repo.** It only reads files; it never
  writes, builds, or executes repo content.
- **Write-only into the triage repo.** The single write is opening an issue on
  `connector.github.repo`.

To go live, set:

```yaml
connector:
  github:
    base_url: "https://api.github.com"
    repo: you/security-triage
    scopes: [issues:write]
```

With `--offline` every call is recorded to
`state/github-outbox.jsonl` — the demo replay.

---

## 7. Exploitability context

Every verdict includes bounded exploitability metadata alongside reachability
evidence:

- CVSS score/vector and CWE identifiers extracted from OSV.
- Public PoC or exploit references detected in advisory text.
- FIRST EPSS probability for a matched CVE.
- CISA Known Exploited Vulnerabilities membership for a matched CVE.
- An exploit-maturity label: `known-exploited`, `public-exploit`,
  `high-epss`, `epss-observed`, `high-severity`, or `unknown`.

Live enrichment queries FIRST and CISA when network access is available.
If an enrichment source fails or provides no match, the audit continues and the
field remains explicitly unknown. Public exploit metadata and EPSS do **not**
by themselves make a finding `REACHABLE`; a verifiable repository call chain is
still required.

Use `--offline` to keep the audit deterministic and avoid live EPSS/KEV calls.

---

## 9. Running the LLM verifier

The verifier shells out to a headless LLM CLI (`claude -p ... --output-format
json` or `gemini -p ...`), forces a JSON-only contract, strips markdown fences,
and validates the result. **The model never sees connector credentials** — it
only receives the advisory text and the static-analysis report.

- `--dry-run` returns a deterministic, rule-based verdict (a live call site ⇒
  `REACHABLE`, none ⇒ `NOT_REACHABLE`). Use it whenever you have no CLI or want
  reproducible output.
- Without a backend and without `--dry-run`, the verifier returns `UNCERTAIN`
  with `missing_information: ["LLM backend unavailable"]` and files nothing
  (unless UNCERTAIN+severity warrants a `needs-human` issue — see `notify.py`).

**Rule enforcement happens in code, not the prompt** (`verify_agent._validate`):

- Unknown verdict strings become `UNCERTAIN`.
- Every `call_chain` entry must reference a file that exists under the repo and
  a line within bounds; otherwise it's dropped and confidence is capped.
- `REACHABLE` with no verifiable chain, or confidence below
  `min_confidence_to_file`, is downgraded to `UNCERTAIN`.

---

## 10. Scheduling with GitHub Actions

Install the two cron lines (times are illustrative):

```cron
# hourly: poll + verify + file
0 * * * *   cd /srv/reachability-auditor && python main.py poll        >> state/cron.log 2>&1
# daily 03:00: re-verify open findings, comment on changes
0 3 * * *   cd /srv/reachability-auditor && python main.py sweep       >> state/cron.log 2>&1
```

Each invocation opens SQLite connections only for the duration of the call (WAL
mode), so a long-running `poll` and a `sweep` don't deadlock.

---

## 11. State files

Everything lives under `state_dir` (default `state/`), git-ignored:

| File | Purpose |
| --- | --- |
| `advisories.db` | Every advisory seen, dedup keyed on advisory id. |
| `findings.db` | Every verdict + evidence + the issue filed for it (`filed_at`, `issue_number`, `issue_url`). |
| `github-outbox.jsonl` | Offline mode: every would-be connector call, one JSON object per line. |
| `auditor.log` | Rotating log (2 MB × 3 backups). |
| `verify_agent.log`, `reachability.log`, `notify.log` | Per-module rotating logs. |

All logs are also written to stderr, so `tail -f state/auditor.log` or the
console both work.

---

## 12. Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `no checkout for owner/x at ... (skipping)` | The repo in `watch.repos` has no checkout under `checkout_dir` and no `fixtures/owner__x` fallback. Add the checkouts or remove it from `watch.repos`. |
| `NNN: 0 candidate advisories >= floor` | The repo's dependencies don't appear in the advisory set (or are below `severity_floor`). This is the correct "nothing to do" outcome. |
| `filed ... -> offline-accepted` | Running with `--offline`. Set `GITHUB_TOKEN` or `GH_TOKEN` and remove `--offline` to file through GitHub. |
| A `REACHABLE` came out as `UNCERTAIN` | Confidence below `min_confidence_to_file`, or the LLM's call chain didn't verify against real files. Lower the floor or improve the advisory symbols. |
| `verify_agent ...: LLM backend unavailable` | No `claude`/`gemini` on `PATH`. Install one or pass `--dry-run`. |
| Dirty demo results | `rm -rf state` and re-run the demo. |
| `ConfigError: tabs are not allowed for indentation` | Use spaces, not tabs, in `config.yaml`. |

---

## Architecture

```
main.py                 orchestrator: poll | sweep | verify-one | demo
├── ingest/depmap.py    lockfile -> normalized dependency set (npm/py/go)
├── ingest/osv.py       OSV query -> Advisory objects (offline: fixtures, filtered by package)
├── reach/advisory_parse.py   advisory prose -> candidate symbols (fenced code, `code`, cue phrases)
├── reach/reachability.py     static scan: call sites, entrypoints, import-graph reachability,
│                             docstring/comment stripping, test-path exclusion
├── verify_agent.py     headless LLM verdict + JSON schema + evidence validation
└── notify.py           GitHub issue formatting + should_file() policy
```

**Pipeline:**

1. **Dep-map** — parse the repo's lockfile. Package not in the tree ⇒ never spend
   a token on it.
2. **OSV** — query per package/version; filter to `severity_floor`; dedup on id.
3. **Advisory parse** — extract the symbols the advisory names (`load_payload`,
   `encode_query_component`, …). Never hand the model an empty symbol set silently.
4. **Reachability prefilter** — find candidate call sites and detect entrypoints
   (HTTP routes, CLI mains, message consumers). Build a shallow import graph and
   BFS from entrypoints so each call site carries `reachable_file` / `via`:
   *"reachable via app.py"* vs *"DEAD CODE"*. Tests are excluded as entrypoints.
5. **Verify** — the LLM reasons over the advisory + the reachability report and
   returns one JSON verdict. Code enforces the evidence rules (see §7).
6. **Notify** — `REACHABLE` ⇒ file. `NOT_REACHABLE` ⇒ silent success.
   `UNCERTAIN` ⇒ file only if the advisory is genuinely scary (`≥ high`).

The static prefilter's contract: *never miss an obvious candidate, never send the
whole repo.* It is deliberately dumb and fast; the model does the real reasoning.
