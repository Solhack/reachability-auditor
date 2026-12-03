# Reachability Auditor

> Dependabot tells you what's vulnerable. This tells you what matters.

**Operators:** see [SETUP.md](SETUP.md) for install, the full config reference,
CLI, connector scopes, scheduling, and troubleshooting.

A CVE feed is noise; exploitability is signal. The Reachability Auditor watches
new advisories for dependencies you actually use, reads each advisory **and**
your code, and answers one question: *is the vulnerable code path reachable
from code you execute?* It files a GitHub issue — with `file:line` call-chain
evidence attached — only when the answer is plausibly yes.

Each finding also carries exploitability context: CVSS/CWE metadata, public
PoC indicators, FIRST EPSS when available, and CISA Known Exploited Vulnerabilities
matches. Exploitability context prioritizes investigation; it never replaces
the call-chain evidence required for a `REACHABLE` verdict.

## Why GitHub integration fits

- **Persistence** — `advisories.db` and `findings.db` remember every CVE seen
  and every verdict rendered across runs.
- **Key isolation** — GitHub Actions supplies `GITHUB_TOKEN`; the agent receives
  no raw token argument and can be limited to one triage repository.
- **Automation** — GitHub Actions runs the poll or sweep on a schedule and leaves
  the results in state and GitHub Issues.

## Layout

```
reachability-auditor/
├── config.example.txt          # cp to config.yaml
├── main.py                     # orchestrator: poll | sweep | verify-one | demo
├── verify_agent.py             # headless LLM verdict pass + JSON schema enforcement
├── notify.py                   # GitHub issue formatting
├── benchmark_juice_shop.py     # standalone benchmark runner (see BENCHMARK.md)
├── ingest/
│   ├── osv.py                  # OSV advisory polling
│   └── depmap.py               # lockfile -> dependency graph (npm/py/go)
├── reach/
│   ├── advisory_parse.py       # advisory text -> candidate symbols
│   └── reachability.py         # static scan: call sites + entrypoints
└── fixtures/                   # offline demo repo + OSV data
```

All shared plumbing lives in the sibling [`freehold/`](../freehold) package.

## Run it (offline demo — no network, no API key)

```bash
cp config.example.txt config.yaml
python main.py demo --offline --dry-run
# -> polls fixtures, renders REACHABLE + NOT_REACHABLE verdicts,
#    writes issues to state/github-outbox.jsonl (the demo replay)
```

## Run it for real with GitHub

```bash
python main.py poll        # hourly cron
python main.py sweep       # daily cron
```

Set `GITHUB_TOKEN` or `GH_TOKEN` to a token with `issues:write` and Actions
workflow permissions. Set `verify.backend` to `claude` or `gemini`, or run with
`--dry-run` for deterministic verdicts.

## Connector scope

`issues:write` on `you/security-triage`, nothing else. The agent is
**read-only against the scanned repo** and **write-only into the triage repo**.
That's the cleanest possible answer to "why should an agent hold keys at all?"

## Accuracy

`fixtures/` contains two advisories against one demo repo:
- `GHSA-demo-1111-aaaa` — `load_payload` called from a Flask route → **REACHABLE**
- `GHSA-demo-2222-bbbb` — `encode_query_component` only in dead code/tests → **NOT_REACHABLE**

Add real CVE/repo pairs to `fixtures/` and run `verify-one` to grow the accuracy
table in the README.

## Benchmark — OWASP Juice Shop

A full benchmark against [OWASP Juice Shop](https://github.com/juice-shop/juice-shop)
(943 npm deps, 40 OSV advisories) is in [BENCHMARK.md](BENCHMARK.md). Key numbers:

| Metric | Result |
| --- | ---: |
| npm dependencies mapped | 943 |
| Source files scanned | 228 |
| Entrypoints detected | 50 |
| Advisories queried (OSV) | 40 |
| Advisories with reachable sites | 23 |
| Total reachable call sites | 487 |
| npm audit vulnerabilities | 65 |

**Signal-to-noise:** the static pre-filter eliminates ~40% of advisories (zero
call sites in application source) before spending a single LLM token. Of the
remaining 60%, 57.5% had at least one call site reachable from a detected
entrypoint. Highest-signal findings: `brace-expansion` ReDoS (60/60 sites
reachable), `crypto-js` broken crypto (44 reachable, critical), and four
`jsonwebtoken` advisories where all call sites are reachable — JWT is core to
Juice Shop's auth layer.

To reproduce:

```bash
git clone --depth=1 https://github.com/juice-shop/juice-shop.git
cd juice-shop && npm ci --ignore-scripts && cd -
python benchmark_juice_shop.py --repo ../juice-shop
```
