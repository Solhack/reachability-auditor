"""notify.py — turn verdicts into GitHub issues.

The GitHub connector can ONLY open/comment issues on one triage repo.  That is
the entire write surface of this agent.  Issues are the audit trail; the human
on the other end is the checkpoint.
"""

from __future__ import annotations

from typing import Any

from freehold.connector import ConnectorClient
from freehold.log import setup

log = setup("notify")


def _labels_for(verdict: str, severity: str) -> list[str]:
    sev = (severity or "unknown").lower()
    if verdict == "REACHABLE":
        return ["reachable-cve", f"severity:{sev}"]
    if verdict == "UNCERTAIN":
        # uncertain + high/critical severity is what needs a human most
        return ["needs-human", f"severity:{sev}"]
    return ["not-reachable", f"severity:{sev}"]


def _chain_md(chain: list[dict[str, Any]]) -> str:
    if not chain:
        return "_no call chain_"
    lines = []
    for step in chain:
        lines.append(
            f"1. `{step['file']}:{step['line']}` — **{step['role']}** — `{step['symbol']}`")
    return "\n".join(lines)


def issue_body(verdict_obj: Any, advisory: Any) -> str:
    v = verdict_obj.as_issue_json()
    missing = "\n".join(f"- {m}" for m in v["missing_information"]) or "_none_"
    exploit = v.get("exploitability") or {}
    epss = exploit.get("epss_score")
    epss_text = "unknown" if epss is None else f"{float(epss):.4f}"
    cwes = ", ".join(exploit.get("cwe_ids") or []) or "_none reported_"
    cves = ", ".join(exploit.get("matched_cves") or []) or "_none identified_"
    sources = ", ".join(exploit.get("sources") or []) or "OSV advisory metadata"
    return f"""## {v['verdict']} — {advisory.id}

**Package:** `{advisory.package}` (`{advisory.ecosystem}`)
**Severity:** {advisory.severity}
**Confidence:** {v['confidence']}
**Summary:** {advisory.summary or '(no summary)'}

### Exploitability
**Maturity:** `{exploit.get('exploit_maturity', 'unknown')}`
**Known exploited (CISA KEV):** `{str(bool(exploit.get('in_kev'))).lower()}`
**EPSS:** `{epss_text}`
**Public PoC/reference:** `{str(bool(exploit.get('public_poc'))).lower()}`
**CVSS:** `{exploit.get('cvss_score', 'unknown')}`
**CVEs:** `{cves}`
**CWE:** `{cwes}`
**Sources:** {sources}

### Call chain (evidence)
{_chain_md(v['call_chain'])}

### Reasoning
{v['one_paragraph_reasoning']}

### Missing information
{missing}

---
<details>
<summary>Machine-readable verdict</summary>

```json
{_pretty(v)}
```
</details>

<sub>Filed automatically by Reachability Auditor. Verdicts cite `file:line` evidence; a
human should confirm before remediation. This agent is read-only against the scanned
repo and can only file issues — see `config.yaml` connector scopes.</sub>
"""


def _pretty(obj: dict[str, Any]) -> str:
    import json
    return json.dumps(obj, indent=2, sort_keys=True)


def file_verdict(connector: ConnectorClient, verdict_obj: Any, advisory: Any,
                 *, repo_slug: str) -> dict[str, Any]:
    title = f"[{verdict_obj.verdict}] {advisory.id} in {advisory.package} — {advisory.summary[:80]}"
    labels = _labels_for(verdict_obj.verdict, advisory.severity)
    body = issue_body(verdict_obj, advisory)
    idem = f"reachability:{repo_slug}:{advisory.id}:{verdict_obj.verdict}"
    log.info("filing issue: %s (labels=%s)", title, labels)
    return connector.open_issue(title, body, labels, idempotency_key=idem)


def comment_update(connector: ConnectorClient, issue_number: int,
                   verdict_obj: Any, advisory: Any, *, note: str = "") -> dict[str, Any]:
    body = (f"**Re-verification update** — verdict now **{verdict_obj.verdict}** "
            f"(confidence {verdict_obj.confidence}).\n\n"
            f"{note}\n\n### Call chain\n{_chain_md(verdict_obj.call_chain)}\n\n"
            f"### Reasoning\n{verdict_obj.one_paragraph_reasoning}")
    log.info("commenting on issue #%s", issue_number)
    return connector.comment_issue(issue_number, body)


def should_file(verdict_obj: Any, advisory: Any, *, severity_floor: str) -> bool:
    from ingest.osv import above_floor
    if verdict_obj.verdict == "REACHABLE":
        return True
    if verdict_obj.verdict == "UNCERTAIN":
        # only escalate uncertain findings that are genuinely scary
        return above_floor(advisory.severity, max(severity_floor, "high"))
    return False  # NOT_REACHABLE: success, but not issue-worthy
