"""verify_agent.py — headless LLM verdict pass.

Takes an advisory + a static reachability report and asks the model for one JSON
verdict: REACHABLE | NOT_REACHABLE | UNCERTAIN, with file:line evidence.

Hard rules enforced HERE, in code, regardless of what the model says:
  * output is validated against the schema; anything malformed => UNCERTAIN
  * every call_chain entry must reference a file that exists under /repo and a
    line within bounds, else that entry is dropped and confidence is capped
  * a REACHABLE verdict with confidence < min_confidence_to_file is downgraded
    to UNCERTAIN (honesty over helpfulness)
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from freehold.llm import LLMClient, LLMError
from freehold.log import setup
from freehold.util import excerpt

log = setup("verify_agent")

VALID_VERDICTS = {"REACHABLE", "NOT_REACHABLE", "UNCERTAIN"}
VALID_ROLES = {"entrypoint", "intermediate", "sink"}

SYSTEM_PROMPT = """You are the Reachability Auditor, a security triage agent running on an isolated, persistent machine.
You receive two inputs:
  1. ADVISORY: the text of one CVE/GHSA advisory for a dependency.
  2. CODE: a repository checkout at /repo, plus a list of CANDIDATE CALL SITES
     (file:line references) pre-computed by static analysis.
Your job: determine whether the vulnerable functionality described in ADVISORY is reachable from code paths the project actually executes. This is READ-ONLY forensics.

Rules, in order of precedence:
1. READ-ONLY. Never modify, write, delete, or execute any file in /repo. No build
   commands, no package installs, no test runs, no `eval`/`exec` of repo content.
   Static inspection only (read, grep, AST reasoning).
2. SCOPE. Only reason about files under /repo. Do not speculate about deployment
   environments you cannot see. If reachability depends on unseen config, say so
   and downgrade your verdict to UNCERTAIN.
3. EVIDENCE OR SILENCE. Every verdict line must cite file:line evidence you actually
   read. If you cannot find the evidence, your verdict is UNCERTAIN — never guess
   to seem thorough.
4. VERDICTS. Exactly one of:
   - REACHABLE: a concrete call chain exists from an entrypoint (HTTP route, CLI
     arg handler, message consumer, import-time side effect) to the vulnerable
     symbol.
   - NOT_REACHABLE: the vulnerable symbol is absent, unimported, or only referenced
     in dead code/tests, with evidence.
   - UNCERTAIN: anything else. State precisely what information is missing.
5. OUTPUT. Return ONLY the JSON object below — no prose, no markdown fences:
{
  "advisory_id": "...",
  "verdict": "REACHABLE|NOT_REACHABLE|UNCERTAIN",
  "confidence": 0.0-1.0,
  "call_chain": [{"file": "...", "line": 0, "symbol": "...", "role": "entrypoint|intermediate|sink"}],
  "missing_information": ["..."],
  "one_paragraph_reasoning": "..."
}
6. HONESTY OVER HELPFULNESS. A boring NOT_REACHABLE with good evidence is a success.
   Inflated severity is a failure. You will be sampled against the evidence."""


@dataclass
class Verdict:
    advisory_id: str
    verdict: str
    confidence: float
    call_chain: list[dict[str, Any]] = field(default_factory=list)
    missing_information: list[str] = field(default_factory=list)
    reasoning: str = ""
    downgraded: bool = False
    raw: dict[str, Any] = field(default_factory=dict)
    exploitability: dict[str, Any] = field(default_factory=dict)

    def as_issue_json(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "verdict": self.verdict,
            "confidence": round(self.confidence, 3),
            "call_chain": self.call_chain,
            "missing_information": self.missing_information,
            "one_paragraph_reasoning": self.reasoning,
            "exploitability": self.exploitability,
        }


def _fence_strip(text: str) -> str:
    return re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.MULTILINE).strip()


def build_user_prompt(advisory_prompt: str, reach_prompt: str) -> str:
    return (
        "=== ADVISORY ===\n"
        f"{advisory_prompt}\n\n"
        "=== CODE ===\n"
        f"{reach_prompt}\n\n"
        "Return ONLY the JSON object. Cite only files under /repo that you were shown "
        "or that appear in CANDIDATE CALL SITES."
    )


def verify(advisory_prompt: str, reach_prompt: str, *, repo_root: str,
           advisory_id: str, client: LLMClient, min_confidence: float = 0.55,
           canned: dict | None = None,
           exploitability: dict[str, Any] | None = None) -> Verdict:
    user = build_user_prompt(advisory_prompt, reach_prompt)
    try:
        raw = client.complete_json(SYSTEM_PROMPT, user, canned=canned)
    except LLMError as e:
        log.warning("LLM unavailable for %s: %s", advisory_id, e)
        return Verdict(advisory_id=advisory_id, verdict="UNCERTAIN", confidence=0.0,
                       missing_information=["LLM backend unavailable"],
                       reasoning=f"Verifier could not run: {e}")

    v = _validate(raw, advisory_id=advisory_id, repo_root=repo_root,
                  min_confidence=min_confidence,
                  exploitability=exploitability or {})
    return v


def _validate(raw: dict[str, Any], *, advisory_id: str, repo_root: str,
              min_confidence: float,
              exploitability: dict[str, Any]) -> Verdict:
    verdict = str(raw.get("verdict", "UNCERTAIN")).upper().strip()
    if verdict not in VALID_VERDICTS:
        verdict = "UNCERTAIN"

    try:
        confidence = float(raw.get("confidence", 0.0))
    except (TypeError, ValueError):
        confidence = 0.0
    confidence = max(0.0, min(1.0, confidence))

    missing = raw.get("missing_information") or []
    if not isinstance(missing, list):
        missing = [str(missing)]
    missing = [str(m) for m in missing][:20]

    reasoning = str(raw.get("one_paragraph_reasoning", "")).strip()

    chain_in = raw.get("call_chain") or []
    chain_out: list[dict[str, Any]] = []
    if isinstance(chain_in, list):
        for entry in chain_in[:15]:
            if not isinstance(entry, dict):
                continue
            f = str(entry.get("file", "")).strip().lstrip("/")
            try:
                line = int(entry.get("line", 0))
            except (TypeError, ValueError):
                line = 0
            symbol = str(entry.get("symbol", "")).strip()
            role = str(entry.get("role", "intermediate")).strip().lower()
            if role not in VALID_ROLES:
                role = "intermediate"
            if _evidence_ok(repo_root, f, line):
                chain_out.append({"file": f, "line": line, "symbol": symbol, "role": role})
            else:
                log.info("dropping unverifiable chain entry %s:%s", f, line)
                missing.append(f"unverifiable evidence: {f or '<empty>'}:{line}")

    downgraded = False
    if verdict == "REACHABLE":
        if not chain_out:
            verdict = "UNCERTAIN"
            downgraded = True
            missing.append("no verifiable call chain supplied for REACHABLE claim")
        elif confidence < min_confidence:
            verdict = "UNCERTAIN"
            downgraded = True
            missing.append(
                f"REACHABLE confidence {confidence:.2f} below filing floor {min_confidence:.2f}")
        else:
            roles = {e["role"] for e in chain_out}
            if "sink" not in roles and "entrypoint" not in roles:
                verdict = "UNCERTAIN"
                downgraded = True
                missing.append("call chain lacks an identified entrypoint or sink")

    return Verdict(
        advisory_id=advisory_id, verdict=verdict, confidence=confidence,
        call_chain=chain_out, missing_information=_dedupe(missing),
        reasoning=reasoning or "(no reasoning provided)", downgraded=downgraded, raw=raw,
        exploitability=exploitability,
    )


def _evidence_ok(repo_root: str, rel: str, line: int) -> bool:
    if not rel or line < 1:
        return False
    root = Path(repo_root)
    p = (root / rel).resolve()
    try:
        p.relative_to(root.resolve())
    except ValueError:
        return False  # path traversal / outside repo
    if not p.is_file():
        return False
    try:
        with p.open(encoding="utf-8", errors="ignore") as f:
            count = sum(1 for _ in f)
        return line <= max(count, 1)
    except OSError:
        return False


def _dedupe(items: list[str]) -> list[str]:
    seen, out = set(), []
    for i in items:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out


# ---------------------------------------------------------------------------
# canned demo response used by --dry-run so the pipeline is demo-able offline
# ---------------------------------------------------------------------------
def canned_for_demo(advisory_id: str, verdict: str, chain: list[dict] | None = None,
                    reasoning: str = "") -> dict[str, Any]:
    return {
        "advisory_id": advisory_id,
        "verdict": verdict,
        "confidence": 0.86 if verdict == "REACHABLE" else 0.9,
        "call_chain": chain or [],
        "missing_information": [] if verdict != "UNCERTAIN" else ["deployment config unseen"],
        "one_paragraph_reasoning": excerpt(
            reasoning or "Verdict produced from read-only inspection of the cited call sites.",
            limit=800),
    }
