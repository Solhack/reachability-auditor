"""OSV advisory ingest.

The audit trail starts here: poll OSV for advisories affecting the packages in
our dependency graph, filter to the ones newer than our watermark and at/above
our severity floor, and record them in advisories.db for dedup.

OSV schema ref: https://ossf.github.io/osv-schema/
We query per-package (stable, cheap) rather than per-advisory.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Iterable

from freehold.log import setup

log = setup("osv")

SEVERITY_ORDER = {"none": 0, "low": 1, "moderate": 2, "medium": 2, "high": 3, "critical": 4,
                  "unknown": -1}


@dataclass
class Advisory:
    id: str                         # GHSA-xxxx or OSV-xxxx
    package: str
    ecosystem: str
    published: str
    summary: str
    details: str
    severity: str
    affected_versions: list[str]
    aliases: list[str]
    references: list[str]
    cvss_score: float | None
    cvss_vector: str | None
    cwe_ids: list[str]
    exploitability: dict[str, Any]
    raw: dict[str, Any]

    def to_row(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "package": self.package,
            "ecosystem": self.ecosystem,
            "published": self.published,
            "summary": self.summary,
            "details": self.details,
            "severity": self.severity,
            "affected_versions": json.dumps(self.affected_versions),
            "aliases": json.dumps(self.aliases),
        }


class OSVClient:
    def __init__(self, base_url: str = "https://api.osv.dev/v1", timeout_s: int = 30,
                 offline_fixtures: str | None = None):
        self.base_url = base_url.rstrip("/")
        self.timeout_s = timeout_s
        self.offline_fixtures = offline_fixtures

    def query_package(self, ecosystem: str, name: str, version: str) -> list[Advisory]:
        """Return advisories affecting this exact package version."""
        if self.offline_fixtures:
            # Mirror the real per-package query: only return advisories whose
            # affected package name matches. Otherwise every repo would appear
            # to depend on every vulnerable package.
            target = name.lower()
            return [a for a in _load_fixtures(self.offline_fixtures)
                    if a.package.lower() == target]
        payload = {"package": {"ecosystem": _eco_name(ecosystem), "name": name},
                   "version": version}
        body = self._post("/query", payload)
        return [_to_advisory(v) for v in body.get("vulns", [])]

    def _post(self, path: str, payload: dict) -> dict:
        url = self.base_url + path
        data = json.dumps(payload).encode()
        req = urllib.request.Request(
            url, data=data, method="POST",
            headers={"Content-Type": "application/json"})
        last: Exception | None = None
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                    return json.loads(resp.read().decode() or "{}")
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
                last = e
                time.sleep(1.5 * (attempt + 1))
        raise RuntimeError(f"OSV query failed after retries: {last}")


def _eco_name(eco: str) -> str:
    return {"py": "PyPI", "npm": "npm", "go": "Go", "pypi": "PyPI"}.get(eco.lower(), eco)


def _to_advisory(v: dict) -> Advisory:
    affected = v.get("affected") or [{}]
    first = affected[0] if affected else {}
    pkg = (first.get("package") or {})
    versions = []
    for a in affected:
        versions.extend(a.get("versions", []) or [])
    severity = _extract_severity(v)
    cvss_score, cvss_vector = _extract_cvss(v)
    cwe_ids = _extract_cwes(v)
    exploitability = _exploitability_from_advisory(v, cvss_score)
    return Advisory(
        id=v.get("id", ""),
        package=pkg.get("name", ""),
        ecosystem=pkg.get("ecosystem", ""),
        published=v.get("published") or v.get("modified") or "",
        summary=(v.get("summary") or "").strip(),
        details=(v.get("details") or "").strip(),
        severity=severity,
        affected_versions=versions[:50],
        aliases=v.get("aliases", []) or [],
        references=[r.get("url", "") for r in (v.get("references") or [])][:10],
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        cwe_ids=cwe_ids,
        exploitability=exploitability,
        raw=v,
    )


def _extract_cvss(v: dict) -> tuple[float | None, str | None]:
    """Extract an explicit CVSS base score or vector when OSV provides it."""
    score: float | None = None
    vector: str | None = None
    db = v.get("database_specific") or {}
    for key in ("cvss", "cvss_score", "base_score"):
        try:
            value = float(db[key])
            if 0.0 <= value <= 10.0:
                score = value
                break
        except (KeyError, TypeError, ValueError):
            pass
    for entry in v.get("severity", []) or []:
        raw = str(entry.get("score", "") or "").strip()
        if not raw:
            continue
        if raw.upper().startswith("CVSS:"):
            vector = vector or raw
            continue
        try:
            value = float(raw)
        except ValueError:
            continue
        if 0.0 <= value <= 10.0:
            score = value
    return score, vector


def _extract_cwes(v: dict) -> list[str]:
    out: list[str] = []
    db = v.get("database_specific") or {}
    candidates = db.get("cwe_ids") or db.get("cwes") or []
    if isinstance(candidates, str):
        candidates = [candidates]
    if isinstance(candidates, list):
        out.extend(str(c) for c in candidates if str(c).strip())
    for a in v.get("affected", []) or []:
        candidates = (a.get("database_specific") or {}).get("cwe_ids") or []
        if isinstance(candidates, str):
            candidates = [candidates]
        if isinstance(candidates, list):
            out.extend(str(c) for c in candidates if str(c).strip())
    return list(dict.fromkeys(out))[:20]


def _exploitability_from_advisory(v: dict, cvss_score: float | None) -> dict[str, Any]:
    """Derive bounded exploitability metadata; absence is not an exploitation claim."""
    text = "\n".join([
        str(v.get("summary") or ""),
        str(v.get("details") or ""),
    ]).lower()
    references = "\n".join(
        str(r.get("url", "")) for r in (v.get("references") or [])
    ).lower()
    indicators = text + "\n" + references

    public_poc = any(marker in indicators for marker in (
        "poc", "proof of concept", "exploit-db", "metasploit",
        "nuclei-template", "exploit/", "exploits/",
    ))
    in_kev = any(marker in indicators for marker in (
        "known exploited", "known_ransomware", "cisa kev", "cisa_kev",
    ))
    db = v.get("database_specific") or {}
    in_kev = in_kev or bool(db.get("cisa_kev")) or bool(db.get("known_exploited"))

    if in_kev:
        maturity = "known-exploited"
    elif public_poc:
        maturity = "public-exploit"
    elif cvss_score is not None and cvss_score >= 9.0:
        maturity = "high-severity"
    else:
        maturity = "unknown"

    return {
        "cvss_score": cvss_score,
        "cvss_vector": _extract_cvss(v)[1],
        "cwe_ids": _extract_cwes(v),
        "in_kev": in_kev,
        "epss_score": None,
        "exploit_maturity": maturity,
        "public_poc": public_poc,
        "evidence": "OSV advisory metadata and references",
    }


def _extract_severity(v: dict) -> str:
    # OSV stores severity in a few shapes. Prefer an explicit textual label
    # (database_specific.severity, on the vuln or per affected package), then
    # fall back to parsing a CVSS v3 score if present.
    db = v.get("database_specific") or {}
    sev = db.get("severity")
    if isinstance(sev, str):
        return sev.lower()
    # GHSA advisories often store a label under affected[].database_specific
    for a in v.get("affected", []) or []:
        s = (a.get("database_specific") or {}).get("severity")
        if isinstance(s, str):
            return s.lower()
    # CVSS vector / score fallback (e.g. "CVSS:3.1/..." or a numeric base score)
    for entry in v.get("severity", []) or []:
        score = str(entry.get("score", ""))
        sev_from_cvss = _severity_from_cvss(score)
        if sev_from_cvss:
            return sev_from_cvss
    return "unknown"


def _severity_from_cvss(score: str) -> str | None:
    """Map a numeric CVSS base score to our severity buckets.

    A CVSS *vector* string (``CVSS:3.1/AV:...``) does not carry the base score
    inline, so we cannot derive severity from it; return None and let an explicit
    ``database_specific.severity`` label win instead of guessing from "3.1".
    """
    if not score:
        return None
    try:
        val = float(score.strip())
    except ValueError:
        return None
    if val >= 9.0:
        return "critical"
    if val >= 7.0:
        return "high"
    if val >= 4.0:
        return "medium"
    if val > 0.0:
        return "low"
    return "none"


def above_floor(severity: str, floor: str) -> bool:
    return SEVERITY_ORDER.get(severity.lower(), -1) >= SEVERITY_ORDER.get(floor.lower(), 0)


def _load_fixtures(path: str) -> list[Advisory]:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    vulns = data if isinstance(data, list) else data.get("vulns", [])
    return [_to_advisory(v) for v in vulns]


def dedupe_new(candidates: Iterable[Advisory], seen_ids: set[str]) -> list[Advisory]:
    out = []
    for adv in candidates:
        if adv.id in seen_ids:
            continue
        # GHSA advisories can share a CVE alias; dedupe on id only here, the
        # store also dedupes on alias set so a CVE-vs-GHSA pair is one episode.
        seen_ids.add(adv.id)
        out.append(adv)
    return out
