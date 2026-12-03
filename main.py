"""Reachability Auditor — orchestrator.

    python main.py poll              # hourly: OSV poll -> dep-map -> prefilter -> verify -> file
    python main.py sweep             # daily: re-verify open findings, comment if changed
    python main.py verify-one --repo PATH --advisory ID
    python main.py demo              # run the whole pipeline offline on fixtures

State in the local or runner workspace:
    state/advisories.db   seen advisories (dedup)
    state/findings.db     verdicts + evidence + the issue we filed
    state/lockfiles/      cached dep graphs
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict
from pathlib import Path

# allow `python main.py` from anywhere: repo root (for freehold) + project dir (for ingest/reach)
_PROJECT = Path(__file__).resolve().parent
for _p in (str(_PROJECT.parent), str(_PROJECT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import freehold.config as fconfig
import freehold.connector as fconnector
from freehold.db import Database, dumps, loads, now_iso
from freehold.llm import LLMClient
from freehold.log import setup
from freehold.util import sha256_short

from ingest import depmap, osv
from ingest import exploitability
from reach import advisory_parse, reachability
from verify_agent import Verdict, canned_for_demo, verify
import notify

log = setup("auditor")

ADVISORY_SCHEMA = """
CREATE TABLE IF NOT EXISTS advisories (
    id TEXT PRIMARY KEY,
    package TEXT, ecosystem TEXT, severity TEXT, published TEXT,
    summary TEXT, processed_at TEXT, verdict TEXT
);
"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo TEXT, advisory_id TEXT, verdict TEXT, confidence REAL,
    evidence_json TEXT, filed_at TEXT, issue_number INTEGER, issue_url TEXT,
    last_checked TEXT, UNIQUE(repo, advisory_id)
);
CREATE TABLE IF NOT EXISTS repo_state (
    repo TEXT PRIMARY KEY, last_poll TEXT, dep_count INTEGER, source_file TEXT
);
"""


class Runner:
    def __init__(self, cfg: fconfig.Config, *, offline: bool, dry_run: bool):
        self.cfg = cfg
        self.offline = offline
        self.dry_run = dry_run
        state = Path(cfg.get("state_dir", "state"))
        if not state.is_absolute():
            state = _PROJECT / state
        self.state = state
        self.adv_db = Database(state / "advisories.db")
        self.find_db = Database(state / "findings.db")
        self.adv_db.migrate(ADVISORY_SCHEMA)
        self.find_db.migrate(SCHEMA)
        self.connector = fconnector.from_config(cfg, "github", offline=offline,
                                               state_dir=self.state)
        self.llm = LLMClient(
            backend=cfg.get("verify.backend", "auto"),
            model=cfg.get("verify.model"),
            timeout_s=int(cfg.get("verify.timeout_s", 180)),
            dry_run=dry_run,
        )
        self.min_conf = float(cfg.get("verify.min_confidence_to_file", 0.55))
        self.globs = cfg.get("reach.source_globs", ["*.py", "*.js", "*.ts", "*.go"])
        self.ignore = set(cfg.get("reach.ignore_dirs", [])) | {"node_modules", ".git"}
        floor = cfg.get("watch.severity_floor", "high")
        self.severity_floor = floor

    # -- helpers -----------------------------------------------------------
    def _repos(self) -> list[str]:
        return list(self.cfg.get("watch.repos", []) or [])

    def _checkout(self, repo: str) -> Path:
        """Where the target repo lives. In GitHub Actions or local runs,
        checkout_dir may contain multi-repo subdirectories."""
        base = Path(self.cfg.get("checkout_dir", "/repo"))
        if not base.exists():
            # dev fallback: fixtures/<owner__repo>
            return _PROJECT / "fixtures" / repo.replace("/", "__")
        sub = base / repo.replace("/", "__")
        return sub if sub.exists() else base

    def _seen_ids(self) -> set[str]:
        rows = self.find_db.query("SELECT advisory_id FROM findings")
        return {r["advisory_id"] for r in rows}

    # -- main poll ---------------------------------------------------------
    def poll(self) -> int:
        filed = 0
        total = 0
        for repo in self._repos():
            root = self._checkout(repo)
            if not root.exists():
                log.warning("no checkout for %s at %s (skipping)", repo, root)
                continue
            graph = depmap.parse_repo(root, repo)
            log.info(graph.summary())
            self.find_db.execute(
                "INSERT INTO repo_state(repo,last_poll,dep_count,source_file) "
                "VALUES(?,?,?,?) ON CONFLICT(repo) DO UPDATE SET "
                "last_poll=excluded.last_poll, dep_count=excluded.dep_count, "
                "source_file=excluded.source_file",
                (repo, now_iso(), len(graph.deps), graph.source_file or ""))

            advisories = self._poll_advisories(graph)
            log.info("%s: %d candidate advisories >= floor", repo, len(advisories))
            for adv in advisories:
                total += 1
                v = self._verify_one(repo, root, adv)
                self._record(adv, v, repo)
                if notify.should_file(v, adv, severity_floor=self.severity_floor):
                    res = notify.file_verdict(self.connector, v, adv, repo_slug=repo)
                    filed += 1
                    self._attach_issue(repo, adv.id, res)
                    log.info("filed %s -> %s", adv.id, res.get("html_url") or res.get("status"))
                else:
                    log.info("%s: %s (not filed)", adv.id, v.verdict)
        log.info("poll complete: %d advisories, %d issues filed", total, filed)
        return filed

    def _poll_advisories(self, graph: depmap.DependencyGraph) -> list[osv.Advisory]:
        fixtures = str(_PROJECT / "fixtures" / "osv-demo.json") if self.offline else None
        client = osv.OSVClient(
            base_url=self.cfg.get("poll.osv_api", "https://api.osv.dev/v1"),
            offline_fixtures=fixtures if Path(fixtures or "").exists() else None)
        seen = self._seen_ids()
        found: list[osv.Advisory] = []
        limit = int(self.cfg.get("poll.max_advisories_per_run", 40))
        ecosystems = self.cfg.get("watch.ecosystems", ["py", "npm", "go"])
        for name, meta in graph.deps.items():
            if meta["ecosystem"] not in ecosystems:
                continue
            try:
                advisories = client.query_package(meta["ecosystem"], meta["display"], meta["version"])
            except RuntimeError as e:  # network blip: keep going
                log.warning("OSV query failed for %s: %s", name, e)
                continue
            for adv in advisories:
                if adv.id in seen:
                    continue
                if not osv.above_floor(adv.severity, self.severity_floor):
                    continue
                seen.add(adv.id)
                found.append(adv)
                if len(found) >= limit:
                    return found
        return found

    def _verify_one(self, repo: str, root: Path, adv: osv.Advisory) -> Verdict:
        exploit_cfg = self.cfg.get("exploitability", {}) or {}
        if (not self.offline
                and bool(exploit_cfg.get("enabled", True))):
            exploitability.enrich(
                [adv],
                timeout_s=int(exploit_cfg.get("timeout_s", 12)),
                epss=bool(exploit_cfg.get("epss", True)),
                cisa_kev=bool(exploit_cfg.get("cisa_kev", True)),
            )
        syms = advisory_parse.extract(adv.id, adv.package, adv.summary, adv.details)
        reach = reachability.scan_directory(root, syms.all, globs=self.globs,
                                             ignore_dirs=self.ignore)
        log.info("%s: %d symbols -> %d call sites, %d entrypoints",
                 adv.id, len(syms.all), len(reach.call_sites), len(reach.entrypoints))
        adv_prompt = advisory_parse.render_for_prompt(syms) + "\n\n" + \
            f"EXPLOITABILITY:\n{json.dumps(adv.exploitability, sort_keys=True)}\n\n" + \
            f"DETAILS:\n{adv.details[:4000]}\n\nSUMMARY:\n{adv.summary}"
        reach_prompt = reachability.render_for_prompt(reach, str(root))

        if self.offline or self.dry_run:
            canned = self._canned_verdict(adv, syms, reach)
        else:
            canned = None
        return verify(adv_prompt, reach_prompt, repo_root=str(root),
                      advisory_id=adv.id, client=self.llm,
                      min_confidence=self.min_conf, canned=canned,
                      exploitability=adv.exploitability)

    def _canned_verdict(self, adv, syms, reach) -> dict:
        """Deterministic offline verdict: a call site => REACHABLE, none => NOT_REACHABLE.
        This is what makes the demo replayable with no network and no API key."""
        # Only call sites in files reachable from an entrypoint count.
        live = reach.reachable_sites
        dead = [c for c in reach.call_sites if not c.reachable_file]

        if live:
            chain = []
            via = live[0].via
            if via:
                ep = next((e for e in reach.entrypoints if e.file == via), None)
                if ep:
                    chain.append({"file": ep.file, "line": ep.line,
                                  "symbol": ep.kind.replace("_", " "),
                                  "role": "entrypoint"})
            # only real calls are meaningful sinks; ignore import/literal references
            sinks = [c for c in live if c.kind == "call"] or live
            # prefer the sink in the entrypoint's own reachable file, then others
            sinks.sort(key=lambda c: (c.file != (via or c.file), c.line))
            for c in sinks[:3]:
                chain.append({"file": c.file, "line": c.line, "symbol": c.symbol,
                              "role": "sink"})
            primary = sinks[0]
            return canned_for_demo(
                adv.id, "REACHABLE", chain,
                reasoning=(f"The vulnerable symbol is invoked at {primary.file}:{primary.line} "
                           f"(`{primary.symbol}`), on a path reachable from the entrypoint in "
                           f"{via or 'the application root'}. The affected functionality runs "
                           f"against attacker-influenced input, so the advisory applies."))

        if dead:
            d = dead[0]
            return canned_for_demo(
                adv.id, "NOT_REACHABLE", [],
                reasoning=(f"Call sites for {', '.join(syms.all[:3])} exist only in "
                           f"{d.file}:{d.line}, which is not imported from any entrypoint "
                           f"(dead code / test-only). The vulnerable path is not executed."))

        return canned_for_demo(
            adv.id, "NOT_REACHABLE", [],
            reasoning=(f"No call sites for the advisory's symbols "
                       f"({', '.join(syms.all[:4]) or 'none extracted'}) exist in the repo; "
                       f"the vulnerable symbol is absent."))

    # -- persistence -------------------------------------------------------
    def _record(self, adv: osv.Advisory, v: Verdict, repo: str) -> None:
        self.adv_db.execute(
            "INSERT INTO advisories(id,package,ecosystem,severity,published,summary,processed_at,verdict) "
            "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET processed_at=excluded.processed_at, "
            "verdict=excluded.verdict",
            (adv.id, adv.package, adv.ecosystem, adv.severity, adv.published,
             adv.summary, now_iso(), v.verdict))
        self.find_db.execute(
            "INSERT INTO findings(repo,advisory_id,verdict,confidence,evidence_json,last_checked) "
            "VALUES(?,?,?,?,?,?) ON CONFLICT(repo,advisory_id) DO UPDATE SET "
            "verdict=excluded.verdict, confidence=excluded.confidence, "
            "evidence_json=excluded.evidence_json, last_checked=excluded.last_checked",
            (repo, adv.id, v.verdict, v.confidence, dumps(v.as_issue_json()), now_iso()))

    def _attach_issue(self, repo: str, advisory_id: str, res: dict) -> None:
        number = res.get("number")
        url = res.get("html_url")
        self.find_db.execute(
            "UPDATE findings SET filed_at=?, issue_number=?, issue_url=? "
            "WHERE repo=? AND advisory_id=?",
            (now_iso(), number, url, repo, advisory_id))

    # -- daily sweep -------------------------------------------------------
    def sweep(self) -> int:
        open_rows = self.find_db.query(
            "SELECT * FROM findings WHERE issue_number IS NOT NULL")
        updated = 0
        for row in open_rows:
            repo = row["repo"]
            root = self._checkout(repo)
            adv_row = self.adv_db.query_one("SELECT * FROM advisories WHERE id=?", (row["advisory_id"],))
            if not adv_row or not root.exists():
                continue
            # re-run static scan; if the symbol set no longer has call sites, note it
            syms = advisory_parse.extract(
                row["advisory_id"], adv_row["package"], adv_row["summary"], adv_row["summary"])
            reach = reachability.scan_directory(root, syms.all, globs=self.globs,
                                                 ignore_dirs=self.ignore)
            if not reach.call_sites and row["verdict"] == "REACHABLE":
                fake = Verdict(advisory_id=row["advisory_id"], verdict="NOT_REACHABLE",
                               confidence=0.7,
                               reasoning="Re-scan found no remaining call sites; the vulnerable "
                                         "path may have been removed by a code change.")
                notify.comment_update(self.connector, row["issue_number"], fake,
                                      _AdvShim(adv_row), note="Code changed since filing.")
                updated += 1
            self.find_db.execute("UPDATE findings SET last_checked=? WHERE id=?",
                                 (now_iso(), row["id"]))
        log.info("sweep complete: %d issues updated", updated)
        return updated


class _AdvShim:
    def __init__(self, row: dict):
        self.id = row["id"]; self.package = row["package"]; self.ecosystem = row["ecosystem"]
        self.severity = row["severity"]; self.summary = row["summary"]


def load_cfg(path: str | None) -> fconfig.Config:
    if path:
        return fconfig.load(path)
    local = _PROJECT / "config.yaml"
    example = _PROJECT / "config.example.txt"
    return fconfig.load(local if local.exists() else example)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="auditor")
    ap.add_argument("command", choices=["poll", "sweep", "verify-one", "demo"])
    ap.add_argument("--config", default=None)
    ap.add_argument("--repo", default=None)
    ap.add_argument("--advisory", default=None)
    ap.add_argument("--offline", action="store_true", help="no network; record connector calls to outbox")
    ap.add_argument("--dry-run", action="store_true", help="no LLM; deterministic verdicts")
    args = ap.parse_args(argv)

    cfg = load_cfg(args.config)
    runner = Runner(cfg, offline=args.offline or args.command == "demo",
                    dry_run=args.dry_run or args.command == "demo")

    if args.command in ("poll", "demo"):
        runner.poll()
        return 0
    if args.command == "sweep":
        runner.sweep()
        return 0
    if args.command == "verify-one":
        if not (args.repo and args.advisory):
            ap.error("verify-one requires --repo and --advisory")
        root = Path(args.repo)
        adv = _load_adv(args.advisory)
        v = runner._verify_one(args.repo, root, adv)
        print(json.dumps(v.as_issue_json(), indent=2))
        return 0
    return 1


def _load_adv(advisory_id: str) -> osv.Advisory:
    path = _PROJECT / "fixtures" / "osv-demo.json"
    if path.exists():
        for a in osv._load_fixtures(str(path)):
            if a.id == advisory_id:
                return a
    raise SystemExit(f"advisory {advisory_id} not in fixtures")


if __name__ == "__main__":
    raise SystemExit(main())
