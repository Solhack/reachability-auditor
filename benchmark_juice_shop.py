"""Benchmark the reachability auditor against OWASP Juice Shop.

Usage:
    python benchmark_juice_shop.py [--repo PATH] [--advisory ID] [--top N]

Defaults:
    --repo   ../juice-shop   (sibling directory; override with --repo)
    --top    5   (show top-N advisories by reachable call-site count)
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

_PROJECT = Path(__file__).resolve().parent
for _p in (str(_PROJECT.parent), str(_PROJECT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ingest import depmap, osv
from reach import advisory_parse, reachability

JUICE_SHOP_DEFAULT = _PROJECT.parent / "juice-shop"
NPM_CMD = "npm"


def npm_audit(repo: Path) -> dict:
    """Run `npm audit --json` and return parsed output (best-effort)."""
    try:
        r = subprocess.run(
            [NPM_CMD, "audit", "--json"],
            shell=(sys.platform == "win32"),
            cwd=repo, capture_output=True, text=True, timeout=60,
        )
        return json.loads(r.stdout) if r.stdout.strip() else {}
    except Exception:
        return {}


def query_osv_for_graph(graph: depmap.DependencyGraph, limit: int = 40) -> list[osv.Advisory]:
    client = osv.OSVClient(base_url="https://api.osv.dev/v1")
    seen: set[str] = set()
    found: list[osv.Advisory] = []
    for name, meta in graph.deps.items():
        if meta["ecosystem"] != "npm":
            continue
        try:
            advisories = client.query_package("npm", meta["display"], meta["version"])
        except RuntimeError:
            continue
        for adv in advisories:
            if adv.id not in seen:
                seen.add(adv.id)
                found.append(adv)
                if len(found) >= limit:
                    return found
    return found


def scan_advisory(repo: Path, adv: osv.Advisory, globs, ignore) -> dict:
    syms = advisory_parse.extract(adv.id, adv.package, adv.summary, adv.details)
    t0 = time.perf_counter()
    reach = reachability.scan_directory(repo, syms.all, globs=globs, ignore_dirs=ignore)
    elapsed = time.perf_counter() - t0
    return {
        "id": adv.id,
        "package": adv.package,
        "severity": adv.severity,
        "symbols": len(syms.all),
        "call_sites": len(reach.call_sites),
        "reachable_sites": len(reach.reachable_sites),
        "entrypoints": len(reach.entrypoints),
        "files_scanned": reach.files_scanned,
        "truncated": reach.truncated,
        "elapsed_s": round(elapsed, 3),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=str(JUICE_SHOP_DEFAULT))
    ap.add_argument("--advisory", default=None, help="scan a single advisory ID only")
    ap.add_argument("--top", type=int, default=5)
    args = ap.parse_args()

    repo = Path(args.repo)
    if not repo.exists():
        sys.exit(f"repo not found: {repo}")

    globs = ["*.js", "*.ts", "*.mjs", "*.cjs"]
    ignore = {"node_modules", ".git", "dist", "build", "frontend", "test", "spec"}

    print(f"[1/4] Parsing dependency graph from {repo} ...")
    t0 = time.perf_counter()
    graph = depmap.parse_repo(repo, "juice-shop/juice-shop")
    print(f"      {graph.summary()}  ({time.perf_counter()-t0:.1f}s)")

    print("[2/4] Querying OSV for advisories ...")
    t0 = time.perf_counter()
    advisories = query_osv_for_graph(graph, limit=40)
    print(f"      {len(advisories)} advisories fetched  ({time.perf_counter()-t0:.1f}s)")

    if args.advisory:
        advisories = [a for a in advisories if a.id == args.advisory]
        if not advisories:
            sys.exit(f"advisory {args.advisory} not found in OSV results")

    print(f"[3/4] Scanning reachability for {len(advisories)} advisories ...")
    results = []
    for adv in advisories:
        r = scan_advisory(repo, adv, globs, ignore)
        results.append(r)
        tag = "REACH" if r["reachable_sites"] else ("CAND" if r["call_sites"] else "NONE")
        print(f"      [{tag}] {adv.id:40s}  pkg={adv.package:30s}  "
              f"sites={r['call_sites']:3d}  reachable={r['reachable_sites']:3d}")

    print("[4/4] Running npm audit ...")
    audit = npm_audit(repo)
    vuln_counts = audit.get("metadata", {}).get("vulnerabilities", {})

    # --- summary ---
    total = len(results)
    with_candidates = sum(1 for r in results if r["call_sites"] > 0)
    with_reachable  = sum(1 for r in results if r["reachable_sites"] > 0)
    total_sites     = sum(r["call_sites"] for r in results)
    total_reachable = sum(r["reachable_sites"] for r in results)
    any_truncated   = any(r["truncated"] for r in results)
    files_scanned   = results[0]["files_scanned"] if results else 0
    entrypoints     = results[0]["entrypoints"] if results else 0

    print("\n" + "="*60)
    print("BENCHMARK SUMMARY — OWASP Juice Shop")
    print("="*60)
    rows = [
        ("npm dependencies mapped",    len(graph.deps)),
        ("Source files scanned",        files_scanned),
        ("Entrypoints detected",         entrypoints),
        ("Advisories queried (OSV)",     total),
        ("Advisories with call sites",   with_candidates),
        ("Advisories with reachable sites", with_reachable),
        ("Total candidate call sites",   total_sites),
        ("Total reachable call sites",   total_reachable),
        ("Candidate limit reached",      "Yes" if any_truncated else "No"),
        ("npm audit vulnerabilities",    sum(vuln_counts.values()) if vuln_counts else "n/a"),
    ]
    for label, val in rows:
        print(f"  {label:<40s} {val}")

    top = sorted(results, key=lambda r: r["reachable_sites"], reverse=True)[:args.top]
    if top:
        print(f"\nTop {args.top} advisories by reachable call sites:")
        print(f"  {'Advisory ID':<45} {'Package':<30} {'Sev':<8} {'Sites':>5} {'Reach':>5}")
        print("  " + "-"*100)
        for r in top:
            print(f"  {r['id']:<45} {r['package']:<30} {r['severity']:<8} "
                  f"{r['call_sites']:>5} {r['reachable_sites']:>5}")

    # write JSON results for further analysis
    out = _PROJECT / "state" / "benchmark_juice_shop.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({
        "repo": str(repo),
        "dep_count": len(graph.deps),
        "files_scanned": files_scanned,
        "entrypoints": entrypoints,
        "advisories": results,
        "npm_audit": vuln_counts,
    }, indent=2))
    print(f"\nFull results written to {out}")


if __name__ == "__main__":
    main()
