"""Dependency-map: parse lockfiles into a normalized dependency set.

The auditor's first question is "do I even use this package?".  Before we ask
an LLM anything, we answer it cheaply from the lockfile so we never spend a
token — or a network call — on advice about a package that is not in the tree.

Supported (stdlib only):
    package-lock.json (npm v2/v3)   -> {"name": {"version": "..", "ecosystem": "npm"}}
    yarn.lock (v1, best effort)
    requirements.txt                 -> pip lines, including `==` pins
    poetry.lock / Pipfile.lock       -> via simple TOML-free regex extraction
    go.mod                           -> require blocks and single requires
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from freehold.log import setup

log = setup("depmap")

LOCKFILE_PRIORITY = [
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "requirements.txt", "poetry.lock", "Pipfile.lock",
    "go.mod", "go.sum",
]

# name -> (version, ecosystem)
DepSet = dict[str, dict[str, str]]

_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]+\])?\s*(?:==|~=|>=|<=|>|<|===)?\s*([0-9][^\s;#]*)?")


@dataclass
class DependencyGraph:
    repo: str
    deps: DepSet = field(default_factory=dict)
    source_file: str | None = None
    ecosystem: str | None = None
    warnings: list[str] = field(default_factory=list)

    def has(self, name: str) -> bool:
        return _norm(name) in self.deps

    def version_of(self, name: str) -> str | None:
        entry = self.deps.get(_norm(name))
        return entry["version"] if entry else None

    def summary(self) -> str:
        return f"{self.repo}: {len(self.deps)} deps from {self.source_file}"


def _norm(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def parse_repo(repo_dir: str | Path, repo_slug: str = "unknown") -> DependencyGraph:
    root = Path(repo_dir)
    graph = DependencyGraph(repo=repo_slug)
    for candidate in LOCKFILE_PRIORITY:
        path = root / candidate
        if not path.exists():
            continue
        try:
            if candidate == "package-lock.json":
                _parse_package_lock(path, graph)
            elif candidate == "yarn.lock":
                _parse_yarn_lock(path, graph)
            elif candidate == "requirements.txt":
                _parse_requirements(path, graph)
            elif candidate in ("poetry.lock", "Pipfile.lock"):
                _parse_locked_json_or_toml(path, graph)
            elif candidate == "go.mod":
                _parse_go_mod(path, graph)
            elif candidate in ("go.sum",):
                continue  # go.mod is far more useful; skip sums
            graph.source_file = candidate
            graph.ecosystem = _ecosystem_for(candidate)
            break
        except (OSError, ValueError, json.JSONDecodeError) as e:
            graph.warnings.append(f"{candidate}: {e}")
    if not graph.source_file:
        graph.warnings.append("no supported lockfile found")
    return graph


def _ecosystem_for(filename: str) -> str:
    if filename in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
        return "npm"
    if filename == "go.mod" or filename == "go.sum":
        return "go"
    return "py"


def _add(graph: DependencyGraph, name: str, version: str, eco: str) -> None:
    key = _norm(name)
    # keep the highest version seen (lockfiles can list nested dupes)
    existing = graph.deps.get(key)
    if existing is None or _ver_key(version) > _ver_key(existing["version"]):
        graph.deps[key] = {"version": version, "ecosystem": eco, "display": name}


def _ver_key(v: str) -> tuple:
    return tuple(int(p) if p.isdigit() else 0 for p in re.split(r"[.\-+]", v) if p)


# -- npm -------------------------------------------------------------------
def _parse_package_lock(path: Path, graph: DependencyGraph) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    packages = data.get("packages") or {}
    if packages:
        for key, meta in packages.items():
            if not key or not key.startswith("node_modules/"):
                continue
            name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
            version = str(meta.get("version") or "")
            if version:
                _add(graph, name, version, "npm")
    deps = data.get("dependencies") or {}
    for name, meta in deps.items():
        version = str((meta or {}).get("version") or "")
        if version:
            _add(graph, name, version, "npm")


_YARN_HEADER = re.compile(r'^"?(@?[^@\s"]+)@')


def _parse_yarn_lock(path: Path, graph: DependencyGraph) -> None:
    current = None
    in_entry = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        if not line.startswith(" ") and line.rstrip().endswith(":"):
            m = _YARN_HEADER.match(line.split(",")[0])
            current = m.group(1) if m else None
            in_entry = True
            continue
        if in_entry and current and line.strip().startswith("version"):
            ver = line.split('"', 2)[1] if '"' in line else line.split(":", 1)[1].strip()
            _add(graph, current, ver, "npm")
            current = None
            in_entry = False


# -- python ----------------------------------------------------------------
def _parse_requirements(path: Path, graph: DependencyGraph) -> None:
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ_LINE.match(line)
        if not m:
            continue
        name, version = m.group(1), m.group(2) or ""
        if name.lower() in {"python", "pip", "setuptools"}:
            continue
        _add(graph, name, version or "0.0.0", "py")


def _parse_locked_json_or_toml(path: Path, graph: DependencyGraph) -> None:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".lock" and text.lstrip().startswith("{") is False:
        # poetry.lock is TOML: pull [[package]] blocks with name/version
        block = {}
        for line in text.splitlines():
            s = line.strip()
            if s == "[[package]]":
                if block.get("name"):
                    _add(graph, block["name"], block.get("version", "0.0.0"), "py")
                block = {}
            elif s.startswith("name ="):
                block["name"] = s.split("=", 1)[1].strip().strip('"')
            elif s.startswith("version ="):
                block["version"] = s.split("=", 1)[1].strip().strip('"')
        if block.get("name"):
            _add(graph, block["name"], block.get("version", "0.0.0"), "py")
        return
    data = json.loads(text)
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            ver = (meta or {}).get("version", "0.0.0").lstrip("=")
            _add(graph, name, ver, "py")


# -- go --------------------------------------------------------------------
_GO_REQUIRE = re.compile(r"^\s*([^\s]+)\s+v?([0-9][^\s/]*)")


def _parse_go_mod(path: Path, graph: DependencyGraph) -> None:
    in_block = False
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.split("//", 1)[0].strip()
        if not s:
            continue
        if s.startswith("require ("):
            in_block = True
            continue
        if in_block and s == ")":
            in_block = False
            continue
        target = s[len("require"):].strip() if s.startswith("require ") else (s if in_block else None)
        if target is None:
            continue
        m = _GO_REQUIRE.match(target)
        if m:
            _add(graph, m.group(1), m.group(2), "go")
