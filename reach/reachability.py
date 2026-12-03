"""Static reachability pre-filter.

Job: given (a) a repo checkout and (b) a symbol set from the advisory, find the
CANDIDATE CALL SITES we hand to the LLM verifier, and detect ENTRYPOINTS so we
can show it the shape of a plausible call chain.

This is intentionally dumb and fast: ripgrep-style substring/regex matching plus
a lightweight, non-validating scan for common entrypoint patterns (HTTP routes,
CLI arg handlers, message consumers, import-time side effects).  The LLM does
the real reasoning; our contract is "never miss an obvious candidate, never
send the whole repo."

It is strictly READ-ONLY: files are opened 'r' and nothing is written to /repo.
"""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from freehold.log import setup

log = setup("reachability")

MAX_FILE_BYTES = 400_000
MAX_CANDIDATES = 60
MAX_FILES = 8_000

# entrypoint heuristics per language family
ENTRY_PATTERNS = [
    # Python web frameworks
    (re.compile(r"@(app|router|bp|blueprint)\.(route|get|post|put|patch|delete)\("), "http_route", "py"),
    # FastAPI / Flask / Starlette decorators, plus django urlpatterns callables
    (re.compile(r"path\(\s*['\"][^'\"]+['\"]\s*,\s*([A-Za-z_][\w.]*)"), "http_route", "py"),
    (re.compile(r"if\s+__name__\s*==\s*['\"]__main__['\"]"), "cli_main", "py"),
    (re.compile(r"argparse\.ArgumentParser|click\.(command|group)|typer\.Typer"), "cli_main", "py"),
    (re.compile(r"@(?:celery|shared_task|task|app\.task)\b"), "message_consumer", "py"),
    # JS/TS web frameworks
    (re.compile(r"\b(?:app|router)\.(?:get|post|put|patch|delete|use|all)\(\s*['\"`]"), "http_route", "js"),
    (re.compile(r"\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b"), "http_route", "js"),
    (re.compile(r"addEventListener\(\s*['\"]message['\"]"), "message_consumer", "js"),
    # Go HTTP
    (re.compile(r"\b(?:http\.HandleFunc|mux\.HandleFunc|r\.(?:GET|POST|PUT|PATCH|DELETE))\("), "http_route", "go"),
    (re.compile(r"func\s+\(\w+\s+\*?\w+\)\s+ServeHTTP\("), "http_route", "go"),
]


@dataclass
class CallSite:
    file: str        # repo-relative
    line: int        # 1-based
    text: str        # trimmed source line
    symbol: str      # which symbol matched
    kind: str        # "literal" (import/require) | "call" | "attribute"
    reachable_file: bool = True   # is this file imported (transitively) from an entrypoint?
    via: str = ""                 # a sample entrypoint/import path that reaches it


@dataclass
class Entrypoint:
    file: str
    line: int
    text: str
    kind: str        # http_route | cli_main | message_consumer


@dataclass
class ReachResult:
    call_sites: list[CallSite] = field(default_factory=list)
    entrypoints: list[Entrypoint] = field(default_factory=list)
    files_scanned: int = 0
    truncated: bool = False

    @property
    def has_candidates(self) -> bool:
        return bool(self.call_sites)

    @property
    def reachable_sites(self) -> list[CallSite]:
        """Call sites in files reachable from a detected entrypoint."""
        return [c for c in self.call_sites if c.reachable_file]


class _DocstringTracker:
    """Track Python triple-quoted strings so prose isn't read as code.

    For non-Python languages we only strip trailing `//`/`#` comments.  Good
    enough for pre-filtering; the LLM reads the real source.
    """

    def __init__(self) -> None:
        self._in: str | None = None

    def code_view(self, line: str, lang: str) -> str:
        if lang != "py":
            return _strip_line_comment(line, lang)
        out = []
        i = 0
        n = len(line)
        while i < n:
            if self._in:
                end = line.find(self._in, i)
                if end == -1:
                    return "".join(out)  # rest of line is inside the string
                i = end + 3
                self._in = None
                continue
            ch = line[i]
            if ch in "\"'":
                triple = line[i:i + 3]
                if triple in ('"""', "'''"):
                    self._in = triple
                    i += 3
                    continue
                # single-quoted string literal: skip to its close
                end = line.find(ch, i + 1)
                if end == -1:
                    out.append(line[i:])  # unterminated, take rest
                    break
                out.append(line[i:end + 1])
                i = end + 1
                continue
            if ch == "#":
                break
            out.append(ch)
            i += 1
        return "".join(out)


def _strip_line_comment(line: str, lang: str) -> str:
    if lang in ("js", "go"):
        # naive: strip // outside quotes (good enough for pre-filter)
        out, quote = [], None
        i = 0
        while i < len(line):
            ch = line[i]
            if quote:
                if ch == quote and line[i - 1] != "\\":
                    quote = None
                out.append(ch)
            elif ch in "\"'`":
                quote = ch
                out.append(ch)
            elif ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
                break
            else:
                out.append(ch)
            i += 1
        return "".join(out)
    if lang == "py":
        return line.split("#", 1)[0]
    return line


def _iter_source_files(root: Path, globs: list[str], ignore_dirs: set[str]) -> list[Path]:
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ignore_dirs and not d.startswith(".")]
        for fn in filenames:
            if not any(fnmatch.fnmatch(fn, g) for g in globs):
                continue
            p = Path(dirpath) / fn
            try:
                if p.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            out.append(p)
            if len(out) >= MAX_FILES:
                return out
    return out


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def _symbol_regex(symbols: list[str]) -> list[tuple[str, re.Pattern]]:
    """Compile one word-boundary regex per symbol.

    Qualified symbols (a.b.c) match literally across the separator but tolerate
    py '::'/js '.'/'#' variance by splitting on the last component for a looser
    secondary match.
    """
    compiled = []
    for sym in symbols:
        # word-boundary-ish: allow a preceding '.' or ':' (attribute access), just
        # not another identifier char, so `obj.load_payload(` still matches.
        try:
            compiled.append((sym, re.compile(r"(?<![\w])" + re.escape(sym) + r"(?![\w])")))
        except re.error:
            continue
    return compiled


def scan_directory(root: str | Path, symbols: list[str], *, globs: list[str],
                   ignore_dirs: set[str] | None = None) -> ReachResult:
    root = Path(root)
    ignore = ignore_dirs or {"node_modules", ".git", "dist", "build", "vendor", ".venv"}
    result = ReachResult()
    symbol_res = _symbol_regex(symbols)
    generic_names = _generic_names(symbols)

    files = _iter_source_files(root, globs, ignore)
    result.files_scanned = len(files)
    if result.files_scanned >= MAX_FILES:
        result.truncated = True

    # import graph: which files actually get pulled in from an entrypoint
    edges, entry_files = _build_import_graph(root, files)
    reachable_files = _reachable_files(edges, entry_files) if entry_files else {}

    def _file_reachable(rel: str) -> tuple[bool, str]:
        if not entry_files:
            return True, ""  # can't reason about reachability without an entrypoint
        if rel in reachable_files:
            return True, reachable_files[rel]
        return False, ""

    for path in files:
        rel = str(path.relative_to(root)).replace(os.sep, "/")
        text = _read(path)
        if text is None:
            continue
        lang = _lang_for(rel)
        lines = text.splitlines()
        in_doc = _DocstringTracker()
        for lineno, line in enumerate(lines, 1):
            if len(line) > 500:
                line = line[:500]
            # don't treat prose in docstrings/comments as code
            code_line = in_doc.code_view(line, lang)
            if result.entrypoints and len(result.entrypoints) < 50:
                _scan_entrypoints(rel, lineno, code_line, lang, result.entrypoints)
            elif len(result.entrypoints) < 50:
                _scan_entrypoints(rel, lineno, code_line, lang, result.entrypoints)

            if len(result.call_sites) >= MAX_CANDIDATES:
                result.truncated = True
                return result

            best = _best_symbol_on_line(code_line, symbol_res, generic_names)
            if best is not None:
                sym, kind = best
                reachable, via = _file_reachable(rel)
                result.call_sites.append(
                    CallSite(file=rel, line=lineno, text=line.strip(),
                             symbol=sym, kind=kind, reachable_file=reachable, via=via))
        if len(result.call_sites) >= MAX_CANDIDATES:
            result.truncated = True
            break

    # rank: reachable files first, real calls before literals, qualified before generic
    result.call_sites.sort(key=lambda c: (
        not c.reachable_file, c.kind == "literal", c.kind == "import"))
    return result


def _best_symbol_on_line(line: str, symbol_res: list[tuple[str, re.Pattern]],
                         generic_names: list[str]) -> tuple[str, str] | None:
    """Pick the most specific symbol that appears on this line.

    Preference: a qualified/exact match beats a generic-member match, and a real
    call beats an import/attribute. This makes the call chain read naturally
    (e.g. `pyaml_lite.load_payload(raw)` is reported as symbol `load_payload`).
    """
    matches: list[tuple[int, str, str]] = []  # (rank, symbol, kind)
    for sym, rx in symbol_res:
        if not rx.search(line):
            continue
        kind = _classify_line(line, sym)
        if kind == "import":
            kind = "literal"
        # rank: real call > attribute > literal; prefer shorter/bare symbol for calls
        call_rank = {"call": 0, "attribute": 1, "literal": 2}.get(kind, 3)
        matches.append((call_rank * 100 + len(sym), sym, kind))
    # generic member calls, e.g. `.load_payload(` for bare symbol `load_payload`
    for name in generic_names:
        if re.search(r"[.\s]" + re.escape(name) + r"\s*\(", line):
            matches.append((0 * 100 + len(name), name, "call"))
    if not matches:
        return None
    matches.sort()
    _, sym, kind = matches[0]
    return sym, kind


def _generic_names(symbols: list[str]) -> list[str]:
    out = []
    for s in symbols:
        last = re.split(r"[.:#]", s)[-1]
        if last and last != s and len(last) >= 4:
            out.append(last)
    return out


def _classify_line(line: str, sym: str) -> str:
    stripped = line.strip()
    if re.match(r"^\s*(import|from|require|use|#include)\b", stripped) or \
            "require(" in stripped and "import" in stripped.lower():
        return "import"
    if re.search(re.escape(sym) + r"\s*\(", line):
        return "call"
    return "attribute"


def _scan_entrypoints(rel: str, lineno: int, line: str, lang: str, out: list[Entrypoint]) -> None:
    for pattern, kind, plang in ENTRY_PATTERNS:
        if plang != lang:
            continue
        if pattern.search(line):
            out.append(Entrypoint(file=rel, line=lineno, text=line.strip(), kind=kind))
            return


def _build_import_graph(root: Path, files: list[Path]) -> tuple[dict[str, set[str]], set[str]]:
    """Return (edges: file -> imported files, entrypoint_files).

    This is a deliberately shallow, per-language import resolver:
      py  : import x / from x import y  -> module path -> file
      js  : import ... from './x' / require('./x')
      go  : import "pkg/path"           -> package dir files
    It resolves only in-repo imports (relative or package-local). External
    packages are ignored (they are the *vulnerable* code, not our entrypoints).
    """
    module_to_file: dict[str, str] = {}
    for p in files:
        rel = str(p.relative_to(root)).replace(os.sep, "/")
        if rel.endswith(".py"):
            mod = rel[:-3].replace("/", ".")
            if mod.endswith(".__init__"):
                mod = mod[: -len(".__init__")]
            module_to_file[mod] = rel
            module_to_file.setdefault(mod.rsplit(".", 1)[-1], rel)

    edges: dict[str, set[str]] = {str(p.relative_to(root)).replace(os.sep, "/"): set()
                                  for p in files}
    entrypoint_files: set[str] = set()

    for p in files:
        rel = str(p.relative_to(root)).replace(os.sep, "/")
        text = _read(p) or ""
        lang = _lang_for(rel)
        # test files are NOT runtime entrypoints: they don't ship, so a symbol only
        # imported by a test is dead code from the application's perspective.
        if _is_test_path(rel):
            continue
        # detect entrypoint file (any entrypoint pattern in the file)
        for pattern, _kind, plang in ENTRY_PATTERNS:
            if plang == lang and pattern.search(text):
                entrypoint_files.add(rel)
                break
        if rel.endswith(".py"):
            for m in re.finditer(r"^\s*from\s+([.\w]+)\s+import|^\s*import\s+([.\w]+)", text, re.M):
                mod = (m.group(1) or m.group(2) or "").strip().lstrip(".")
                target = module_to_file.get(mod) or module_to_file.get(mod.split(".")[0])
                if target and target != rel:
                    edges[rel].add(target)
        elif lang == "js":
            for m in re.finditer(r"""(?:import[^;]*?from\s*|require\()\s*['"](\.{1,2}/[^'"]+)['"]""", text):
                spec = m.group(1)
                base = os.path.normpath(os.path.join(os.path.dirname(rel), spec)).replace(os.sep, "/")
                for cand in (base, base + ".ts", base + ".js", base + ".tsx", base + ".jsx",
                             base + "/index.ts", base + "/index.js"):
                    if cand in edges:
                        edges[rel].add(cand)
                        break
        elif lang == "go":
            for m in re.finditer(r'import\s+(?:\w+\s+)?"([^"]+)"', text):
                pkg = m.group(1).rsplit("/", 1)[-1]
                for other in edges:
                    if other != rel and f"/{pkg}/" in "/" + other and other.endswith(".go"):
                        edges[rel].add(other)
    return edges, entrypoint_files


_TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|__tests__|spec|test_?data)(/|$)|(^|/)(test_[^/]+|[^/]+_test\.[a-z]+|"
    r"[^/]+\.(test|spec)\.[a-z]+)$", re.IGNORECASE)


def _is_test_path(rel: str) -> bool:
    return bool(_TEST_PATH_RE.search(rel))


def _reachable_files(edges: dict[str, set[str]], starts: set[str]) -> dict[str, str]:
    """BFS from entrypoints; return file -> first entrypoint that reaches it."""
    seen: dict[str, str] = {}
    queue = [(s, s) for s in starts]
    while queue:
        node, origin = queue.pop(0)
        if node in seen:
            continue
        seen[node] = origin
        for nxt in edges.get(node, ()):
            if nxt not in seen:
                queue.append((nxt, origin))
    return seen


def _lang_for(rel: str) -> str:
    if rel.endswith((".py",)):
        return "py"
    if rel.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
        return "js"
    if rel.endswith(".go"):
        return "go"
    return "other"


def render_for_prompt(reach: ReachResult, repo_root: str, max_sites: int = 25,
                      max_entry: int = 15) -> str:
    lines = [f"REPO: {repo_root}", f"FILES SCANNED: {reach.files_scanned}",
             f"CANDIDATE CALL SITES: {len(reach.call_sites)}"
             + (" (truncated)" if reach.truncated else "")]

    if reach.entrypoints:
        lines.append("\nENTRYPOINTS (static heuristic — verify before trusting):")
        for e in reach.entrypoints[:max_entry]:
            lines.append(f"  [{e.kind}] {e.file}:{e.line}  {e.text[:160]}")
        if len(reach.entrypoints) > max_entry:
            lines.append(f"  … {len(reach.entrypoints) - max_entry} more")

    if reach.call_sites:
        lines.append("\nCANDIDATE CALL SITES (file:line — kind — symbol — file-reachability):")
        for c in reach.call_sites[:max_sites]:
            tag = (f"reachable via {c.via}" if c.reachable_file and c.via
                   else ("reachable" if c.reachable_file else "DEAD CODE: not imported from any entrypoint"))
            lines.append(f"  {c.file}:{c.line}  [{c.kind}] {c.symbol}  <{tag}>")
            lines.append(f"      {c.text[:200]}")
        if len(reach.call_sites) > max_sites:
            lines.append(f"  … {len(reach.call_sites) - max_sites} more candidates")
    else:
        lines.append("\nNo candidate call sites for the extracted symbols.")
    return "\n".join(lines)
