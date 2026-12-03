"""Advisory parsing: turn OSV free-text into candidate symbols to look for.

Advisories describe the vulnerable code path in prose (summary + details) and
sometimes in Markdown with code spans.  We extract the *symbols* the agent
should grep for: function/method names, package-internal module paths, and any
explicitly-cited callables.  This is a cheap, deterministic pre-filter — the
LLM does the real reasoning, but it should never be handed an empty symbol set.

Extraction heuristics, in order of confidence:
  1. fenced code blocks / inline `code` spans that look like identifiers
  2. backticked qualified names (pkg.module.func)
  3. sentences with 'in <symbol>()' / 'via <symbol>' / 'calls <symbol>'
  4. capitalized CamelCase / snake_case tokens that recur
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# identifiers: dotted, camelCase, snake_case, with optional ()
_IDENT = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*(?:(?:\.|::|#)[A-Za-z_][A-Za-z0-9_]*)*)\s*\(?\)?")
_BACKTICK = re.compile(r"`([^`]+)`")
_FENCE = re.compile(r"```[a-zA-Z0-9]*\n(.*?)```", re.DOTALL)
_CUE = re.compile(
    r"(?:in|via|calls?|invokes?|uses?|reach(?:es|ed)?|call(?:s|ed)? to|"
    r"through|within|entry(?:point)?|function|method|class)\s+"
    r"`?([A-Za-z_][A-Za-z0-9_.::#]*)\b",
    re.IGNORECASE,
)
_STOPWORDS = {
    "the", "a", "an", "and", "or", "of", "to", "in", "is", "are", "was", "were",
    "this", "that", "for", "with", "on", "by", "be", "as", "it", "if", "at",
    "may", "can", "will", "would", "could", "should", "which", "when", "where",
    "version", "versions", "package", "library", "module", "function", "method",
    "class", "code", "user", "users", "request", "requests", "data", "input",
    "output", "test", "tests", "issue", "issues", "fix", "fixed", "affected",
}

# very generic names that appear everywhere; not useful as call-site signals
_TOO_GENERIC = {
    "get", "set", "run", "init", "main", "new", "call", "load", "save", "read",
    "write", "open", "close", "parse", "format", "handle", "process", "config",
    "string", "list", "dict", "object", "value", "result", "response", "error",
    "args", "kwargs", "self", "this", "super", "true", "false", "none", "null",
}


@dataclass
class AdvisorySymbols:
    advisory_id: str
    package: str
    qualified: list[str] = field(default_factory=list)   # dotted names (most specific)
    bare: list[str] = field(default_factory=list)        # single identifiers
    evidence_snippets: list[str] = field(default_factory=list)

    @property
    def all(self) -> list[str]:
        # qualified first: higher signal
        return self.qualified + self.bare

    def is_empty(self) -> bool:
        return not self.qualified and not self.bare


def extract(advisory_id: str, package: str, summary: str, details: str) -> AdvisorySymbols:
    text = f"{summary}\n{details}"
    out = AdvisorySymbols(advisory_id=advisory_id, package=package,
                          evidence_snippets=[s for s in (summary, details) if s])
    seen: set[str] = set()

    def add(name: str, qualified: bool) -> None:
        name = name.strip("`*_.:()[]{} ")
        if not name or len(name) < 3:
            return
        low = name.lower()
        if low in _STOPWORDS or low in _TOO_GENERIC:
            return
        if not _looks_like_code(name):
            return
        if name in seen:
            return
        seen.add(name)
        if qualified and any(ch in name for ch in ".:#"):
            out.qualified.append(name)
        else:
            out.bare.append(name)

    # 1. code fences + inline code
    for block in _FENCE.findall(text):
        for ident in _IDENT.findall(block):
            add(ident, qualified=True)
    for span in _BACKTICK.findall(text):
        m = _IDENT.search(span)
        if m:
            add(m.group(1), qualified=True)

    # 2. cue phrases ("in X()", "via X", "calls X")
    for m in _CUE.finditer(text):
        candidate = m.group(1)
        # skip when the cue word is followed by a stopword noun phrase
        if candidate.lower() in _STOPWORDS:
            continue
        add(candidate, qualified=True)

    # 3. recurring codeish tokens
    counts: dict[str, int] = {}
    for m in _IDENT.finditer(text):
        tok = m.group(1)
        counts[tok] = counts.get(tok, 0) + 1
    for tok, n in counts.items():
        if n >= 2 and (_looks_like_code(tok) and any(
                c.isupper() or c in "_." or c == ":" for c in tok)):
            add(tok, qualified=False)

    return out


def _looks_like_code(tok: str) -> bool:
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_.::#]*$", tok):
        return False
    if "." in tok or "::" in tok or "#" in tok:
        return True
    if "_" in tok or "-" in tok:
        return True
    # CamelCase or ALLCAPS-ish
    if re.search(r"[a-z][A-Z]", tok) or re.search(r"^[A-Z]{2,}", tok):
        return True
    return False


def render_for_prompt(syms: AdvisorySymbols) -> str:
    lines = [f"ADVISORY: {syms.advisory_id} (package: {syms.package})"]
    if syms.qualified:
        lines.append("Qualified symbols referenced:")
        lines += [f"  - {s}" for s in syms.qualified[:20]]
    if syms.bare:
        lines.append("Bare identifiers referenced:")
        lines += [f"  - {s}" for s in syms.bare[:20]]
    if syms.is_empty():
        lines.append("(no explicit symbols extracted — reason from the prose)")
    return "\n".join(lines)
