"""
Framework import: turn text extracted from a framework PDF into individual requirements.

This sample has the two single-pattern profiles (NIST AI RMF 1.0 and OWASP Top 10 for LLM Applications 2025).
The full platform also parses the EU AI Act, NIST AI 600-1, SBP ETG&RMF and PISF.
"""
import re
import unicodedata

PROFILES = {
    # NIST AI RMF 1.0 core: "GOVERN 1.1: <statement>"
    "nist_ai_rmf": {"id": re.compile(r"^((?:GOVERN|MAP|MEASURE|MANAGE)\s+\d+\.\d+):\s*(.*)$"),
                    "expected": 72},
    # OWASP Top 10 for LLM Apps 2025: "LLM01:2025 Prompt Injection"
    "owasp_llm_2025": {"id": re.compile(r"^(LLM\d{2})(?::2025|:)?\s+(.+)$"), "expected": 10},
}
_LEADER = re.compile(r"(\.\s+){4,}")
_NOISE = re.compile(r"^\s*(Page \d+|\d+\s*$|NIST AI 100-1|AI RMF 1\.0)\b.*$", re.I)


def _clean(lines):
    text = " ".join(l.strip() for l in lines if l.strip() and not _NOISE.match(l))
    text = re.sub(r"(\w)- (\w)", r"\1\2", text)          # un-hyphenate line breaks
    text = re.sub(r"\s+", " ", text).strip()
    return re.sub(r"\s[A-Z]\.\s+[A-Z][A-Z &/,-]{3,}$", "", text)   # trailing section heading ("F. CHANGE MANAGEMENT")


def parse(text, profile):
    prof = PROFILES[profile]
    items, cur = [], None
    for line in text.splitlines():
        if _LEADER.search(line):           # table of contents entry
            continue
        m = prof["id"].match(line.strip())
        if m:
            if cur:
                items.append(cur)
            cur = {"id": re.sub(r"\s+", " ", m.group(1)), "title_line": m.group(2), "lines": [m.group(2)]}
        elif cur:
            cur["lines"].append(line)
    if cur:
        items.append(cur)
    seen, out, dupes = set(), [], []
    for it in items:
        body = _clean(it["lines"])
        if it["id"] in seen:
            dupes.append(it["id"])
            continue
        seen.add(it["id"])
        out.append({"id": it["id"], "title": _clean([it["title_line"]])[:120], "text": body[:1500]})
    return {"requirements": out,
            "report": {"parsed": len(out), "expected": prof.get("expected"), "duplicates_skipped": dupes,
                       "short": [r["id"] for r in out if len(r["text"]) < 40]}}
