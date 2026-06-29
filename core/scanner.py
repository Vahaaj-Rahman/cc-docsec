"""
Keyword + fuzzy + PII + regex + entropy scanner.
PII scanning uses pure regex + context window (no external NLP dependencies).
"""
from __future__ import annotations
import math
import re
import string
from dataclasses import dataclass, field

from rapidfuzz import fuzz, process as rfprocess

from config import (
    FUZZY_THRESHOLD,
    ENTROPY_THRESHOLD,
    ENTROPY_MIN_LEN,
    ENTROPY_MAX_LEN,
    PII_CONFIRMED,
    PII_POSSIBLE,
    CLUSTER_WINDOW,
    CLUSTER_MIN_SIGNALS,
)
from core.patterns import scan_patterns, mask_value


# ── Data classes ───────────────────────────────────────────────────────────

@dataclass
class KeywordHit:
    keyword: str
    category: str
    match: str
    fuzzy: bool
    score: float        # 100 for exact, rapidfuzz score for fuzzy
    page: int
    context: str
    start: int


@dataclass
class PIIHit:
    entity_type: str
    value: str
    masked: str
    confidence: float
    tier: str           # CONFIRMED / POSSIBLE
    page: int
    context: str
    start: int


@dataclass
class RegexHit:
    pattern_name: str
    label: str
    value: str
    masked: str
    page: int
    context: str
    start: int


@dataclass
class EntropyHit:
    value: str
    entropy: float
    page: int
    context: str
    start: int


@dataclass
class ScanResult:
    keywords: list[KeywordHit] = field(default_factory=list)
    pii: list[PIIHit] = field(default_factory=list)
    regex: list[RegexHit] = field(default_factory=list)
    entropy: list[EntropyHit] = field(default_factory=list)
    clusters: int = 0
    errors: list[str] = field(default_factory=list)


# ── Keyword scanning ───────────────────────────────────────────────────────

def _build_exact_pattern(keyword: str) -> re.Pattern:
    words = keyword.strip().split()
    escaped = [re.escape(w) for w in words]
    return re.compile(r"\b" + r"\s+".join(escaped) + r"\b", re.IGNORECASE)


def scan_keywords(
    text: str,
    page: int,
    keywords: list[dict],
) -> list[KeywordHit]:
    hits: list[KeywordHit] = []
    keyword_strings = [kw["keyword"] for kw in keywords]
    kw_map = {kw["keyword"]: kw for kw in keywords}

    # Exact phrase matching
    for kw in keywords:
        pat = _build_exact_pattern(kw["keyword"])
        for m in pat.finditer(text):
            start = max(0, m.start() - 60)
            end = min(len(text), m.end() + 60)
            hits.append(
                KeywordHit(
                    keyword=kw["keyword"],
                    category=kw["category"],
                    match=m.group(),
                    fuzzy=False,
                    score=100.0,
                    page=page,
                    context=text[start:end],
                    start=m.start(),
                )
            )

    # Fuzzy matching on sentences/tokens
    if keyword_strings:
        sentences = re.split(r"[.\n!?;]", text)
        exact_kws = {kw["keyword"].lower() for kw in keywords}
        for sent in sentences:
            sent = sent.strip()
            if not sent:
                continue
            results = rfprocess.extract(
                sent, keyword_strings, scorer=fuzz.partial_ratio, limit=5
            )
            for kw_str, score, _ in results:
                if score >= FUZZY_THRESHOLD and kw_str.lower() not in exact_kws:
                    kw = kw_map[kw_str]
                    if not kw.get("fuzzy", True):
                        continue
                    idx = text.lower().find(sent.lower())
                    ctx_start = max(0, idx - 30) if idx != -1 else 0
                    ctx_end = min(len(text), (idx + len(sent) + 30)) if idx != -1 else 120
                    hits.append(
                        KeywordHit(
                            keyword=kw_str,
                            category=kw["category"],
                            match=sent[:80],
                            fuzzy=True,
                            score=float(score),
                            page=page,
                            context=text[ctx_start:ctx_end],
                            start=idx if idx != -1 else 0,
                        )
                    )

    return hits


# ── PII scanning ───────────────────────────────────────────────────────────

_CONTEXT_WINDOW = 80   # chars each side to search for context words


def scan_pii(
    text: str,
    page: int,
    pii_patterns: list[dict],   # from DB — replaces Presidio analyzer
) -> list[PIIHit]:
    if not pii_patterns:
        return []
    hits: list[PIIHit] = []
    seen: set[tuple] = set()   # deduplicate (name, start) pairs

    for pat in pii_patterns:
        if not pat.get("enabled", True):
            continue
        try:
            compiled = re.compile(pat["regex"])
        except re.error:
            continue

        ctx_words = [
            w.strip().lower()
            for w in pat.get("context_words", "").replace(",", " ").split()
            if w.strip()
        ]
        base_score = float(pat.get("base_score", 0.5))

        for m in compiled.finditer(text):
            val = m.group().strip()
            if not val:
                continue

            # Context window
            ctx_start = max(0, m.start() - _CONTEXT_WINDOW)
            ctx_end = min(len(text), m.end() + _CONTEXT_WINDOW)
            surrounding = text[ctx_start:ctx_end].lower()

            # Boost score if any context word found nearby
            score = base_score
            if ctx_words and any(cw in surrounding for cw in ctx_words):
                score = min(1.0, base_score + 0.35)

            if score < PII_POSSIBLE:
                continue

            key = (pat["name"], m.start())
            if key in seen:
                continue
            seen.add(key)

            tier = "CONFIRMED" if score >= PII_CONFIRMED else "POSSIBLE"
            hits.append(
                PIIHit(
                    entity_type=pat["name"],
                    value=val,
                    masked=val,
                    confidence=round(score, 2),
                    tier=tier,
                    page=page,
                    context=text[ctx_start:ctx_end],
                    start=m.start(),
                )
            )
    return hits


def _mask_pii(value: str) -> str:
    if len(value) <= 4:
        return "****"
    return value[:2] + "*" * (len(value) - 4) + value[-2:]


# ── Regex scanning ─────────────────────────────────────────────────────────

def scan_regex(text: str, page: int) -> list[RegexHit]:
    raw = scan_patterns(text)
    hits: list[RegexHit] = []
    for r in raw:
        hits.append(
            RegexHit(
                pattern_name=r["type"],
                label=r["label"],
                value=r["value"],
                masked=r["masked"],
                page=page,
                context=r["context"],
                start=r["start"],
            )
        )
    return hits


# ── Shannon entropy ────────────────────────────────────────────────────────

_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-]{20,512}")


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((f / n) * math.log2(f / n) for f in freq.values())


def scan_entropy(text: str, page: int) -> list[EntropyHit]:
    hits: list[EntropyHit] = []
    for m in _TOKEN_RE.finditer(text):
        val = m.group()
        if len(val) < ENTROPY_MIN_LEN or len(val) > ENTROPY_MAX_LEN:
            continue
        ent = _shannon(val)
        if ent >= ENTROPY_THRESHOLD:
            ctx_start = max(0, m.start() - 40)
            ctx_end = min(len(text), m.end() + 40)
            hits.append(
                EntropyHit(
                    value=val,
                    entropy=round(ent, 3),
                    page=page,
                    context=text[ctx_start:ctx_end],
                    start=m.start(),
                )
            )
    return hits


# ── Co-occurrence clustering ───────────────────────────────────────────────

def count_clusters(result: ScanResult, text_len: int) -> int:
    positions: list[int] = []
    for h in result.keywords:
        positions.append(h.start)
    for h in result.pii:
        positions.append(h.start)
    for h in result.regex:
        positions.append(h.start)
    for h in result.entropy:
        positions.append(h.start)

    positions.sort()
    clusters = 0
    i = 0
    while i < len(positions):
        window_end = positions[i] + CLUSTER_WINDOW
        count = sum(1 for p in positions if positions[i] <= p <= window_end)
        if count >= CLUSTER_MIN_SIGNALS:
            clusters += 1
            i += count
        else:
            i += 1
    return clusters
