"""
Deterministic 0-100 risk score formula.
"""
from __future__ import annotations
from core.scanner import ScanResult
from config import (
    WEIGHT_KEYWORDS,
    WEIGHT_PII,
    WEIGHT_REGEX,
    WEIGHT_ENTROPY,
    CLUSTER_BONUS,
    DENSITY_THRESHOLD,
)

# Category risk modifiers
CATEGORY_MODIFIERS: dict[str, float] = {
    "identity":   1.20,
    "financial":  1.15,
    "credential": 1.25,
    "medical":    1.10,
    "legal":      1.05,
    "technical":  1.00,
    "general":    0.90,
}


def compute_risk(
    result: ScanResult,
    text_len: int,
    doc_category: str = "general",
) -> float:
    """Returns a risk score 0-100."""

    # ── Keyword component (0-35) ─────────────────────────────────────────
    kw_count = len(result.keywords)
    kw_score = min(WEIGHT_KEYWORDS, kw_count * 3.5)

    # ── PII component (0-35) ────────────────────────────────────────────
    confirmed = sum(1 for h in result.pii if h.tier == "CONFIRMED")
    possible = sum(1 for h in result.pii if h.tier == "POSSIBLE")
    pii_raw = confirmed * 7 + possible * 3.5
    pii_score = min(WEIGHT_PII, pii_raw)

    # ── Regex component (0-20) ──────────────────────────────────────────
    rgx_count = len(result.regex)
    rgx_score = min(WEIGHT_REGEX, rgx_count * 4)

    # ── Entropy component (0-10) ─────────────────────────────────────────
    ent_count = len(result.entropy)
    ent_score = min(WEIGHT_ENTROPY, ent_count * 5)

    base = kw_score + pii_score + rgx_score + ent_score  # 0-100

    # ── Density multiplier ───────────────────────────────────────────────
    total_signals = kw_count + confirmed + possible + rgx_count + ent_count
    if text_len > 0:
        density = total_signals / text_len
        if density > DENSITY_THRESHOLD:
            base *= 1.15

    # ── Cluster bonus ────────────────────────────────────────────────────
    cluster_add = min(15, result.clusters * CLUSTER_BONUS)
    base += cluster_add

    # ── Category modifier ────────────────────────────────────────────────
    modifier = CATEGORY_MODIFIERS.get(doc_category, 1.0)
    base *= modifier

    return round(min(100.0, base), 2)
