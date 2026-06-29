"""
Parallel per-page scanning using concurrent.futures.
"""
from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.scanner import (
    ScanResult,
    scan_keywords,
    scan_pii,
    scan_regex,
    scan_entropy,
    count_clusters,
)


def scan_pages(
    pages: list[str],
    keywords: list[dict],
    pii_patterns: list[dict],   # from DB (replaces Presidio analyzer)
    max_workers: int = 4,
) -> tuple[ScanResult, list[float]]:
    combined = ScanResult()
    page_signals: list[int] = [0] * len(pages)

    def _scan_page(idx: int, text: str):
        kw  = scan_keywords(text, idx + 1, keywords)
        pii = scan_pii(text, idx + 1, pii_patterns)
        rgx = scan_regex(text, idx + 1)
        ent = scan_entropy(text, idx + 1)
        return idx, kw, pii, rgx, ent, len(kw) + len(pii) + len(rgx) + len(ent)

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(_scan_page, i, t): i for i, t in enumerate(pages)}
        for fut in as_completed(futures):
            try:
                idx, kw, pii, rgx, ent, sigs = fut.result()
                combined.keywords.extend(kw)
                combined.pii.extend(pii)
                combined.regex.extend(rgx)
                combined.entropy.extend(ent)
                page_signals[idx] = sigs
            except Exception as e:
                combined.errors.append(str(e))

    full_text = "\n".join(pages)
    combined.clusters = count_clusters(combined, len(full_text))

    max_sig = max(page_signals) if page_signals else 1
    if max_sig == 0:
        max_sig = 1
    page_risks = [min(100.0, (s / max_sig) * 100) for s in page_signals]

    return combined, page_risks
