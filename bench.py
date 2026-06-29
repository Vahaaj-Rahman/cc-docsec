"""
Quick benchmark — run with: python bench.py <path-to-pdf>
Measures time for each stage of the DocScan pipeline.
"""
import sys, time
from pathlib import Path

def t(label, fn):
    start = time.perf_counter()
    result = fn()
    elapsed = time.perf_counter() - start
    print(f"  {elapsed:6.2f}s  {label}")
    return result

print("\n─── DocScan Pipeline Benchmark ───\n")

# ── DB + patterns ──────────────────────────────────────────────────────────
db_result = t("DB init + load patterns/keywords", lambda: (
    __import__("db.db_manager", fromlist=["init_db","get_pii_patterns","get_keywords"]),
))
from db.db_manager import init_db, get_pii_patterns, get_keywords
init_db()
pii_patterns = t("  Load PII patterns from DB",  lambda: get_pii_patterns(enabled_only=True))
keywords     = t("  Load keywords from DB",       lambda: get_keywords())

# ── Extraction ─────────────────────────────────────────────────────────────
if len(sys.argv) < 2:
    print("\nNo file supplied — skipping extraction/scan benchmark.")
    print("Usage: python bench.py <path-to-pdf-or-docx>\n")
    sys.exit(0)

file_path = Path(sys.argv[1])
file_bytes = file_path.read_bytes()
print(f"\nFile: {file_path.name}  ({len(file_bytes)/1024:.0f} KB)\n")

from core.extractor import extract
extraction = t("Text extraction (PyMuPDF/pdfplumber)", lambda: extract(file_path, file_bytes))
print(f"         → {extraction.page_count} pages, {len(extraction.full_text):,} chars, method={extraction.method}")

# ── Classification ─────────────────────────────────────────────────────────
from analysis.tfidf_engine import TFIDFClassifier, hybrid_classify
from db.db_manager import get_categories_with_seeds

rows     = get_categories_with_seeds()
db_seeds = {r["name"]: r["seeds"] for r in rows if r["seeds"]}
cats     = [r["name"] for r in rows]
tfidf    = t("TF-IDF classifier build",  lambda: TFIDFClassifier(extra_categories=cats, db_seeds=db_seeds))

st_model = None
try:
    from sentence_transformers import SentenceTransformer
    st_model = t("Sentence Transformer load", lambda: SentenceTransformer("all-MiniLM-L6-v2"))
except Exception:
    print("  (Sentence Transformer not available)")

doc_cat, conf, _ = t("Document classification", lambda: hybrid_classify(
    extraction.full_text[:5000], tfidf, st_model, cats
))
print(f"         → {doc_cat} ({conf*100:.0f}%)")

# ── Scanning ───────────────────────────────────────────────────────────────
from core.scanner import scan_keywords, scan_pii, scan_regex, scan_entropy

sample = extraction.full_text[:50000]  # first 50k chars as representative sample

kw_hits  = t("Keyword scan (full doc, parallel via chunked)", lambda: scan_keywords(sample, 1, keywords))
pii_hits = t("PII scan  (regex + context, full doc sample)", lambda: scan_pii(sample, 1, pii_patterns))
rgx_hits = t("Regex scan (patterns.py)",                      lambda: scan_regex(sample, 1))
ent_hits = t("Entropy scan",                                   lambda: scan_entropy(sample, 1))

print(f"\n         Hits → KW:{len(kw_hits)}  PII:{len(pii_hits)}  Regex:{len(rgx_hits)}  Entropy:{len(ent_hits)}")

# ── Parallel page scan ─────────────────────────────────────────────────────
from core.chunked_scanner import scan_pages
scan_result, page_risks = t(
    f"Full parallel page scan ({extraction.page_count} pages, 4 workers)",
    lambda: scan_pages(extraction.pages or [extraction.full_text], keywords, pii_patterns)
)

# ── Risk score ─────────────────────────────────────────────────────────────
from analysis.risk_scorer import compute_risk
risk = t("Risk score computation", lambda: compute_risk(scan_result, len(extraction.full_text), doc_cat))
print(f"         → score={risk}")

print("\n─── Summary ───────────────────────────────")
print("  Bottlenecks are the steps with the highest times above.")
print("  Sentence Transformer load is cached after first run.")
print()
