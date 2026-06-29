"""
TF-IDF + optional Sentence Transformer document classifier.
Loaded via st.cache_resource in app.py and passed here.
"""
from __future__ import annotations
import re
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
import numpy as np

from config import DEFAULT_CATEGORIES, TFIDF_WEIGHT, ST_WEIGHT


# ── Category seed corpus (exported so UI can display them) ─────────────────
DEFAULT_SEEDS: dict[str, str]  # forward declaration
_SEEDS: dict[str, str] = {
    "identity": (
        "aadhaar pan passport visa birth certificate name address nationality "
        "citizenship identity proof social security ssn nid voter id"
    ),
    "financial": (
        "invoice payment salary bank account ifsc swift transfer credit debit "
        "balance transaction ledger profit loss revenue tax gst vat income statement "
        "balance sheet annual report audit"
    ),
    "credential": (
        "password secret api key token jwt bearer oauth access token refresh "
        "private key certificate ssh rsa credential login username hash bcrypt"
    ),
    "medical": (
        "patient diagnosis prescription medication blood pressure glucose "
        "hospital doctor physician clinical trial insurance health record "
        "icd discharge summary radiology"
    ),
    "legal": (
        "contract agreement clause liability indemnity arbitration jurisdiction "
        "non-disclosure nda memorandum court judgment plaintiff defendant "
        "intellectual property patent trademark copyright"
    ),
    "technical": (
        "source code function class module import library database schema "
        "api endpoint server configuration deployment docker kubernetes "
        "microservice architecture algorithm"
    ),
    "general": (
        "report summary overview introduction conclusion recommendation "
        "meeting minutes agenda notes memo letter email correspondence"
    ),
}

# Public alias so app.py can read the built-in seeds without importing private _SEEDS
DEFAULT_SEEDS = _SEEDS


class TFIDFClassifier:
    def __init__(
        self,
        extra_categories: list[str] | None = None,
        db_seeds: dict[str, str] | None = None,   # {cat: seed_text} from DB
    ) -> None:
        # Start with built-in seeds, then overlay DB seeds (user edits win)
        active_seeds = dict(_SEEDS)
        if db_seeds:
            for cat, seed in db_seeds.items():
                if seed.strip():
                    active_seeds[cat] = seed  # DB seed overrides built-in

        self._cats = list(active_seeds.keys())
        if extra_categories:
            for c in extra_categories:
                if c not in self._cats:
                    self._cats.append(c)
                    if db_seeds and db_seeds.get(c):
                        active_seeds[c] = db_seeds[c]
                    else:
                        active_seeds[c] = c  # fallback: use name as seed

        self._active_seeds = active_seeds
        self._vectorizer = TfidfVectorizer(
            ngram_range=(1, 2),
            max_features=8000,
            sublinear_tf=True,
            stop_words="english",
        )
        corpus = [active_seeds.get(c, c) for c in self._cats]
        self._cat_vectors = self._vectorizer.fit_transform(corpus)

    def classify(self, text: str) -> list[tuple[str, float]]:
        """Returns sorted (category, confidence) pairs, confidence 0-1."""
        if not text or not text.strip():
            return [("general", 0.0)]
        try:
            vec = self._vectorizer.transform([text])
            sims = cosine_similarity(vec, self._cat_vectors)[0]
            pairs = sorted(zip(self._cats, sims.tolist()), key=lambda x: x[1], reverse=True)
            return pairs
        except Exception:
            return [("general", 0.0)]

    def top_terms(self, text: str, n: int = 10) -> list[tuple[str, float]]:
        """Returns top TF-IDF terms with scores."""
        try:
            vec = self._vectorizer.transform([text])
            arr = vec.toarray()[0]
            feature_names = self._vectorizer.get_feature_names_out()
            indices = np.argsort(arr)[::-1][:n]
            return [(feature_names[i], float(arr[i])) for i in indices if arr[i] > 0]
        except Exception:
            return []


def hybrid_classify(
    text: str,
    tfidf: TFIDFClassifier,
    st_model,               # sentence_transformers model or None
    categories: list[str],
) -> tuple[str, float, list[tuple[str, float]]]:
    """
    Returns (best_category, confidence, all_scores).
    Combines TF-IDF (60%) + sentence-transformer (40%) if available.
    """
    tfidf_scores = dict(tfidf.classify(text))

    if st_model is not None:
        try:
            import numpy as np
            doc_emb = st_model.encode([text], show_progress_bar=False)
            cat_embs = st_model.encode(
                [tfidf._active_seeds.get(c, c) for c in categories], show_progress_bar=False
            )
            sims = cosine_similarity(doc_emb, cat_embs)[0]
            st_scores = dict(zip(categories, sims.tolist()))
        except Exception:
            st_scores = {c: 0.0 for c in categories}
    else:
        st_scores = {c: 0.0 for c in categories}

    combined: dict[str, float] = {}
    for cat in categories:
        t = tfidf_scores.get(cat, 0.0)
        s = st_scores.get(cat, 0.0)
        if st_model is not None:
            combined[cat] = TFIDF_WEIGHT * t + ST_WEIGHT * s
        else:
            combined[cat] = t

    sorted_scores = sorted(combined.items(), key=lambda x: x[1], reverse=True)
    best_cat, best_score = sorted_scores[0]

    # Normalize confidence to 0-1
    total = sum(v for _, v in sorted_scores)
    conf = (best_score / total) if total > 0 else 0.0

    return best_cat, round(conf, 3), sorted_scores
