from pathlib import Path

# ── Paths ──────────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).parent
DB_PATH = BASE_DIR / "docscan.db"
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)

# ── Entropy ────────────────────────────────────────────────────────────────
ENTROPY_THRESHOLD = 4.5
ENTROPY_MIN_LEN = 20
ENTROPY_MAX_LEN = 512

# ── Fuzzy matching ─────────────────────────────────────────────────────────
FUZZY_THRESHOLD = 82          # RapidFuzz score 0-100

# ── Co-occurrence clustering ───────────────────────────────────────────────
CLUSTER_WINDOW = 300          # chars
CLUSTER_MIN_SIGNALS = 3

# ── PII confidence tiers ───────────────────────────────────────────────────
PII_CONFIRMED = 0.75
PII_POSSIBLE = 0.50

# ── Risk score weights ─────────────────────────────────────────────────────
WEIGHT_KEYWORDS = 35
WEIGHT_PII = 35
WEIGHT_REGEX = 20
WEIGHT_ENTROPY = 10
CLUSTER_BONUS = 5             # per cluster, capped at 15
DENSITY_THRESHOLD = 0.01      # findings per char

# ── Risk bands ─────────────────────────────────────────────────────────────
RISK_BANDS = [
    (0,  20,  "SAFE",     "#22c55e"),
    (20, 40,  "LOW",      "#84cc16"),
    (40, 60,  "CAUTION",  "#f59e0b"),
    (60, 80,  "HIGH",     "#f97316"),
    (80, 101, "CRITICAL", "#ef4444"),
]

def risk_label(score: float) -> tuple[str, str]:
    for lo, hi, label, color in RISK_BANDS:
        if lo <= score < hi:
            return label, color
    return "CRITICAL", "#ef4444"

# ── Document categories ────────────────────────────────────────────────────
DEFAULT_CATEGORIES = [
    "identity",
    "financial",
    "credential",
    "medical",
    "legal",
    "technical",
    "general",
]

CATEGORY_COLORS = {
    "identity":   "#ef4444",
    "financial":  "#22c55e",
    "credential": "#a855f7",
    "medical":    "#06b6d4",
    "legal":      "#f59e0b",
    "technical":  "#3b82f6",
    "general":    "#6b7280",
}

# ── TF-IDF / Sentence-Transformer hybrid weights ───────────────────────────
TFIDF_WEIGHT = 0.60
ST_WEIGHT = 0.40

# ── Ollama ─────────────────────────────────────────────────────────────────
OLLAMA_BASE_URL = "http://localhost:11434"
OLLAMA_MODEL = "llama3"
OLLAMA_TIMEOUT = 60           # seconds
OLLAMA_TEMPERATURE = 0.05

# ── UI / Dark theme ────────────────────────────────────────────────────────
COLOR_BG = "#0d1117"
COLOR_CARD = "#161b22"
COLOR_BORDER = "#21262d"
COLOR_ACCENT = "#58a6ff"
COLOR_BUTTON = "#1f6feb"
FONT_MONO = "Geist Mono, Consolas, monospace"

PLOTLY_LAYOUT = dict(
    paper_bgcolor=COLOR_CARD,
    plot_bgcolor=COLOR_CARD,
    font=dict(color="#c9d1d9", family=FONT_MONO),
    margin=dict(l=16, r=16, t=32, b=16),
)
