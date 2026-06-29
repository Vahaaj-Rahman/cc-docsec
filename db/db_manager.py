import sqlite3
import json
from datetime import datetime
from pathlib import Path
from config import DB_PATH, DEFAULT_CATEGORIES


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(str(DB_PATH))
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    return c


def init_db() -> None:
    with _conn() as c:
        c.executescript("""
            CREATE TABLE IF NOT EXISTS categories (
                id    INTEGER PRIMARY KEY AUTOINCREMENT,
                name  TEXT UNIQUE NOT NULL,
                seeds TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS keywords (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                keyword     TEXT NOT NULL,
                category_id INTEGER NOT NULL REFERENCES categories(id),
                fuzzy       INTEGER NOT NULL DEFAULT 1,
                created_at  TEXT NOT NULL,
                UNIQUE(keyword, category_id)
            );

            CREATE TABLE IF NOT EXISTS scan_history (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                filename     TEXT NOT NULL,
                sha256       TEXT NOT NULL,
                scanned_at   TEXT NOT NULL,
                risk_score   REAL NOT NULL,
                risk_label   TEXT NOT NULL,
                page_count   INTEGER,
                doc_category TEXT,
                meta_json    TEXT
            );

            CREATE TABLE IF NOT EXISTS pii_patterns (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                name          TEXT UNIQUE NOT NULL,
                regex         TEXT NOT NULL,
                context_words TEXT NOT NULL DEFAULT '',
                base_score    REAL NOT NULL DEFAULT 0.5,
                enabled       INTEGER NOT NULL DEFAULT 1,
                is_builtin    INTEGER NOT NULL DEFAULT 0,
                example       TEXT NOT NULL DEFAULT '',
                created_at    TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS detections (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id     INTEGER NOT NULL REFERENCES scan_history(id),
                det_type    TEXT NOT NULL,
                value       TEXT,
                masked      TEXT,
                page        INTEGER,
                confidence  REAL,
                context     TEXT
            );
        """)
        # Add seeds column to existing DBs that predate this migration
        try:
            c.execute("ALTER TABLE categories ADD COLUMN seeds TEXT NOT NULL DEFAULT ''")
        except Exception:
            pass  # column already exists

        for cat in DEFAULT_CATEGORIES:
            c.execute("INSERT OR IGNORE INTO categories(name) VALUES (?)", (cat,))

    # Seed built-in PII patterns (INSERT OR IGNORE — never overwrites user edits)
    _seed_builtin_pii_patterns()


_BUILTIN_PII = [
    ("Indian Mobile",   r"\b[6-9]\d{9}\b",                          "mobile,phone,contact,call,whatsapp,tel,number",         0.45, "9876543210"),
    ("Email Address",   r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b", "email,mail,contact,send,reach",           0.90, "user@example.com"),
    ("PAN Card",        r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",              "pan,tax,income,permanent,taxpayer,IT",                  0.65, "ABCDE1234F"),
    ("Aadhaar Number",  r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b",         "aadhaar,uid,identity,biometric,uidai",                  0.55, "2345 6789 0123"),
    ("IFSC Code",       r"\b[A-Z]{4}0[A-Z0-9]{6}\b",               "ifsc,branch,bank,neft,rtgs,imps",                       0.70, "HDFC0001234"),
    ("GST Number",      r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b", "gst,gstin,tax,invoice,vendor",                 0.75, "27ABCDE1234F1Z5"),
    ("Credit Card",     r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b",
                        "card,credit,debit,payment,cvv,expiry",                                                              0.80, "4111111111111111"),
    ("Bank Account",    r"\b\d{9,18}\b",                            "account,bank,savings,current,ac,acno",                  0.30, "123456789012"),
    ("URL",             r"https?://[^\s/$.?#].[^\s]*",              "link,url,website,visit,http,portal",                    0.85, "https://example.com"),
    ("Passport Number", r"\b[A-PR-WY][1-9]\d\s?\d{4}[1-9]\b",     "passport,travel,visa,immigration",                      0.65, "A1234567"),
    ("IPv4 Address",    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
                        "ip,server,host,address,network",                                                                    0.70, "192.168.1.1"),
    ("JWT Token",       r"\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b",
                        "token,jwt,bearer,auth,authorization",                                                               0.90, "eyJhbGciOiJIUzI1NiJ9.xxx.yyy"),
]


def _seed_builtin_pii_patterns() -> None:
    with _conn() as c:
        for name, regex, ctx, base_score, example in _BUILTIN_PII:
            c.execute(
                """INSERT OR IGNORE INTO pii_patterns
                   (name, regex, context_words, base_score, enabled, is_builtin, example, created_at)
                   VALUES (?,?,?,?,1,1,?,?)""",
                (name, regex, ctx, base_score, example, datetime.utcnow().isoformat()),
            )


# ── Category helpers ───────────────────────────────────────────────────────

def get_categories() -> list[str]:
    with _conn() as c:
        rows = c.execute("SELECT name FROM categories ORDER BY name").fetchall()
    return [r["name"] for r in rows]


def get_categories_with_seeds() -> list[dict]:
    with _conn() as c:
        rows = c.execute("SELECT name, seeds FROM categories ORDER BY name").fetchall()
    return [dict(r) for r in rows]


def add_category(name: str, seeds: str = "") -> None:
    with _conn() as c:
        c.execute(
            "INSERT OR IGNORE INTO categories(name, seeds) VALUES (?, ?)",
            (name.strip().lower(), seeds.strip()),
        )


def update_category_seeds(name: str, seeds: str) -> None:
    with _conn() as c:
        c.execute("UPDATE categories SET seeds=? WHERE name=?", (seeds.strip(), name))


# ── Keyword helpers ────────────────────────────────────────────────────────

def get_keywords(category: str | None = None) -> list[dict]:
    with _conn() as c:
        if category:
            rows = c.execute(
                """SELECT k.id, k.keyword, c.name AS category, k.fuzzy
                   FROM keywords k JOIN categories c ON k.category_id=c.id
                   WHERE c.name=? ORDER BY k.keyword""",
                (category,),
            ).fetchall()
        else:
            rows = c.execute(
                """SELECT k.id, k.keyword, c.name AS category, k.fuzzy
                   FROM keywords k JOIN categories c ON k.category_id=c.id
                   ORDER BY c.name, k.keyword"""
            ).fetchall()
    return [dict(r) for r in rows]


def add_keyword(keyword: str, category: str, fuzzy: bool = True) -> bool:
    with _conn() as c:
        cat = c.execute("SELECT id FROM categories WHERE name=?", (category,)).fetchone()
        if not cat:
            return False
        try:
            c.execute(
                "INSERT OR IGNORE INTO keywords(keyword, category_id, fuzzy, created_at) VALUES (?,?,?,?)",
                (keyword.strip(), cat["id"], int(fuzzy), datetime.utcnow().isoformat()),
            )
            return True
        except sqlite3.IntegrityError:
            return False


def delete_keyword(keyword_id: int) -> dict | None:
    with _conn() as c:
        row = c.execute(
            """SELECT k.id, k.keyword, c.name AS category, k.fuzzy
               FROM keywords k JOIN categories c ON k.category_id=c.id
               WHERE k.id=?""",
            (keyword_id,),
        ).fetchone()
        if not row:
            return None
        c.execute("DELETE FROM keywords WHERE id=?", (keyword_id,))
    return dict(row)


def restore_keyword(kw: dict) -> None:
    add_keyword(kw["keyword"], kw["category"], bool(kw["fuzzy"]))


# ── Scan history helpers ───────────────────────────────────────────────────

def save_scan(
    filename: str,
    sha256: str,
    risk_score: float,
    risk_label: str,
    page_count: int,
    doc_category: str,
    meta: dict,
    detections: list[dict],
) -> int:
    with _conn() as c:
        cur = c.execute(
            """INSERT INTO scan_history
               (filename, sha256, scanned_at, risk_score, risk_label, page_count, doc_category, meta_json)
               VALUES (?,?,?,?,?,?,?,?)""",
            (
                filename,
                sha256,
                datetime.utcnow().isoformat(),
                round(risk_score, 2),
                risk_label,
                page_count,
                doc_category,
                json.dumps(meta),
            ),
        )
        scan_id = cur.lastrowid
        for d in detections:
            c.execute(
                """INSERT INTO detections
                   (scan_id, det_type, value, masked, page, confidence, context)
                   VALUES (?,?,?,?,?,?,?)""",
                (
                    scan_id,
                    d.get("type", ""),
                    d.get("value", ""),
                    d.get("masked", ""),
                    d.get("page"),
                    d.get("confidence"),
                    d.get("context", ""),
                ),
            )
    return scan_id


def get_history(limit: int = 100) -> list[dict]:
    with _conn() as c:
        rows = c.execute(
            """SELECT id, filename, sha256, scanned_at, risk_score, risk_label,
                      page_count, doc_category
               FROM scan_history ORDER BY scanned_at DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


# ── PII pattern helpers ────────────────────────────────────────────────────

def get_pii_patterns(enabled_only: bool = False) -> list[dict]:
    with _conn() as c:
        q = "SELECT * FROM pii_patterns"
        if enabled_only:
            q += " WHERE enabled=1"
        q += " ORDER BY is_builtin DESC, name"
        rows = c.execute(q).fetchall()
    return [dict(r) for r in rows]


def add_pii_pattern(
    name: str,
    regex: str,
    context_words: str = "",
    base_score: float = 0.5,
    example: str = "",
    is_builtin: bool = False,
) -> bool:
    try:
        with _conn() as c:
            c.execute(
                """INSERT OR IGNORE INTO pii_patterns
                   (name, regex, context_words, base_score, enabled, is_builtin, example, created_at)
                   VALUES (?,?,?,?,1,?,?,?)""",
                (name.strip(), regex.strip(), context_words.strip(),
                 base_score, int(is_builtin), example.strip(),
                 datetime.utcnow().isoformat()),
            )
        return True
    except Exception:
        return False


def delete_pii_pattern(pattern_id: int) -> None:
    with _conn() as c:
        c.execute("DELETE FROM pii_patterns WHERE id=? AND is_builtin=0", (pattern_id,))


def toggle_pii_pattern(pattern_id: int, enabled: bool) -> None:
    with _conn() as c:
        c.execute("UPDATE pii_patterns SET enabled=? WHERE id=?", (int(enabled), pattern_id))


def update_pii_pattern_regex(pattern_id: int, regex: str) -> None:
    with _conn() as c:
        c.execute("UPDATE pii_patterns SET regex=? WHERE id=?", (regex.strip(), pattern_id))


# ── Scan history helpers ───────────────────────────────────────────────────

def sha256_exists(sha256: str) -> str | None:
    with _conn() as c:
        row = c.execute(
            "SELECT filename FROM scan_history WHERE sha256=? LIMIT 1", (sha256,)
        ).fetchone()
    return row["filename"] if row else None
