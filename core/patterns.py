import re

# ── Compiled regex patterns ────────────────────────────────────────────────
PATTERNS: dict[str, re.Pattern] = {
    "aadhaar":      re.compile(r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b"),
    "pan":          re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    "ifsc":         re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"),
    "gst":          re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b"),
    "indian_mobile":re.compile(r"\b(?:\+91|91)?[6-9]\d{9}\b"),
    "email":        re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"),
    "credit_card":  re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b"),
    "passport":     re.compile(r"\b[A-PR-WY][1-9]\d\s?\d{4}[1-9]\b"),
    "ip_address":   re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"),
    "coordinates":  re.compile(r"\b-?(?:[1-8]?\d(?:\.\d+)?|90(?:\.0+)?),\s*-?(?:1[0-7]\d(?:\.\d+)?|[1-9]?\d(?:\.\d+)?|180(?:\.0+)?)\b"),
    "bank_account": re.compile(r"\b\d{9,18}\b"),
    "jwt":          re.compile(r"\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b"),
}

PATTERN_LABELS: dict[str, str] = {
    "aadhaar":       "Aadhaar Number",
    "pan":           "PAN Card",
    "ifsc":          "IFSC Code",
    "gst":           "GST Number",
    "indian_mobile": "Indian Mobile",
    "email":         "Email Address",
    "credit_card":   "Credit Card",
    "passport":      "Passport Number",
    "ip_address":    "IP Address",
    "coordinates":   "GPS Coordinates",
    "bank_account":  "Bank Account",
    "jwt":           "JWT Token",
}


def mask_value(pattern_name: str, value: str) -> str:
    if pattern_name == "aadhaar":
        digits = re.sub(r"\s", "", value)
        return f"XXXX XXXX {digits[-4:]}"
    if pattern_name == "pan":
        return f"{value[:2]}XXXXXXX{value[-1]}"
    if pattern_name == "credit_card":
        digits = re.sub(r"\D", "", value)
        return f"{'X' * (len(digits) - 4)}{digits[-4:]}"
    if pattern_name == "email":
        local, _, domain = value.partition("@")
        return f"{local[:2]}{'*' * (len(local) - 2)}@{domain}"
    if pattern_name == "bank_account":
        return f"{'X' * (len(value) - 4)}{value[-4:]}"
    if pattern_name == "jwt":
        return value[:12] + "..." + value[-6:]
    if pattern_name == "indian_mobile":
        return f"XXXXXX{value[-4:]}"
    return value[:4] + "****"


def scan_patterns(text: str) -> list[dict]:
    results: list[dict] = []
    for name, pat in PATTERNS.items():
        for m in pat.finditer(text):
            val = m.group()
            start = max(0, m.start() - 60)
            end = min(len(text), m.end() + 60)
            results.append(
                {
                    "type": name,
                    "label": PATTERN_LABELS.get(name, name),
                    "value": val,
                    "masked": val,
                    "start": m.start(),
                    "context": text[start:end],
                }
            )
    return results
