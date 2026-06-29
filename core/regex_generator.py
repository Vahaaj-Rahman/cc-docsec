"""
Auto-generate a regex pattern from a user-supplied example value.
Heuristic approach first; Ollama fallback for complex cases.
"""
from __future__ import annotations
import re


def _heuristic_regex(example: str) -> str:
    """
    Convert an example string into a regex pattern by mapping each character
    to its character class, then collapsing consecutive same-class runs.

    Examples:
        "EMP-123456"   →  EMP\\-\\d{6}
        "ABCDE1234F"   →  [A-Z]{5}\\d{4}[A-Z]
        "9876543210"   →  \\d{10}
        "AB/2024/001"  →  [A-Z]{2}\\/\\d{4}\\/\\d{3}
    """
    if not example:
        return ""

    def char_class(c: str) -> tuple[str, str]:
        """Returns (class_key, pattern_fragment) for a single character."""
        if c.isdigit():
            return ("D", r"\d")
        if c.isupper():
            return ("U", r"[A-Z]")
        if c.islower():
            return ("L", r"[a-z]")
        if c == " ":
            return ("S", r"\s")
        # Literal special character — escape it
        escaped = re.escape(c)
        return (f"LIT_{c}", escaped)

    # Build list of (key, fragment) per character
    classified = [char_class(c) for c in example]

    # Group consecutive same-class characters
    groups: list[tuple[str, str, int]] = []  # (key, fragment, count)
    for key, frag in classified:
        if groups and groups[-1][0] == key and not key.startswith("LIT_"):
            # Same class — extend count
            groups[-1] = (groups[-1][0], groups[-1][1], groups[-1][2] + 1)
        else:
            groups.append((key, frag, 1))

    # Build regex string
    parts = []
    for key, frag, count in groups:
        if count == 1:
            parts.append(frag)
        else:
            parts.append(f"{frag}{{{count}}}")

    return r"\b" + "".join(parts) + r"\b"


def generate_regex(
    name: str,
    example: str,
    description: str = "",
    context_words: str = "",
    ollama_model: str | None = None,
) -> tuple[str, str]:
    """
    Returns (regex, source) where source is 'heuristic' or 'ollama'.
    Falls back to heuristic if Ollama is unavailable or fails.
    """
    # Try Ollama first if a model is provided
    if ollama_model:
        regex = _ollama_regex(name, example, description, context_words, ollama_model)
        if regex and _is_valid_regex(regex):
            return regex, "ollama"

    # Heuristic fallback
    regex = _heuristic_regex(example)
    return regex, "heuristic"


def _ollama_regex(
    name: str,
    example: str,
    description: str,
    context_words: str,
    model: str,
) -> str | None:
    try:
        import requests, json
        from config import OLLAMA_BASE_URL, OLLAMA_TIMEOUT

        prompt = (
            f"You are a regex expert. Generate a Python regex pattern for the following PII type.\n\n"
            f"PII Type: {name}\n"
            f"Example value: {example}\n"
            f"Description: {description or 'not provided'}\n"
            f"Context words (words that appear near this value): {context_words or 'not provided'}\n\n"
            f"Rules:\n"
            f"- Return ONLY the raw regex pattern string, nothing else\n"
            f"- No explanation, no code block, no quotes\n"
            f"- Use Python regex syntax\n"
            f"- Include \\b word boundaries if appropriate\n"
            f"- Make it specific enough to avoid false positives\n\n"
            f"Regex:"
        )

        r = requests.post(
            f"{OLLAMA_BASE_URL}/api/generate",
            json={"model": model, "prompt": prompt, "stream": False,
                  "options": {"temperature": 0.05}},
            timeout=OLLAMA_TIMEOUT,
        )
        r.raise_for_status()
        raw = r.json().get("response", "").strip()
        # Strip any accidental markdown code fences
        raw = raw.strip("`").strip()
        if raw.startswith("python"):
            raw = raw[6:].strip()
        return raw or None
    except Exception:
        return None


def _is_valid_regex(pattern: str) -> bool:
    try:
        re.compile(pattern)
        return True
    except re.error:
        return False


def test_regex(pattern: str, example: str) -> bool:
    """Quick check: does the generated regex match the example?"""
    try:
        return bool(re.search(pattern, example))
    except re.error:
        return False
