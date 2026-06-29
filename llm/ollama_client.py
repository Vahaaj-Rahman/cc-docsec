"""
Local Ollama LLM client with structured Pydantic output.
"""
from __future__ import annotations
import json
import requests
from pydantic import BaseModel, Field

from config import OLLAMA_BASE_URL, OLLAMA_MODEL, OLLAMA_TIMEOUT, OLLAMA_TEMPERATURE


class OllamaInsight(BaseModel):
    summary: str = Field(description="2-3 sentence executive summary of the document's risk profile")
    risk_factors: list[str] = Field(description="Top 3-5 specific risk factors found")
    recommendations: list[str] = Field(description="3-5 concrete remediation steps")
    severity: str = Field(description="One of: SAFE, LOW, CAUTION, HIGH, CRITICAL")
    confidence: float = Field(description="LLM confidence in its assessment, 0.0-1.0")


def is_ollama_online() -> bool:
    try:
        r = requests.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=3)
        return r.status_code == 200
    except Exception:
        return False


def get_insight(
    filename: str,
    doc_category: str,
    risk_score: float,
    keyword_hits: list[str],
    pii_types: list[str],
    regex_types: list[str],
    text_snippet: str,
    model: str = OLLAMA_MODEL,
) -> OllamaInsight | None:
    prompt = _build_prompt(
        filename, doc_category, risk_score,
        keyword_hits, pii_types, regex_types, text_snippet
    )

    payload = {
        "model": model,
        "prompt": prompt,
        "format": "json",
        "stream": False,
        "options": {"temperature": OLLAMA_TEMPERATURE},
    }

    try:
        r = requests.post(
            f"{OLLAMA_BASE_URL}/api/generate",
            json=payload,
            timeout=OLLAMA_TIMEOUT,
        )
        r.raise_for_status()
        raw = r.json().get("response", "{}")
        data = json.loads(raw)
        return OllamaInsight(**data)
    except Exception as e:
        return None


def list_models() -> list[str]:
    try:
        r = requests.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=5)
        r.raise_for_status()
        return [m["name"] for m in r.json().get("models", [])]
    except Exception:
        return []


def _build_prompt(
    filename: str,
    doc_category: str,
    risk_score: float,
    keyword_hits: list[str],
    pii_types: list[str],
    regex_types: list[str],
    text_snippet: str,
) -> str:
    kw_str = ", ".join(keyword_hits[:10]) if keyword_hits else "none"
    pii_str = ", ".join(set(pii_types[:8])) if pii_types else "none"
    rgx_str = ", ".join(set(regex_types[:8])) if regex_types else "none"
    snippet = text_snippet[:800] if text_snippet else ""

    return f"""You are a document security analyst. Analyze the following document metadata and provide a structured security assessment.

Document: {filename}
Category: {doc_category}
Risk Score: {risk_score}/100
Keyword Matches: {kw_str}
PII Detected: {pii_str}
Regex Patterns: {rgx_str}

Text Snippet:
{snippet}

Respond ONLY with valid JSON matching this exact schema:
{{
  "summary": "2-3 sentence executive summary",
  "risk_factors": ["factor1", "factor2", "factor3"],
  "recommendations": ["action1", "action2", "action3"],
  "severity": "SAFE|LOW|CAUTION|HIGH|CRITICAL",
  "confidence": 0.0
}}"""
