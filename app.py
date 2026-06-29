"""
DocScan — Local-first document security analyzer
Streamlit UI: Scan / Analysis / AI Insights / Metadata / History
"""
from __future__ import annotations
import io
from pathlib import Path
from collections import Counter

import streamlit as st
import plotly.graph_objects as go
import pandas as pd

st.set_page_config(
    page_title="DocScan",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

import base64
import streamlit.components.v1 as components

from config import (
    COLOR_BG, COLOR_CARD, COLOR_BORDER, COLOR_ACCENT, COLOR_BUTTON,
    FONT_MONO, PLOTLY_LAYOUT, risk_label, CATEGORY_COLORS,
)
from db.db_manager import (
    init_db, get_keywords, add_keyword, delete_keyword, restore_keyword,
    get_categories, get_categories_with_seeds, add_category, update_category_seeds,
    get_pii_patterns, add_pii_pattern, delete_pii_pattern, toggle_pii_pattern,
    update_pii_pattern_regex,
    save_scan, get_history, sha256_exists,
)
from core.regex_generator import generate_regex, test_regex
from analysis.tfidf_engine import DEFAULT_SEEDS
from core.extractor import extract
from core.fingerprint import sha256_bytes
from core.chunked_scanner import scan_pages
from analysis.tfidf_engine import TFIDFClassifier, hybrid_classify
from analysis.risk_scorer import compute_risk
from llm.ollama_client import is_ollama_online, get_insight, list_models

init_db()

# ── CSS ────────────────────────────────────────────────────────────────────
st.markdown(f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&display=swap');
html, body, [class*="css"] {{
    background-color: {COLOR_BG} !important;
    color: #c9d1d9 !important;
    font-family: 'Inter', sans-serif;
}}
section[data-testid="stSidebar"] {{
    background-color: {COLOR_CARD} !important;
    border-right: 1px solid {COLOR_BORDER};
}}
.stTabs [data-baseweb="tab-list"] {{
    background-color: {COLOR_CARD};
    border-radius: 8px;
    padding: 4px;
    gap: 4px;
}}
.stTabs [data-baseweb="tab"] {{
    background-color: transparent;
    color: #8b949e;
    border-radius: 6px;
    padding: 6px 16px;
    font-weight: 500;
}}
.stTabs [aria-selected="true"] {{
    background-color: {COLOR_BORDER} !important;
    color: #f0f6fc !important;
}}
.metric-card {{
    background: {COLOR_CARD};
    border: 1px solid {COLOR_BORDER};
    border-radius: 8px;
    padding: 16px;
    text-align: center;
}}
.metric-value {{
    font-size: 2rem;
    font-weight: 600;
    font-family: {FONT_MONO};
}}
.metric-label {{
    font-size: 0.75rem;
    color: #8b949e;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin-top: 4px;
}}
.badge {{
    display: inline-block;
    padding: 2px 10px;
    border-radius: 12px;
    font-size: 0.75rem;
    font-weight: 600;
    font-family: {FONT_MONO};
}}
.finding-row {{
    background: {COLOR_CARD};
    border: 1px solid {COLOR_BORDER};
    border-radius: 6px;
    padding: 10px 14px;
    margin-bottom: 6px;
    font-family: {FONT_MONO};
    font-size: 0.82rem;
}}
.context-snippet {{
    color: #8b949e;
    font-size: 0.78rem;
    margin-top: 4px;
    font-family: {FONT_MONO};
    border-left: 2px solid {COLOR_BORDER};
    padding-left: 8px;
}}
.stButton > button {{
    background-color: {COLOR_BUTTON} !important;
    color: white !important;
    border: none !important;
    border-radius: 6px !important;
    font-weight: 500 !important;
}}
.stButton > button:hover {{ background-color: {COLOR_ACCENT} !important; }}
div[data-testid="stFileUploader"] {{
    background: {COLOR_CARD};
    border: 2px dashed {COLOR_BORDER};
    border-radius: 10px;
    padding: 20px;
}}
.stDataFrame {{ background: {COLOR_CARD}; }}
.hash-pill {{
    font-family: {FONT_MONO};
    font-size: 0.72rem;
    color: #8b949e;
    background: {COLOR_BORDER};
    padding: 2px 8px;
    border-radius: 4px;
    display: inline-block;
}}
/* File list row */
.file-row {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    background: {COLOR_CARD};
    border: 1px solid {COLOR_BORDER};
    border-radius: 8px;
    padding: 12px 16px;
    margin-bottom: 8px;
    cursor: pointer;
    transition: border-color 0.15s;
}}
.file-row:hover {{ border-color: {COLOR_ACCENT}; }}
.file-row.selected {{ border-color: {COLOR_ACCENT}; background: #1f2937; }}
</style>
""", unsafe_allow_html=True)


# ── Cached resources ───────────────────────────────────────────────────────

def load_pii_patterns() -> list[dict]:
    return get_pii_patterns(enabled_only=True)


@st.cache_resource
def load_tfidf(cats_key: str):
    rows = get_categories_with_seeds()
    db_seeds = {r["name"]: r["seeds"] for r in rows if r["seeds"]}
    cats = [r["name"] for r in rows]
    return TFIDFClassifier(extra_categories=cats, db_seeds=db_seeds)


# ── Sidebar ────────────────────────────────────────────────────────────────

def render_sidebar():
    with st.sidebar:
        st.markdown(
            f"<h2 style='color:{COLOR_ACCENT};margin:0;'>🔍 DocScan</h2>"
            "<p style='color:#8b949e;font-size:0.8rem;margin:0 0 16px;'>Local-first document security</p>",
            unsafe_allow_html=True,
        )
        st.divider()

        # ── Keywords — everything inside one expander ──────────────────
        categories = get_categories()
        all_kws = get_keywords()
        kw_label = f"🗝 Keywords ({len(all_kws)})"
        with st.expander(kw_label, expanded=False):

            # Add keyword
            st.markdown("**Add Keyword**")
            col_kw, col_cat = st.columns([2, 1])
            with col_kw:
                new_kw = st.text_input("Keyword", key="new_kw",
                                       label_visibility="collapsed",
                                       placeholder="e.g. confidential")
            with col_cat:
                sel_cat = st.selectbox("Category", categories, key="kw_cat",
                                       label_visibility="collapsed")
            fuzzy_on = st.checkbox("Fuzzy matching", value=True, key="kw_fuzzy")
            if st.button("Add Keyword", key="btn_add_kw"):
                if new_kw.strip():
                    ok = add_keyword(new_kw.strip(), sel_cat, fuzzy_on)
                    if ok:
                        st.success(f"Added: {new_kw.strip()}")
                        st.cache_resource.clear()
                        st.rerun()
                    else:
                        st.warning("Already exists in that category.")

            st.divider()

            # Add category
            st.markdown("**Add Category**")
            new_cat = st.text_input("Category name", key="new_cat",
                                    placeholder="e.g. hr_data")
            if st.button("Add Category", key="btn_add_cat"):
                if new_cat.strip():
                    add_category(new_cat.strip())
                    st.success(f"Added: {new_cat.strip()}")
                    st.rerun()

            st.divider()

            # Keyword list + filter
            if all_kws:
                st.markdown(f"**{len(all_kws)} keywords · {len(categories)} categories**")
                filter_cat = st.selectbox("Filter", ["All"] + categories, key="filter_cat")
                shown = all_kws if filter_cat == "All" else [
                    k for k in all_kws if k["category"] == filter_cat
                ]
                shown = shown[:60]
                shown_ids = [kw["id"] for kw in shown]

                # Build label → id map for the multiselect
                kw_label_map = {
                    f"{kw['keyword']}  [{kw['category']}]": kw["id"]
                    for kw in shown
                }

                # Form: no reruns until submit is clicked
                with st.form("kw_bulk_form", clear_on_submit=True):
                    selected_labels = st.multiselect(
                        "Pick keywords to delete",
                        options=list(kw_label_map.keys()),
                        placeholder="Click to pick keywords…",
                        label_visibility="collapsed",
                    )
                    select_all = st.checkbox("Select all shown keywords")

                    submitted = st.form_submit_button("🗑 Delete selected")
                    if submitted:
                        to_delete = shown_ids if select_all else [
                            kw_label_map[lbl] for lbl in selected_labels
                        ]
                        if to_delete:
                            deleted_list = []
                            for kid in to_delete:
                                d = delete_keyword(kid)
                                if d:
                                    deleted_list.append(d)
                            st.session_state["undo_kw_bulk"] = deleted_list
                            st.cache_resource.clear()
                            st.rerun()

                if st.session_state.get("undo_kw_bulk"):
                    undo_list = st.session_state["undo_kw_bulk"]
                    if st.button(
                        f"↩ Undo delete ({len(undo_list)} keyword{'s' if len(undo_list)>1 else ''})",
                        key="undo_bulk_btn",
                    ):
                        for kw in undo_list:
                            restore_keyword(kw)
                        st.session_state["undo_kw_bulk"] = None
                        st.cache_resource.clear()
                        st.rerun()
            else:
                st.markdown("<span style='color:#8b949e;'>No keywords yet.</span>",
                            unsafe_allow_html=True)

        st.divider()

        # ── PII Patterns ───────────────────────────────────────────────
        all_pii = get_pii_patterns()
        enabled_count = sum(1 for p in all_pii if p["enabled"])
        with st.expander(f"🔎 PII Patterns ({enabled_count} active)", expanded=False):

            st.markdown(
                "<span style='color:#8b949e;font-size:0.8rem;'>"
                "Define exactly what sensitive data to detect. Each pattern uses a regex "
                "matched against the document, boosted when <b>context words</b> appear nearby.</span>",
                unsafe_allow_html=True,
            )
            st.markdown("<br>", unsafe_allow_html=True)

            # ── Add new pattern ────────────────────────────────────────
            st.markdown("**Add PII Pattern**")
            pii_name = st.text_input("Pattern name", key="pii_name",
                                     placeholder="e.g. Employee ID")
            pii_example = st.text_input(
                "Example value",
                key="pii_example",
                placeholder="e.g. EMP-123456 ",
            )
            pii_ctx = st.text_input(
                "Context words (comma separated)",
                key="pii_ctx",
                placeholder="e.g. employee, staff, HR, ID",
            )
            pii_score = st.slider(
                "Base confidence (without context)", 0.1, 0.9, 0.5, 0.05,
                key="pii_score",
                help="Score when context words are NOT found nearby. Context adds +0.35.",
            )

            if st.button("Generate & Add", key="btn_gen_pii"):
                if pii_name.strip() and pii_example.strip():
                    ollama_mdl = st.session_state.get("ollama_model") or st.session_state.get("ollama_model_txt")
                    with st.spinner("Generating regex…"):
                        regex, source = generate_regex(
                            pii_name.strip(), pii_example.strip(),
                            context_words=pii_ctx.strip(),
                            ollama_model=ollama_mdl if is_ollama_online() else None,
                        )
                    matched = test_regex(regex, pii_example.strip())
                    if regex and matched:
                        ok = add_pii_pattern(
                            name=pii_name.strip(), regex=regex,
                            context_words=pii_ctx.strip(),
                            base_score=pii_score,
                            example=pii_example.strip(),
                        )
                        if ok:
                            st.success(f"Added — regex ({source}): `{regex}`")
                            st.rerun()
                        else:
                            st.warning("Pattern name already exists.")
                    else:
                        st.error(
                            f"Generated regex `{regex}` did not match the example. "
                            "Try a clearer example or adjust the pattern."
                        )
                else:
                    st.warning("Enter a pattern name and an example value.")

            st.divider()

            # ── Existing patterns ──────────────────────────────────────
            st.markdown("**Existing Patterns**")
            for pat in all_pii:
                color = "#22c55e" if pat["enabled"] else "#6b7280"
                with st.expander(
                    f"{'🟢' if pat['enabled'] else '⚫'} {pat['name']}"
                    f"{'  ·  built-in' if pat['is_builtin'] else ''}",
                    expanded=False,
                ):
                    st.markdown(
                        f"<span style='font-family:{FONT_MONO};font-size:0.78rem;"
                        f"color:#58a6ff;word-break:break-all;'>{pat['regex']}</span>",
                        unsafe_allow_html=True,
                    )
                    if pat["context_words"]:
                        pills = " ".join(
                            f"<span style='background:{COLOR_BORDER};color:#c9d1d9;"
                            f"padding:1px 7px;border-radius:4px;font-size:0.72rem;'>{w.strip()}</span>"
                            for w in pat["context_words"].replace(",", " ").split() if w.strip()
                        )
                        st.markdown(f"Context: {pills}", unsafe_allow_html=True)
                    if pat["example"]:
                        st.markdown(
                            f"<span style='color:#8b949e;font-size:0.75rem;'>Example: "
                            f"<code>{pat['example']}</code></span>",
                            unsafe_allow_html=True,
                        )
                    st.markdown(
                        f"<span style='color:#8b949e;font-size:0.75rem;'>"
                        f"Base score: {pat['base_score']} → with context: "
                        f"{min(1.0, pat['base_score']+0.35):.2f}</span>",
                        unsafe_allow_html=True,
                    )

                    tog_col, del_col = st.columns([1, 1])
                    new_state = tog_col.checkbox(
                        "Enabled", value=bool(pat["enabled"]),
                        key=f"pii_tog_{pat['id']}",
                    )
                    if new_state != bool(pat["enabled"]):
                        toggle_pii_pattern(pat["id"], new_state)
                        st.rerun()

                    if not pat["is_builtin"]:
                        if del_col.button("🗑 Delete", key=f"pii_del_{pat['id']}"):
                            delete_pii_pattern(pat["id"])
                            st.rerun()

        st.divider()

        # ── Document Categories ────────────────────────────────────────
        cat_rows = get_categories_with_seeds()
        with st.expander(f"📂 Document Categories ({len(cat_rows)})", expanded=False):

            st.markdown(
                "<span style='color:#8b949e;font-size:0.8rem;'>"
                "The classifier reads the <b>seed signals</b> below to recognise each document type. "
                "Add or edit signals to improve accuracy for your documents.</span>",
                unsafe_allow_html=True,
            )
            st.markdown("<br>", unsafe_allow_html=True)

            # Add new category
            st.markdown("**Add Document Category**")
            nc_name = st.text_input("Category name", key="nc_name", placeholder="e.g. hr_policy")
            nc_seeds = st.text_area(
                "Identification signals (comma or space separated keywords/phrases the model should look for)",
                key="nc_seeds",
                placeholder="e.g. employee handbook, leave policy, HR, appraisal, onboarding",
                height=72,
            )
            if st.button("Add Category", key="btn_add_doccat"):
                if nc_name.strip():
                    add_category(nc_name.strip().lower(), nc_seeds.strip())
                    st.success(f"Added category: {nc_name.strip()}")
                    st.cache_resource.clear()
                    st.rerun()

            st.divider()

            # List existing categories with their seeds
            st.markdown("**Existing Categories & Signals**")
            for row in cat_rows:
                cat  = row["name"]
                color = CATEGORY_COLORS.get(cat, "#6b7280")
                # Seed: DB value > built-in default > empty
                current_seeds = row["seeds"] or DEFAULT_SEEDS.get(cat, "")

                with st.expander(
                    f"{'●'} {cat.upper()}",
                    expanded=False,
                ):
                    st.markdown(
                        f"<span class='badge' style='background:{color}22;color:{color};"
                        f"border:1px solid {color}44;margin-bottom:8px;display:inline-block;'>"
                        f"{cat}</span>",
                        unsafe_allow_html=True,
                    )
                    # Show how the model currently identifies this type
                    if current_seeds:
                        st.markdown("**How the model identifies this type:**")
                        # Display as pills
                        pills = [s.strip() for s in current_seeds.replace(",", " ").split() if s.strip()]
                        pill_html = " ".join(
                            f"<span style='background:{COLOR_BORDER};color:#c9d1d9;"
                            f"padding:2px 8px;border-radius:4px;font-size:0.75rem;"
                            f"display:inline-block;margin:2px;font-family:{FONT_MONO};'>{p}</span>"
                            for p in pills[:30]
                        )
                        st.markdown(pill_html, unsafe_allow_html=True)

                    # Edit seeds
                    edited = st.text_area(
                        "Edit signals",
                        value=current_seeds,
                        key=f"seeds_{cat}",
                        height=72,
                        label_visibility="collapsed",
                        placeholder="Add keywords/phrases that identify this document type…",
                    )
                    if st.button("Save signals", key=f"save_seeds_{cat}"):
                        update_category_seeds(cat, edited)
                        st.success("Saved — re-scan documents to apply.")
                        st.cache_resource.clear()
                        st.rerun()

        st.divider()

        # ── Ollama ─────────────────────────────────────────────────────
        st.markdown("**AI Insights (Ollama)**")
        ollama_online = is_ollama_online()
        if ollama_online:
            st.success("Ollama online")
            models = list_models()
            selected_model = (
                st.selectbox("Model", models, key="ollama_model")
                if models else
                st.text_input("Model name", value="llama3", key="ollama_model_txt")
            )
            use_llm = st.checkbox("Enable AI Insights", value=True, key="use_llm")
        else:
            st.warning("Ollama offline — AI Insights disabled")
            use_llm = False
            selected_model = "llama3"
            st.checkbox("Enable AI Insights", value=False, disabled=True, key="use_llm_off")

        return use_llm, selected_model if ollama_online else "llama3"


# ── Helpers ────────────────────────────────────────────────────────────────

def _risk_badge(score: float, large: bool = False) -> str:
    label, color = risk_label(score)
    size = "0.9rem" if large else "0.75rem"
    pad = "4px 14px" if large else "2px 10px"
    return (
        f"<span class='badge' style='background:{color}22;color:{color};"
        f"border:1px solid {color}66;font-size:{size};padding:{pad};'>"
        f"{label} {score:.0f}</span>"
    )


def _cat_badge(cat: str) -> str:
    color = CATEGORY_COLORS.get(cat, "#6b7280")
    return (
        f"<span class='badge' style='background:{color}22;color:{color};"
        f"border:1px solid {color}44;'>{cat.upper()}</span>"
    )


def _metric_card(label: str, value: str, color: str = COLOR_ACCENT) -> str:
    return (
        f"<div class='metric-card'>"
        f"<div class='metric-value' style='color:{color};'>{value}</div>"
        f"<div class='metric-label'>{label}</div>"
        f"</div>"
    )


# ── Print report ───────────────────────────────────────────────────────────

def _build_html_report(res: dict) -> str:
    sr = res["scan_result"]
    rlabel_str, rcolor = risk_label(res["risk_score"])
    cat_color = CATEGORY_COLORS.get(res["doc_category"], "#6b7280")

    kw_rows = "".join(
        f"<tr><td>{h.keyword}</td><td>{h.category}</td>"
        f"<td>{'Fuzzy' if h.fuzzy else 'Exact'}</td><td>{h.score:.0f}%</td><td>p.{h.page}</td></tr>"
        for h in sr.keywords[:200]
    )
    pii_rows = "".join(
        f"<tr><td>{h.entity_type}</td><td>{h.value}</td>"
        f"<td>{h.tier}</td><td>{h.confidence:.2f}</td><td>p.{h.page}</td></tr>"
        for h in sr.pii[:200]
    )
    rgx_rows = "".join(
        f"<tr><td>{h.label}</td><td>{h.value}</td><td>p.{h.page}</td></tr>"
        for h in sr.regex[:200]
    )
    ent_rows = "".join(
        f"<tr><td style='font-family:monospace;word-break:break-all;'>{h.value[:80]}</td>"
        f"<td>{h.entropy}</td><td>p.{h.page}</td></tr>"
        for h in sr.entropy[:200]
    )

    insight_html = ""
    ins = res.get("llm_insight")
    if ins:
        sev_color = {"SAFE":"#22c55e","LOW":"#84cc16","CAUTION":"#f59e0b",
                     "HIGH":"#f97316","CRITICAL":"#ef4444"}.get(ins.severity, "#888")
        rf = "".join(f"<li>{r}</li>" for r in ins.risk_factors)
        rec = "".join(f"<li>{r}</li>" for r in ins.recommendations)
        insight_html = f"""
        <h2>AI Insights</h2>
        <p><b>Severity:</b> <span style='color:{sev_color}'>{ins.severity}</span>
           &nbsp; <b>Confidence:</b> {ins.confidence:.0%}</p>
        <p>{ins.summary}</p>
        <h3>Risk Factors</h3><ul>{rf}</ul>
        <h3>Recommendations</h3><ul>{rec}</ul>
        """

    meta_rows = "".join(
        f"<tr><td>{k}</td><td>{v}</td></tr>"
        for k, v in (res["extraction"].metadata or {}).items()
    )

    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>DocScan Report — {res['filename']}</title>
<style>
  body {{ font-family: Arial, sans-serif; margin: 40px; color: #1a1a1a; }}
  h1 {{ color: #0f172a; border-bottom: 2px solid #3b82f6; padding-bottom: 8px; }}
  h2 {{ color: #1e3a5f; margin-top: 32px; }}
  h3 {{ color: #374151; margin-top: 20px; }}
  .risk-badge {{
    display: inline-block; padding: 4px 16px; border-radius: 20px;
    font-weight: bold; font-size: 1.1rem; background: {rcolor}22;
    color: {rcolor}; border: 1px solid {rcolor};
  }}
  .cat-badge {{
    display: inline-block; padding: 2px 10px; border-radius: 12px;
    font-size: 0.85rem; background: {cat_color}22;
    color: {cat_color}; border: 1px solid {cat_color};
  }}
  .metrics {{ display: flex; gap: 16px; flex-wrap: wrap; margin: 16px 0; }}
  .metric {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px;
             padding: 12px 20px; text-align: center; min-width: 100px; }}
  .metric-val {{ font-size: 1.6rem; font-weight: bold; font-family: monospace; }}
  .metric-lbl {{ font-size: 0.72rem; color: #64748b; text-transform: uppercase; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 10px; font-size: 0.88rem; }}
  th {{ background: #f1f5f9; padding: 8px 10px; text-align: left;
        border: 1px solid #e2e8f0; }}
  td {{ padding: 7px 10px; border: 1px solid #e2e8f0; vertical-align: top; }}
  tr:nth-child(even) {{ background: #f8fafc; }}
  .hash {{ font-family: monospace; font-size: 0.75rem; color: #64748b; word-break: break-all; }}
  @media print {{
    body {{ margin: 20px; }}
    h2 {{ page-break-before: always; }}
    h2:first-of-type {{ page-break-before: avoid; }}
  }}
</style>
</head>
<body>
<h1>DocScan Security Report</h1>
<p><b>File:</b> {res['filename']}</p>
<p><b>SHA-256:</b> <span class='hash'>{res['sha']}</span></p>
<p><b>Extraction method:</b> {res['extraction'].method} &nbsp;
   <b>Pages:</b> {res['extraction'].page_count}</p>
<p><b>Risk Score:</b> <span class='risk-badge'>{rlabel_str} — {res['risk_score']:.0f}/100</span></p>
<p><b>Document Category:</b> <span class='cat-badge'>{res['doc_category'].upper()}</span>
   &nbsp;{"".join(f"<span style='font-size:0.82rem;color:#64748b;margin-right:10px;'>{s[0]} {s[1]/( sum(v for _,v in res['all_scores'][:3]) or 1)*100:.0f}%</span>" for s in res['all_scores'][:3]) if res.get('all_scores') else ''}</p>

<div class='metrics'>
  <div class='metric'><div class='metric-val' style='color:#58a6ff'>{res['extraction'].page_count}</div><div class='metric-lbl'>Pages</div></div>
  <div class='metric'><div class='metric-val' style='color:#f59e0b'>{len(sr.keywords)}</div><div class='metric-lbl'>Keywords</div></div>
  <div class='metric'><div class='metric-val' style='color:#ef4444'>{len(sr.pii)}</div><div class='metric-lbl'>PII</div></div>
  <div class='metric'><div class='metric-val' style='color:#a855f7'>{len(sr.regex)}</div><div class='metric-lbl'>Regex</div></div>
  <div class='metric'><div class='metric-val' style='color:#06b6d4'>{len(sr.entropy)}</div><div class='metric-lbl'>Entropy</div></div>
  <div class='metric'><div class='metric-val' style='color:#22c55e'>{sr.clusters}</div><div class='metric-lbl'>Clusters</div></div>
</div>

{insight_html}

<h2>Keyword Matches ({len(sr.keywords)})</h2>
{"<p style='color:#64748b;'>No keyword matches found.</p>" if not sr.keywords else f"<table><tr><th>Keyword</th><th>Category</th><th>Match Type</th><th>Score</th><th>Page</th></tr>{kw_rows}</table>"}

<h2>PII Detections ({len(sr.pii)})</h2>
{"<p style='color:#64748b;'>No PII detected.</p>" if not sr.pii else f"<table><tr><th>Entity Type</th><th>Masked Value</th><th>Confidence Tier</th><th>Score</th><th>Page</th></tr>{pii_rows}</table>"}

<h2>Regex Pattern Matches ({len(sr.regex)})</h2>
{"<p style='color:#64748b;'>No regex patterns matched.</p>" if not sr.regex else f"<table><tr><th>Pattern</th><th>Masked Value</th><th>Page</th></tr>{rgx_rows}</table>"}

<h2>High-Entropy Tokens ({len(sr.entropy)})</h2>
{"<p style='color:#64748b;'>No high-entropy tokens found.</p>" if not sr.entropy else f"<table><tr><th>Token</th><th>Entropy</th><th>Page</th></tr>{ent_rows}</table>"}

<h2>Document Metadata</h2>
{"<p style='color:#64748b;'>No metadata available.</p>" if not res['extraction'].metadata else f"<table><tr><th>Field</th><th>Value</th></tr>{meta_rows}</table>"}

<hr style='margin-top:40px;border-color:#e2e8f0;'>
<p style='color:#94a3b8;font-size:0.8rem;'>Generated by DocScan · Local-first document security analyzer</p>
</body>
</html>"""


def render_print_button(res: dict, key_suffix: str = ""):
    html_report = _build_html_report(res)
    fname_stem = Path(res["filename"]).stem
    b64 = base64.b64encode(html_report.encode("utf-8")).decode()

    col1, col2 = st.columns([1, 1])
    with col1:
        st.download_button(
            label="⬇ Download Report",
            data=html_report.encode("utf-8"),
            file_name=f"docscan_{fname_stem}.html",
            mime="text/html",
            key=f"dl_{res['sha'][:8]}{key_suffix}",
        )
    with col2:
        # Render a real clickable button inside a component iframe so JS executes
        components.html(
            f"""
            <button id="printbtn" style="
                background:#1f6feb;color:white;border:none;border-radius:6px;
                padding:7px 18px;font-size:0.9rem;cursor:pointer;font-weight:500;
                font-family:Inter,sans-serif;width:100%;">
                🖨 Print Report
            </button>
            <script>
            document.getElementById('printbtn').addEventListener('click', function() {{
                var html = atob('{b64}');
                var w = window.open('', '_blank');
                w.document.open();
                w.document.write(html);
                w.document.close();
                w.addEventListener('load', function() {{ w.print(); }});
            }});
            </script>
            """,
            height=42,
        )


# ── Findings detail ────────────────────────────────────────────────────────

def render_findings_tabs(scan_result, page_risks):
    kw_tab, pii_tab, regex_tab, ent_tab = st.tabs(
        ["Keywords", "PII", "Regex Patterns", "Entropy"]
    )
    with kw_tab:
        hits = scan_result.keywords
        st.markdown(f"**{len(hits)} keyword matches**")
        for h in hits[:100]:
            fuzzy_tag = (
                f"<span style='color:#f59e0b;font-size:0.7rem;'>fuzzy {h.score:.0f}%</span>"
                if h.fuzzy else ""
            )
            st.markdown(
                f"<div class='finding-row'>"
                f"{_cat_badge(h.category)} &nbsp;<strong>{h.keyword}</strong> &nbsp;{fuzzy_tag}"
                f"<span style='color:#8b949e;font-size:0.78rem;'> · page {h.page}</span>"
                f"<div class='context-snippet'>…{h.context}…</div></div>",
                unsafe_allow_html=True,
            )
    with pii_tab:
        hits = scan_result.pii
        st.markdown(f"**{len(hits)} PII detections**")
        for h in hits[:100]:
            tc = "#22c55e" if h.tier == "CONFIRMED" else "#f59e0b"
            st.markdown(
                f"<div class='finding-row'>"
                f"<span class='badge' style='background:{tc}22;color:{tc};border:1px solid {tc}44;'>"
                f"{h.tier}</span> &nbsp;<strong>{h.entity_type}</strong> &nbsp;"
                f"<span style='color:#e6edf3;font-family:{FONT_MONO};'>{h.value}</span> &nbsp;"
                f"<span style='color:#6b7280;font-size:0.78rem;'>conf {h.confidence:.2f} · page {h.page}</span>"
                f"<div class='context-snippet'>…{h.context[:120]}…</div></div>",
                unsafe_allow_html=True,
            )
    with regex_tab:
        hits = scan_result.regex
        st.markdown(f"**{len(hits)} regex matches**")
        for h in hits[:100]:
            st.markdown(
                f"<div class='finding-row'>"
                f"<strong>{h.label}</strong> &nbsp;"
                f"<span style='font-family:{FONT_MONO};color:#58a6ff;'>{h.value}</span>"
                f"<span style='color:#6b7280;font-size:0.78rem;'> · page {h.page}</span>"
                f"<div class='context-snippet'>…{h.context[:120]}…</div></div>",
                unsafe_allow_html=True,
            )
    with ent_tab:
        hits = scan_result.entropy
        st.markdown(f"**{len(hits)} high-entropy tokens**")
        for h in hits[:100]:
            st.markdown(
                f"<div class='finding-row'>"
                f"<span style='font-family:{FONT_MONO};color:#a855f7;'>"
                f"{h.value[:60]}{'…' if len(h.value)>60 else ''}</span> &nbsp;"
                f"<span style='color:#f59e0b;'>H={h.entropy}</span>"
                f"<span style='color:#6b7280;font-size:0.78rem;'> · page {h.page}</span>"
                f"</div>",
                unsafe_allow_html=True,
            )


def render_page_risk_strip(page_risks: list[float]):
    if not page_risks:
        return
    st.markdown("**Per-page risk heatmap**")
    colors = [risk_label(r)[1] for r in page_risks]
    fig = go.Figure(go.Bar(
        x=list(range(1, len(page_risks) + 1)),
        y=page_risks,
        marker_color=colors,
        text=[f"{r:.0f}" for r in page_risks],
        textposition="outside",
    ))
    fig.update_layout(
        **PLOTLY_LAYOUT, height=180,
        xaxis=dict(title="Page", color="#8b949e"),
        yaxis=dict(title="Risk", range=[0, 110], color="#8b949e"),
        showlegend=False,
    )
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def render_detail(res: dict):
    """Full detail view for one selected file."""
    sr = res["scan_result"]

    # Back button
    if st.button("← Back to file list", key="back_btn"):
        st.session_state["selected_file"] = None
        st.rerun()

    st.markdown(f"## {res['filename']}")
    if res["duplicate_of"]:
        st.warning(f"Duplicate of previously scanned file: {res['duplicate_of']}")

    col_risk, col_meta = st.columns([1, 3])
    with col_risk:
        st.markdown(_risk_badge(res["risk_score"], large=True), unsafe_allow_html=True)
    with col_meta:
        st.markdown(
            f"<span class='hash-pill'>SHA-256: {res['sha'][:32]}…</span> &nbsp;"
            f"Method: <code>{res['extraction'].method}</code>",
            unsafe_allow_html=True,
        )

    # Print / download
    render_print_button(res, key_suffix="_detail")

    st.markdown("<br>", unsafe_allow_html=True)

    # Metrics row
    cols = st.columns(6)
    for col, (lbl, val, color) in zip(cols, [
        ("Pages",    str(res["extraction"].page_count), COLOR_ACCENT),
        ("Keywords", str(len(sr.keywords)),             "#f59e0b"),
        ("PII",      str(len(sr.pii)),                  "#ef4444"),
        ("Regex",    str(len(sr.regex)),                 "#a855f7"),
        ("Entropy",  str(len(sr.entropy)),               "#06b6d4"),
        ("Clusters", str(sr.clusters),                   "#22c55e"),
    ]):
        col.markdown(_metric_card(lbl, val, color), unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    # Category + TF-IDF terms
    cat_col, terms_col = st.columns([1, 3])
    with cat_col:
        st.markdown("**Document Type**")
        # Top 3 categories as compact inline badges with confidence
        top3 = res["all_scores"][:3] if res.get("all_scores") else []
        total = sum(v for _, v in top3) or 1
        badges = ""
        for i, (cat, score) in enumerate(top3):
            color = CATEGORY_COLORS.get(cat, "#6b7280")
            pct = score / total * 100
            opacity = "ff" if i == 0 else "99"
            badges += (
                f"<span style='display:inline-flex;align-items:center;gap:4px;"
                f"background:{color}18;border:1px solid {color}{opacity};"
                f"border-radius:6px;padding:3px 8px;margin-right:6px;'>"
                f"<span style='font-size:0.72rem;font-weight:600;color:{color};'>{cat}</span>"
                f"<span style='font-size:0.7rem;color:#8b949e;'>{pct:.0f}%</span>"
                f"</span>"
            )
        st.markdown(badges, unsafe_allow_html=True)
    with terms_col:
        st.markdown("**Top TF-IDF Terms**")
        terms_html = " ".join(
            f"<span class='badge' style='background:{COLOR_BORDER};color:{COLOR_ACCENT};margin:2px;'>{t}</span>"
            for t, _ in res["top_terms"][:10]
        )
        st.markdown(terms_html, unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)
    render_page_risk_strip(res["page_risks"])
    render_findings_tabs(sr, res["page_risks"])

    # AI Insight (if available)
    ins = res.get("llm_insight")
    if ins:
        st.divider()
        st.markdown("### AI Insights")
        sev_color = {"SAFE":"#22c55e","LOW":"#84cc16","CAUTION":"#f59e0b",
                     "HIGH":"#f97316","CRITICAL":"#ef4444"}.get(ins.severity, "#8b949e")
        st.markdown(
            f"<span class='badge' style='background:{sev_color}22;color:{sev_color};"
            f"border:1px solid {sev_color}44;font-size:0.9rem;padding:4px 14px;'>"
            f"AI Severity: {ins.severity}</span> &nbsp;"
            f"<span style='color:#8b949e;'>Confidence: {ins.confidence:.0%}</span>",
            unsafe_allow_html=True,
        )
        st.markdown(f"**Summary**\n\n{ins.summary}")
        col1, col2 = st.columns(2)
        with col1:
            st.markdown("**Risk Factors**")
            for rf in ins.risk_factors:
                st.markdown(f"- {rf}")
        with col2:
            st.markdown("**Recommendations**")
            for rec in ins.recommendations:
                st.markdown(f"- {rec}")

    # Metadata
    meta = res["extraction"].metadata
    if meta:
        st.divider()
        st.markdown("### Document Metadata")
        rows = [{"Field": k, "Value": str(v)} for k, v in meta.items()]
        st.dataframe(pd.DataFrame(rows), use_container_width=True)


# ── Scan processing ────────────────────────────────────────────────────────

def process_file(uploaded_file, use_llm: bool, ollama_model: str):
    file_bytes = uploaded_file.read()
    filename = uploaded_file.name
    file_path = Path(filename)

    sha = sha256_bytes(file_bytes)
    duplicate_of = sha256_exists(sha)

    with st.spinner(f"Extracting {filename}…"):
        extraction = extract(file_path, file_bytes)

    if extraction.error and not extraction.full_text:
        st.error(f"Extraction failed: {extraction.error}")
        return None
    if extraction.error:
        st.warning(f"Extraction warning: {extraction.error}")
    if not extraction.full_text.strip():
        st.warning(
            f"{filename}: no text extracted. "
            "This may be a scanned PDF — install Tesseract for OCR support."
        )
        return None

    pii_patterns = load_pii_patterns()
    cats      = get_categories()
    tfidf     = load_tfidf(",".join(sorted(cats)))
    keywords  = get_keywords()

    doc_category, cat_conf, all_scores = hybrid_classify(
        extraction.full_text[:5000], tfidf, None, cats
    )
    top_terms = tfidf.top_terms(extraction.full_text[:5000])

    with st.spinner(f"Scanning {filename}…"):
        scan_result, page_risks = scan_pages(
            extraction.pages or [extraction.full_text], keywords, pii_patterns
        )

    risk_score = compute_risk(scan_result, len(extraction.full_text), doc_category)
    rlabel, rcolor = risk_label(risk_score)

    detections_for_db = []
    for h in scan_result.keywords:
        detections_for_db.append({"type":"keyword","value":h.keyword,"masked":h.match,"page":h.page,"context":h.context})
    for h in scan_result.pii:
        detections_for_db.append({"type":"pii","value":h.entity_type,"masked":h.masked,"page":h.page,"confidence":h.confidence,"context":h.context})
    for h in scan_result.regex:
        detections_for_db.append({"type":"regex","value":h.pattern_name,"masked":h.masked,"page":h.page,"context":h.context})
    for h in scan_result.entropy:
        detections_for_db.append({"type":"entropy","value":h.value[:60],"masked":f"H={h.entropy}","page":h.page,"context":h.context})

    save_scan(filename=filename, sha256=sha, risk_score=risk_score,
              risk_label=rlabel, page_count=extraction.page_count,
              doc_category=doc_category, meta=extraction.metadata,
              detections=detections_for_db)

    llm_insight = None
    if use_llm and is_ollama_online():
        with st.spinner("Getting AI insights…"):
            llm_insight = get_insight(
                filename=filename, doc_category=doc_category,
                risk_score=risk_score,
                keyword_hits=[h.keyword for h in scan_result.keywords],
                pii_types=[h.entity_type for h in scan_result.pii],
                regex_types=[h.label for h in scan_result.regex],
                text_snippet=extraction.full_text[:800], model=ollama_model,
            )

    return {
        "filename": filename, "sha": sha, "duplicate_of": duplicate_of,
        "extraction": extraction, "scan_result": scan_result,
        "page_risks": page_risks, "risk_score": risk_score,
        "risk_label": rlabel, "risk_color": rcolor,
        "doc_category": doc_category, "cat_conf": cat_conf,
        "all_scores": all_scores, "top_terms": top_terms,
        "llm_insight": llm_insight,
    }


# ── Tab: Scan ──────────────────────────────────────────────────────────────

def tab_scan(use_llm: bool, ollama_model: str):
    # If a file is selected, show its detail view instead of the list
    selected = st.session_state.get("selected_file")
    results  = st.session_state.get("scan_results", {})

    if selected and selected in results:
        render_detail(results[selected])
        return

    # ── Upload + scan ──────────────────────────────────────────────────
    st.markdown("### Upload Documents")
    uploaded_files = st.file_uploader(
        "Drop files",
        type=["pdf", "docx", "pptx", "xlsx", "xls", "csv"],
        accept_multiple_files=True,
        label_visibility="collapsed",
    )

    if not uploaded_files:
        st.markdown(
            f"<div style='color:#8b949e;text-align:center;padding:40px;'>"
            f"Upload PDF, DOCX, PPTX, XLSX, or CSV files to begin scanning.</div>",
            unsafe_allow_html=True,
        )
        return

    col_btn, col_clear = st.columns([1, 5])
    with col_btn:
        scan_clicked = st.button("Scan All Files", key="btn_scan")
    with col_clear:
        if results and st.button("Clear results", key="btn_clear"):
            st.session_state["scan_results"] = {}
            st.session_state["selected_file"] = None
            st.rerun()

    if scan_clicked:
        st.session_state["scan_results"] = {}
        st.session_state["selected_file"] = None
        for f in uploaded_files:
            result = process_file(f, use_llm, ollama_model)
            if result:
                st.session_state["scan_results"][f.name] = result
        st.rerun()

    if not results:
        return

    # ── File list (summary only) ───────────────────────────────────────
    st.markdown(f"### {len(results)} file{'s' if len(results)>1 else ''} scanned — click a file to view details")

    # Sort by risk descending
    sorted_results = sorted(results.items(), key=lambda x: x[1]["risk_score"], reverse=True)

    for fname, res in sorted_results:
        sr = res["scan_result"]
        rlabel_str, rcolor = risk_label(res["risk_score"])
        cat_color = CATEGORY_COLORS.get(res["doc_category"], "#6b7280")

        col_name, col_cat, col_counts, col_risk, col_open = st.columns([3, 1, 3, 1, 1])

        with col_name:
            st.markdown(
                f"<div style='padding:8px 0;font-weight:500;'>{fname}</div>",
                unsafe_allow_html=True,
            )
        with col_cat:
            st.markdown(
                f"<div style='padding:8px 0;'>"
                f"<span class='badge' style='background:{cat_color}22;color:{cat_color};"
                f"border:1px solid {cat_color}44;'>{res['doc_category']}</span></div>",
                unsafe_allow_html=True,
            )
        with col_counts:
            st.markdown(
                f"<div style='padding:8px 0;font-size:0.82rem;color:#8b949e;'>"
                f"KW <b style='color:#f59e0b;'>{len(sr.keywords)}</b> &nbsp;"
                f"PII <b style='color:#ef4444;'>{len(sr.pii)}</b> &nbsp;"
                f"Regex <b style='color:#a855f7;'>{len(sr.regex)}</b> &nbsp;"
                f"Entropy <b style='color:#06b6d4;'>{len(sr.entropy)}</b>"
                f"</div>",
                unsafe_allow_html=True,
            )
        with col_risk:
            st.markdown(
                f"<div style='padding:8px 0;'>{_risk_badge(res['risk_score'])}</div>",
                unsafe_allow_html=True,
            )
        with col_open:
            if st.button("Open →", key=f"open_{fname}"):
                st.session_state["selected_file"] = fname
                st.rerun()

        st.markdown(
            f"<hr style='margin:0;border-color:{COLOR_BORDER};'>",
            unsafe_allow_html=True,
        )


# ── Tab: Analysis ──────────────────────────────────────────────────────────

def tab_analysis():
    results = st.session_state.get("scan_results", {})
    if not results:
        st.info("Run a scan first.")
        return

    all_rows = []
    for fname, res in results.items():
        sr = res["scan_result"]
        rlabel_str, _ = risk_label(res["risk_score"])
        all_rows.append({
            "File": fname,
            "Risk Score": res["risk_score"],
            "Risk Level": rlabel_str,
            "Category": res["doc_category"],
            "Keywords": len(sr.keywords),
            "PII": len(sr.pii),
            "Regex": len(sr.regex),
            "Entropy": len(sr.entropy),
            "Pages": res["extraction"].page_count,
        })

    df = pd.DataFrame(all_rows)
    st.markdown("### Summary Table")
    st.dataframe(df, use_container_width=True)

    # Pick file to drill into charts
    fnames = list(results.keys())
    sel = st.selectbox("Charts for file:", fnames, key="analysis_sel")
    res = results[sel]
    sr = res["scan_result"]

    col1, col2 = st.columns(2)
    with col1:
        st.markdown("**Risk Gauge**")
        _, rcolor = risk_label(res["risk_score"])
        fig = go.Figure(go.Indicator(
            mode="gauge+number", value=res["risk_score"],
            gauge=dict(
                axis=dict(range=[0, 100], tickcolor="#8b949e"),
                bar=dict(color=rcolor),
                steps=[
                    dict(range=[0,20],  color="rgba(34,197,94,0.13)"),
                    dict(range=[20,40], color="rgba(132,204,22,0.13)"),
                    dict(range=[40,60], color="rgba(245,158,11,0.13)"),
                    dict(range=[60,80], color="rgba(249,115,22,0.13)"),
                    dict(range=[80,100],color="rgba(239,68,68,0.13)"),
                ],
                threshold=dict(line=dict(color=rcolor, width=3), thickness=0.75, value=res["risk_score"]),
            ),
            number=dict(font=dict(color=rcolor, family=FONT_MONO)),
        ))
        fig.update_layout(**PLOTLY_LAYOUT, height=280)
        st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

    with col2:
        st.markdown("**Category Scores**")
        cats  = [s[0] for s in res["all_scores"]]
        vals  = [s[1] for s in res["all_scores"]]
        colors= [CATEGORY_COLORS.get(c, "#6b7280") for c in cats]
        fig2 = go.Figure(go.Pie(
            labels=cats, values=vals, hole=0.55,
            marker=dict(colors=colors),
            textfont=dict(family=FONT_MONO),
        ))
        fig2.update_layout(**PLOTLY_LAYOUT, height=280, showlegend=True)
        st.plotly_chart(fig2, use_container_width=True, config={"displayModeBar": False})

    if sr.keywords:
        st.markdown("**Keyword Hits by Category**")
        cat_counts = Counter(h.category for h in sr.keywords)
        fig3 = go.Figure(go.Bar(
            x=list(cat_counts.keys()), y=list(cat_counts.values()),
            marker_color=[CATEGORY_COLORS.get(c, "#6b7280") for c in cat_counts.keys()],
        ))
        fig3.update_layout(
            **PLOTLY_LAYOUT, height=220,
            xaxis=dict(color="#8b949e"), yaxis=dict(color="#8b949e"),
            showlegend=False,
        )
        st.plotly_chart(fig3, use_container_width=True, config={"displayModeBar": False})

    # Print button for selected file in Analysis tab
    st.divider()
    render_print_button(res, key_suffix="_analysis")


# ── Tab: AI Insights ───────────────────────────────────────────────────────

def tab_ai_insights():
    results = st.session_state.get("scan_results", {})
    if not results:
        st.info("Run a scan first.")
        return

    any_insight = False
    for fname, res in results.items():
        ins = res.get("llm_insight")
        if not ins:
            continue
        any_insight = True
        st.markdown(f"### {fname}")
        sev_color = {"SAFE":"#22c55e","LOW":"#84cc16","CAUTION":"#f59e0b",
                     "HIGH":"#f97316","CRITICAL":"#ef4444"}.get(ins.severity, "#8b949e")
        st.markdown(
            f"<span class='badge' style='background:{sev_color}22;color:{sev_color};"
            f"border:1px solid {sev_color}44;font-size:0.9rem;padding:4px 14px;'>"
            f"AI Severity: {ins.severity}</span> &nbsp;"
            f"<span style='color:#8b949e;'>Confidence: {ins.confidence:.0%}</span>",
            unsafe_allow_html=True,
        )
        st.markdown(f"**Summary**\n\n{ins.summary}")
        col1, col2 = st.columns(2)
        with col1:
            st.markdown("**Risk Factors**")
            for rf in ins.risk_factors:
                st.markdown(f"- {rf}")
        with col2:
            st.markdown("**Recommendations**")
            for rec in ins.recommendations:
                st.markdown(f"- {rec}")
        st.divider()

    if not any_insight:
        st.info("No AI insights available. Enable Ollama and re-scan.")


# ── Tab: Metadata ──────────────────────────────────────────────────────────

def tab_metadata():
    results = st.session_state.get("scan_results", {})
    if not results:
        st.info("Run a scan first.")
        return

    fnames = list(results.keys())
    sel = st.selectbox("File:", fnames, key="meta_sel")
    res = results[sel]
    meta = res["extraction"].metadata

    st.markdown(
        f"**SHA-256:** <span class='hash-pill'>{res['sha']}</span>",
        unsafe_allow_html=True,
    )
    st.markdown(f"**Extraction method:** `{res['extraction'].method}`")
    st.markdown(f"**Has annotations:** {'Yes' if meta.get('Keywords') or meta.get('Subject') else 'No'}")

    if meta:
        rows, flagged = [], False
        for k, v in meta.items():
            risky = any(kw in str(v).lower() for kw in ["confidential","secret","internal"])
            flagged = flagged or risky
            rows.append({"Field": k, "Value": str(v), "⚠": "⚠" if risky else ""})
        st.dataframe(pd.DataFrame(rows), use_container_width=True)
        if flagged:
            st.warning("Metadata contains potentially sensitive values.")
    else:
        st.markdown("<span style='color:#8b949e;'>No metadata extracted.</span>",
                    unsafe_allow_html=True)


# ── Tab: History ───────────────────────────────────────────────────────────

def tab_history():
    st.markdown("### Scan History")
    history = get_history(200)
    if not history:
        st.info("No scans recorded yet.")
        return

    df = pd.DataFrame(history)
    df["scanned_at"] = pd.to_datetime(df["scanned_at"])
    df["risk_score"]  = df["risk_score"].round(1)

    col1, col2, col3, col4 = st.columns(4)
    col1.markdown(_metric_card("Total Scans", str(len(df)), COLOR_ACCENT), unsafe_allow_html=True)
    col2.markdown(_metric_card("Avg Risk", f"{df['risk_score'].mean():.1f}", "#f59e0b"), unsafe_allow_html=True)
    col3.markdown(_metric_card("Critical", str((df["risk_label"]=="CRITICAL").sum()), "#ef4444"), unsafe_allow_html=True)
    col4.markdown(_metric_card("Safe", str((df["risk_label"]=="SAFE").sum()), "#22c55e"), unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)
    st.markdown("**Risk Score Trend**")
    fig = go.Figure(go.Scatter(
        x=df["scanned_at"], y=df["risk_score"],
        mode="lines+markers",
        line=dict(color=COLOR_ACCENT, width=2),
        marker=dict(size=6),
        text=df["filename"],
        hovertemplate="%{text}<br>Score: %{y:.1f}<extra></extra>",
    ))
    fig.update_layout(
        **PLOTLY_LAYOUT, height=220,
        xaxis=dict(color="#8b949e"),
        yaxis=dict(range=[0, 105], color="#8b949e"),
        showlegend=False,
    )
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

    display_cols = ["filename","scanned_at","risk_score","risk_label","doc_category","page_count"]
    st.dataframe(df[display_cols].rename(columns={
        "filename":"File","scanned_at":"Scanned At","risk_score":"Score",
        "risk_label":"Level","doc_category":"Category","page_count":"Pages",
    }), use_container_width=True)


# ── Main ───────────────────────────────────────────────────────────────────

def main():
    if "selected_file" not in st.session_state:
        st.session_state["selected_file"] = None
    if "scan_results" not in st.session_state:
        st.session_state["scan_results"] = {}
    if "undo_kw_bulk" not in st.session_state:
        st.session_state["undo_kw_bulk"] = None

    use_llm, ollama_model = render_sidebar()

    tab1, tab2, tab3, tab4, tab5 = st.tabs(
        ["Scan", "Analysis", "AI Insights", "Metadata", "History"]
    )
    with tab1:
        tab_scan(use_llm, ollama_model)
    with tab2:
        tab_analysis()
    with tab3:
        tab_ai_insights()
    with tab4:
        tab_metadata()
    with tab5:
        tab_history()


if __name__ == "__main__":
    main()
