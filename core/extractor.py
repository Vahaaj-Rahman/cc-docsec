"""
Multi-format text extractor.
PDF: PyMuPDF → pdfplumber → Tesseract OCR (3-tier fallback)
Other: python-docx, python-pptx, openpyxl, pandas
"""
from __future__ import annotations
import io
from pathlib import Path
from dataclasses import dataclass, field


@dataclass
class ExtractionResult:
    pages: list[str] = field(default_factory=list)   # text per page/sheet
    full_text: str = ""
    page_count: int = 0
    method: str = ""
    error: str = ""
    metadata: dict = field(default_factory=dict)


def extract(file_path: Path, file_bytes: bytes | None = None) -> ExtractionResult:
    suffix = file_path.suffix.lower()
    if file_bytes is None:
        file_bytes = file_path.read_bytes()

    if suffix == ".pdf":
        return _extract_pdf(file_bytes)
    elif suffix == ".docx":
        return _extract_docx(file_bytes)
    elif suffix == ".pptx":
        return _extract_pptx(file_bytes)
    elif suffix in (".xlsx", ".xls"):
        return _extract_xlsx(file_bytes)
    elif suffix == ".csv":
        return _extract_csv(file_bytes)
    else:
        return ExtractionResult(error=f"Unsupported format: {suffix}")


# ── PDF ────────────────────────────────────────────────────────────────────

def _extract_pdf(data: bytes) -> ExtractionResult:
    best: ExtractionResult | None = None

    for tier_fn in (_pdf_pymupdf, _pdf_pdfplumber):
        r = tier_fn(data)
        if r.full_text.strip():
            return r          # good result — stop here
        if not r.error and best is None:
            best = r          # blank but no error; keep as fallback

    # Only attempt OCR if previous tiers yielded nothing
    ocr = _pdf_ocr(data)
    if ocr.full_text.strip():
        return ocr
    if not ocr.error:
        return ocr

    # OCR unavailable/failed — return whatever we have (possibly blank pages)
    if best is not None:
        best.error = ""       # blank PDF is not an app error
        return best

    return ExtractionResult(
        pages=[""],
        full_text="",
        page_count=1,
        method="none",
        error="Could not extract text. The PDF may be image-only; install Tesseract for OCR support.",
    )


def _pdf_pymupdf(data: bytes) -> ExtractionResult:
    try:
        import fitz  # PyMuPDF
        doc = fitz.open(stream=data, filetype="pdf")
        pages = []
        meta = {}
        try:
            raw_meta = doc.metadata or {}
            meta = {k: v for k, v in raw_meta.items() if v}
        except Exception:
            pass

        for page in doc:
            pages.append(page.get_text())

        full = "\n".join(pages)
        return ExtractionResult(
            pages=pages,
            full_text=full,
            page_count=len(pages),
            method="pymupdf",
            metadata=meta,
        )
    except Exception as e:
        return ExtractionResult(error=str(e))


def _pdf_pdfplumber(data: bytes) -> ExtractionResult:
    try:
        import pdfplumber
        pages = []
        meta = {}
        with pdfplumber.open(io.BytesIO(data)) as pdf:
            meta = pdf.metadata or {}
            for page in pdf.pages:
                text = page.extract_text() or ""
                pages.append(text)
        full = "\n".join(pages)
        return ExtractionResult(
            pages=pages,
            full_text=full,
            page_count=len(pages),
            method="pdfplumber",
            metadata={k: v for k, v in meta.items() if v},
        )
    except Exception as e:
        return ExtractionResult(error=str(e))


def _pdf_ocr(data: bytes) -> ExtractionResult:
    try:
        import pytesseract
    except ImportError:
        return ExtractionResult(error="pytesseract not installed")

    try:
        import fitz
        from PIL import Image

        # Quick check that the tesseract binary is reachable before processing all pages
        try:
            pytesseract.get_tesseract_version()
        except pytesseract.TesseractNotFoundError:
            return ExtractionResult(error="Tesseract binary not found — install from https://github.com/UB-Mannheim/tesseract/wiki")

        doc = fitz.open(stream=data, filetype="pdf")
        pages = []
        for page in doc:
            mat = fitz.Matrix(2, 2)
            pix = page.get_pixmap(matrix=mat)
            img = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)
            text = pytesseract.image_to_string(img)
            pages.append(text)

        full = "\n".join(pages)
        return ExtractionResult(
            pages=pages,
            full_text=full,
            page_count=len(pages),
            method="ocr",
        )
    except Exception as e:
        return ExtractionResult(error=f"OCR failed: {e}")


# ── DOCX ───────────────────────────────────────────────────────────────────

def _extract_docx(data: bytes) -> ExtractionResult:
    try:
        from docx import Document
        doc = Document(io.BytesIO(data))
        paras = [p.text for p in doc.paragraphs if p.text.strip()]
        # treat entire doc as single "page"
        full = "\n".join(paras)
        meta = {}
        try:
            cp = doc.core_properties
            meta = {
                "author": cp.author or "",
                "created": str(cp.created or ""),
                "modified": str(cp.modified or ""),
                "title": cp.title or "",
            }
        except Exception:
            pass
        return ExtractionResult(
            pages=[full],
            full_text=full,
            page_count=1,
            method="python-docx",
            metadata=meta,
        )
    except Exception as e:
        return ExtractionResult(error=str(e))


# ── PPTX ───────────────────────────────────────────────────────────────────

def _extract_pptx(data: bytes) -> ExtractionResult:
    try:
        from pptx import Presentation
        prs = Presentation(io.BytesIO(data))
        pages = []
        for slide in prs.slides:
            texts = []
            for shape in slide.shapes:
                if shape.has_text_frame:
                    for para in shape.text_frame.paragraphs:
                        t = "".join(run.text for run in para.runs)
                        if t.strip():
                            texts.append(t)
            pages.append("\n".join(texts))
        full = "\n".join(pages)
        return ExtractionResult(
            pages=pages,
            full_text=full,
            page_count=len(pages),
            method="python-pptx",
        )
    except Exception as e:
        return ExtractionResult(error=str(e))


# ── XLSX ───────────────────────────────────────────────────────────────────

def _extract_xlsx(data: bytes) -> ExtractionResult:
    try:
        import openpyxl
        wb = openpyxl.load_workbook(io.BytesIO(data), data_only=True)
        pages = []
        for sheet in wb.worksheets:
            rows = []
            for row in sheet.iter_rows(values_only=True):
                cells = [str(c) if c is not None else "" for c in row]
                rows.append("\t".join(cells))
            pages.append(f"[Sheet: {sheet.title}]\n" + "\n".join(rows))
        full = "\n\n".join(pages)
        return ExtractionResult(
            pages=pages,
            full_text=full,
            page_count=len(pages),
            method="openpyxl",
        )
    except Exception as e:
        return ExtractionResult(error=str(e))


# ── CSV ────────────────────────────────────────────────────────────────────

def _extract_csv(data: bytes) -> ExtractionResult:
    try:
        import pandas as pd
        df = pd.read_csv(io.BytesIO(data), dtype=str, na_filter=False)
        full = df.to_csv(index=False)
        return ExtractionResult(
            pages=[full],
            full_text=full,
            page_count=1,
            method="pandas-csv",
        )
    except Exception as e:
        return ExtractionResult(error=str(e))
