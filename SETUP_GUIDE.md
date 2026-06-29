# DocScan — Complete Offline Setup & User Guide

---

## PART 1 — WHAT YOU NEED BEFORE STARTING

### 1.1 System Requirements
- Windows 10 or Windows 11 (64-bit)
- At least 8 GB RAM (16 GB recommended)
- At least 5 GB free disk space
- Internet connection only for initial setup — not needed after

### 1.2 Files to Download (do this while you have internet)

Download all of these and save them to a USB drive or transfer folder:

| What | Where to get it | Filename |
|------|----------------|----------|
| Python 3.11 | https://python.org/downloads | python-3.11.x-amd64.exe |
| Ollama | https://ollama.com/download/windows | OllamaSetup.exe |
| Tesseract OCR | https://github.com/UB-Mannheim/tesseract/wiki | tesseract-ocr-w64-setup-*.exe |
| VS Code | https://code.visualstudio.com | VSCodeSetup-x64.exe |
| DocScan project | ZIP the entire `cc docsec` folder | docscan.zip |
| Python wheels | See Section 1.3 below | wheels/ folder |
| Ollama model | See Section 1.4 below | (pulled via ollama) |

### 1.3 Download Python Packages as Wheel Files

On your current machine (with internet), open a terminal and run:

```
pip download -r requirements.txt -d wheels/ --platform win_amd64 --python-version 311 --only-binary=:all:
```

This saves all packages as `.whl` files into a `wheels/` folder.
Copy this `wheels/` folder alongside your project ZIP.

If some packages fail with `--only-binary`, run without it:
```
pip download -r requirements.txt -d wheels/
```

### 1.4 Download the Ollama Model (while online)

After installing Ollama, pull the model before going offline:
```
ollama pull llama3
```

This downloads ~4.7 GB and stores it locally. Ollama works fully offline after this.

If llama3 is too large, use a smaller model:
```
ollama pull llama3.2:1b
```
Then in DocScan sidebar → AI Insights → change model name to `llama3.2:1b`

---

## PART 2 — INSTALLATION ON OFFLINE MACHINE

### Step 1 — Install Python 3.11

1. Run `python-3.11.x-amd64.exe`
2. **IMPORTANT:** Check ✅ "Add Python to PATH" at the bottom of the first screen
3. Click "Install Now"
4. When done, open Command Prompt and verify:
   ```
   python --version
   ```
   Should show: `Python 3.11.x`

### Step 2 — Install VS Code

1. Run `VSCodeSetup-x64.exe`
2. Accept defaults, click through the installer
3. On the "Select Additional Tasks" screen, check:
   - ✅ Add "Open with Code" action to Windows Explorer
   - ✅ Add to PATH

### Step 3 — Install Tesseract OCR (for scanned PDFs)

1. Run `tesseract-ocr-w64-setup-*.exe`
2. Keep default install path: `C:\Program Files\Tesseract-OCR\`
3. On the language selection screen, English is pre-selected — add more if needed
4. After install, add to PATH manually if the installer didn't:
   - Search Windows → "Environment Variables"
   - Under System Variables → find `Path` → Edit → New
   - Add: `C:\Program Files\Tesseract-OCR`
5. Verify by opening a new Command Prompt:
   ```
   tesseract --version
   ```

### Step 4 — Install Ollama

1. Run `OllamaSetup.exe`
2. It installs as a background service automatically
3. Verify it's running — open Command Prompt:
   ```
   ollama list
   ```
   Should show `llama3` (or whichever model you pulled)

If the model wasn't pulled yet (no internet), skip this — AI Insights will be disabled but everything else works fine.

### Step 5 — Extract the Project

1. Copy `docscan.zip` to your desired location, e.g.:
   ```
   C:\Users\YourName\Documents\docscan\
   ```
2. Right-click → Extract All

### Step 6 — Install Python Packages (offline)

Open Command Prompt, navigate to your project folder:
```
cd C:\Users\YourName\Documents\docscan
```

Install from the wheels folder:
```
pip install --no-index --find-links=wheels\ -r requirements.txt
```

Verify key packages installed:
```
python -c "import streamlit, fitz, rapidfuzz, sklearn; print('All OK')"
```

### Step 7 — Run the App

In Command Prompt (or VS Code terminal):
```
streamlit run app.py
```

The browser will open automatically at `http://localhost:8501`

To use a specific port (e.g. to avoid conflicts):
```
streamlit run app.py --server.port 8503
```

---

## PART 3 — FIRST LAUNCH CHECKLIST

On first launch, the app will:
- ✅ Create `docscan.db` (SQLite database) in the project folder
- ✅ Seed 12 built-in PII patterns
- ✅ Seed 7 document categories (identity, financial, credential, medical, legal, technical, general)
- ✅ Load TF-IDF classifier

You should see the DocScan interface with 5 tabs: **Scan / Analysis / AI Insights / Metadata / History**

---

## PART 4 — USING THE APP

### 4.1 The Sidebar (left panel)

The sidebar has 4 collapsible sections. Click any to expand.

---

#### 🗝 Keywords

**What it does:** Keyword scanning looks for specific words/phrases in uploaded documents and flags them as sensitive.

**Add a keyword:**
1. Click **🗝 Keywords** to expand
2. Type the word or phrase (e.g. `confidential`, `do not share`, `internal use only`)
3. Select which category it belongs to (financial, legal, etc.)
4. Check **Fuzzy matching** if you want it to catch typos/variants (e.g. `confidentail`)
5. Click **Add Keyword**

**Delete keywords:**
1. Use the dropdown to filter by category
2. Select keywords to delete from the multiselect list
3. Check **Select all shown keywords** to mark all
4. Click **🗑 Delete selected**
5. **↩ Undo** button appears immediately if you want to reverse

**Add a category:**
Under the keyword section → **Add Category** → type a name → click button

---

#### 🔎 PII Patterns

**What it does:** Detects specific sensitive data formats (phone numbers, PAN, bank accounts, etc.) using regex patterns with context awareness.

**How context awareness works:**
- A 10-digit number alone → low confidence (might be anything)
- The same number after the word "mobile:" → high confidence (likely a phone number)
- Context words within 80 characters either side boost the confidence score

**Built-in patterns (all enabled by default):**
| Pattern | Example | Context words |
|---------|---------|---------------|
| Indian Mobile | 9876543210 | mobile, phone, contact |
| Email Address | user@company.com | email, mail, contact |
| PAN Card | ABCDE1234F | pan, tax, income |
| Aadhaar Number | 2345 6789 0123 | aadhaar, uid, identity |
| IFSC Code | HDFC0001234 | ifsc, branch, bank |
| GST Number | 27ABCDE1234F1Z5 | gst, gstin, invoice |
| Credit Card | 4111111111111111 | card, credit, debit |
| Bank Account | 123456789012 | account, bank, savings |
| URL | https://example.com | link, url, website |
| Passport Number | A1234567 | passport, travel, visa |
| IPv4 Address | 192.168.1.1 | ip, server, host |
| JWT Token | eyJhbGci... | token, bearer, auth |

**Enable/disable a pattern:**
Click the pattern name → toggle the **Enabled** checkbox

**Add a custom pattern:**
1. Enter a **Pattern name** (e.g. `Employee ID`)
2. Enter an **Example value** (e.g. `EMP-123456`)
   - The app automatically generates the regex from this example
   - `EMP-123456` → `\bEMP-\d{6}\b`
3. Enter **Context words** (e.g. `employee, staff, HR`)
4. Set **Base confidence** (0.1–0.9) — this is the score when context words are NOT found
5. Click **Generate & Add**
6. If Ollama is running, it tries the AI model first for smarter regex; otherwise uses the built-in generator

**Base confidence guide:**
- `0.8–0.9` → very distinctive pattern, rarely appears as something else (email, JWT)
- `0.5–0.7` → specific format but could have false positives (PAN, IFSC)
- `0.3–0.5` → ambiguous pattern, needs context to be meaningful (bank account, phone)

Score + context boost (0.35) must reach 0.50 to be reported as POSSIBLE, and 0.75 for CONFIRMED.

---

#### 📂 Document Categories

**What it does:** The classifier reads these categories and their signals to determine what type of document you uploaded.

**How it identifies document type:**
The TF-IDF engine converts each category's signal words into a mathematical vector. When you upload a document, it measures the cosine similarity between the document text and each category vector. The closest match wins. Top 3 matches are shown with percentages.

**Edit signals for a category:**
1. Click **📂 Document Categories** → expand a category
2. See the current signal words displayed as pills
3. Edit the text area with your own keywords
4. Click **Save signals** — takes effect on the next scan

**Add a new category:**
1. Enter a category name (e.g. `hr_policy`)
2. Enter identification signals (e.g. `employee handbook, leave policy, HR, appraisal, onboarding`)
3. Click **Add Category**

---

#### AI Insights (Ollama)

**What it does:** Sends a summary of scan results to a local Ollama LLM which generates an executive summary, risk factors, and recommendations.

**Requirements:** Ollama must be running (`ollama serve`) and a model must be pulled.

- 🟢 **Ollama online** → select model, enable checkbox → AI tab fills after scan
- 🔴 **Ollama offline** → checkbox is disabled, everything else still works

**To start Ollama manually:**
```
ollama serve
```

---

### 4.2 Scanning Documents

**Step 1:** Click the **Scan** tab

**Step 2:** Drag and drop files into the upload area, or click to browse
- Supported: PDF, DOCX, PPTX, XLSX, XLS, CSV
- Multiple files at once — no limit

**Step 3:** Click **Scan All Files**

The app runs in this order for each file:
1. Extract text (PyMuPDF → pdfplumber → Tesseract OCR fallback)
2. Fingerprint (SHA-256 hash, check for duplicates)
3. Classify document type (TF-IDF)
4. Scan all pages in parallel (keywords + PII + regex + entropy)
5. Compute risk score
6. Get AI insight (if Ollama enabled)
7. Save to history database

**Step 4:** A list of scanned files appears — each row shows:
- Filename
- Document category badge
- Hit counts (KW / PII / Regex / Entropy)
- Risk badge (SAFE / LOW / CAUTION / HIGH / CRITICAL)
- **Open →** button

**Step 5:** Click **Open →** on any file to see full details

---

### 4.3 Reading the Detail View

After clicking Open → on a file:

**Risk badge** — overall score 0–100:
| Label | Score | Meaning |
|-------|-------|---------|
| SAFE | 0–20 | No significant findings |
| LOW | 20–40 | Minor signals, low concern |
| CAUTION | 40–60 | Multiple signals, review recommended |
| HIGH | 60–80 | Significant sensitive content |
| CRITICAL | 80–100 | High-density sensitive data |

**Metrics row** — 6 cards showing counts:
- Pages extracted
- Keyword matches
- PII detections
- Regex pattern matches
- High-entropy tokens
- Co-occurrence clusters (3+ signals within 300 chars)

**Document Type** — top 3 category scores shown as badges

**Top TF-IDF Terms** — most significant words from the document

**Per-page risk heatmap** — bar chart showing which pages have the most findings

**Finding tabs:**
- **Keywords** — shows matched keyword, category, exact/fuzzy, page, context snippet
- **PII** — shows entity type, actual value, confidence tier (CONFIRMED/POSSIBLE), page
- **Regex Patterns** — shows pattern name, matched value, page
- **Entropy** — shows high-entropy tokens (potential API keys/secrets), entropy score

---

### 4.4 Printing / Exporting Reports

In the detail view, two buttons appear:

**⬇ Download Report** — downloads a standalone HTML file
- Save it anywhere
- Open in any browser (works offline)
- Contains full findings, metadata, all detection details

**🖨 Print Report** — opens report in new tab and triggers browser print dialog
- Use **Ctrl+P** → Save as PDF to get a PDF version
- Or select a printer for physical copy

---

### 4.5 Analysis Tab

Select any scanned file from the dropdown to see:
- **Risk gauge** — visual 0–100 speedometer
- **Category scores donut chart** — how confident the classifier is across all categories
- **Keyword heatmap** — bar chart of keyword hits grouped by category
- **Summary table** — all scanned files in one table with risk scores

---

### 4.6 History Tab

Shows all documents ever scanned (persists across restarts — stored in `docscan.db`):
- Total scan count, average risk, critical count, safe count
- Risk trend line chart over time
- Full history table

The database never resets unless you delete `docscan.db`.

---

## PART 5 — UNDERSTANDING THE RISK SCORE

The score is calculated as:

```
Keywords  → max 35 points  (3.5 pts per hit)
PII       → max 35 points  (7 pts confirmed, 3.5 pts possible)
Regex     → max 20 points  (4 pts per match)
Entropy   → max 10 points  (5 pts per high-entropy token)
─────────────────────────────────────────────
Base      → max 100 points

+ Density multiplier  → ×1.15 if signals are densely packed
+ Cluster bonus       → +5 per cluster of 3+ signals within 300 chars (max +15)
+ Category modifier   → ×0.90 to ×1.25 based on document type
```

**Category modifiers:**
| Category | Multiplier |
|----------|-----------|
| credential | ×1.25 |
| identity | ×1.20 |
| financial | ×1.15 |
| medical | ×1.10 |
| legal | ×1.05 |
| technical | ×1.00 |
| general | ×0.90 |

**Entropy detection** uses Shannon entropy (threshold 4.5 bits) to flag:
- API keys
- JWT tokens
- Passwords
- Base64 encoded secrets
- Private keys

These are caught even when they match no known pattern — purely by their randomness.

---

## PART 6 — WHAT SHA-256 IS

Every uploaded file is hashed with SHA-256 — a 64-character fingerprint unique to that exact file content. It is used to:
- **Detect duplicates** — same file uploaded again shows a warning
- **Track document identity** — two files named the same are distinguished by hash
- **Detect tampering** — a modified document produces a completely different hash

The full hash is stored in the database. The UI shows only the first 32 characters followed by `…` to save space.

---

## PART 7 — TROUBLESHOOTING

| Problem | Cause | Fix |
|---------|-------|-----|
| `streamlit: command not found` | Python PATH not set | Reinstall Python with "Add to PATH" checked |
| `ModuleNotFoundError` | Package not installed | Run `pip install --no-index --find-links=wheels\ -r requirements.txt` |
| "Extraction failed" on PDF | Corrupted or encrypted PDF | Try unlocking the PDF first |
| "No text extracted" on PDF | Scanned/image PDF | Install Tesseract OCR (Part 2, Step 3) |
| Ollama offline even when running | Port mismatch | Ensure Ollama is on port 11434: `ollama serve` |
| App opens on wrong port | Port conflict | Run `streamlit run app.py --server.port 8503` |
| Database locked error | Another instance running | Close other terminal running the app |
| Slow first scan | TF-IDF + ST model loading | After first scan all models are cached — subsequent scans are fast |
| PII tab empty | All patterns disabled | Check sidebar → PII Patterns → enable patterns |

---

## PART 8 — FILE STRUCTURE

```
docscan/
├── app.py                    ← Main Streamlit app (run this)
├── config.py                 ← All constants (thresholds, colors, weights)
├── requirements.txt          ← Python package list
├── docscan.db                ← SQLite database (auto-created on first run)
├── bench.py                  ← Performance benchmark tool
├── .streamlit/
│   └── config.toml           ← Streamlit config (polling watcher, log level)
├── core/
│   ├── extractor.py          ← PDF/DOCX/PPTX/XLSX/CSV text extraction
│   ├── scanner.py            ← Keyword + PII + regex + entropy scanning
│   ├── patterns.py           ← Regex patterns for Indian/global formats
│   ├── chunked_scanner.py    ← Parallel page scanning
│   ├── fingerprint.py        ← SHA-256 hashing
│   └── regex_generator.py    ← Auto-generate regex from example values
├── analysis/
│   ├── tfidf_engine.py       ← TF-IDF document classifier
│   └── risk_scorer.py        ← 0-100 risk formula
├── db/
│   └── db_manager.py         ← SQLite CRUD for keywords, PII, history
├── llm/
│   └── ollama_client.py      ← Local Ollama LLM integration
└── evaluation/
    ├── run_eval.py            ← Precision/Recall/F1 test runner
    └── expected_results.json ← Test cases
```

---

## PART 9 — RUNNING THE EVALUATION SUITE

To verify everything is working correctly:
```
python -m evaluation.run_eval
```

Expected output:
```
Cases: 3 | Passed: 3 | Failed: 0
Precision: 1.000  Recall: 1.000  F1: 1.000
```

---

## PART 10 — QUICK REFERENCE CARD

```
Start app:        streamlit run app.py
Custom port:      streamlit run app.py --server.port 8503
Start Ollama:     ollama serve
Benchmark:        python bench.py path\to\file.pdf
Run tests:        python -m evaluation.run_eval
Reset database:   delete docscan.db (keywords and history will be lost)
```

---

*DocScan — Local-first document security analyzer*
*All processing happens on your machine. No data is sent to any external server.*
