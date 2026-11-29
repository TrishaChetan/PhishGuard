# 🛡️ PhishGuard — Hybrid ML Phishing Detection for URLs & Emails

PhishGuard detects phishing in **URLs** and **raw emails** using a hybrid machine-learning model
plus explainable forensic rules. It ships with a REST API, a web dashboard, a CLI, tests and Docker.

![tests](https://github.com/TrishaChetan/PhishGuard/actions/workflows/tests.yml/badge.svg)

> Final-year cybersecurity project · Python · scikit-learn · FastAPI

## Features

| Area | What it does |
|---|---|
| **URL model** | 28 engineered lexical/host features → Random Forest, fused with a character 2–5-gram TF-IDF → Logistic Regression model. Fusion weight and threshold are tuned on a validation split. |
| **Typosquat detection** | Levenshtein distance + homoglyph substitution (`0→o`, `1→l`, …) against 25 high-value brands (PayPal, HDFC, SBI, Paytm, Microsoft…). |
| **Email forensics** | SPF/DKIM/DMARC results, From vs Reply-To vs Return-Path mismatch, display-name spoofing. |
| **Look-alike domains** | Decodes international domains in both forms (`xn--pple-43d.com` and `аpple.com`), maps look-alike Cyrillic/Greek letters back to Latin, and marks the URL as phishing when the result spells a known brand — e.g. the all-Cyrillic `аррӏе.com`. Real international domains like `münchen.de` or Japanese `例え.jp` aren't flagged. |
| **Attachment inspection** | Catches disguised files: hidden text-direction characters (`invoice\u202Efdp.exe` shown as *invoiceexe.pdf*), double extensions (`scan.jpg.scr`), space padding that hides `.exe`, and HTML attachments containing a login form or data-sending script — a common credential-phishing trick. |
| **CEO / invoice fraud (BEC)** | Catches link-free payment fraud that URL checks miss: changed bank details (IBAN/IFSC), wire-transfer or overdue-invoice pressure, gift-card requests, "keep this confidential", "I'm in a meeting, can't take calls", an executive title on a personal Gmail/Outlook address, and replies routed to another mailbox. One weak sign on its own ("are you available?") stays low. Try `phishguard email samples/bec.eml`. |
| **Sender impersonation** | Lookalike sender domains (`service@paypa1.com`, `paypal-security.com`) and brand display names sent from unrelated domains (`"HDFC Bank" <noreply@secure-update.top>`), with an allow-list so genuine senders like Office 365 via outlook.com aren't flagged. |
| **QR-code phishing (quishing)** | Decodes QR codes in image attachments, inline `cid:` images and `data:` images in the HTML, and scores the hidden link with the URL model like any other. Link scanners can't read a link inside a picture, and victims open it on a phone outside the company proxy, so this is now a favourite way to deliver fake Microsoft 365 / MFA pages. Also flags when the QR link carries your own email address (plain or base64), which is how those pages pre-fill the victim's login, and mails that just ask you to "scan the code". Try `phishguard email samples/quishing.eml`. Needs `opencv-python-headless` (in requirements); without it, only the "asks you to scan" check runs. |
| **Email content** | Urgency, credential requests, reward bait, generic greetings, embedded HTML forms. |
| **Deceptive links** | Anchor text shows `paypal.com` but `href` points elsewhere. Every link is scored by the URL model. |
| **Attachments** | Risky types (`.html`, `.iso`, `.lnk`, macro docs) and double extensions (`invoice.pdf.html`). |
| **Explainability** | Every verdict comes with human-readable red flags and per-branch probabilities. |
| **Allow-list** | Trust your own domains to stop false positives: `allowlist.txt` (see `allowlist.example.txt`), `PHISHGUARD_ALLOWLIST=a.com,b.com`, or `--allowlist FILE`. Matches the registered domain only, so `example.com` trusts `login.example.com` but never `example.com.evil.xyz`. |
| **Defanged IOCs** | Paste indicators straight from threat-intel feeds — `hxxps://paypa1[.]com`, `evil(.)xyz`, `[:]//` are refanged automatically. `--defang` prints results in safe, non-clickable form. |
| **Interfaces** | Web UI, REST API (OpenAPI docs at `/docs`), CLI (single / batch / email). |

## Architecture

```mermaid
flowchart LR
    A[URL] --> F[Feature extractor<br/>28 lexical/host features]
    A --> N[Char 2-5 gram TF-IDF]
    F --> RF[Random Forest]
    N --> LR[Logistic Regression]
    RF --> FU{Weighted fusion<br/>w, threshold tuned on val}
    LR --> FU
    FU --> V[Verdict + red flags]

    E[Raw email .eml] --> H[Header forensics<br/>SPF/DKIM/DMARC, Reply-To]
    E --> C[Content NLP<br/>urgency, credentials]
    E --> L[Link extractor] --> A
    E --> AT[Attachment checks]
    H & C & AT & V --> S[Score fusion] --> R[Email verdict]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design rationale and
[docs/REPORT.md](docs/REPORT.md) for the project-report template (abstract, methodology, results).

## Quick start

```bash
git clone https://github.com/TrishaChetan/PhishGuard.git && cd PhishGuard
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m phishguard.train                 # trains on built-in synthetic data (offline)
uvicorn phishguard.api:app --reload        # open http://127.0.0.1:8000
```

Docker:

```bash
docker build -t phishguard . && docker run -p 8000:8000 phishguard
```

### CLI

```bash
python -m phishguard.cli url "http://paypa1-secure.xyz/login"
python -m phishguard.cli email samples/phish.eml
python -m phishguard.cli batch urls.txt --csv results.csv
```

### API

| Method | Endpoint | Body |
|---|---|---|
| POST | `/api/url` | `{"url": "..."}` |
| POST | `/api/urls` | `{"urls": ["...", "..."]}` (≤500) |
| POST | `/api/email` | `{"raw": "<full raw email>"}` |
| POST | `/api/email/upload` | multipart `.eml` file |
| GET | `/api/model` | feature importances, threshold |

## Training on a real dataset (for your report)

The synthetic generator is there so everything runs offline and tests are deterministic. **Report numbers should come from a real public dataset:**

| Dataset | Command |
|---|---|
| [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (UCI, ~235k URLs, label 1 = legitimate) | `python -m phishguard.train --data PhiUSIIL_Phishing_URL_Dataset.csv --invert-labels` |
| [Kaggle Malicious URLs](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) (`malicious_phish.csv`, url + type) | `python -m phishguard.train --data malicious_phish.csv` |

Training writes `reports/metrics.md` (comparison table of 5 models), `confusion_matrix.png`, `roc_curve.png` and `feature_importance.png`.

### Results on synthetic data

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|---|
| Logistic Regression (features) | 0.989 | 0.987 | 0.991 | 0.989 | 0.989 |
| Gradient Boosting (features) | 0.989 | 0.987 | 0.991 | 0.989 | 0.988 |
| Random Forest (features) | 0.989 | 0.987 | 0.991 | 0.989 | 0.990 |
| Logistic Regression (char n-grams) | 0.989 | 0.987 | 0.991 | 0.989 | 0.989 |
| **Hybrid fusion (PhishGuard)** | **0.989** | **0.987** | **0.991** | **0.989** | **0.990** |

All models reach the ~1.5% label-noise ceiling deliberately injected into the synthetic set, so these numbers only prove the pipeline works.
Differences between models show up on real data — re-run training on PhiUSIIL and paste the new `reports/metrics.md` here.

![ROC](reports/roc_curve.png) ![Confusion matrix](reports/confusion_matrix.png)

## Tests

```bash
pytest -q        # 13 tests: features, typosquatting, email forensics, API end-to-end
```

## Project structure

```
phishguard/
  url_features.py    28 lexical/host features + explanations
  email_analyzer.py  header forensics, content NLP, link & attachment checks
  model.py           hybrid RF + char-n-gram model, fusion tuning
  dataset.py         real-dataset loader + realistic synthetic generator
  train.py           training, model comparison, plots
  api.py             FastAPI service      templates/index.html  web UI
  cli.py             command-line tool
samples/             phishing + legitimate .eml examples
tests/               pytest suite
docs/                architecture + report template
```

## Limitations & future work

- Lexical-only URL model: no WHOIS age, DNS or page-content (HTML/screenshot) features — adding domain age and a visual-similarity model would catch compromised legitimate sites better.
- Content analysis is keyword-based; a fine-tuned transformer (e.g. DistilBERT on the Nazario / Enron corpora) would improve email text classification.
- A browser extension front-end could call `/api/url` in real time.

## License

MIT
