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
[docs/REPORT.md](docs/REPORT.md) for the project-report outline.

## Quick start

```bash
git clone https://github.com/TrishaChetan/PhishGuard.git && cd PhishGuard
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m phishguard.realdata              # downloads real URLs (as text; nothing is visited)
python -m phishguard.train --real          # ~3 min; leave the flag off to train offline on synthetic data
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

## Results on real URLs

114,815 real URLs on 65,908 domains (30% phishing) from two published research datasets, plus a December 2026 phishing feed used only for testing. Sources and checksums are in [`phishguard/realdata.py`](phishguard/realdata.py).

**Unseen domains.** Five-fold cross-validation; no registered domain appears in both training and test data.

| Model | Precision | Recall | F1 | ROC-AUC | False positive rate |
|---|---|---|---|---|---|
| Random Forest (features) | 0.814 | 0.821 | 0.817 | 0.943 | 8.2% |
| Logistic Regression (char n-grams) | 0.912 | 0.912 | 0.912 | 0.985 | 3.8% |
| **Hybrid (PhishGuard)** | **0.938** | **0.906** | **0.922 ± 0.004** | **0.985** | **2.6%** |

**Newer phishing.** The training URLs date from 2021 or earlier. Of 45,707 phishing links listed as active in December 2026, on domains not in the training data, the model catches **85.1%**. The feed has no legitimate URLs, so it can't show the false-alarm rate on 2026 traffic.

**The `https://www.` trick.** In both datasets legitimate pages are mostly `https://www.…` and phishing pages mostly aren't. A model that sees this looks better on paper, but an attacker can add both for free:

| Model | Recall | Recall after adding `https://www.` | False positive rate |
|---|---|---|---|
| Uses scheme and `www` | 96.2% | 60.2% | 2.9% |
| Ignores them (PhishGuard) | 90.5% | **90.5%** | 2.1% |

**Unseen source.** Training on one group's dataset and testing on the other's is much harder:

| Train → test | F1 | ROC-AUC | False positive rate |
|---|---|---|---|
| pdd → esd | 0.536 | 0.878 | 25.5% |
| esd → pdd | 0.818 | 0.913 | 10.6% |
| Synthetic data only → both | 0.567 | 0.768 | 12.2% |

So expect more false alarms on a new network than the first table suggests, and use the allow-list. Real sign-in pages of the protected brands look like phishing to a URL model, so a short list of official domains (`phishguard/allowlist.py`) is recognised by domain instead. These tables measure the model alone, without that list.

Reproduce it:

```bash
python -m phishguard.realdata      # download, pinned to exact commits
python -m phishguard.benchmark     # ~15 min on 2 cores, writes reports/real_metrics.md
```

`python -m phishguard.train --real` also writes `reports/metrics.md` and the figures below, from a single 70/15/15 split by domain with a tuned threshold (F1 0.914).

![ROC](reports/roc_curve.png) ![Confusion matrix](reports/confusion_matrix.png)

Other datasets work too:

| Dataset | Command |
|---|---|
| [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (UCI, ~235k URLs, label 1 = legitimate) | `python -m phishguard.train --data PhiUSIIL_Phishing_URL_Dataset.csv --invert-labels` |
| [Kaggle Malicious URLs](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) (`malicious_phish.csv`, url + type) | `python -m phishguard.train --data malicious_phish.csv` |

The synthetic generator remains for offline use and deterministic tests. Its scores (0.989 F1) only show that the pipeline runs.

## Tests

```bash
pytest -q        # features, real-data handling, evasion, typosquatting, email forensics, API end-to-end
```

## Project structure

```
phishguard/
  url_features.py    28 lexical/host features + explanations
  email_analyzer.py  header forensics, content NLP, link & attachment checks
  model.py           hybrid RF + char-n-gram model, fusion tuning
  dataset.py         real-dataset loader + realistic synthetic generator
  train.py           training, model comparison, plots
  realdata.py        real datasets: download, cleaning, split by domain
  benchmark.py       evaluation on real URLs
  api.py             FastAPI service      templates/index.html  web UI
  cli.py             command-line tool
samples/             phishing + legitimate .eml examples
tests/               pytest suite
docs/                architecture + report template
```

## Limitations & future work

- About 1 in 40 legitimate URLs is flagged on familiar kinds of data, and far more on a new source (see [Results](#results-on-real-urls)).
- The email checks have only been tried on sample messages, not on a real mail corpus.
- Lexical-only URL model: no WHOIS age, DNS or page-content (HTML/screenshot) features — adding domain age and a visual-similarity model would catch compromised legitimate sites better.
- Content analysis is keyword-based; a fine-tuned transformer (e.g. DistilBERT on the Nazario / Enron corpora) would improve email text classification.
- A browser extension front-end could call `/api/url` in real time.

## License

MIT
