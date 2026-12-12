# jobshield.

**Fake Job Offer Detection & Recruitment Fraud Investigation Workspace**

JobShield is a local-first cybersecurity investigation platform built with Python Flask, HTML5, CSS3, and Vanilla JavaScript. It evaluates suspicious recruitment offers across seven deterministic heuristic detection modules and presents findings in a high-contrast monochrome forensic workspace.

## Features

- **Asymmetric Monochrome Investigation Workspace**: Dark charcoal evidence intake paired with a platinum paper forensic report.
- **Seven Heuristic Detection Modules**:
  1. `JS-MOD-01` — Upfront payment requests (`+30`)
  2. `JS-MOD-02` — Suspicious hiring process (`+20`)
  3. `JS-MOD-03` — Personal or mismatched recruiter email (`+10–15`)
  4. `JS-MOD-04` — Suspicious income promises (`+15`)
  5. `JS-MOD-05` — Urgency and pressure tactics (`+15`)
  6. `JS-MOD-06` — Sensitive information requests (`+30`, triggers critical alert)
  7. `JS-MOD-07` — Suspicious website URLs via static lexical analysis (`+15–25`)
- **Explainable Scoring & Safe Evidence Highlighting**: Segmented 0–100 precision scale (`0–29` Low Risk, `30–59` Suspicious, `60–100` High Risk), expandable findings, and safe DOM text-node highlighting without `innerHTML`.
- **Privacy-First Architecture**: Zero external network calls, no URL fetching, non-sensitive local register summaries, privacy-conscious report downloads, and dedicated print stylesheet.

## Quick Start

```bash
./venv/bin/python app.py
```

Then open `http://127.0.0.1:5000` in your browser.

## API Endpoints

- `GET /` — Monochrome investigation workspace
- `GET /api/health` — Local engine status
- `GET /api/samples` — Fictional legitimate, suspicious, and high-risk sample offers
- `POST /api/analyze` — Analyze recruitment evidence JSON payload

## Running Tests

```bash
./venv/bin/python -m unittest discover -s tests -v
```
