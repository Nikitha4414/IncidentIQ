# IncidentIQ — Intelligent Incident Management & Root Cause Analysis Platform

**IncidentIQ** is a lightweight, enterprise-styled DevOps incident triage and Root Cause Analysis (RCA) platform built with **Python, Streamlit, Pandas, Plotly, and optional Google Gemini API**.

It ingests multi-format application logs (`LOG`, `TXT`, `CSV`, `JSON`), automatically sanitizes sensitive credentials and PII, clusters recurring errors into ranked incidents, detects statistically unusual error spikes, visualizes affected services and timelines, and generates hypothesis-driven root cause analyses and exportable postmortem reports.

---

## Simple Project Explanation

When production systems fail, engineers face thousands of noisy log lines containing dynamic IDs, scattered timestamps, and accidental secrets. IncidentIQ solves this in a single lightweight Streamlit application:

1. **Sanitize First (`incidentiq/sanitizer.py`)**: Before logs are displayed, analyzed, or sent to any AI model, regex + Luhn validators automatically redact database passwords/DSNs, JWTs, Bearer headers, API keys, emails, SSNs, credit cards, and optionally IPv4 addresses.
2. **Parse Multi-Format Telemetry (`incidentiq/parser.py`)**: Normalizes `.log`, `.txt`, `.csv`, and `.json`/NDJSON logs into a unified schema (`timestamp`, `level`, `service`, `message`).
3. **Group Recurring Errors & Score Severity (`incidentiq/detector.py`)**: Strips variable tokens (`UUID`, IPs, durations, hex hashes, request IDs) into canonical error templates, merges near-identical templates, and ranks incidents (`Critical`, `High`, `Medium`, `Low`) using severity levels, failure keywords, recurrence volume, service blast radius, and spike correlation.
4. **Detect Unusual Error Spikes (`incidentiq/detector.py`)**: Uses **Modified Z-Score (Median Absolute Deviation / MAD)** over adaptive time buckets to flag true error bursts without getting distorted by the spikes themselves.
5. **Hypothesis-Driven RCA (`incidentiq/rca_engine.py`)**: Works **100% offline without an API key** using deterministic SRE playbooks, and optionally enriches hypotheses and executive summaries via the **Gemini API** (`google-genai`) using only sanitized incident context. All AI-inferred causes are explicitly labeled as **Hypotheses**.
6. **Export Postmortems (`incidentiq/reporter.py`)**: One-click downloads for Markdown postmortems, JSON bundles, and CSV summaries.

---

## Key Features

- **Multi-Format Ingestion**: Upload `.log`, `.txt`, `.csv`, or `.json` files — or launch the built-in **One-Click Production Demo** containing realistic database failures, API gateway 504/429 errors, authentication JWT bursts, and OOMKilled memory issues.
- **Enterprise Dark-Navy UI**: Operational KPI cards (strictly financial-free), interactive Plotly time-series spike charts, Gantt incident lifespans, and service health matrices.
- **Built-In Privacy Protection**: Automatic redaction audit counter showing exact categories sanitized.
- **Zero External Infrastructure**: Single Streamlit server — no React, FastAPI, database, auth server, or Docker required.

---

## Project Structure

```text
IncidentIQ/
├── app.py                      # Streamlit dashboard UI & navigation
├── requirements.txt            # Python dependencies
├── .gitignore                  # Excludes secrets, private logs, venvs & caches
├── .streamlit/config.toml      # Dark navy theme configuration
├── incidentiq/
│   ├── __init__.py
│   ├── sanitizer.py            # Credential, token & PII redaction engine
│   ├── parser.py               # LOG, TXT, CSV, JSON log parser
│   ├── detector.py             # Signature clustering, severity scoring & MAD spike detection
│   ├── rca_engine.py           # Offline SRE playbooks + optional Gemini AI RCA
│   ├── reporter.py             # Markdown, JSON, CSV report exporters
│   └── demo_data.py            # Realistic production demo generator & sample datasets
├── sample_data/                # Pre-generated .log, .json, .csv sample files
└── tests/
    └── test_incidentiq.py      # Algorithm unit tests
```

---

## Quickstart

### 1. Install Dependencies
```bash
python -m pip install -r requirements.txt
```

### 2. Run Unit Tests
```bash
python -m pytest -v
```

### 3. Launch IncidentIQ
```bash
python -m streamlit run app.py
```

Open **http://localhost:8501** in your browser and click **⚡ Launch Production Demo** (or upload your own `.log`, `.txt`, `.csv`, or `.json` file).

### Optional: Enable Gemini API Enrichment
Set `GEMINI_API_KEY` in your environment or paste it into the sidebar toggle inside the app:
```bash
set GEMINI_API_KEY=your_api_key_here
python -m streamlit run app.py
```
> Core parsing, grouping, spike detection, offline RCA, and report exports work completely without a Gemini API key.

---

## Deploy to Streamlit Community Cloud

1. Push this repository to GitHub as a repository named `IncidentIQ` (make sure `.env`, `.streamlit/secrets.toml`, and any private logs remain excluded via `.gitignore`).
2. Sign in to [share.streamlit.io](https://share.streamlit.io/) and click **Create app**.
3. Select your GitHub repository (`<your-username>/IncidentIQ`), branch `main`, and set **Main file path** to `app.py`.
4. *(Optional)* To enable Gemini AI enrichment by default in the cloud, open **Advanced settings → Secrets** and add:
   ```toml
   GEMINI_API_KEY = "your_api_key_here"
   ```
5. Click **Deploy**. IncidentIQ runs cleanly with zero extra build steps or external databases.
