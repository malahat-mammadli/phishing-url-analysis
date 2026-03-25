# Phishing & Malicious URL Analysis

![Python](https://img.shields.io/badge/Python-3.6%2B-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Data](https://img.shields.io/badge/Data-URLhaus%20%2B%20ThreatFox-red)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

> Real-world malicious URL collection, processing, and reporting using **URLhaus** + **ThreatFox** (abuse.ch)

---

## Overview

This project automatically downloads bulk CSV threat feeds, normalizes them into a unified schema, produces statistical findings with charts, and generates a multi-page PDF report.

**Data sources:**
- [URLhaus](https://urlhaus.abuse.ch) — malware distribution URLs with status tracking
- [ThreatFox](https://threatfox.abuse.ch) — IOC feed covering URLs, domains, and malware families

---

## Requirements

```bash
pip install requests pandas matplotlib
```

Python 3.6 or later required.

---

## Project Files

| File | Description |
|---|---|
| `collect_and_process.py` | Steps 1 & 2 — data collection and normalization |
| `analyze.py` | Step 3 — analysis and chart generation (4 findings) |
| `generate_report.py` | Step 4 — multi-page PDF report generation |
| `main.py` | Full pipeline runner — executes all steps in sequence |
| `data/phishing_urls.csv` | Combined dataset (generated, ~20,000 rows) |
| `charts/` | Individual chart PNG files (generated) |
| `phishing_report.pdf` | Final 3-page PDF report (generated) |



---

## How to Run

### Option A — Full Pipeline

```bash
python main.py
```

### Option B — Step by Step

**Step 1 & 2 — Collect and process data:**
```bash
python collect_and_process.py
# Output: data/phishing_urls.csv
```

**Step 3 — Generate analysis charts:**
```bash
python analyze.py
# Output: charts/finding1_threat_types.png
#         charts/finding2_daily_rate.png
#         charts/finding3_top_domains.png
#         charts/finding4_overlap_status.png
```

**Step 4 — Generate PDF report:**
```bash
python generate_report.py
# Output: phishing_report.pdf (3 pages)
```

---

## What Each Script Does

### `collect_and_process.py`
- Downloads CSV bulk dumps from URLhaus and ThreatFox APIs
- Parses each source using Python's built-in `csv` module
- Normalizes both feeds into a unified schema:
  ```
  source, date_added, url, status, threat_type,
  malware_family, confidence, reporter, tags, domain
  ```
- Extracts domain from each URL using `urllib.parse` (no outbound requests to targets)
- Deduplicates records and saves to `data/phishing_urls.csv`

### `analyze.py`
- **Finding 1:** Threat type distribution — horizontal bar chart
- **Finding 2:** Daily URL arrival rate over 30 days — stacked bar chart by source
- **Finding 3:** Top 15 most abused named domains (IPs excluded)
- **Finding 4:** Cross-source domain overlap + URLhaus URL status breakdown

### `generate_report.py`
- Builds a 3-page PDF using matplotlib's `PdfPages` backend
- Page 1: Cover with dataset summary statistics
- Page 2: Findings 1 & 2 with charts and written summaries
- Page 3: Findings 3 & 4 with charts and written summaries

### `main.py`
- Orchestrates all steps with timing, structured logging, and error handling
- Verifies expected output files after each step
- Prints a full pipeline summary on completion

---

## Safety Notes

- Malicious URLs are **never fetched or visited** — only metadata is processed
- Bulk CSV downloads come exclusively from the trusted abuse.ch infrastructure
- Domain extraction uses `urllib.parse` only — no DNS lookups or contact with targets
- All collected indicators should be treated as live malicious infrastructure

---

## Data Sources

| Source | URL |
|---|---|
| URLhaus | https://urlhaus.abuse.ch/downloads/csv_recent/ |
| ThreatFox | https://threatfox.abuse.ch/export/csv/recent/ |
| Terms of Use | https://urlhaus.abuse.ch/api/ |

Both sources are public and require no API key.

---

## License

MIT License — free to use, modify, and distribute.  
Data sourced from [abuse.ch](https://abuse.ch) — see their terms of use before redistribution.
