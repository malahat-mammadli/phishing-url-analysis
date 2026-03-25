"""
Phishing & Malicious URL Analysis — Main Pipeline
Runs all steps in sequence:
  1. Collect & Process  (collect_and_process.py)
  2. Analyze & Chart    (analyze.py)
  3. Generate PDF Report(generate_report.py)

Usage:  python main.py
"""

import os
import sys
import time
import traceback
from datetime import datetime

# ── Helpers ────────────────────────────────────────────────────────

DIVIDER     = "=" * 60
SUB_DIVIDER = "-" * 60
START_TIME  = time.time()

# Ensure we run from the project root regardless of where the script is called
PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
os.chdir(PROJECT_DIR)


def log(msg, level="INFO"):
    """Print a timestamped, leveled log line."""
    elapsed = time.time() - START_TIME
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] [{elapsed:>7.2f}s] [{level:^7}]  {msg}")


def banner(title, char="="):
    """Print a prominent section banner."""
    line = char * 60
    print(f"\n{line}")
    print(f"  {title}")
    print(f"{line}")


def run_step(step_num, title, func):
    """Execute a pipeline step with timing, logging, and error handling."""
    banner(f"STEP {step_num}/3 — {title}")
    log(f"Starting: {title}")
    step_start = time.time()

    try:
        func()
        elapsed = time.time() - step_start
        log(f"Completed: {title}  ({elapsed:.2f}s)", level="OK")
        return True
    except Exception as exc:
        elapsed = time.time() - step_start
        log(f"FAILED: {title}  ({elapsed:.2f}s)", level="ERROR")
        log(f"  Exception: {exc}", level="ERROR")
        traceback.print_exc()
        return False


# ── Step Functions ────────────────────────────────────────────────


def step_collect_and_process():
    """Step 1 & 2: Fetch data from URLhaus + ThreatFox, normalize, save CSV."""
    import collect_and_process as cp

    log("Fetching URLhaus CSV data …")
    urlhaus_lines = cp.fetch_urlhaus()
    log(f"  → URLhaus: {len(urlhaus_lines):,} raw lines received")

    log("Fetching ThreatFox CSV data …")
    threatfox_lines = cp.fetch_threatfox()
    log(f"  → ThreatFox: {len(threatfox_lines):,} raw lines received")

    log("Normalizing and merging datasets …")
    df = cp.build_dataset(urlhaus_lines, threatfox_lines)

    os.makedirs("data", exist_ok=True)
    out_path = "data/phishing_urls.csv"
    df.to_csv(out_path, index=False)
    file_kb = os.path.getsize(out_path) / 1024
    log(f"  → Saved: {out_path}  ({len(df):,} rows, {file_kb:,.1f} KB)")

    log("Preview — first 5 rows:")
    print(df[["source", "date_added", "domain", "threat_type", "status", "tags"]].head().to_string())


def step_analyze():
    """Step 3: Generate analysis charts from the CSV data."""
    log("Running analyze.py (4 findings + charts) …")
    # analyze.py runs at module level, so we use runpy to execute it cleanly
    import runpy
    runpy.run_path("analyze.py", run_name="__main__")

    # Verify chart outputs
    expected_charts = [
        "charts/finding1_threat_types.png",
        "charts/finding2_daily_rate.png",
        "charts/finding3_top_domains.png",
        "charts/finding4_overlap_status.png",
    ]
    for chart in expected_charts:
        if os.path.exists(chart):
            kb = os.path.getsize(chart) / 1024
            log(f"  ✓ {chart}  ({kb:,.1f} KB)")
        else:
            log(f"  ✗ MISSING: {chart}", level="WARN")


def step_generate_report():
    """Step 4: Build the multi-page PDF report."""
    log("Running generate_report.py (PDF creation) …")
    import runpy
    runpy.run_path("generate_report.py", run_name="__main__")

    report = "phishing_report.pdf"
    if os.path.exists(report):
        kb = os.path.getsize(report) / 1024
        log(f"  ✓ {report}  ({kb:,.1f} KB)")
    else:
        log(f"  ✗ MISSING: {report}", level="WARN")


# ── Main Pipeline ─────────────────────────────────────────────────

def main():
    banner("PHISHING & MALICIOUS URL ANALYSIS PIPELINE")
    log(f"Python  : {sys.version}")
    log(f"CWD     : {os.getcwd()}")
    log(f"Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()

    steps = [
        (1, "Data Collection & Processing", step_collect_and_process),
        (2, "Analysis & Chart Generation",  step_analyze),
        (3, "PDF Report Generation",        step_generate_report),
    ]

    results = {}
    for num, title, func in steps:
        ok = run_step(num, title, func)
        results[title] = ok
        if not ok:
            log("Pipeline halted due to error above.", level="ERROR")
            break

    # ── Final Summary ──
    total_elapsed = time.time() - START_TIME
    banner("PIPELINE SUMMARY", char="═")
    for title, ok in results.items():
        status = "✓ SUCCESS" if ok else "✗ FAILED"
        log(f"  {status}  —  {title}")

    print()
    log(f"Total elapsed time: {total_elapsed:.2f}s")

    # List generated outputs
    outputs = [
        "data/phishing_urls.csv",
        "charts/finding1_threat_types.png",
        "charts/finding2_daily_rate.png",
        "charts/finding3_top_domains.png",
        "charts/finding4_overlap_status.png",
        "phishing_report.pdf",
    ]
    log("Generated files:")
    for f in outputs:
        if os.path.exists(f):
            kb = os.path.getsize(f) / 1024
            log(f"  ✓ {f:45s} {kb:>8,.1f} KB")
        else:
            log(f"  ✗ {f:45s} (not found)", level="WARN")

    all_ok = all(results.values())
    print(f"\n{DIVIDER}")
    if all_ok:
        print("  ✓  ALL STEPS COMPLETED SUCCESSFULLY")
    else:
        print("  ✗  PIPELINE FINISHED WITH ERRORS")
    print(f"{DIVIDER}\n")

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
