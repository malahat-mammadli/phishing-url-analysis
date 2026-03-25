"""
Phishing URL Analysis - Step 1 & 2
Sources: URLhaus + ThreatFox (CSV bulk downloads)
Compatible with Python 3.6 + older pandas
"""

import requests
import pandas as pd
import os
import io
from urllib.parse import urlparse

# ─────────────────────────────────────────
# STEP 1: DATA COLLECTION
# ─────────────────────────────────────────

def fetch_urlhaus():
    print("[URLhaus] Downloading CSV...")
    r = requests.get("https://urlhaus.abuse.ch/downloads/csv_recent/", timeout=30)
    r.raise_for_status()
    lines = [l for l in r.text.splitlines() if not l.startswith("#") and l.strip()]
    print("[URLhaus] {} raw lines downloaded.".format(len(lines)))
    return lines


def fetch_threatfox():
    print("[ThreatFox] Downloading CSV...")
    r = requests.get("https://threatfox.abuse.ch/export/csv/recent/", timeout=30)
    r.raise_for_status()
    lines = [l for l in r.text.splitlines() if not l.startswith("#") and l.strip()]
    print("[ThreatFox] {} raw lines downloaded.".format(len(lines)))
    return lines


# ─────────────────────────────────────────
# STEP 2: NORMALIZATION
# ─────────────────────────────────────────

def safe_domain(s):
    try:
        parsed = urlparse(str(s).strip())
        return parsed.netloc or str(s).strip()
    except Exception:
        return ""


def normalize_urlhaus(lines):
    """
    URLhaus columns:
      0:id  1:date_added  2:url  3:status  4:last_online
      5:threat  6..n-2:tags  n-1:urlhaus_ref  n:reporter
    """
    records = []
    import csv
    reader = csv.reader(lines, quotechar='"')
    for row in reader:
        if len(row) < 7:
            continue
        # tags are columns 6 to -2
        tags = ",".join(v.strip() for v in row[6:-2] if v.strip())
        records.append({
            "source":         "URLhaus",
            "date_added":     row[1].strip(),
            "url":            clean(row[2]),
            "status":         row[3].strip(),
            "threat_type":    row[5].strip(),
            "malware_family": "",
            "confidence":     None,
            "reporter":       clean(row[-1]),
            "tags":           tags,
        })
    return records


def clean(val):
    """Strip whitespace and extra quotes from ThreatFox fields."""
    return val.strip().strip('"').strip()


def normalize_threatfox(lines):
    """
    ThreatFox columns:
      0:first_seen  1:id  2:ioc  3:ioc_type  4:threat_type
      5:malware_alias  6:malware_printable  7:malware_malpedia
      8:last_seen  9:confidence  10:anonymous  11+:reporter
    Note: fields have extra spaces and quotes e.g. ' "domain"'
    """
    records = []
    import csv
    # Strip Windows \r line endings before parsing
    clean_lines = [l.rstrip('\r') for l in lines]
    reader = csv.reader(clean_lines, quotechar='"')
    for row in reader:
        if len(row) < 10:
            continue
        ioc_type = clean(row[3])
        if ioc_type not in ("url", "domain"):
            continue
        try:
            confidence = int(clean(row[9]))
        except (ValueError, IndexError):
            confidence = None
        records.append({
            "source":         "ThreatFox",
            "date_added":     clean(row[0]),
            "url":            clean(row[2]),
            "status":         "unknown",
            "threat_type":    clean(row[4]),
            "malware_family": clean(row[7]) if len(row) > 7 else "",
            "confidence":     confidence,
            "reporter":       clean(row[-1]),
            "tags":           clean(row[5]) if len(row) > 5 else "",
        })
    return records


def build_dataset(urlhaus_lines, threatfox_lines):
    uh_records = normalize_urlhaus(urlhaus_lines)
    tf_records = normalize_threatfox(threatfox_lines)

    all_records = uh_records + tf_records
    df = pd.DataFrame(all_records)

    # Parse timestamps
    df["date_added"] = pd.to_datetime(df["date_added"], errors="coerce", utc=True)

    # Extract domain
    df["domain"] = df["url"].apply(safe_domain)

    # Clean strings
    for col in ["status", "threat_type", "malware_family", "tags", "reporter"]:
        df[col] = df[col].astype(str).str.strip()
        df[col] = df[col].replace("None", "")

    # Drop duplicates
    df = df.drop_duplicates(subset=["source", "url"])

    # Sort newest first
    df = df.sort_values("date_added", ascending=False).reset_index(drop=True)

    print("\n=============================================")
    print("  DATASET SUMMARY")
    print("=============================================")
    print("  Total records : {}".format(len(df)))
    print("  URLhaus       : {}".format(len(df[df["source"] == "URLhaus"])))
    print("  ThreatFox     : {}".format(len(df[df["source"] == "ThreatFox"])))
    print("  Date range    : {} -> {}".format(df["date_added"].min().date(), df["date_added"].max().date()))
    print("  Columns       : {}".format(list(df.columns)))
    print("=============================================\n")

    return df


# ─────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────

if __name__ == "__main__":
    urlhaus_lines   = fetch_urlhaus()
    threatfox_lines = fetch_threatfox()

    df = build_dataset(urlhaus_lines, threatfox_lines)

    os.makedirs("data", exist_ok=True)
    out = "data/phishing_urls.csv"
    df.to_csv(out, index=False)
    print("[Saved] {}  ({} rows)\n".format(out, len(df)))

    print("[Preview] First 5 rows:")
    print(df[["source", "date_added", "domain", "threat_type", "status", "tags"]].head().to_string())
