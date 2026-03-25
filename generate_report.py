"""
Phishing URL Analysis - Step 4: PDF Report
Uses only matplotlib (no reportlab needed)
Compatible with Python 3.6
"""

import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.gridspec as gridspec
from matplotlib.backends.backend_pdf import PdfPages
import matplotlib.patches as mpatches
from datetime import datetime

# ── Load data ──
df = pd.read_csv("data/phishing_urls.csv")
df["date_added"] = pd.to_datetime(df["date_added"], errors="coerce", utc=True)
df["date_only"]  = df["date_added"].dt.date

total      = len(df)
n_uh       = len(df[df.source == "URLhaus"])
n_tf       = len(df[df.source == "ThreatFox"])
date_min   = df["date_added"].min().date()
date_max   = df["date_added"].max().date()

# Pre-compute findings
threat_counts = df["threat_type"].value_counts()

daily = df.groupby(["date_only", "source"]).size().unstack(fill_value=0)
uh_daily = daily["URLhaus"] if "URLhaus" in daily.columns else daily.iloc[:, 0]
peak_day  = uh_daily.idxmax()
peak_val  = int(uh_daily.max())
mean_val  = float(uh_daily.mean())

named = df[~df["domain"].str.match(r"^\d", na=False)]
top_domains = named["domain"].value_counts().head(15)

uh_domains = set(df[df.source == "URLhaus"]["domain"].dropna())
tf_domains  = set(df[df.source == "ThreatFox"]["domain"].dropna())
overlap     = uh_domains & tf_domains
uh_status   = df[df.source == "URLhaus"]["status"].value_counts()

BLUE   = "#2c3e7a"
RED    = "#c0392b"
ORANGE = "#e67e22"
GRAY   = "#7f8c8d"
LGRAY  = "#ecf0f1"
WHITE  = "#ffffff"

def styled_bar(ax, names, values, colors, title, xlabel):
    bars = ax.barh(names, values, color=colors, edgecolor="white", linewidth=0.5)
    ax.set_xlabel(xlabel, fontsize=9, color=GRAY)
    ax.set_title(title, fontsize=11, fontweight="bold", color=BLUE)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color(LGRAY)
    ax.spines["bottom"].set_color(LGRAY)
    ax.tick_params(colors=GRAY, labelsize=8)
    ax.set_xlim(0, max(values) * 1.18)
    for bar, val in zip(bars, values):
        ax.text(bar.get_width() + max(values)*0.01, bar.get_y() + bar.get_height()/2,
                "{:,}".format(int(val)), va="center", fontsize=8, color=GRAY)
    return bars

with PdfPages("phishing_report.pdf") as pdf:

    # ═══════════════════════════════════
    # PAGE 1: COVER
    # ═══════════════════════════════════
    fig = plt.figure(figsize=(8.5, 11))
    fig.patch.set_facecolor(BLUE)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_facecolor(BLUE)
    ax.axis("off")

    ax.text(0.5, 0.82, "Phishing & Malicious URL", ha="center", va="center",
            fontsize=26, fontweight="bold", color=WHITE, transform=ax.transAxes)
    ax.text(0.5, 0.75, "Threat Intelligence Report", ha="center", va="center",
            fontsize=22, color="#aec6e8", transform=ax.transAxes)

    ax.plot([0.1, 0.9], [0.70, 0.70], color="#aec6e8", linewidth=1, transform=ax.transAxes)

    stats = [
        ("Total Records",  "{:,}".format(total)),
        ("URLhaus",        "{:,}".format(n_uh)),
        ("ThreatFox",      "{:,}".format(n_tf)),
        ("Date Range",     "{} to {}".format(date_min, date_max)),
    ]
    for i, (label, val) in enumerate(stats):
        y = 0.60 - i * 0.07
        ax.text(0.30, y, label + ":", ha="right", fontsize=12,
                color="#aec6e8", transform=ax.transAxes)
        ax.text(0.33, y, val, ha="left", fontsize=12, fontweight="bold",
                color=WHITE, transform=ax.transAxes)

    ax.text(0.5, 0.18, "Sources: URLhaus (abuse.ch) + ThreatFox (abuse.ch)",
            ha="center", fontsize=10, color="#aec6e8", transform=ax.transAxes)
    ax.text(0.5, 0.13, "Generated: {}".format(datetime.now().strftime("%Y-%m-%d %H:%M UTC")),
            ha="center", fontsize=9, color="#7fa8cc", transform=ax.transAxes)

    pdf.savefig(fig, facecolor=BLUE)
    plt.close()

    # ═══════════════════════════════════
    # PAGE 2: FINDINGS 1 & 2
    # ═══════════════════════════════════
    fig = plt.figure(figsize=(8.5, 11))
    fig.patch.set_facecolor(WHITE)
    gs = gridspec.GridSpec(3, 1, hspace=0.55,
                           top=0.92, bottom=0.08, left=0.12, right=0.95)

    # Header
    fig.text(0.5, 0.96, "Findings: Threat Distribution & Arrival Rate",
             ha="center", fontsize=14, fontweight="bold", color=BLUE)

    # Finding 1
    ax1 = fig.add_subplot(gs[0])
    names1  = list(threat_counts.index[::-1])
    vals1   = list(threat_counts.values[::-1])
    cols1   = [RED if "malware" in n else ORANGE if "payload" in n else BLUE for n in names1]
    styled_bar(ax1, names1, vals1, cols1,
               "Finding 1: Threat Type Distribution", "Number of URLs")

    summary1 = ("malware_download accounts for {:,} of {:,} total entries ({:.1f}%). "
                "payload_delivery and botnet_cc represent the remaining {:.1f}%.").format(
        int(threat_counts.get("malware_download", 0)), total,
        100.0 * threat_counts.get("malware_download", 0) / total,
        100.0 * (total - threat_counts.get("malware_download", 0)) / total)
    ax1.text(0, -0.32, summary1, transform=ax1.transAxes,
             fontsize=8, color=GRAY, wrap=True,
             bbox=dict(boxstyle="round,pad=0.3", facecolor=LGRAY, edgecolor="none"))

    # Finding 2
    ax2 = fig.add_subplot(gs[1])
    dates_list = [str(d) for d in daily.index]
    uh_vals = list(uh_daily.values)
    tf_vals = list(daily["ThreatFox"].values) if "ThreatFox" in daily.columns else [0]*len(dates_list)

    x = range(len(dates_list))
    ax2.bar(x, uh_vals, color=BLUE, alpha=0.85, label="URLhaus", width=0.8)
    ax2.bar(x, tf_vals, bottom=uh_vals, color=RED, alpha=0.85, label="ThreatFox", width=0.8)
    step = max(1, len(dates_list) // 8)
    ax2.set_xticks(list(range(0, len(dates_list), step)))
    ax2.set_xticklabels([dates_list[i] for i in range(0, len(dates_list), step)],
                         rotation=35, ha="right", fontsize=7, color=GRAY)
    ax2.set_ylabel("URLs reported", fontsize=9, color=GRAY)
    ax2.set_title("Finding 2: Daily URL Arrival Rate", fontsize=11,
                  fontweight="bold", color=BLUE)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(fontsize=8, framealpha=0.5)
    ax2.tick_params(colors=GRAY, labelsize=7)

    summary2 = ("Average {:.0f} URLs/day. Peak: {} with {:,} URLs — "
                "likely a coordinated campaign burst.").format(mean_val, peak_day, peak_val)
    ax2.text(0, -0.38, summary2, transform=ax2.transAxes,
             fontsize=8, color=GRAY,
             bbox=dict(boxstyle="round,pad=0.3", facecolor=LGRAY, edgecolor="none"))

    pdf.savefig(fig)
    plt.close()

    # ═══════════════════════════════════
    # PAGE 3: FINDINGS 3 & 4
    # ═══════════════════════════════════
    fig = plt.figure(figsize=(8.5, 11))
    fig.patch.set_facecolor(WHITE)
    gs = gridspec.GridSpec(2, 2, hspace=0.6, wspace=0.4,
                           top=0.92, bottom=0.08, left=0.12, right=0.95)

    fig.text(0.5, 0.96, "Findings: Domain Abuse & Cross-source Overlap",
             ha="center", fontsize=14, fontweight="bold", color=BLUE)

    # Finding 3 (spans both columns top)
    ax3 = fig.add_subplot(gs[0, :])
    dom_names = list(top_domains.index[::-1])
    dom_vals  = list(top_domains.values[::-1])
    dom_cols  = [RED if i >= len(dom_names)-3 else ORANGE if i >= len(dom_names)-7 else BLUE
                 for i in range(len(dom_names))]
    styled_bar(ax3, dom_names, dom_vals, dom_cols,
               "Finding 3: Top 15 Most Abused Domains (IPs excluded)", "URL count")

    summary3 = ("github.com ({:,}) and raw.githubusercontent.com ({:,}) rank highest — "
                "attackers abuse trusted platforms to bypass filters.").format(
        int(top_domains.iloc[0]), int(top_domains.iloc[1]))
    ax3.text(0, -0.28, summary3, transform=ax3.transAxes,
             fontsize=8, color=GRAY,
             bbox=dict(boxstyle="round,pad=0.3", facecolor=LGRAY, edgecolor="none"))

    # Finding 4a — overlap bar
    ax4a = fig.add_subplot(gs[1, 0])
    overlap_labels = ["URLhaus\nonly", "Both\nsources", "ThreatFox\nonly"]
    overlap_vals   = [len(uh_domains - tf_domains), len(overlap), len(tf_domains - uh_domains)]
    overlap_cols   = [BLUE, "#8e44ad", RED]
    bars4 = ax4a.bar(overlap_labels, overlap_vals, color=overlap_cols, edgecolor="white")
    ax4a.set_ylabel("Unique domains", fontsize=9, color=GRAY)
    ax4a.set_title("Finding 4a: Domain Overlap", fontsize=10, fontweight="bold", color=BLUE)
    ax4a.spines["top"].set_visible(False)
    ax4a.spines["right"].set_visible(False)
    ax4a.tick_params(colors=GRAY, labelsize=8)
    for bar, val in zip(bars4, overlap_vals):
        ax4a.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 20,
                  "{:,}".format(val), ha="center", fontsize=8, color=GRAY)

    # Finding 4b — status pie
    ax4b = fig.add_subplot(gs[1, 1])
    pie_colors = {"online": RED, "offline": GRAY, "unknown": ORANGE}
    pcols = [pie_colors.get(s, "#bdc3c7") for s in uh_status.index]
    wedges, texts, autotexts = ax4b.pie(
        uh_status.values, labels=uh_status.index,
        autopct="%1.1f%%", colors=pcols, startangle=90,
        textprops={"fontsize": 8, "color": GRAY})
    for at in autotexts:
        at.set_fontsize(8)
    ax4b.set_title("Finding 4b: URLhaus URL Status", fontsize=10, fontweight="bold", color=BLUE)

    summary4 = ("{:,} domains appear in BOTH feeds ({:.1f}% of ThreatFox domains), "
                "confirming cross-feed validation value.").format(
        len(overlap), 100.0 * len(overlap) / max(len(tf_domains), 1))
    fig.text(0.5, 0.04, summary4, ha="center", fontsize=8, color=GRAY,
             bbox=dict(boxstyle="round,pad=0.4", facecolor=LGRAY, edgecolor="none"))

    pdf.savefig(fig)
    plt.close()

print("Report saved: phishing_report.pdf  (3 pages)")
