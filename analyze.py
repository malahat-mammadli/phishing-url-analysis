"""
Phishing URL Analysis - Step 3: Data Analysis
4 findings with statistics and visualizations
"""

import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import os

# ── Load data ──
df = pd.read_csv("data/phishing_urls.csv")
df["date_added"] = pd.to_datetime(df["date_added"], errors="coerce", utc=True)

os.makedirs("charts", exist_ok=True)

print("Dataset loaded: {} rows".format(len(df)))
print("Sources: URLhaus={}, ThreatFox={}".format(
    len(df[df.source=="URLhaus"]), len(df[df.source=="ThreatFox"])))

# ════════════════════════════════════════════════
# FINDING 1: Threat Type Distribution
# ════════════════════════════════════════════════
print("\n--- Finding 1: Threat Type Distribution ---")

threat_counts = df["threat_type"].value_counts()
print(threat_counts.to_string())

fig, ax = plt.subplots(figsize=(9, 5))
colors = ["#e74c3c","#e67e22","#f1c40f","#2ecc71","#3498db","#9b59b6","#1abc9c"]
bars = ax.barh(threat_counts.index[::-1], threat_counts.values[::-1], color=colors[:len(threat_counts)])
ax.set_xlabel("Number of URLs", fontsize=11)
ax.set_title("Finding 1: Threat Type Distribution\n(URLhaus + ThreatFox combined)", fontsize=13, fontweight="bold")
for bar, val in zip(bars, threat_counts.values[::-1]):
    ax.text(bar.get_width() + 50, bar.get_y() + bar.get_height()/2,
            "{:,}".format(val), va="center", fontsize=9)
ax.set_xlim(0, threat_counts.max() * 1.15)
plt.tight_layout()
plt.savefig("charts/finding1_threat_types.png", dpi=150)
plt.close()
print("Saved: charts/finding1_threat_types.png")

# ════════════════════════════════════════════════
# FINDING 2: Daily URL Arrival Rate (time series)
# ════════════════════════════════════════════════
print("\n--- Finding 2: Daily Arrival Rate ---")

df["date_only"] = df["date_added"].dt.date
daily = df.groupby(["date_only","source"]).size().unstack(fill_value=0)

print("Daily stats (URLhaus):")
if "URLhaus" in daily.columns:
    print("  Mean per day : {:.0f}".format(daily["URLhaus"].mean()))
    print("  Peak day     : {} ({} URLs)".format(
        daily["URLhaus"].idxmax(), daily["URLhaus"].max()))

fig, ax = plt.subplots(figsize=(12, 5))
if "URLhaus" in daily.columns:
    ax.bar(daily.index, daily["URLhaus"], color="#3498db", alpha=0.8, label="URLhaus")
if "ThreatFox" in daily.columns:
    ax.bar(daily.index, daily["ThreatFox"], bottom=daily.get("URLhaus", 0),
           color="#e74c3c", alpha=0.8, label="ThreatFox")

ax.set_xlabel("Date", fontsize=11)
ax.set_ylabel("New URLs reported", fontsize=11)
ax.set_title("Finding 2: Daily URL Arrival Rate (last 30 days)\nURLhaus + ThreatFox", fontsize=13, fontweight="bold")
ax.legend()
plt.xticks(rotation=45, ha="right", fontsize=8)
plt.tight_layout()
plt.savefig("charts/finding2_daily_rate.png", dpi=150)
plt.close()
print("Saved: charts/finding2_daily_rate.png")

# ════════════════════════════════════════════════
# FINDING 3: Top Domains (most targeted)
# ════════════════════════════════════════════════
print("\n--- Finding 3: Top Domains ---")

# Remove bare IPs (contain digits and colons) - keep named domains only
named = df[~df["domain"].str.match(r"^\d+\.\d+\.\d+\.\d+", na=False)]
named = named[~named["domain"].str.match(r"^\d+\.\d+\.\d+\.\d+:\d+", na=False)]
top_domains = named["domain"].value_counts().head(15)

print("Top 10 domains:")
print(top_domains.head(10).to_string())

fig, ax = plt.subplots(figsize=(10, 6))
colors2 = ["#c0392b" if i < 3 else "#e67e22" if i < 7 else "#3498db"
           for i in range(len(top_domains))]
ax.barh(top_domains.index[::-1], top_domains.values[::-1], color=colors2[::-1])
ax.set_xlabel("Number of malicious URLs", fontsize=11)
ax.set_title("Finding 3: Top 15 Most Abused Domains\n(IP addresses excluded)", fontsize=13, fontweight="bold")
for i, (dom, val) in enumerate(zip(top_domains.index[::-1], top_domains.values[::-1])):
    ax.text(val + 0.3, i, str(val), va="center", fontsize=9)
ax.set_xlim(0, top_domains.max() * 1.2)
plt.tight_layout()
plt.savefig("charts/finding3_top_domains.png", dpi=150)
plt.close()
print("Saved: charts/finding3_top_domains.png")

# ════════════════════════════════════════════════
# FINDING 4: Cross-source domain overlap
# ════════════════════════════════════════════════
print("\n--- Finding 4: Cross-source Overlap ---")

uh_domains = set(df[df.source=="URLhaus"]["domain"].dropna())
tf_domains  = set(df[df.source=="ThreatFox"]["domain"].dropna())
overlap     = uh_domains & tf_domains

print("URLhaus unique domains : {:,}".format(len(uh_domains)))
print("ThreatFox unique domains: {:,}".format(len(tf_domains)))
print("Overlap (in both)       : {:,}".format(len(overlap)))
if overlap:
    print("Sample overlap domains :", list(overlap)[:5])

# Venn-style bar chart
fig, axes = plt.subplots(1, 2, figsize=(12, 5))

# Left: overlap counts
labels = ["URLhaus only", "Both sources", "ThreatFox only"]
sizes  = [len(uh_domains - tf_domains), len(overlap), len(tf_domains - uh_domains)]
bar_colors = ["#3498db", "#8e44ad", "#e74c3c"]
axes[0].bar(labels, sizes, color=bar_colors)
axes[0].set_ylabel("Unique domains")
axes[0].set_title("Domain Overlap Between Sources")
for i, v in enumerate(sizes):
    axes[0].text(i, v + max(sizes)*0.01, "{:,}".format(v), ha="center", fontsize=10)

# Right: URL status breakdown (URLhaus only)
uh_df = df[df.source=="URLhaus"]
status_counts = uh_df["status"].value_counts()
pie_colors = {"online": "#e74c3c", "offline": "#95a5a6", "unknown": "#f39c12"}
colors3 = [pie_colors.get(s, "#bdc3c7") for s in status_counts.index]
axes[1].pie(status_counts.values, labels=status_counts.index,
            autopct="%1.1f%%", colors=colors3, startangle=90)
axes[1].set_title("URLhaus URL Status\n(online vs offline)")

fig.suptitle("Finding 4: Cross-source Overlap & URL Status", fontsize=13, fontweight="bold")
plt.tight_layout()
plt.savefig("charts/finding4_overlap_status.png", dpi=150)
plt.close()
print("Saved: charts/finding4_overlap_status.png")

print("\n✓ All 4 charts saved to charts/")

