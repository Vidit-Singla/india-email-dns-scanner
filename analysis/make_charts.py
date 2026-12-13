
import glob
import os
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

files = sorted(glob.glob("data/scan_*.csv"))
if not files:
    raise SystemExit("No scan files found in data/")
latest = files[-1]
d = pd.read_csv(latest)
print("Using", latest, "with", len(d), "domains")
os.makedirs("analysis/charts", exist_ok=True)


def as_bool(s):
    return s.map({True: True, False: False, "True": True, "False": False})


def save(fig, name):
    fig.tight_layout()
    fig.savefig(f"analysis/charts/{name}.png", dpi=150)
    plt.close(fig)


mail = d[as_bool(d["has_mx"]) == True]

# 1. DMARC policy by sector
t = pd.crosstab(mail["sector"], mail["dmarc_policy"])
fig, ax = plt.subplots(figsize=(8, 5))
t.plot(kind="bar", stacked=True, ax=ax)
ax.set_title("DMARC policy by sector (domains with mail servers)")
ax.set_ylabel("Number of domains")
save(fig, "dmarc_by_sector")

t = pd.crosstab(mail["sector"], mail["spf_policy"])
fig, ax = plt.subplots(figsize=(8, 5))
t.plot(kind="bar", stacked=True, ax=ax)
ax.set_title("SPF policy by sector (domains with mail servers)")
ax.set_ylabel("Number of domains")
save(fig, "spf_by_sector")

dn = d[d["dnssec_status"] == "ok"].copy()
dn["signed"] = as_bool(dn["dnssec_enabled"]) == True
rate = dn.groupby("sector")["signed"].mean() * 100
fig, ax = plt.subplots(figsize=(7, 5))
rate.plot(kind="bar", ax=ax)
ax.set_title("DNSSEC-signed domains by sector (%)")
ax.set_ylabel("% of domains")
save(fig, "dnssec_by_sector")

fig, ax = plt.subplots(figsize=(7, 5))
d["tls_status"].value_counts().plot(kind="bar", ax=ax)
ax.set_title("TLS connection result")
ax.set_ylabel("Number of domains")
save(fig, "tls_status")

points = []
for f in files:
    s = pd.read_csv(f)
    m = s[as_bool(s["has_mx"]) == True]
    if len(m):
        share = m["dmarc_policy"].isin(["reject", "quarantine"]).mean() * 100
        points.append((s["scan_date"].iloc[0], share))
if len(points) > 1:
    tr = pd.DataFrame(points, columns=["date", "share"])
    fig, ax = plt.subplots(figsize=(7, 5))
    ax.plot(tr["date"], tr["share"], marker="o")
    ax.set_title("Share of mail domains with DMARC quarantine or reject (%)")
    ax.tick_params(axis="x", rotation=45)
    save(fig, "dmarc_trend")

print("Charts saved in analysis/charts/")
