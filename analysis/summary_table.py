
import glob
import pandas as pd

f = sorted(glob.glob("data/scan_*.csv"))[-1]
d = pd.read_csv(f)
mail = d[d.has_mx == True]
dn = d[d.dnssec_status == "ok"]

out = pd.DataFrame({
    "domains": d.groupby("sector").size(),
    "with_mail_servers": mail.groupby("sector").size(),
    "dmarc_enforcing_pct": mail.groupby("sector").dmarc_policy.apply(
        lambda s: round(s.isin(["quarantine", "reject"]).mean() * 100, 1)),
    "dmarc_none_pct": mail.groupby("sector").dmarc_policy.apply(
        lambda s: round((s == "none").mean() * 100, 1)),
    "dmarc_missing_pct": mail.groupby("sector").dmarc_policy.apply(
        lambda s: round((s == "missing").mean() * 100, 1)),
    "dnssec_signed_pct": dn.groupby("sector").dnssec_enabled.apply(
        lambda s: round((s == True).mean() * 100, 1)),
    "tls_ok_pct": d.groupby("sector").tls_status.apply(
        lambda s: round((s == "ok").mean() * 100, 1)),
})
print("Scan:", f)
print(out.to_string())
out.to_csv("summary_by_sector.csv")