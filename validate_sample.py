import glob
import pandas as pd

latest = sorted(glob.glob("data/scan_*.csv"))[-1]
d = pd.read_csv(latest)
mail = d[d.has_mx == True]
sample = mail.sample(20, random_state=7)   

cols = ["domain", "sector", "spf_policy", "dmarc_policy",
        "dnssec_enabled", "tls_status"]
sample[cols].to_csv("validation_sample.csv", index=False)

print("Scan used:", latest)
print(sample[cols].to_string(index=False))