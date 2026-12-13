
import csv
import re
import time
import requests
import urllib3

urllib3.disable_warnings()  

with open("raw_domains.csv", newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))

for r in rows[38:]:
    url = r["url"].strip()
    try:
        resp = requests.get(url, timeout=8, verify=False,
                            headers={"User-Agent": "Mozilla/5.0 (research scan)"})
        m = re.search(r"<title[^>]*>(.*?)</title>", resp.text[:20000],
                      re.IGNORECASE | re.DOTALL)
        title = " ".join(m.group(1).split())[:70] if m else "(no title)"
    except Exception:
        title = "(could not load)"
    print(f"{r['name']}  ->  {title}")
    time.sleep(0.5)