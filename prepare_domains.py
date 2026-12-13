
import csv
from datetime import date
from urllib.parse import urlparse

from scanner.common import query, NXDOMAIN

RAW_FILE = "raw_domains.csv"
OUT_FILE = "domains.csv"
REJECT_FILE = "rejected.csv"
VALID_SECTORS = {"government", "university", "bank", "public_sector"}


def hostname_from(url):
    """'https://www.Example.in/path' -> 'example.in'"""
    url = url.strip()
    if "//" not in url:
        url = "http://" + url
    host = (urlparse(url).hostname or "").lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def main():
    today = date.today().isoformat()
    seen = set()
    good, rejected = [], []

    with open(RAW_FILE, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    for i, r in enumerate(rows, start=1):
        host = hostname_from(r["url"])
        sector = r["sector"].strip().lower()
        reason = None

        if not host or "." not in host:
            reason = "no valid hostname"
        elif sector not in VALID_SECTORS:
            reason = "unknown sector"
        elif host in seen:
            reason = "duplicate"
        else:
            status, _ = query(host, "A")
            if status == NXDOMAIN:
                reason = "domain does not exist"

        print(f"[{i}/{len(rows)}] {host or r['url']}" + (f"  REJECT: {reason}" if reason else ""))

        if reason:
            rejected.append({**r, "reason": reason})
        else:
            seen.add(host)
            good.append({"domain": host, "sector": sector,
                         "source": r["source"].strip(), "date_added": today})

    with open(OUT_FILE, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["domain", "sector", "source", "date_added"])
        w.writeheader()
        w.writerows(good)

    with open(REJECT_FILE, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["url", "name", "sector", "source", "reason"])
        w.writeheader()
        w.writerows(rejected)

    print(f"\nKept {len(good)}, rejected {len(rejected)}. See {OUT_FILE} and {REJECT_FILE}.")


if __name__ == "__main__":
    main()