
import csv
import os
import time
from datetime import date

from scanner.mx import check_mx
from scanner.spf import check_spf
from scanner.dmarc import check_dmarc
from scanner.mta_sts import check_mta_sts
from scanner.dnssec import check_dnssec
from scanner.tls import check_tls
from scanner.common import NXDOMAIN, TIMEOUT, ERROR

DOMAINS_FILE = "domains.csv"
DATA_DIR = "data"
PAUSE_SECONDS = 0.3

COLUMNS = [
    "scan_date", "domain", "sector",
    "mx_status", "has_mx", "mx_count", "mx_hosts", "null_mx",
    "spf_status", "spf_present", "spf_count", "spf_policy", "spf_lookup_count",
    "dmarc_status", "dmarc_present", "dmarc_count", "dmarc_policy",
    "dmarc_has_rua", "dmarc_pct",
    "mta_sts_status", "mta_sts_present", "mta_sts_policy_fetch",
    "mta_sts_mode", "mta_sts_max_age",
    "dnssec_status", "dnssec_enabled", "dnssec_ds_present",
    "tls_status", "tls_host", "tls_ok", "tls_version",
    "cert_expiry", "cert_days_left", "cert_issuer", "tls_hostname_match",
    "tls_error_reason",
    "error_notes",
]

BAD_STATUSES = (TIMEOUT, ERROR, "servfail", "unreachable", "refused")


def scan_domain(domain, sector, scan_date):
    row = {"scan_date": scan_date, "domain": domain, "sector": sector}
    row.update(check_mx(domain))
    row.update(check_spf(domain))
    row.update(check_dmarc(domain))

    if row["has_mx"]:
        row.update(check_mta_sts(domain))

    row.update(check_dnssec(domain))
    row.update(check_tls(domain))

    if row["mx_status"] == NXDOMAIN or row["spf_status"] == NXDOMAIN:
        for key in ("dmarc_present", "dmarc_count", "dmarc_policy",
                    "dmarc_has_rua", "dmarc_pct",
                    "mta_sts_present", "mta_sts_policy_fetch",
                    "mta_sts_mode", "mta_sts_max_age",
                    "dnssec_enabled", "dnssec_ds_present",
                    "tls_ok", "tls_version", "cert_expiry",
                    "cert_days_left", "cert_issuer", "tls_hostname_match",
                    "tls_error_reason"):
            row[key] = None

    notes = []
    for name in ("mx", "spf", "dmarc", "mta_sts", "dnssec", "tls"):
        status = row.get(name + "_status")
        if status in BAD_STATUSES:
            notes.append(name + ":" + status)
    row["error_notes"] = ";".join(notes)
    return row


def main():
    scan_date = date.today().isoformat()
    os.makedirs(DATA_DIR, exist_ok=True)
    out_path = os.path.join(DATA_DIR, f"scan_{scan_date}.csv")

    with open(DOMAINS_FILE, newline="", encoding="utf-8") as f:
        domains = list(csv.DictReader(f))

    with open(out_path, "w", newline="", encoding="utf-8") as out:
        writer = csv.DictWriter(out, fieldnames=COLUMNS)
        writer.writeheader()
        for i, d in enumerate(domains, start=1):
            domain = d["domain"].strip().lower()
            print(f"[{i}/{len(domains)}] {domain}")
            writer.writerow(scan_domain(domain, d["sector"], scan_date))
            out.flush()                  
            time.sleep(PAUSE_SECONDS)

    print(f"Done. Saved to {out_path}")


if __name__ == "__main__":
    main()