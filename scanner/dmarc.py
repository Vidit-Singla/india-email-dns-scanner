
import re
from scanner.common import query, OK, NO_ANSWER, NXDOMAIN
from scanner.spf import _clean_txt   


def _parse_tags(record):
    """Turn 'v=DMARC1; p=reject; rua=mailto:x@y' into a dict of tags."""
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip()
    return tags


def check_dmarc(domain):
    status, records = query("_dmarc." + domain, "TXT")

    result = {
        "dmarc_status": status,
        "dmarc_present": None,
        "dmarc_count": None,
        "dmarc_policy": None,
        "dmarc_has_rua": None,
        "dmarc_pct": None,
    }

    if status not in (OK, NO_ANSWER, NXDOMAIN):
        return result

    dmarc_records = []
    for raw in records:
        text = _clean_txt(raw)
        if re.match(r"^v=DMARC1\s*;?", text, re.IGNORECASE):
            dmarc_records.append(text)

    result["dmarc_count"] = len(dmarc_records)
    result["dmarc_present"] = len(dmarc_records) > 0

    if not dmarc_records:
        result["dmarc_policy"] = "missing"
        return result

    tags = _parse_tags(dmarc_records[0])
    result["dmarc_policy"] = tags.get("p", "").lower() or "invalid"
    result["dmarc_has_rua"] = bool(tags.get("rua"))
    pct = tags.get("pct", "100")
    result["dmarc_pct"] = int(pct) if pct.isdigit() else 100

    return result