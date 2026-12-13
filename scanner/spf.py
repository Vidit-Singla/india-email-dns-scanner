
import re
from scanner.common import query, OK, NO_ANSWER


def _clean_txt(raw):
    """Turn '"part1" "part2"' into 'part1part2'."""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', raw)
    if parts:
        return "".join(parts)
    return raw.strip('"')


def _count_lookups(record):
    """Count terms that cost a DNS lookup (visible in this record only)."""
    count = 0
    for term in record.split()[1:]:
        term = term.lstrip("+-~?")
        name = term.split(":")[0].split("=")[0].split("/")[0].lower()
        if name in ("include", "a", "mx", "ptr", "exists", "redirect"):
            count += 1
    return count


def _policy(record):
    """How the record ends: -all, ~all, ?all, +all, redirect or no_all."""
    terms = record.split()[1:]
    for term in terms:
        if term.lower().startswith("redirect="):
            return "redirect"
    for term in reversed(terms):
        t = term.lower()
        if t in ("-all", "~all", "?all", "+all"):
            return t
        if t == "all":                    
            return "+all"
    return "no_all"                      


def check_spf(domain):
    status, records = query(domain, "TXT")

    result = {
        "spf_status": status,
        "spf_present": None,
        "spf_count": None,
        "spf_policy": None,
        "spf_lookup_count": None,
    }

    if status not in (OK, NO_ANSWER):
        return result

    spf_records = []
    for raw in records:
        text = _clean_txt(raw)
        if re.match(r"^v=spf1(\s|$)", text, re.IGNORECASE):
            spf_records.append(text)

    result["spf_count"] = len(spf_records)
    result["spf_present"] = len(spf_records) > 0

    if spf_records:
        result["spf_policy"] = _policy(spf_records[0])
        result["spf_lookup_count"] = _count_lookups(spf_records[0])
    else:
        result["spf_policy"] = "missing"  

    return result