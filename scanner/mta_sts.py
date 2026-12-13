
import re
import requests
from scanner.common import query, OK, NO_ANSWER, NXDOMAIN
from scanner.spf import _clean_txt


def _parse_policy(text):
    """Read 'key: value' lines from the policy file."""
    policy = {}
    for line in text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            policy.setdefault(key.strip().lower(), value.strip())
    return policy


def check_mta_sts(domain):
    status, records = query("_mta-sts." + domain, "TXT")

    result = {
        "mta_sts_status": status,
        "mta_sts_present": None,
        "mta_sts_policy_fetch": None,   
        "mta_sts_mode": None,
        "mta_sts_max_age": None,
    }

    if status not in (OK, NO_ANSWER, NXDOMAIN):
        return result

    txt = [_clean_txt(r) for r in records]
    has_record = any(re.match(r"^v=STSv1\s*;", t, re.IGNORECASE) for t in txt)
    result["mta_sts_present"] = has_record
    if not has_record:
        return result

    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    try:
        resp = requests.get(url, timeout=5, allow_redirects=False)
    except requests.exceptions.SSLError:
        result["mta_sts_policy_fetch"] = "cert_error"
        return result
    except requests.exceptions.RequestException:
        result["mta_sts_policy_fetch"] = "unreachable"
        return result

    if resp.status_code != 200:
        result["mta_sts_policy_fetch"] = f"http_{resp.status_code}"
        return result

    policy = _parse_policy(resp.text[:5000])    
    result["mta_sts_policy_fetch"] = "ok"
    result["mta_sts_mode"] = policy.get("mode", "invalid").lower()
    max_age = policy.get("max_age", "")
    result["mta_sts_max_age"] = int(max_age) if max_age.isdigit() else None
    return result