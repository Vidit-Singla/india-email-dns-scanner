
from scanner.common import query, OK, NO_ANSWER, NXDOMAIN


def check_mx(domain):
    status, records = query(domain, "MX")

    result = {
        "mx_status": status,
        "has_mx": None,
        "mx_count": None,
        "mx_hosts": None,
        "null_mx": None,
    }

    if status not in (OK, NO_ANSWER):
        return result

    hosts = []
    null_mx = False
    for rec in records:
        parts = rec.split()              
        if len(parts) != 2:
            continue
        priority, host = parts
        host = host.rstrip(".").lower()
        if host == "" and priority == "0":
            null_mx = True              
        else:
            hosts.append(host)

    result["mx_count"] = len(hosts)
    result["has_mx"] = len(hosts) > 0
    result["mx_hosts"] = ";".join(hosts)
    result["null_mx"] = null_mx
    return result