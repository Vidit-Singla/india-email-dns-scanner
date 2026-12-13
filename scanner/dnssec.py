
import time
import dns.message
import dns.query
import dns.flags
import dns.rcode
import dns.exception
from scanner.common import query, OK, NO_ANSWER, NXDOMAIN, TIMEOUT, ERROR, RETRIES

VALIDATOR = "1.1.1.1"      


def _ask(name, rdtype):
    """Send one DNSSEC-aware query. Returns a response, or TIMEOUT / ERROR."""
    q = dns.message.make_query(name, rdtype, want_dnssec=True)
    for attempt in range(RETRIES + 1):
        try:
            resp = dns.query.udp(q, VALIDATOR, timeout=5)
            if resp.flags & dns.flags.TC:         
                resp = dns.query.tcp(q, VALIDATOR, timeout=5)
            return resp
        except dns.exception.Timeout:
            if attempt < RETRIES:
                time.sleep(1)
                continue
            return TIMEOUT
        except Exception:
            return ERROR
    return ERROR


def check_dnssec(domain):
    result = {
        "dnssec_status": None,
        "dnssec_enabled": None,     
        "dnssec_ds_present": None,  
    }

    resp = _ask(domain, "A")
    if resp in (TIMEOUT, ERROR):
        result["dnssec_status"] = resp
        return result

    rcode = resp.rcode()
    if rcode == dns.rcode.NXDOMAIN:
        result["dnssec_status"] = NXDOMAIN
        return result
    if rcode == dns.rcode.SERVFAIL:
        result["dnssec_status"] = "servfail"  
        return result
    if rcode != dns.rcode.NOERROR:
        result["dnssec_status"] = ERROR
        return result

    result["dnssec_status"] = OK
    result["dnssec_enabled"] = bool(resp.flags & dns.flags.AD)

    ds_status, _ = query(domain, "DS")
    if ds_status == OK:
        result["dnssec_ds_present"] = True
    elif ds_status == NO_ANSWER:
        result["dnssec_ds_present"] = False
    return result