import time
import dns.resolver
import dns.exception

OK = "ok"
NO_ANSWER = "no_answer"
NXDOMAIN = "nxdomain"
TIMEOUT = "timeout"
ERROR = "error"

_resolver = dns.resolver.Resolver(configure=False)
_resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
_resolver.timeout = 5      
_resolver.lifetime = 8     

RETRIES = 2

def query(name, rdtype):
    """
    Ask DNS for `rdtype` records of `name` (e.g. "TXT", "MX").

    Returns a tuple: (status, records)
      status  - one of the constants above
      records - list of strings (empty unless status is OK)
    """
    for attempt in range(RETRIES + 1):
        try:
            answer = _resolver.resolve(name, rdtype)
            return OK, [r.to_text() for r in answer]
        except dns.resolver.NXDOMAIN:
            return NXDOMAIN, []
        except dns.resolver.NoAnswer:
            return NO_ANSWER, []
        except (dns.resolver.LifetimeTimeout, dns.exception.Timeout):
            # Timeouts may be temporary, so try again before giving up
            if attempt < RETRIES:
                time.sleep(1)
                continue
            return TIMEOUT, []
        except Exception:
            return ERROR, []
    return ERROR, []