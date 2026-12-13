
import socket
import ssl
import time
from datetime import datetime, timezone

import certifi
from cryptography import x509
from cryptography.x509.oid import NameOID

TIMEOUT_SECONDS = 5
RETRY_STATUSES = ("timeout", "refused", "unreachable")
FAILED = ("timeout", "refused", "unreachable", "no_address", "error", "handshake_failed")
CHAIN_REASON = "unable to get local issuer certificate"


def _issuer_name(cert):
    for oid in (NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME):
        attrs = cert.issuer.get_attributes_for_oid(oid)
        if attrs:
            return attrs[0].value
    return None


def _connect(host, verify):
    """One TLS handshake. Returns (tls_version, der_cert_bytes)."""
    ctx = ssl.create_default_context(cafile=certifi.where())
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, 443), timeout=TIMEOUT_SECONDS) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.version(), tls.getpeercert(binary_form=True)


def _fill_cert_details(result, der):
    cert = x509.load_der_x509_certificate(der)
    expiry = cert.not_valid_after_utc
    result["cert_expiry"] = expiry.date().isoformat()
    result["cert_days_left"] = (expiry - datetime.now(timezone.utc)).days
    result["cert_issuer"] = _issuer_name(cert)


def _check_host(host):
    result = {
        "tls_status": None,
        "tls_host": host,
        "tls_ok": None,
        "tls_version": None,
        "cert_expiry": None,
        "cert_days_left": None,
        "cert_issuer": None,
        "tls_hostname_match": None,
        "tls_error_reason": None,
    }
    try:

        version, der = _connect(host, verify=True)
        result.update(tls_status="ok", tls_ok=True, tls_version=version,
                      tls_hostname_match=True)
        _fill_cert_details(result, der)
        return result
    except ssl.SSLCertVerificationError as e:
        reason = (e.verify_message or str(e)).lower()
        if CHAIN_REASON in reason:
            result["tls_status"] = "chain_unverified"
        else:
            result["tls_status"] = "cert_invalid"
        result["tls_ok"] = False
        result["tls_error_reason"] = reason
        result["tls_hostname_match"] = (
            "hostname" not in reason and "ip address mismatch" not in reason
        )
    except (socket.timeout, TimeoutError):
        result["tls_status"] = "timeout"
        return result
    except ConnectionRefusedError:
        result["tls_status"] = "refused"
        return result
    except socket.gaierror:
        result["tls_status"] = "no_address"
        return result
    except ssl.SSLError as e:
        result["tls_status"] = "handshake_failed"
        result["tls_error_reason"] = (getattr(e, "reason", None) or str(e)).lower()[:100]
        return result
    except OSError:
        result["tls_status"] = "unreachable"
        return result

    try:
        version, der = _connect(host, verify=False)
        result["tls_version"] = version
        _fill_cert_details(result, der)
    except Exception:
        pass
    return result


def _check_with_retries(host):
    result = None
    for attempt in range(3):
        result = _check_host(host)
        if result["tls_status"] not in RETRY_STATUSES:
            break
        time.sleep(3)
    return result

def check_tls(domain):
    result = _check_with_retries(domain)
    bare_mismatch = (result["tls_status"] == "cert_invalid"
                     and result["tls_hostname_match"] is False)

    if result["tls_status"] in FAILED or bare_mismatch:
        alt = _check_with_retries("www." + domain)
        if alt["tls_status"] not in FAILED:
            if bare_mismatch:

                alt["tls_error_reason"] = (
                    "bare domain: hostname mismatch; www: "
                    + str(alt["tls_error_reason"])
                )
            return alt
    return result