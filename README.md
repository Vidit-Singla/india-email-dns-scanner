# India Email and DNS Security Scanner

A Python tool that checks whether Indian government, university, bank and public-sector domains use the main protections against email spoofing and website impersonation, and records the results every week so changes can be tracked over time.

Criminals can forge emails that appear to come from a bank or a government office, or redirect visitors to fake sites, when a domain lacks certain security settings. These settings are published in public DNS records and on the website's certificate. This scanner reads them with ordinary public queries (no hacking, no probing) and saves one dated row per domain.

## What it checks (per domain, per scan date)
MX, SPF, DMARC, MTA-STS, DNSSEC (as validated by 1.1.1.1) and the TLS certificate on port 443.

## Exactly what the scanner does
- Ordinary public DNS queries through 1.1.1.1 and 8.8.8.8, a few per second.
- One MTA-STS policy fetch (only if an _mta-sts TXT record exists) and one HTTPS handshake per domain. A handshake is repeated only after a timeout or refusal (up to 3 tries), and once more without verification to read a broken certificate. No data is sent after the handshake.
- No port scanning, no vulnerability probing, no logins.

## Run it
    python -m venv venv
    venv\Scripts\activate
    python -m pip install -r requirements.txt
    python prepare_domains.py   
    python main.py              
    python analysis/make_charts.py

## Data
One CSV per scan date in `data/`. Empty cells mean unknown or not applicable, which is different from False. Failures (timeout, refused, unreachable, servfail) are recorded as statuses, never as missing protections. See `SAMPLING.md` for how domains were chosen.

## Publication policy
Aggregate sector statistics are published. Per-domain results name real organisations and are kept private until problems have had a chance to be reported and fixed.

## Limits
- The domain list is not a random sample.
- Only the website domain is scanned, not every mail domain.
- DNSSEC results trust the 1.1.1.1 resolver.
- SPF lookup counts are a lower bound 

