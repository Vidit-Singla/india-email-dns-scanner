# Sampling notes

Rule for every batch: the hostname is taken as published, with "www." removed. The scan covers the website domain, not every mail domain an organisation uses. Entries are NOT a random sample and favour well-known organisations.

## Batch 1: private universities (2026-12-10)
- Names: UGC list of private universities, downloaded 2026-12-10 (561 entries, all type "Private").
- Selection: 38 chosen by hand to cover many states.
- Websites: written from memory, then confirmed to exist by the scanner and checked against homepage titles or in a browser. One wrong guess (Sigma University) was caught and corrected.
- Limits: private universities only. IITs, central and state universities are not yet covered.

## Batch 2: central and state government (2026-12-12)
- Source: written from memory (ministries, departments, regulators, states and UTs). Not taken from the official directory.
- Entries: 94 drafted, 93 scanned. Rejected as non-existent: Lok Sabha (loksabha.nic.in) and Department of Biotechnology (dbtindia.gov.in). The Ministry of Finance entry was corrected from finmin.nic.in to finmin.gov.in, and dea.gov.in was added after a web search.
- Checking: the scanner rejects domains that do not exist. Homepage titles matched the expected name for about 47 entries. About 30 could not be checked by script, because the sites blocked it or build pages with JavaScript. Eight of those were opened in a browser and all matched. No entry was found to belong to the wrong organisation, but about 38 were not individually confirmed.
- Limits: the list favours well-known central and state portals, which are likely run by NIC and probably better configured than smaller departments, districts and local bodies. Results should not be read as typical of all Indian government domains.

## Batch 3: banks, public-sector units and public universities (2026-12-12)
- Source: written from memory, not taken from official directories. Banks and financial bodies (53 drafted), central public-sector units (50), and public universities and institutes such as IITs, NITs, IIMs, IISERs, central and state universities (72).
- Checking: the scanner rejects domains that do not exist (2 of 306 rejected in total after the dedup step; see rejected.csv). Homepage titles were not checked for this batch. A domain that exists but belongs to a different organisation would not be caught.
- Sector sizes in the first full scan (304 domains): universities 109, government 93, banks 52, public sector 50. Overall figures are therefore weighted toward universities, so results are reported per sector.
- Limits: all four lists favour well-known organisations. The bank list is mostly large banks (few cooperative banks), so bank results are probably better than for banks in general.

## Rejected entries
Batch 1: 1 of 39 rejected (a wrong domain, since fixed). Batch 2: 3 of 94 rejected at first (finmin.nic.in, dbtindia.gov.in, loksabha.nic.in).

## Scanner notes
- Certificate checks use the certifi trust list. On the first run, 19 "unable to get local issuer certificate" results turned out to come mostly from the Windows trust store on the scanning computer. After switching to certifi, 8 remain, labelled chain_unverified. These are probably incomplete certificate chains, but this has been confirmed by curl for only two of them.
- A handshake that the server rejects is recorded as handshake_failed, not as an insecure certificate.
