# Web scan: P-256 CA keys and hybrid post-quantum key exchange on the top 10,000 sites (Dec 2026)

On 2026-12-08, `scripts/web-scan.mjs` (crypto-inventory commit `f4f632c`) ran in GitHub Actions against the top 10,000 domains of the [Tranco list](https://tranco-list.eu/) (list ID `648YX`), using Node 22.23.5 with OpenSSL 3.5.9.

**Method.** For each domain: one TLS handshake to the apex (or `www.` if the apex failed) to read the certificate chain the server sends, then one handshake whose ClientHello offers **only** `X25519MLKEM768`. If that handshake completes, the server supports hybrid post-quantum key exchange. No HTTP requests were made. A CA key counts as P-256 if any CA certificate in the served chain (or the root resolved from Node's trust store) has an ECDSA P-256 key. Chrome intends to stop trusting such chains from 2027-03-15.

**Caveats.**
- One vantage point (a GitHub-hosted runner) and one snapshot in time. CDNs may serve different chains elsewhere.
- Tranco ranks registrable domains, so about a quarter are API or CDN hostnames with nothing on 443 (see Errors).
- A P-256 CA in today's chain does not mean the site breaks in March. Chrome reports that more than 99% of affected certificates expire before the deadline, and short-lived certificates will simply be issued from other intermediates. The number shows today's dependency on P-256 CA keys, not tomorrow's outages.
- "Refused" hybrid PQ means the hybrid-only handshake failed for the tested hostname. Other hostnames of the same company may differ.

Raw per-site results (`results.jsonl`) are on the [`web-scan-results`](https://github.com/Nuprostochuvak/crypto-inventory/tree/web-scan-results/scans/2026-12-08-tranco-648YX-top10000) branch.

- Domains: 10000; reachable over TLS on 443 (apex or www): 7423; chain trusted by Node's CA store: 7202
- **Chain contains a P-256 CA key** (Chrome distrust from 2027-03-15): **1851/7423 (24.9%)**; among trusted chains: 1849/7202 (25.7%)
- **Accepts hybrid X25519MLKEM768**: **5266/7423 (70.9%)**; refused: 2157; untestable: 0
- Both problems (P-256 CA and no hybrid): 154

## By rank band

| ranks | reachable | P-256 CA in chain | hybrid PQ |
|---|---|---|---|
| 1-100 | 76 | 25.0% | 71.1% |
| 101-1000 | 686 | 18.7% | 71.6% |
| 1001-10000 | 6661 | 25.6% | 70.9% |

## Which P-256 CAs (by intermediate/root CN, sites)

| CA | org | sites |
|---|---|---|
| WE1 | Google Trust Services | 1631 |
| WE2 | Google Trust Services | 151 |
| Amazon Root CA 3 | Amazon | 15 |
| Sectigo Public Server Authentication CA OV E36 | Sectigo Limited | 14 |
| Cloudflare TLS Issuing ECC CA 3 | SSL Corporation | 12 |
| Sectigo Public Server Authentication CA DV E36 | Sectigo Limited | 9 |
| ZeroSSL ECC DV SSL CA 2 | ZeroSSL GmbH | 8 |
| Amazon ECDSA 256 M04 | Amazon | 8 |
| Amazon ECDSA 256 M01 | Amazon | 5 |
| Apple Public Server ECC CA 1 - G1 | Apple Inc. | 3 |
| Apple Public EV Server ECC CA 1 - G1 | Apple Inc. | 2 |
| InCommon ECC OV SSL CA 3 | InCommon\, LLC | 2 |
| Sectigo Public Server Authentication CA EV E36 | Sectigo Limited | 1 |
| Netflix Internal Services Intermediate Prod CA V12 | Netflix Inc | 1 |
| Netflix Internal Services Root CA V1 | Netflix Inc | 1 |
| Amazon ECDSA 256 S18 | Amazon | 1 |
| Amazon ECDSA 256 S17 | Amazon | 1 |
| Sectigo Public Server Authentication CA OV E40 | Sectigo Limited | 1 |
| InCommon ECC Server CA 2 | Internet2 | 1 |

## Leaf key types

| leaf key | sites |
|---|---|
| rsa-2048 | 4029 |
| P-256 | 3011 |
| rsa-4096 | 277 |
| P-384 | 69 |
| rsa-3072 | 37 |

## Issuing CA of the leaf (top 15)

| issuer org | sites | of them P-256 CA | hybrid PQ |
|---|---|---|---|
| Google Trust Services | 1947 | 1782 | 1806 |
| Let's Encrypt | 1687 | 0 | 1074 |
| Amazon | 1049 | 15 | 785 |
| DigiCert Inc | 976 | 0 | 684 |
| GlobalSign nv-sa | 516 | 0 | 277 |
| Sectigo Limited | 420 | 25 | 214 |
| DigiCert\, Inc. | 112 | 0 | 57 |
| Hellenic Academic and Research Institutions CA | 80 | 0 | 25 |
| GoDaddy.com | 79 | 0 | 57 |
| SSL Corporation | 70 | 12 | 34 |
| Microsoft Corporation | 56 | 0 | 17 |
| Certainly | 37 | 0 | 36 |
| Asseco Data Systems S.A. | 35 | 0 | 20 |
| GoDaddy.com\, Inc. | 29 | 0 | 14 |
| Cybertrust Japan Co.\, Ltd. | 26 | 0 | 14 |

## Errors

| error | domains |
|---|---|
| timeout after 6000 ms | 1267 |
| ENOTFOUND | 1196 |
| ECONNREFUSED | 41 |
| ECONNRESET | 19 |
| ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE | 13 |
| ERR_SSL_TLSV1_ALERT_INTERNAL_ERROR | 13 |
| ETIMEDOUT | 9 |
| EAI_AGAIN | 9 |
| ERR_SSL_UNSAFE_LEGACY_RENEGOTIATION_DISABLED | 2 |
| ENETUNREACH | 2 |
