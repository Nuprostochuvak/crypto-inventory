# Web scan: P-256 CA keys and hybrid post-quantum key exchange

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
