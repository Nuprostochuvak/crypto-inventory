# Changelog

## 0.3.0 (2026-12-08)

- **Chrome P-256 CA deadline (2027-03-15).** CA certificates with a P-256 key are flagged; intermediates are `legacy`.
- **`--host`**: live TLS check of the served chain and of hybrid post-quantum key exchange support (`X25519MLKEM768` probe). `--ca-file` for private PKI. Findings get the `live` context.
- `scripts/web-scan.mjs` + `web-scan` workflow: TLS-only measurement of Tranco top sites (P-256 CA keys, hybrid PQ).
- **BN254 / alt_bn128 is `legacy`** after the Ethereum Foundation advisory of 2026-12-06.

## 0.2.0 (2026-12-07)

Lessons from scanning 100 open-source projects ([docs/scan-2026-12.md](docs/scan-2026-12.md)).

- **Go TLS defaults.** `go.mod` is read: Go 1.24+ means crypto/tls offers X25519MLKEM768 by default (`pq-hybrid`), Go 1.23 the draft Kyber hybrid, older versions none; `godebug tlsmlkem=0` is flagged. Previously such servers were reported as "no hybrid PQ", the largest source of false positives.
- **Go `tls.Config.CurvePreferences`** literals are parsed (`tls.X25519`, `tls.CurveP256`, `tls.X25519MLKEM768`, ...). An explicit list without a hybrid ID is flagged because it turns the Go default off.
- **Caddy** TLS without a curve list is hybrid by default (Caddy 2.10+). nginx/Apache/HAProxy defaults now point at the OpenSSL version (3.5+ defaults to hybrid).
- **PQ split.** `pq-hybrid` is now only hybrid key exchange; pure ML-KEM / ML-DSA / SLH-DSA is the new `pq-other` tier.
- **Path context** on every finding: `code`, `test`, `example`, `docs`, `vendor`. New `--prod-only` and `--test-path`.
- **TOML** TLS settings (Traefik `curvePreferences`); OpenSSL 3.5 group tuple syntax.
- **Robustness.** Each detector runs on its own per file; failures go to `errors` in the JSON. Fuzz test runs the CLI on 300 mutated keys and certificates.
- **Outputs.** `--sarif` (GitHub code scanning), `--cbom` (CycloneDX 1.6 CBOM), `--baseline` / `--write-baseline` (fail only on new findings).
- **GitHub Action** (`action.yml`): SARIF upload, CBOM, baseline.

## 0.1.1 (2026-12-07)

- Fix: Node aborted the process on EC keys with curves it cannot describe (binary `sect*` curves in pyca/cryptography test vectors). The curve is read from SPKI DER now.
- YAML TLS curve lists: Envoy Gateway, Envoy, Traefik, ingress-nginx.

## 0.1.0 (2026-12-06)

- First release.
