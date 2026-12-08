# crypto-inventory

*Tykhonov Dev Lab, experiment #1*

`crypto-inventory` is a small command-line tool that walks a project directory or a server's config tree and lists **where cryptographic algorithms and keys are used**: certificates, private and public keys, SSH keys, JWT algorithms, TLS and SSH server settings, and crypto API calls in code. Each finding gets a **risk tier**, so a team can see in a few minutes how much elliptic-curve crypto it depends on and whether hybrid post-quantum key exchange is turned on anywhere.

It uses only the Node.js standard library (no dependencies), makes no network calls, collects no telemetry, and **never prints key material**. For keys it reports only the algorithm, size or curve, path, and a fingerprint of the public part.

## Why now

On December 2, 2026 the NSA published an advisory asking operators to inventory their use of elliptic curves other than P-384 and P-521, plus EdDSA (Ed25519/Ed448). RSA is not on that list. Around the same time there was a public, **unconfirmed** claim of an AI-assisted classical attack on some widely used curves. No independent confirmation was available when this tool was written, and nothing here assumes the claim is true. Either way, the practical first step is the same: know where those curves are used, so that a swap can be planned instead of improvised. This tool automates the boring part of that inventory.

## What it detects

| Area | Examples |
|---|---|
| X.509 certificates | PEM, DER (`.der/.cer/.crt`), bundles. Public key algorithm and curve or RSA size, signature algorithm, expiry, SHA-256 fingerprint |
| Keys | PKCS#8 `PRIVATE KEY`, SEC1 `EC PRIVATE KEY`, `RSA PRIVATE KEY`, `OPENSSH PRIVATE KEY` (parsed without `ssh-keygen`), `PUBLIC KEY`, SSH public keys (`ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa`, ...) in `authorized_keys`, `known_hosts`, `.pub`. PKCS#12/JKS keystores are flagged without being parsed |
| Committed secrets | Any private key in the scanned tree is reported again as a separate `secret-exposure` finding |
| JWT | `ES256/ES384/ES512/ES256K/EdDSA/RS*/PS*/HS*` in code, `.env`, YAML/JSON/TOML (jsonwebtoken, jose, ...) |
| TLS defaults | `go.mod`: Go 1.24+ means `crypto/tls` offers `X25519MLKEM768` by default (Go 1.23: draft Kyber); `godebug tlsmlkem=0` turns it off. A Caddyfile with TLS and no curve list gets Caddy 2.10+'s hybrid default. nginx/Apache/HAProxy without a curve list depend on the linked OpenSSL (3.5+ defaults include `X25519MLKEM768`) |
| TLS config | Go `tls.Config{CurvePreferences: []tls.CurveID{...}}` (an explicit list without a hybrid ID turns off Go's default); nginx `ssl_ecdh_curve`, `ssl_protocols`, `ssl_ciphers`; Apache `SSLOpenSSLConfCmd Curves`, `SSLProtocol`; Caddy `curves`/`protocols`; HAProxy `curves`, `ssl-default-bind-curves`, `ssl-min-ver`, ciphers; OpenSSL `Groups` (incl. 3.5 tuple syntax `?*X25519MLKEM768 / X25519`); YAML (Envoy, Envoy Gateway, Traefik, ingress-nginx) and TOML (Traefik); Node `ecdhCurve`/`minVersion`. Notes whether a hybrid PQ group (`X25519MLKEM768`) is configured |
| SSH config | `sshd_config`/`ssh_config`: `KexAlgorithms` (flags missing `mlkem768x25519-sha256` / `sntrup761x25519-sha512`), `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `HostKey` files |
| Code | JS/TS (`generateKeyPairSync('ec'/'ed25519'/'rsa')`, `createECDH`, WebCrypto `namedCurve`), Python `cryptography` (`ec.SECP256R1()`, `Ed25519PrivateKey`, `rsa.generate_private_key`), Go (`elliptic.P256()`, `ecdh.X25519()`, `ed25519.*`, `rsa.GenerateKey`), post-quantum names (hybrid `X25519MLKEM768`/`mlkem768x25519`, `ML-KEM-*`, `ML-DSA-*`, `SLH-DSA`), curve name literals (`secp256k1`, `prime256v1`, `BLS12-381`, ...) |

## Risk tiers

All tier logic lives in [`src/tiers.js`](src/tiers.js).

| Tier | Meaning |
|---|---|
| `secret-exposure` | Private key material found in the scanned tree. Rotate the key and purge it from history |
| `legacy` | RSA < 2048, DSA, SHA-1/MD5 signatures, TLS < 1.2, weak ciphers, SSH `ssh-rsa`/SHA-1 kex. Weak today, quantum or not |
| `watch-ecc` | P-256/secp256r1/prime256v1, secp256k1, X25519/Ed25519/EdDSA, BN254, BLS12-381, other non-P-384/P-521 curves. On the NSA inventory list; also the subject of the unconfirmed Dec 2026 claim. Not "broken": inventory it and plan a swap path |
| `ok-for-now` | P-384, P-521, RSA >= 2048 (>= 3072 recommended). Not on the NSA list, but still quantum-vulnerable long term |
| `pq-hybrid` | Hybrid post-quantum key exchange (`X25519MLKEM768`, `mlkem768x25519-sha256`, ...) configured or on by default (positive) |
| `pq-other` | Pure PQ primitives used directly: ML-KEM, ML-DSA, SLH-DSA (positive, but not by itself a hybrid key exchange) |
| `info` | Context: HMAC JWTs, TLS 1.2/1.3, RSA JWTs where the key size is unknown |

Every finding also has a **path context**: `code`, `test`, `example`, `docs` or `vendor` (third-party code such as `vendor/`, `third_party/`). A key under `testdata/` is not a leak, and an algorithm in `vendor/` is not your choice. `--prod-only` keeps only `code`.

## Beyond the repository (0.4.0)

| Option | What it looks at |
|---|---|
| `--host example.com` | TLS chain served (P-256 CA keys, Chrome 2027-03-15) and hybrid X25519MLKEM768 support |
| `--ssh host` | SSH key exchange and host key algorithms from the server KEXINIT, no login |
| `--oidc issuer` | token signing algorithms advertised by an OpenID provider and its JWKS keys |
| `--image app.tar` | a container image: files inside, plus the TLS runtimes it ships (system OpenSSL, Node's embedded OpenSSL, Go build info). Tells you whether hybrid PQ is on by default, which no source scan can see |

## Crypto misuse, triage and fixes

- **Misuse rules** (JS/TS, Python, Go, Java): disabled TLS verification, ECB, static IVs, weak PBKDF2, fast password hashes, `Math.random` for secrets, `jwt.verify` without algorithms, unverified JWTs, hard-coded JWT secrets. They are tuned for precision and their accuracy is published: [docs/eval-2026-12.md](docs/eval-2026-12.md).
- **Suppress with a reason**: `// crypto-inventory: ignore[tls-verify-disabled] internal test harness only`. Suppressed findings are counted, never silently dropped. `nosec`, `noqa`, `NOSONAR` and similar count as already reviewed.
- **`--triage`** (optional, `ANTHROPIC_API_KEY`): an LLM reviews each `secret-exposure`/`legacy` finding in production code with five fixed questions and a self-check pass. Code is redacted before it is sent (key material, long base64/hex, literals on secret-bearing lines). Findings it calls false positives stop failing the build but stay visible.
- **`--fix-out fixes.patch`**: rule-based fixes (for example, adding `X25519MLKEM768` to a Go `CurvePreferences` list) and LLM-proposed ones. Each is re-scanned and kept only if the finding disappears and nothing new appears. Apply with `git apply`.
- **`--html report.html`**: a self-contained report with a readiness score (0–100) computed from production findings only.

## Use it from Claude Code or any MCP client

```text
/plugin marketplace add Nuprostochuvak/crypto-inventory
/plugin install crypto-inventory@tykhonov-dev-lab
```

That gives you the `crypto-inventory` skill (workflow plus a five-question triage gate), the `/crypto-scan` command and an MCP server with `scan_path`, `scan_image`, `check_tls_host`, `check_ssh_host`, `check_oidc`, `write_cbom` and `explain`. For other MCP clients: `{ "command": "node", "args": ["<clone>/bin/crypto-inventory-mcp.js"] }`.

## Chrome's P-256 deadline and live servers

Chrome intends to stop trusting certificate authority keys on ECDSA P-256 from **March 15, 2027**. Any CA key in the chain counts, so an RSA site certificate issued by a P-256 intermediate breaks too.

- In files, a CA certificate with a P-256 key is flagged: an intermediate is `legacy` (CI fails), a self-signed root stays `watch-ecc` with the same warning, since roots in repositories are often private dev CAs.
- `--host example.com` checks a live server: the chain it sends (leaf, intermediates, root) and whether it accepts hybrid post-quantum key exchange (`X25519MLKEM768`, probed with a ClientHello that offers only that group; needs Node built with OpenSSL 3.5+). `--ca-file` adds trust anchors for private PKI.

```
node bin/crypto-inventory.js --host example.com --host api.example.com:8443
```

BN254 / alt_bn128 (the pairing curve behind most SNARK verifiers) is `legacy` since the Ethereum Foundation advisory of 2026-12-06.

## Install and run

Requires Node.js 18 or newer. Nothing to install:

```sh
git clone <this repo> crypto-inventory
cd crypto-inventory
node bin/crypto-inventory.js /path/to/project
# or, after `npm link` / `npm i -g .`
crypto-inventory /etc --ignore 'ssl/certs/**'
```

Options:

```
--json                  machine-readable JSON on stdout
--md <file>             Markdown report (summary, findings, "what to do this week")
--sarif <file>          SARIF 2.1.0 for GitHub code scanning (info and pq-* tiers left out)
--cbom <file>           CycloneDX 1.6 CBOM: a cryptographic bill of materials
--baseline <file>       only findings not in the baseline count for the exit code; they are marked new
--write-baseline <file> save today's findings as the baseline
--prod-only             drop findings in test, example, docs and vendor paths
--test-path <glob>      treat matching paths as tests (repeatable)
--ignore <glob>         skip matching paths (repeatable)
--max-size <bytes>      skip larger files (default 2 MB)
--no-color
```

- `node_modules`, `.git` and `dist` are always skipped. Globs support `*`, `**`, `?` and match the relative path and the file name.
- Symlinks are followed only if they resolve inside the scanned root.
- A file whose first lines contain `crypto-inventory: ignore-file` is skipped by the text detectors (PEM keys and certificates are still reported). This repo uses it for its own detector sources. Use it sparingly.
- Exit codes: `0` normally, `2` if any `secret-exposure` or `legacy` finding exists (with `--baseline`: any new one), `1` on usage errors.
- One detector failing on one file never stops the scan; failures are listed under `errors` in the JSON. The test suite runs the CLI on 300 mutated keys and certificates to keep it that way.

### CBOM

`--cbom` writes a [CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/) document: one `cryptographic-asset` component per algorithm (with `primitive`, curve and `nistQuantumSecurityLevel`), certificate, key (private keys found in the tree are marked `compromised`) and protocol (TLS, SSH), each with `evidence.occurrences` pointing at files and lines. Like every other output it contains no key material.

## Sample output

Excerpt from running on `test/fixtures` (full report: [`docs/sample-report.md`](docs/sample-report.md)):

```
TIER             KIND                  ALGORITHM                 DETAIL                        LOCATION                         CTX   NOTE
---------------  --------------------  ------------------------  ----------------------------  -------------------------------  ----  ------------------------------------------------------------
secret-exposure  private-key-exposure  ec                                                      keys/ec-p256.pkcs8.pem:1         code  private key in scanned tree; rotate it and purge from histo…
legacy           certificate           rsa                       1024 bits                     certs/bundle.pem:13              code  CN=fake-rsa1024-sha1.example.test; sig=sha1WithRSAEncryptio…
watch-ecc        jwt-alg               ES256                     P-256                         app/.env:2                       code  JWS signing algorithm
watch-ecc        tls-config            ecdh-groups               X25519, P-256, P-384          config/nginx.conf:9              code  nginx: no hybrid PQ group (consider X25519MLKEM768 where su…
watch-ecc        ssh-config            KexAlgorithms             curve25519-sha256,ecdh-sha2…  config/sshd_config:6             code  no hybrid PQ kex: add mlkem768x25519-sha256 (OpenSSH >= 9.9…
ok-for-now       certificate           rsa                       3072 bits                     certs/rsa3072.crt:1              code  CN=fake-rsa3072.example.test; sig=sha256WithRSAEncryption; …
pq-hybrid        tls-config            ecdh-groups               X25519MLKEM768, X25519, P-3…  config/nginx-pq.conf:8           code  nginx: hybrid PQ group present (X25519MLKEM768)

Scanned 26 files, 53 findings: secret-exposure=5 legacy=7 watch-ecc=24 ok-for-now=8 pq-hybrid=3 pq-other=0 info=6
By path: code=53 test=0 example=0 docs=0 vendor=0
```

## Use in CI (GitHub Actions)

The repository is also a GitHub Action. It uploads SARIF to code scanning (findings show up under **Security**), writes a CBOM, and fails the job on committed private keys or legacy crypto:

```yaml
name: crypto-inventory
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Nuprostochuvak/crypto-inventory@main
        with:
          args: --prod-only
          # baseline: .crypto-inventory-baseline.json
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: cbom
          path: crypto-inventory.cbom.json
```

Inputs: `path` (default `.`), `args`, `sarif`, `upload-sarif` (default `true`), `cbom`, `baseline`, `fail` (default `true`). Output: `exit-code`.

**Adopting on an existing codebase:** run once with `--write-baseline .crypto-inventory-baseline.json`, commit the file, then set `baseline:`. Old findings stay visible in reports but only new keys and new legacy crypto fail the build. Fingerprints ignore line numbers, so moving code around does not create "new" findings.

## Limitations

- **Heuristics.** Code and config detection uses regular expressions. Expect false positives (a curve name in a comment or test) and false negatives (algorithms chosen at runtime, wrapped in helper libraries, or set by library defaults).
- **Defaults are partly visible.** Go versions (from `go.mod`) and Caddy are handled. For nginx/Apache/HAProxy and OpenSSH the tool can only say "the library default applies": the `go` directive is a minimum, and the OpenSSL version is not in the repo. Check the actual versions (`openssl version`, `sshd -V`) or probe the live endpoint.
- **Only files.** It does not see HSMs, cloud KMS keys, keys inside databases or secrets managers, vendor appliances, or what clients and partners negotiate.
- **Not parsed:** encrypted PEM keys (reported without algorithm details), PKCS#12/JKS contents, PGP keys, Windows certificate stores, binary formats other than DER certificates.
- **Not a security guarantee.** A clean report does not mean a system is safe, and a `watch-ecc` finding does not mean it is broken. Use it as the start of an inventory, not as the end of one.

## Field test: 100 open-source projects

The tool was run on 100 popular repositories (33 Node/TS, 33 Python, 34 Go) in December 2026: [results and methodology](docs/scan-2026-12.md). That run found and fixed a crash on binary-curve keys and led to the Go-defaults, path-context and PQ-split features of 0.2.0.

## Development

```sh
npm test               # node --test test/*.test.js
npm run fixtures       # regenerate fake keys/certs (certs need openssl)
npm run sample-report  # rebuild docs/sample-report.md
```

All keys and certificates under `test/fixtures/` are **fake test keys** generated for this repository. See [`test/fixtures/README.md`](test/fixtures/README.md).

## License

MIT. Copyright (c) 2026 Valerij Tykhonov. See [LICENSE](LICENSE).
