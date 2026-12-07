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
| TLS config | nginx `ssl_ecdh_curve`, `ssl_protocols`, `ssl_ciphers`; Apache `SSLOpenSSLConfCmd Curves`, `SSLProtocol`; Caddy `curves`/`protocols`; HAProxy `curves`, `ssl-default-bind-curves`, `ssl-min-ver`, ciphers; OpenSSL `Groups`; Node `ecdhCurve`/`minVersion`. Notes whether a hybrid PQ group (`X25519MLKEM768`) is configured |
| SSH config | `sshd_config`/`ssh_config`: `KexAlgorithms` (flags missing `mlkem768x25519-sha256` / `sntrup761x25519-sha512`), `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `HostKey` files |
| Code | JS/TS (`generateKeyPairSync('ec'/'ed25519'/'rsa')`, `createECDH`, WebCrypto `namedCurve`), Python `cryptography` (`ec.SECP256R1()`, `Ed25519PrivateKey`, `rsa.generate_private_key`), Go (`elliptic.P256()`, `ecdh.X25519()`, `ed25519.*`, `rsa.GenerateKey`, `mlkem`), curve name literals (`secp256k1`, `prime256v1`, `BLS12-381`, ...) |

## Risk tiers

All tier logic lives in [`src/tiers.js`](src/tiers.js).

| Tier | Meaning |
|---|---|
| `secret-exposure` | Private key material found in the scanned tree. Rotate the key and purge it from history |
| `legacy` | RSA < 2048, DSA, SHA-1/MD5 signatures, TLS < 1.2, weak ciphers, SSH `ssh-rsa`/SHA-1 kex. Weak today, quantum or not |
| `watch-ecc` | P-256/secp256r1/prime256v1, secp256k1, X25519/Ed25519/EdDSA, BN254, BLS12-381, other non-P-384/P-521 curves. On the NSA inventory list; also the subject of the unconfirmed Dec 2026 claim. Not "broken": inventory it and plan a swap path |
| `ok-for-now` | P-384, P-521, RSA >= 2048 (>= 3072 recommended). Not on the NSA list, but still quantum-vulnerable long term |
| `pq-hybrid` | ML-KEM / hybrid groups present (positive finding) |
| `info` | Context: HMAC JWTs, TLS 1.2/1.3, RSA JWTs where the key size is unknown |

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
node bin/crypto-inventory.js <path> [--json] [--md report.md] [--ignore <glob>]... [--max-size <bytes>] [--no-color]
```

- `--json` prints machine-readable output; `--md <file>` writes a Markdown report (summary, findings, "what to do this week").
- `node_modules`, `.git` and `dist` are always skipped. `--ignore` takes simple globs (`*`, `**`, `?`) matched against the relative path and the file name.
- Files over 2 MB are skipped (`--max-size`). Symlinks are followed only if they resolve inside the scanned root.
- A file whose first lines contain `crypto-inventory: ignore-file` is skipped by the text detectors (PEM keys and certificates are still reported). This repo uses it for its own detector sources. Use it sparingly.
- Exit codes: `0` normally, `2` if any `secret-exposure` or `legacy` finding exists, `1` on usage errors.

## Sample output

Excerpt from running on `test/fixtures` (full report: [`docs/sample-report.md`](docs/sample-report.md)):

```
TIER             KIND                  ALGORITHM      DETAIL                        LOCATION                     NOTE
secret-exposure  private-key-exposure  ec                                           keys/ec-p256.pkcs8.pem:1     private key in scanned tree; rotate it and purge from history (SHA256…
legacy           certificate           rsa            1024 bits                     certs/bundle.pem:13          CN=fake-rsa1024-sha1.example.test; sig=sha1WithRSAEncryption; expires…
watch-ecc        jwt-alg               ES256          P-256                         app/.env:2                   JWS signing algorithm
watch-ecc        tls-config            ecdh-groups    X25519, P-256, P-384          config/nginx.conf:9          nginx: no hybrid PQ group (consider X25519MLKEM768 where supported)
watch-ecc        ssh-config            KexAlgorithms  curve25519-sha256,ecdh-sha2…  config/sshd_config:6         no hybrid PQ kex: add mlkem768x25519-sha256 (OpenSSH >= 9.9) or sntru…
watch-ecc        private-key           ec             P-256                         keys/ec-p256.pkcs8.pem:1     PRIVATE KEY; SHA256:jAhL11XtVS6Uru82y4NQ2cyu7Rizo5YjHjO+cVW3zaM
ok-for-now       certificate           rsa            3072 bits                     certs/rsa3072.crt:1          CN=fake-rsa3072.example.test; sig=sha256WithRSAEncryption; expires 20…
pq-hybrid        tls-config            ecdh-groups    X25519MLKEM768, X25519, P-3…  config/nginx-pq.conf:8       nginx: hybrid PQ group present (X25519MLKEM768)

Scanned 24 files, 51 findings: secret-exposure=5 legacy=7 watch-ecc=23 ok-for-now=8 pq-hybrid=2 info=6
```

## Use in CI (GitHub Actions)

The job fails (exit code 2) when a private key is committed or legacy crypto shows up. The Markdown report is uploaded as an artifact either way.

```yaml
name: crypto-inventory
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - name: Fetch crypto-inventory
        run: git clone --depth 1 https://github.com/Nuprostochuvak/crypto-inventory /tmp/crypto-inventory
      - name: Scan
        run: node /tmp/crypto-inventory/bin/crypto-inventory.js . --md crypto-report.md --ignore 'test/fixtures/**'
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: crypto-inventory-report
          path: crypto-report.md
```

To report without failing the build, append `|| true` to the scan step, or check the JSON output (`--json`) with your own policy.

## Limitations

- **Heuristics.** Code and config detection uses regular expressions. Expect false positives (a curve name in a comment or test) and false negatives (algorithms chosen at runtime, wrapped in helper libraries, or set by library defaults).
- **Defaults are invisible.** If a server relies on its TLS library or OpenSSH defaults, the tool can only say "defaults apply". Check the actual versions (`openssl version`, `sshd -V`) or probe the live endpoint.
- **Only files.** It does not see HSMs, cloud KMS keys, keys inside databases or secrets managers, vendor appliances, or what clients and partners negotiate.
- **Not parsed:** encrypted PEM keys (reported without algorithm details), PKCS#12/JKS contents, PGP keys, Windows certificate stores, binary formats other than DER certificates.
- **Not a security guarantee.** A clean report does not mean a system is safe, and a `watch-ecc` finding does not mean it is broken. Use it as the start of an inventory, not as the end of one.

## Development

```sh
npm test               # node --test test/*.test.js
npm run fixtures       # regenerate fake keys/certs (certs need openssl)
npm run sample-report  # rebuild docs/sample-report.md
```

All keys and certificates under `test/fixtures/` are **fake test keys** generated for this repository. See [`test/fixtures/README.md`](test/fixtures/README.md).

## License

MIT. Copyright (c) 2026 Valerij Tykhonov. See [LICENSE](LICENSE).
