---
name: crypto-inventory
description: "Inventory cryptography and judge it honestly: where keys, certificates, TLS/SSH settings, JWT algorithms and crypto API calls live in a repo, a container image or on live endpoints; post-quantum readiness (hybrid X25519MLKEM768), Chrome's P-256 CA distrust (2027-03-15), crypto misuse (disabled TLS verification, ECB, static IVs, weak PBKDF2, unpinned JWT algorithms), CBOM and SARIF. Use when someone asks about crypto inventory, PQC or quantum readiness, CBOM, certificates, the NSA advisory, ECC/P-256 exposure, or wants a repo or service checked for cryptographic risk."
---

# crypto-inventory

The `crypto-inventory` MCP server gives you these tools:

| Tool | Use it for |
|---|---|
| `scan_path` | a repository, directory or file |
| `scan_image` | a container image (`docker save` tar, OCI tar, rootfs tar.gz or directory) |
| `check_tls_host` | a live HTTPS endpoint: served chain (P-256 CA keys) and hybrid PQ support |
| `check_ssh_host` | a live SSH server: key exchange and host key algorithms |
| `check_oidc` | an identity provider: token signing algorithms and JWKS keys |
| `write_cbom` | a CycloneDX 1.6 CBOM file |
| `explain` | what a tier or rule means and where it comes from |

Without the MCP server, run the CLI: `npx github:Nuprostochuvak/crypto-inventory <path> [--host h] [--ssh h] [--oidc issuer] [--image tar] [--prod-only] [--html report.html] [--cbom cbom.json] [--sarif out.sarif]`.

Only scan what the person owns or is allowed to assess. Live checks are passive (TLS/SSH handshakes, two public OIDC GETs), but they still touch someone's server.

## Workflow

1. **Scope.** Ask what is in scope only if it is unclear. Prefer `prod_only: true` for a first look: tests, examples, docs and vendored code are counted but are not the person's production crypto.
2. **Scan.** Run the matching tool(s). For a service, combine `scan_path` on the repo, `scan_image` on its image and `check_tls_host` on its endpoint: each sees something the others cannot (code, runtime defaults, what is actually served).
3. **Triage before reporting.** Apply the gate below to every `secret-exposure` and `legacy` finding you are about to present. Read the code around the finding first.
4. **Report.** Lead with the 3–5 findings that matter, each with location, why it matters, the fix, and the source. Then the tier counts and the readiness score. Say what the scan could not see.

## Triage gate (one "no" = do not present it as a problem)

1. **Is it production?** Path context is `code` or `live`, and the code is not a test helper, fixture, example or generated file.
2. **Is it real?** A real key or secret, not a placeholder; a misuse on a path that executes, not dead code.
3. **Is the claim correct for this code?** E.g. `jwt.verify` without `algorithms` is only a problem if the key type allows confusion; `verify=False` in a script that only talks to localhost is lower risk.
4. **Does it matter for what it protects?** Session tokens that live 15 minutes are not "harvest now, decrypt later" material; signed releases and long-lived data are.
5. **Can you name the fix?** If you cannot, present it as a question for the owner, not as a finding.

Findings that fail the gate go in a short "checked and dismissed" list with one reason each. Never inflate: a scanner finding is a candidate, not a verdict.

## What the tiers mean

- `secret-exposure`: private key or secret in the tree. Rotate it first, then remove it from history.
- `legacy`: broken or deprecated today (RSA-1024, SHA-1 signatures, ECB, disabled TLS verification, BN254, P-256 intermediate CAs after Chrome's date). Fix regardless of quantum news.
- `watch-ecc`: on the NSA 2026-12 inventory list (P-256, Ed25519, ES256...). Inventory and plan a swap path; not an emergency.
- `ok-for-now`: classical but not on the list (P-384, RSA-3072+).
- `pq-hybrid`: hybrid post-quantum key exchange is on. Good, often by default (Go 1.24+ with a `go 1.24` line, OpenSSL 3.5+, Caddy 2.10+).
- `pq-other`: ML-KEM / ML-DSA / SLH-DSA used directly.
- `info`: context only (dependencies are evidence, not proof).

## Things people get wrong

- "We have no post-quantum crypto" is often false: check the Go `go` line, the OpenSSL version in the image and the CDN before planning a rewrite. An explicit `CurvePreferences` list or `tlsmlkem=0` switches it off.
- Chrome's P-256 rule is about CA keys in the chain, not the site's own key. Over 99% of affected certificates expire before the date anyway; the risk is long-lived or pinned chains.
- A `toolchain go1.25` line does not change TLS defaults; the `go` line does.
- Labs have not said which cryptography is weak. Do not claim P-256 is broken.

## Optional LLM triage in CI

`--triage` (needs `ANTHROPIC_API_KEY`) runs the same gate per finding with a self-check pass and redacts code before sending. `--fix-out fixes.patch` writes fixes that were re-scanned and verified. Use them for batches; in a conversation, apply the gate yourself.
