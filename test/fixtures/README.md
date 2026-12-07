# Test fixtures: FAKE keys and configs

Everything in this directory is **fake test data** for crypto-inventory's test suite.

- All private keys, public keys and certificates were generated locally by
  `node scripts/make-fixtures.js` (keys via `node:crypto`; certificates via `openssl` when available)
  and are not used anywhere. Host names use the reserved `.test` / `example.test` domains.
- The private keys are committed **on purpose** so the scanner has something to flag as
  `secret-exposure`. Do not reuse them for anything.
- `config/` and `app/` contain small sample nginx, Caddy, HAProxy, OpenSSH, `.env`, YAML, TypeScript,
  Python and Go files that exercise each detector. They are not runnable applications.

Regenerate with `npm run fixtures` (tests expect the same algorithms/sizes, not the same key bytes).
