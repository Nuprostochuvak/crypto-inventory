# Crypto inventory report

Scanned `test/fixtures`: 26 files, 53 findings. Generated 2026-12-07 by crypto-inventory.

## Summary

| Tier | Count | Meaning |
|---|---:|---|
| secret-exposure | 5 | Private key material in the scanned tree. Rotate the key and remove it from history. |
| legacy | 7 | Weak by today's standards regardless of quantum news. Replace. |
| watch-ecc | 24 | On the NSA Dec 2026 inventory list (ECC other than P-384/P-521, plus EdDSA); also named in an unconfirmed claim of a classical attack. Inventory it; plan a swap path. |
| ok-for-now | 8 | Not on the NSA inventory list. Still quantum-vulnerable long term; keep it swappable. |
| pq-hybrid | 3 | Hybrid post-quantum key exchange configured. Good. |
| pq-other | 0 | Post-quantum primitive (ML-KEM, ML-DSA, SLH-DSA) used directly. Good, but not by itself a hybrid key exchange. |
| info | 6 | Context only. |

## Findings

| Tier | Kind | Algorithm | Detail | Location | Path | Note |
|---|---|---|---|---|---|---|
| secret-exposure | private-key-exposure | ec |  | `keys/ec-p256.pkcs8.pem:1` | code | private key in scanned tree; rotate it and purge from history (SHA256:jAhL11XtVS6Uru82y4NQ2cyu7Rizo5YjHjO+cVW3zaM) |
| secret-exposure | private-key-exposure | ec |  | `keys/ec-p384.sec1.pem:1` | code | private key in scanned tree; rotate it and purge from history (SHA256:AiOIHMMUEfZZKzRWbGi4xriIQ487+oZUOT8EMKOsn/Y) |
| secret-exposure | private-key-exposure | ed25519 |  | `keys/ed25519.pkcs8.pem:1` | code | private key in scanned tree; rotate it and purge from history (SHA256:sjcVwKol5lud6TkQXrTh5MRIxi1G1EWqKCYlekCRr8s) |
| secret-exposure | private-key-exposure | rsa |  | `keys/rsa1024.pkcs1.pem:1` | code | private key in scanned tree; rotate it and purge from history (SHA256:j10/q+XTv5OeJPxPztr0Lor0tHL2VPYPuuM8vpa3pFQ) |
| secret-exposure | private-key-exposure | ed25519 |  | `ssh/id_ed25519:1` | code | private key in scanned tree; rotate it and purge from history (SHA256:nc9SPShleJZEnaP0K3HjMmXfXXFLn3n+WzUQBVbddQM) |
| legacy | code | rsa | 1024 bits | `app/auth.ts:12` | code | generateKeyPair('rsa') |
| legacy | certificate | rsa | 1024 bits | `certs/bundle.pem:13` | code | CN=fake-rsa1024-sha1.example.test; sig=sha1WithRSAEncryption; expires 2036-12-04; sha256 3C:C8:2D:ED:1A:86:1C:F4... |
| legacy | tls-config | tls-ciphers | ECDHE-ECDSA-AES128-GCM-SHA256:DES-CBC3-SHA | `config/haproxy.cfg:4` | code | weak cipher (RC4/3DES/EXPORT/NULL/MD5) allowed |
| legacy | tls-config | tls-protocols | TLSv1.0 | `config/haproxy.cfg:6` | code | TLS versions enabled (< 1.2 is legacy) |
| legacy | tls-config | tls-protocols | TLSv1 TLSv1.1 TLSv1.2 | `config/nginx.conf:7` | code | TLS versions enabled (< 1.2 is legacy) |
| legacy | private-key | rsa | 1024 bits | `keys/rsa1024.pkcs1.pem:1` | code | RSA PRIVATE KEY; SHA256:j10/q+XTv5OeJPxPztr0Lor0tHL2VPYPuuM8vpa3pFQ |
| legacy | ssh-public-key | rsa | 1024 bits | `ssh/authorized_keys:3` | code | ssh-rsa SHA256:R/2dABjRgmS0X1yxmLvGZC+6mJBNsFHSOOALG8jBWEI |
| watch-ecc | jwt-alg | ES256 | P-256 | `app/.env:2` | code | JWS signing algorithm |
| watch-ecc | jwt-alg | ES256 | P-256 | `app/auth.ts:6` | code | JWS signing algorithm |
| watch-ecc | code | ec | P-256 | `app/auth.ts:11` | code | generateKeyPair('ec') |
| watch-ecc | tls-config | ecdh-groups | X25519, P-256 | `app/auth.ts:19` | code | node tls ecdhCurve: no hybrid PQ group (consider X25519MLKEM768 where supported) |
| watch-ecc | code | ec | P-256 | `app/keys.py:5` | code | ec.SECP256R1 |
| watch-ecc | code | ed25519 | Ed25519 | `app/keys.py:7` | code | Ed25519PrivateKey |
| watch-ecc | code | ec | P-256 | `app/main.go:12` | code | elliptic.P256() |
| watch-ecc | code | ed25519 | Ed25519 | `app/main.go:13` | code | ed25519.GenerateKey |
| watch-ecc | certificate | ec | P-256 | `certs/p256-selfsigned.crt:1` | code | CN=fake-p256.example.test; sig=ecdsa-with-SHA256; expires 2036-12-04; sha256 2B:58:2E:DA:A7:D8:E5:0C... |
| watch-ecc | certificate | ec | P-256 | `certs/p256.der` | code | CN=fake-p256.example.test; sig=ecdsa-with-SHA256; expires 2036-12-04; sha256 2B:58:2E:DA:A7:D8:E5:0C... |
| watch-ecc | tls-config | ecdh-groups | X25519, P-256 | `config/Caddyfile:5` | code | caddy/haproxy: no hybrid PQ group (consider X25519MLKEM768 where supported) |
| watch-ecc | tls-config | ecdh-groups | X25519, P-256 | `config/haproxy.cfg:3` | code | haproxy/openssl: no hybrid PQ group (consider X25519MLKEM768 where supported) |
| watch-ecc | tls-config | ecdh-groups | P-256, X25519 | `config/k8s/traefik.yml:5` | code | traefik: no hybrid PQ group (consider X25519MLKEM768 where supported) |
| watch-ecc | tls-config | ecdh-groups | X25519, P-256, P-384 | `config/nginx.conf:9` | code | nginx: no hybrid PQ group (consider X25519MLKEM768 where supported) |
| watch-ecc | ssh-config | host-key-file | /etc/ssh/ssh_host_ed25519_key | `config/sshd_config:3` | code | host key file referenced (algorithm inferred from file name) |
| watch-ecc | ssh-config | host-key-file | /etc/ssh/ssh_host_ecdsa_key | `config/sshd_config:4` | code | host key file referenced (algorithm inferred from file name) |
| watch-ecc | ssh-config | KexAlgorithms | curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256 | `config/sshd_config:6` | code | no hybrid PQ kex: add mlkem768x25519-sha256 (OpenSSH >= 9.9) or sntrup761x25519-sha512 (>= 9.0) |
| watch-ecc | ssh-config | HostKeyAlgorithms | ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512 | `config/sshd_config:7` | code | host/user key algorithms accepted |
| watch-ecc | ssh-config | PubkeyAcceptedAlgorithms | ssh-ed25519,rsa-sha2-512,rsa-sha2-256 | `config/sshd_config:8` | code | host/user key algorithms accepted |
| watch-ecc | private-key | ec | P-256 | `keys/ec-p256.pkcs8.pem:1` | code | PRIVATE KEY; SHA256:jAhL11XtVS6Uru82y4NQ2cyu7Rizo5YjHjO+cVW3zaM |
| watch-ecc | private-key | ed25519 | Ed25519 | `keys/ed25519.pkcs8.pem:1` | code | PRIVATE KEY; SHA256:sjcVwKol5lud6TkQXrTh5MRIxi1G1EWqKCYlekCRr8s |
| watch-ecc | ssh-public-key | ecdsa | P-256 | `ssh/authorized_keys:1` | code | ecdsa-sha2-nistp256 SHA256:NJeXWh1QhPMehSvIrf2hWdX2YzHl0bkulN8jZzOHSeo |
| watch-ecc | private-key | ed25519 | Ed25519 | `ssh/id_ed25519:1` | code | OpenSSH ssh-ed25519; SHA256:nc9SPShleJZEnaP0K3HjMmXfXXFLn3n+WzUQBVbddQM |
| watch-ecc | ssh-public-key | ed25519 | Ed25519 | `ssh/id_ed25519.pub:1` | code | ssh-ed25519 SHA256:nc9SPShleJZEnaP0K3HjMmXfXXFLn3n+WzUQBVbddQM |
| ok-for-now | code | ec | P-384 | `app/keys.py:6` | code | ec.SECP384R1 |
| ok-for-now | code | rsa | 3072 bits | `app/keys.py:8` | code | rsa.generate_private_key |
| ok-for-now | certificate | ec | P-384 | `certs/bundle.pem:1` | code | CN=fake-p384.example.test; sig=ecdsa-with-SHA384; expires 2036-12-04; sha256 4E:87:E4:CD:15:27:54:AB... |
| ok-for-now | certificate | rsa | 3072 bits | `certs/rsa3072.crt:1` | code | CN=fake-rsa3072.example.test; sig=sha256WithRSAEncryption; expires 2036-12-04; sha256 50:AF:70:9D:9C:8A:86:A5... |
| ok-for-now | ssh-config | host-key-file | /etc/ssh/ssh_host_rsa_key | `config/sshd_config:5` | code | host key file referenced (algorithm inferred from file name) |
| ok-for-now | private-key | ec | P-384 | `keys/ec-p384.sec1.pem:1` | code | EC PRIVATE KEY; SHA256:AiOIHMMUEfZZKzRWbGi4xriIQ487+oZUOT8EMKOsn/Y |
| ok-for-now | public-key | rsa | 3072 bits | `keys/rsa3072.pub.pem:1` | code | SHA256:Z4prR1Iv0uVsLQA4GKxnU2uepfgbhqiNlXJt7QG/8UQ |
| ok-for-now | ssh-public-key | rsa | 3072 bits | `ssh/authorized_keys:2` | code | ssh-rsa SHA256:UOHTM9O96r9iML+HML7938RXraYsT7yvewUFmSlmDg0 |
| pq-hybrid | tls-config | ecdh-groups | X25519MLKEM768, X25519, P-256 | `config/k8s/envoy-gateway.yaml:8` | code | envoy-gateway: hybrid PQ group present (X25519MLKEM768) |
| pq-hybrid | tls-config | ecdh-groups | X25519MLKEM768, X25519, P-384 | `config/nginx-pq.conf:8` | code | nginx: hybrid PQ group present (X25519MLKEM768) |
| pq-hybrid | ssh-config | KexAlgorithms | mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256 | `config/ssh_config:3` | code | hybrid PQ kex present (mlkem768x25519-sha256, sntrup761x25519-sha512) |
| info | tls-config | tls-protocols | TLSv1.2 | `app/auth.ts:19` | code | node tls option |
| info | jwt-alg | RS256 | RSA (size from key) | `app/config.yaml:4` | code | JWS signing algorithm |
| info | jwt-alg | HS256 | hmac | `app/config.yaml:6` | code | symmetric HMAC; not affected by ECC news (check secret length) |
| info | tls-config | tls-protocols | tls1.2 tls1.3 | `config/Caddyfile:4` | code | TLS versions enabled (< 1.2 is legacy) |
| info | tls-config | tls-protocols | TLSv1.3 | `config/nginx-pq.conf:7` | code | TLS versions enabled (< 1.2 is legacy) |
| info | tls-config | tls-ciphers | HIGH:!aNULL:!MD5 | `config/nginx.conf:8` | code | cipher list |

## What to do this week

1. **Inventory.** Keep this report; re-run it in CI so new keys, certs and algorithm choices show up in review. Extend it with what a file scan cannot see (HSMs, cloud KMS, vendor appliances, partner integrations).
2. **Turn on hybrid key exchange where supported.** TLS: add `X25519MLKEM768` to the group list (OpenSSL 3.5+, BoringSSL, recent Go/Node). SSH: prefer `mlkem768x25519-sha256` (OpenSSH 9.9+) or `sntrup761x25519-sha512` (9.0+).
3. **Rank keys by data shelf life.** Key exchange protecting data that must stay secret for years ("harvest now, decrypt later") goes first; short-lived signatures and session tokens can follow.
4. **Make algorithm swaps a config change.** Move algorithm names, curves and key sizes out of code into config, support key rotation and multiple accepted algorithms (e.g. JWKS with several keys), so a future swap is a deploy, not a rewrite.
5. **Fix the boring stuff first.** Rotate any committed private keys (`secret-exposure`) and remove `legacy` crypto (RSA < 2048, SHA-1, TLS < 1.2): those are real risks today, independent of any ECC news.

_Heuristic scan. Findings can be false positives or miss things; this is not a security guarantee._
