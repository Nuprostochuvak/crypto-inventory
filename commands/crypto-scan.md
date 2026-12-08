---
name: crypto-scan
description: "Crypto inventory of a repo, image or endpoint with honest triage. Usage: /crypto-scan [path | host | ssh://host | image.tar]"
---

# /crypto-scan

Use the `crypto-inventory` skill.

Target: `$ARGUMENTS` (default: the current repository).

- A path or directory → `scan_path` with `prod_only: true`, then the same without it if the person wants the full picture.
- A hostname or URL → `check_tls_host`; if it looks like an identity provider, also `check_oidc`.
- `ssh://host` → `check_ssh_host`.
- A `.tar` / `.tar.gz` → `scan_image`.

Apply the triage gate from the skill before presenting any `secret-exposure` or `legacy` finding. Finish with: the top findings with fixes, tier counts, readiness score, what the scan could not see, and one concrete next step.
