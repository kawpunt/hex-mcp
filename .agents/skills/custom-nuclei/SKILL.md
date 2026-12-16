---
name: custom-nuclei
description: >-
  Use when authoring custom, low-false-positive, non-destructive nuclei YAML
  templates for unique acquisition stacks, staging exposures, internal API specs,
  or patch-regression checks across wide-scope targets.
---

# Custom `nuclei` Template Authoring Skill

Replace noisy stock templates with surgical custom YAML checks for newly fingerprinted patterns and patch regressions.

## Required Reading

1. [07-custom-nuclei-templates.md](../../../playbook/07-custom-nuclei-templates.md) — Template skeleton, matcher discipline, and safe execution flags.
2. [06-tech-stack-playbooks.md](../../../playbook/06-tech-stack-playbooks.md) — Stack-specific exposure targets.

## Workflow

1. **Preflight:** Confirm `nuclei` is installed via `preflight`; filter target URLs through `check-scope` only when the list is large. Try public CVE templates (`nuclei -t cves/` or the version-matched template) before writing a custom one.
2. **Author Strict Matchers:** Require `matchers-condition: and` combining HTTP status code + `Content-Type` header + multiple unique body tokens so SPA catch-all `200 OK` pages never trigger false positives.
3. **Keep Probes Read-Only:** Use `GET` / `HEAD` or benign non-destructive checks inside wide-scope templates.
4. **Dry-Run & Rate-Limit:** Test on one known host with `-debug` first, then run with explicit `-rl`, `-c`, and program header `-H`:
   ```bash
   nuclei -l engagements/<target>/recon/in_scope_urls.txt \
     -t engagements/<target>/custom-templates/ -rl 25 -c 5 -H "X-Bug-Bounty: <handle>"
   ```

## Verification

- Validate template syntax (`nuclei -validate -t <template.yaml>`) and confirm zero false positives on negative control hosts before wide execution.
