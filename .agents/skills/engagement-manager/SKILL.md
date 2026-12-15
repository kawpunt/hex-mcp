---
name: engagement-manager
description: >-
  Use when starting a new authorized engagement or bug bounty target, scaffolding
  an engagement workspace (scope.json, recon, findings, evidence), filtering URLs
  or subdomains against in-scope/out-of-scope rules, or checking which local CLI
  security tools are installed on this machine.
---

# Engagement Manager & Scope Guard Skill

Maintain persistent per-target state under `engagements/<target>/`, enforce program scope programmatically before active tools run, and check available CLI binaries up front.

## Required Reading

1. [01-high-value-attack-surfaces.md](../../../playbook/01-high-value-attack-surfaces.md) — Target scoring rubric (`0–12`) to populate `targets.md`.
2. [02-recon-discovery-pipeline.md](../../../playbook/02-recon-discovery-pipeline.md) — Recon outputs to save under `engagements/<target>/recon/`.
3. [08-agent-execution-ops.md](../../../playbook/08-agent-execution-ops.md) — Stop-loss budget, zero-repeat run ledger, 2-strike fallback, and 429 circuit breakers.

## Workflow

1. **Tool Preflight:** Run [`scripts/engagement_cli.py`](./scripts/engagement_cli.py) `preflight` before recommending external CLI commands so you only invoke tools actually installed on the host.
2. **Initialize Workspace:** Scaffold `engagements/<target>/` with explicit `in_scope` / `out_of_scope` rules, `--rate-limit`, and `--header`:
   ```bash
   python .agents/skills/engagement-manager/scripts/engagement_cli.py init \
     --name acme-corp --in-scope "*.acme.com,203.0.113.0/24" \
     --out-of-scope "status.acme.com,blog.acme.com" --rate-limit 30 --header "X-Bug-Bounty: researcher"
   ```
3. **Programmatic Scope Filter (Before Any Active Probe):** Validate single hosts or filter discovered subdomain/URL lists before passing them to `httpx`, `naabu`, `ffuf`, or `nuclei`:
   ```bash
   python .agents/skills/engagement-manager/scripts/engagement_cli.py check-scope \
     --scope engagements/acme-corp/scope.json --input out/subs_resolved.txt \
     --output-in engagements/acme-corp/recon/in_scope_subs.txt \
     --output-out engagements/acme-corp/recon/out_of_scope_subs.txt
   ```
   - Note: `*.example.com` matches subdomains (`a.example.com`, `a.b.example.com`); include `example.com` explicitly if the apex domain is also in scope. Out-of-scope rules always override in-scope rules.
4. **Single-Hypothesis Charter (`mission.md`) & Zero-Repeat Ledger:** Maintain 1 active hypothesis in `engagements/<target>/mission.md`. Before running any active probe or external dork, check and record runs in `state/ledger.json`:
   ```bash
   python .agents/skills/engagement-manager/scripts/engagement_cli.py ledger check \
     --engagement engagements/acme-corp --key "ffuf:api-stg:paths-v1" --source "ffuf"
   python .agents/skills/engagement-manager/scripts/engagement_cli.py ledger record \
     --engagement engagements/acme-corp --key "ffuf:api-stg:paths-v1" \
     --target "https://api-stg.acme.com" --phase "fuzz" --status empty --hits 0
   python .agents/skills/engagement-manager/scripts/engagement_cli.py ledger disable-source \
     --engagement engagements/acme-corp --source "grep.app" --reason "429 x2"
   ```

## Verification

- Confirm `scope.json`, `targets.md`, `mission.md`, and `state/ledger.json` exist inside `engagements/<target>/`.
- Confirm `check-scope` returns exit code `2` for excluded assets and `0` for valid in-scope assets, and `ledger check` returns `2` (`ALREADY_RUN`) / `3` (`SOURCE_DISABLED`) as expected.
