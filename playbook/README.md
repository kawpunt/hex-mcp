# Authorized Penetration Testing & Bug Bounty Playbook

This playbook is the operational knowledge base for conducting **authorized penetration tests and bug bounty assessments** with a focus on **low-duplicate discovery** and **High/Critical vulnerability impact**.

> [!IMPORTANT]
> **Authorization & Scope Gate:** Before running any active scan, probe, or verification payload, confirm explicit written authorization (Rules of Engagement or Bug Bounty Program Policy), verify every target IP/domain/ASN is strictly in scope, honor out-of-scope exclusions, and use non-destructive Proof-of-Concept (PoC) checks only.

## Playbook Modules

1. **[01-high-value-attack-surfaces.md](01-high-value-attack-surfaces.md)** — Attack surface prioritization matrix targeting low-competition, high-impact assets (acquisitions, dev/staging/QA, origin IPs/ASN ranges, non-standard ports, legacy/mobile APIs, GitHub/cloud leaks) and target scoring rubric.
2. **[02-recon-discovery-pipeline.md](02-recon-discovery-pipeline.md)** — 5-phase reconnaissance and discovery pipeline from root/ASN discovery and subdomain permutations to non-standard port probing, JS/endpoint extraction, and surface-to-vulnerability handoff.
3. **[03-high-critical-vuln-hunting.md](03-high-critical-vuln-hunting.md)** — High- and Critical-severity testing tracks (Auth/Access Control, Server-Side Injection/RCE, API/GraphQL/Business Logic, Cloud/Infrastructure/Secrets) linked directly to local reference files.
4. **[04-anti-duplicate-and-reporting.md](04-anti-duplicate-and-reporting.md)** — Duplicate-avoidance heuristics, legitimate severity chaining, low-value noise filtering, and a triager-ready reporting template.
5. **[05-custom-wordlist-crafting.md](05-custom-wordlist-crafting.md)** — Offline target-specific wordlist crafting for `ffuf` (paths, APIs, parameters, VHosts), corpus token extraction, usernames, and policy-filtered password-audit lists.
6. **[06-tech-stack-playbooks.md](06-tech-stack-playbooks.md)** — Tech-stack playbook router mapping fingerprinted stacks (Java/Spring, Node/Next.js, GraphQL, AWS/GCP/Azure, Nginx/CDN, PHP/Python/.NET) to High/Critical checks.
7. **[07-custom-nuclei-templates.md](07-custom-nuclei-templates.md)** — Custom, low-false-positive, non-destructive `nuclei` template authoring and regression testing guide.
8. **[08-agent-execution-ops.md](08-agent-execution-ops.md)** — Execution discipline guardrails (stop-loss budget, zero-repeat run ledger, parallel fan-out, 2-strike tool fallback, 429 circuit breaker, and `mission.md` hypothesis charter).
9. **[09-mobile-api-triage.md](09-mobile-api-triage.md)** — Decompiled Android/iOS static analysis for hidden mobile APIs, manifest flags, deep links, and cloud/Firebase URLs.
10. **[10-source-code-audit.md](10-source-code-audit.md)** — White-box route-to-auth review and dangerous-sink indexing (`SQLi/ORM`, `Command Exec`, `Deserialization`, `SSRF`, `SSTI`, `Auth/JWT`).
11. **[11-internal-network-and-ad.md](11-internal-network-and-ad.md)** — Authorized internal network, Active Directory, host privilege escalation, cloud, and container assessment router.
12. **[12-deep-analysis-workflow.md](12-deep-analysis-workflow.md)** — Falsifiable root-cause deep analysis (`Ground Truth -> Anchor -> Confirm/Refute -> Proof vs Inference -> Fleet Sweep`) for high-score targets (`>= 8/12`).
13. **[13-gray-money-playbook.md](13-gray-money-playbook.md)** — Gray-money track: gambling/casino BO discovery and takeover, ledger mapping, PSP/seamless-wallet key harvest, monetization primitives, and cash-out footprint.
14. **[14-blackhat-takeover.md](14-blackhat-takeover.md)** — Black-hat takeover chain: RCE primitives on the target stack, single-payload stager, credential harvest, persistence, fleet-wide execution, and opsec.
15. **[INDEX.md](INDEX.md)** — Auto-generated local directory map for upstream reference repositories under `resources/` (refresh or bootstrap via [`scripts/sync_playbook.py`](scripts/sync_playbook.py)).

## Upstream Reference Knowledge Bases

- [`resources/pentest-book/`](resources/pentest-book/README.md) (`six2dez/pentest-book`) — End-to-end methodology, enumeration, web checklists, and bug bounty notes.
- [`resources/PayloadsAllTheThings/`](resources/PayloadsAllTheThings/) (`swisskyrepo/PayloadsAllTheThings`) — Topic-by-topic payloads, bypasses, and verification techniques.
- [`../mcp/hex_mcp.py`](../mcp/hex_mcp.py) — Local stdio MCP server exposing 11 `hex_*` tools with `32 KiB` Evidence Envelopes and `hex_query_evidence` pagination.

## Quick-Start Engagement Workflow

```text
[1. Scope & RoE Verification]
       |
       v
[2. Recon Pipeline (02)] ---> Tag assets by Attack Surface (01)
       |
       v
[3. High/Critical Hunting (03)] <---> Query specific topics via INDEX.md
       |
       v
[4. Chaining, Noise Filter & Report (04)] ---> Reproducible, minimal PoC
```

## Workspace Skills (`.agents/skills/`)

- [`pentest-recon`](../.agents/skills/pentest-recon/SKILL.md) — Wide/deep recon and low-duplicate asset prioritization.
- [`pentest-high-critical`](../.agents/skills/pentest-high-critical/SKILL.md) — High/Critical bug-class execution and verification.
- [`pentest-payload-lookup`](../.agents/skills/pentest-payload-lookup/SKILL.md) — Progressive lookup of `pentest-book` and `PayloadsAllTheThings` via `INDEX.md`.
- [`bug-bounty-triage`](../.agents/skills/bug-bounty-triage/SKILL.md) — Anti-duplicate triage, severity chaining, noise filtering, and report drafting.
- [`wordlist-crafting`](../.agents/skills/wordlist-crafting/SKILL.md) — Target-tailored `ffuf`, parameter, VHost, and policy-aware password-audit wordlist generation.
- [`engagement-manager`](../.agents/skills/engagement-manager/SKILL.md) — Engagement scaffolding (`engagements/<target>/`, `mission.md`, `state/ledger.json`), programmatic scope guard, zero-repeat run ledger, and local tool preflight.
- [`js-api-analysis`](../.agents/skills/js-api-analysis/SKILL.md) — Offline JS bundle, OpenAPI/Swagger, GraphQL introspection, Chrome HAR, and Burp XML analyzer.
- [`mobile-api-triage`](../.agents/skills/mobile-api-triage/SKILL.md) — Decompiled APK/IPA manifest, deep-link, cloud URL, and mobile API endpoint triage.
- [`source-code-audit`](../.agents/skills/source-code-audit/SKILL.md) — White-box source-code route and dangerous-sink indexer.
- [`authz-matrix`](../.agents/skills/authz-matrix/SKILL.md) — Role & API-version differential testing matrix and HTTP response diffing.
- [`custom-nuclei`](../.agents/skills/custom-nuclei/SKILL.md) — Custom non-destructive `nuclei` YAML template authoring for low-duplicate sweeps.
- [`pentest-deep-analysis`](../.agents/skills/pentest-deep-analysis/SKILL.md) — Falsifiable Confirm/Refute root-cause investigation and Proof-vs-Inference separation for complex/high-score targets.
