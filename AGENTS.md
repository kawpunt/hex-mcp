---
description: Workspace rules for authorized penetration testing, bug bounty hunting, and playbook-driven execution.
---

# Authorized Pentest & Bug Bounty Agent Rules

This workspace contains an operational security playbook and local knowledge bases (`six2dez/pentest-book` and `swisskyrepo/PayloadsAllTheThings`). Follow these rules on every engagement.

## 1. Authorization & Scope Gate (Mandatory First Step)

Before running any active scan, probe, or verification payload:
- Confirm explicit written authorization (Rules of Engagement or Bug Bounty Program Policy).
- Verify every target domain, subdomain, acquisition, ASN/IP range, and port is explicitly **in scope** and check all out-of-scope exclusions.
- Honor program rate limits, custom headers, and testing restrictions.
- Use minimal, non-destructive Proof-of-Concept (PoC) checks only. Never destroy/modify customer data, exfiltrate real PII, or cause Denial of Service.

## 2. Mandatory Playbook Consultation

Do not improvise generic checklists when this workspace's playbook covers the task:
1. Start with [playbook/README.md](playbook/README.md) to orient the engagement workflow.
2. Read the phase-specific playbook before acting:
   - Attack surface selection & scoring -> [playbook/01-high-value-attack-surfaces.md](playbook/01-high-value-attack-surfaces.md)
   - Recon & discovery pipeline -> [playbook/02-recon-discovery-pipeline.md](playbook/02-recon-discovery-pipeline.md)
   - High/Critical vulnerability testing -> [playbook/03-high-critical-vuln-hunting.md](playbook/03-high-critical-vuln-hunting.md)
   - Duplicate avoidance, chaining & reporting -> [playbook/04-anti-duplicate-and-reporting.md](playbook/04-anti-duplicate-and-reporting.md)
   - Custom wordlist crafting (ffuf, params, vhosts, password audit) -> [playbook/05-custom-wordlist-crafting.md](playbook/05-custom-wordlist-crafting.md)
   - Tech-stack playbook router (Spring, Next.js, GraphQL, Cloud, Proxy) -> [playbook/06-tech-stack-playbooks.md](playbook/06-tech-stack-playbooks.md)
   - Custom `nuclei` templates & patch-regression checks -> [playbook/07-custom-nuclei-templates.md](playbook/07-custom-nuclei-templates.md)
   - Execution discipline (stop-loss, run ledger, parallel fan-out, 2-strike fallback, 429 breaker) -> [playbook/08-agent-execution-ops.md](playbook/08-agent-execution-ops.md)
   - Mobile/APK static triage (Android/iOS hidden APIs, manifests) -> [playbook/09-mobile-api-triage.md](playbook/09-mobile-api-triage.md)
   - White-box source-code audit (route->auth, dangerous sinks) -> [playbook/10-source-code-audit.md](playbook/10-source-code-audit.md)
   - Internal network, Active Directory, Cloud & Container router -> [playbook/11-internal-network-and-ad.md](playbook/11-internal-network-and-ad.md)
   - Deep root-cause analysis (facts -> anchor -> confirm/refute -> proof vs inference) -> [playbook/12-deep-analysis-workflow.md](playbook/12-deep-analysis-workflow.md)
3. When looking up payloads, filter bypasses, or checklists, consult [playbook/INDEX.md](playbook/INDEX.md) first and read only the specific topic files under `playbook/resources/pentest-book/` or `playbook/resources/PayloadsAllTheThings/` (progressive disclosure—never bulk-read entire repositories). Keep local resources and `INDEX.md` refreshed with [playbook/scripts/sync_playbook.py](playbook/scripts/sync_playbook.py).
4. Persist per-target scope, recon outputs, and findings under `engagements/<target>/` via `engagement-manager` (`scope.json` + `check-scope` before active probing).

## 3. Workspace Skill Routing

Activate the matching skill under `.agents/skills/` for each phase:

| Engagement Phase / Task | Skill | Primary Reference |
| :--- | :--- | :--- |
| Recon, ASN/origin/subdomain/port/JS discovery | [`pentest-recon`](.agents/skills/pentest-recon/SKILL.md) | [02-recon-discovery-pipeline.md](playbook/02-recon-discovery-pipeline.md) |
| Testing High/Critical bug classes | [`pentest-high-critical`](.agents/skills/pentest-high-critical/SKILL.md) | [03-high-critical-vuln-hunting.md](playbook/03-high-critical-vuln-hunting.md) |
| Looking up payloads, bypasses, checklists | [`pentest-payload-lookup`](.agents/skills/pentest-payload-lookup/SKILL.md) | [INDEX.md](playbook/INDEX.md) |
| Duplicate avoidance, chaining, noise filter, reporting | [`bug-bounty-triage`](.agents/skills/bug-bounty-triage/SKILL.md) | [04-anti-duplicate-and-reporting.md](playbook/04-anti-duplicate-and-reporting.md) |
| Custom wordlist crafting (ffuf, params, vhosts, password audit) | [`wordlist-crafting`](.agents/skills/wordlist-crafting/SKILL.md) | [05-custom-wordlist-crafting.md](playbook/05-custom-wordlist-crafting.md) |
| Engagement workspace, scope validation, tool preflight | [`engagement-manager`](.agents/skills/engagement-manager/SKILL.md) | [01-high-value-attack-surfaces.md](playbook/01-high-value-attack-surfaces.md) |
| Offline JS bundle, OpenAPI/Swagger, GraphQL, HAR & Burp triage | [`js-api-analysis`](.agents/skills/js-api-analysis/SKILL.md) | [06-tech-stack-playbooks.md](playbook/06-tech-stack-playbooks.md) |
| Mobile/APK/IPA static endpoint & manifest triage | [`mobile-api-triage`](.agents/skills/mobile-api-triage/SKILL.md) | [09-mobile-api-triage.md](playbook/09-mobile-api-triage.md) |
| White-box source-code route & sink indexing | [`source-code-audit`](.agents/skills/source-code-audit/SKILL.md) | [10-source-code-audit.md](playbook/10-source-code-audit.md) |
| Role/API-version authz matrix & response diffing | [`authz-matrix`](.agents/skills/authz-matrix/SKILL.md) | [03-high-critical-vuln-hunting.md](playbook/03-high-critical-vuln-hunting.md) |
| Custom low-false-positive nuclei templates | [`custom-nuclei`](.agents/skills/custom-nuclei/SKILL.md) | [07-custom-nuclei-templates.md](playbook/07-custom-nuclei-templates.md) |
| Deep root-cause analysis on high-score targets (`>= 8/12`) | [`pentest-deep-analysis`](.agents/skills/pentest-deep-analysis/SKILL.md) | [12-deep-analysis-workflow.md](playbook/12-deep-analysis-workflow.md) |

## 4. High-Signal, Low-Duplicate Strategy

- **Avoid crowded surfaces:** Deprioritize over-tested `www` landing pages on `80/443`. Prioritize acquisitions/subsidiaries, `dev`/`stg`/`uat`/`sandbox`/`preprod` environments, direct origin IPs & ASN ranges, non-standard ports (`8080`, `8443`, `3000`, `5000`, `9000`, `9200`), legacy/mobile APIs (`/api/v1/`, `/mobile-api/`), and GitHub/GitLab/cloud leaks.
- **Aim for High & Critical impact:** Prioritize Auth Bypass, IDOR/BOLA, BFLA, Account Takeover, SSRF, SQLi/NoSQLi, RCE, SSTI, Deserialization, XXE, Mass Assignment, Race Conditions, Exposed Management Interfaces, and Verified Secret Leaks.
- **Chain Low/Medium primitives:** Before reporting Open Redirect, Self-XSS, CORS, or Info Disclosure standalone, evaluate whether they chain legitimately into High/Critical impact.
- **Filter noise:** Do not report missing security headers, generic version banners, static clickjacking, or unverified secret regexes standalone.

## 5. Evidence & Honesty

- Report only directly observed endpoints, tool outputs, HTTP requests/responses, and verified behaviors.
- Never fabricate findings, tool outputs, or unverified claims. State clearly what was tested, what was confirmed, and what remains unverified.

## 6. Execution Discipline (Anti-Grind & Anti-Repeat Guardrails)

Follow [playbook/08-agent-execution-ops.md](playbook/08-agent-execution-ops.md) during every active session:
- **Stop-Loss Budget:** Cap any single hypothesis at `25–30` active calls or `10` minutes without a new confirmed signal (`status diff`, new live endpoint, leaked asset); if `10–15` consecutive probes yield `0%` valid hits, mark `DEAD_SURFACE` in `mission.md` and pivot immediately.
- **Zero-Repeat Run Ledger:** Check `engagement_cli.py ledger check` before running scans/wordlists/dorks and log every completion via `ledger record`. Never re-run identical failing or already-completed commands.
- **Parallel Fan-Out & Timeouts:** Split independent service/analysis tracks concurrently, run offline analysis (`analyze_js_api`, `craft_wordlist`, `authz_matrix`) during background waits, start with compact wordlists (`200–1,000` entries), and set explicit command timeouts.
- **Non-Interactive & 2-Strike Fallback:** Never run TTY-prompting CLIs (`getpass`/`termios`) interactively. After `2` consecutive CLI/environment failures on the same tool, stop retrying it—switch to a non-interactive library/alternative or log `TOOL_BLOCKED` and pivot.
- **429 / Quota Circuit Breaker:** After `2x HTTP 429`, `1x Quota Exceeded`, or `2x empty responses >30s`, run `ledger disable-source` and switch to fallback sources for the rest of the session.
- **Single-Hypothesis Charter & Pre-Filter:** Keep 1 active hypothesis in `engagements/<target>/mission.md` and run offline pre-filters (`check-scope`, `craft_wordlist.py clean`) before sending active probes.
- **MCP Server & `32 KiB` Evidence Budget:** When the `hex-pentest` MCP server ([mcp/hex_mcp.py](mcp/hex_mcp.py)) is connected, prefer native `hex_*` MCP tools over shell CLI calls, paginate retained evidence via `hex_query_evidence` (`<= 32 KiB` per call), and follow the Typed Recovery Ladder in [playbook/08-agent-execution-ops.md](playbook/08-agent-execution-ops.md).
