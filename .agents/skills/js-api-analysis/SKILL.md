---
name: js-api-analysis
description: >-
  Use when analyzing downloaded JavaScript bundles, .js.map files, OpenAPI/Swagger
  JSON specs, GraphQL introspection JSON, or captured browser HAR / Burp XML
  traffic offline to extract hidden API routes, risk-tagged endpoints
  (IDOR/BFLA/SSRF/Mass Assignment), and redacted secret candidates.
---

# JS, OpenAPI & GraphQL Offline Analyzer Skill

Turn downloaded client bundles and API schemas into prioritized High/Critical attack lists without guessing endpoints.

## Required Reading

1. [02-recon-discovery-pipeline.md](../../../playbook/02-recon-discovery-pipeline.md) — Phase 4 JS & endpoint extraction.
2. [03-high-critical-vuln-hunting.md](../../../playbook/03-high-critical-vuln-hunting.md) — Testing tracks for extracted routes.
3. [06-tech-stack-playbooks.md](../../../playbook/06-tech-stack-playbooks.md) — Next.js/SPA & GraphQL tech-specific checks.

## Workflow

1. **JS Bundles (`js`):** Mine local `.js` directories for API routes, `sourceMappingURL` hints, and redacted secret candidates:
   ```bash
   python .agents/skills/js-api-analysis/scripts/analyze_js_api.py js \
     --input engagements/<target>/recon/js/ -o engagements/<target>/recon/js_triage.md
   ```
2. **OpenAPI / Swagger (`openapi`):** Convert `swagger.json` / `openapi.json` into a risk-tagged endpoint table (identifying unauthenticated routes, IDOR IDs, SSRF params, and admin actions):
   ```bash
   python .agents/skills/js-api-analysis/scripts/analyze_js_api.py openapi \
     --input engagements/<target>/recon/openapi.json -o engagements/<target>/recon/openapi_triage.md
   ```
3. **GraphQL Introspection (`graphql`):** Extract Queries, Mutations, and Object Types containing sensitive fields:
   ```bash
   python .agents/skills/js-api-analysis/scripts/analyze_js_api.py graphql \
     --input engagements/<target>/recon/introspection.json -o engagements/<target>/recon/graphql_triage.md
   ```
4. **Browser HAR / Burp XML Import (`har`, `burp`):** Convert authenticated SPA traffic captures directly into normalized endpoints for `authz-matrix` and parameter seeds for `wordlist-crafting`:
   ```bash
   python .agents/skills/js-api-analysis/scripts/analyze_js_api.py har \
     --input engagements/<target>/recon/traffic.har \
     --endpoints-out engagements/<target>/recon/captured_endpoints.txt \
     --params-out engagements/<target>/recon/captured_params.txt \
     -o engagements/<target>/recon/har_triage.md
   ```
5. **Hand Off:** Pass prioritized endpoints to `authz-matrix` for role/version differential testing or to `pentest-high-critical` for injection/SSRF verification.

## Verification

- Secret candidates are always printed redacted (`AKIA****WXYZ`) and marked `UNVERIFIED` until confirmed live with a read-only call.
- Confirm output Markdown tables list concrete endpoints and risk tags for follow-up testing.
