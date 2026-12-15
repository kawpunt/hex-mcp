# 12 — Pentest Deep Analysis Workflow (Falsifiable Root-Cause Mode)

Adapted from reverse-engineering deep analysis discipline: replace guesswork and brute-force loops with **Ground Truth → Cheapest Anchor → Confirm/Refute Experiment → Proof vs. Inference → Fleet Generalization**.

> [!IMPORTANT]
> **Entry Gate & Stop-Loss:** Do **not** run Deep Analysis on low-value static surfaces. Enter this workflow **only** when an in-scope asset scores **`>= 8/12`** in [01-high-value-attack-surfaces.md](01-high-value-attack-surfaces.md) OR shows a concrete anomaly (unexpected status/length diff, 500 stack trace, legacy `/v1/` mismatch, exposed schema/`.js.map`, or complex auth/payment/state workflow). Always obey the Stop-Loss budget in [08-agent-execution-ops.md](08-agent-execution-ops.md).

---

## 1. The 6-Step Deep Analysis Loop

1. **State Known Facts (Ground Truth)**
   - Record only directly observed facts: scope rules, fingerprinted tech stack, auth mechanism (`Cookie` / `JWT` / `OAuth` / `SAML`), available test roles (`Unauth`, `UserA`, `UserB`, `Admin`), edge/WAF vs direct origin, and artifacts on hand (HAR, Burp XML, JS bundles, OpenAPI, APK, or source code).
2. **Pick the Cheapest Anchor**
   - Start from the highest-signal, lowest-cost anchor: a captured HAR/Burp request, a `.js.map` controller, an OpenAPI schema, a verbose error response, or a `403` vs `200` differential—never blind wordlist spraying.
3. **Define 1 Falsifiable Hypothesis (Confirm + Refute)**
   - State the exact bug hypothesis, **1 minimal non-destructive confirming test**, and **1 refuting result** that immediately closes the hypothesis if observed.
4. **Execute Minimal Discriminating Probe**
   - Run the smallest probe that separates true from false (e.g., two-account replay, benign `{{7*7}}`, single header/path normalization check, or controlled OOB DNS callback) and log raw status/headers/body.
5. **Separate Proof vs. Inference**
   - Explicitly split **Proven (Directly Observed)** from **Inferred (Unverified Next Step / Chain Candidate)**. Never present an inferred escalation (e.g., "might lead to ATO") as a verified finding until tested and proven.
6. **Root Cause & Fleet Generalization**
   - Once confirmed, identify the underlying root cause (shared middleware, parser mismatch, legacy controller) and sweep the rest of the in-scope fleet (`v1`/`v2`, `stg-`/`uat-`, acquired domains) via [`authz-matrix`](../.agents/skills/authz-matrix/SKILL.md) or a strict custom `nuclei` template ([07-custom-nuclei-templates.md](07-custom-nuclei-templates.md)).

---

## 2. Deep Analysis Worksheet (`engagements/<target>/findings/<hypothesis>.md`)

```markdown
## Deep Analysis — [Component / Endpoint]
- **Entry Trigger:** [Score >= 8/12 | Anomaly observed]
- **Known Facts:** [Stack, Auth, Roles, Edge/Origin, Artifacts]
- **Cheapest Anchor:** [HAR entry / JS route / OpenAPI op / Error / Diff]
- **Hypothesis:** [Exact flaw suspected and why]
- **Confirming Experiment (Minimal, Safe):** [1 deterministic test]
- **Refuting Condition (Stop-Loss):** [Result that disproves hypothesis -> pivot immediately]
- **Observed Result:** [Exact HTTP status, length, key diff, or callback]
- **Proven (Observed):** [Strictly what tool/response output proved]
- **Inferred (Unverified):** [Possible next step or chain not yet tested]
- **Systemic Fleet Sweep:** [Other in-scope versions/hosts/subdomains sharing the pattern]
```

---

## 3. High-Yield Deep Analysis Scenarios

- **Multi-Tenant IDOR / BOLA & Legacy Version Gaps:** Compare `/api/v1/` vs `/api/v2/` or GraphQL vs REST using identical `UserA`/`UserB` objects to isolate missing tenant middleware.
- **OAuth / SSO / JWT State & Redirect Logic:** Trace every parameter (`redirect_uri`, `state`, `nonce`, `kid`, `alg`) step-by-step from login initiation to token issuance before concluding exploitability.
- **Multi-Step State Machines & Race Conditions:** Map state transitions (cart → coupon → checkout, invite → accept → role grant) and test step-skipping or single-packet concurrency on owned test accounts.
- **Reverse-Proxy / Parser Differentials:** Compare CDN/proxy routing vs origin parsing (`/..;/`, `X-Original-URL`, `Host` header, cache keys) with controlled canary headers.
- **Low/Medium-to-High/Critical Chaining:** Test whether an observed Open Redirect, CORS flaw, Self-XSS, or Info Leak legitimately connects to an authenticated or OAuth endpoint before discarding or reporting standalone.

## Related References

- [01-high-value-attack-surfaces.md](01-high-value-attack-surfaces.md)
- [03-high-critical-vuln-hunting.md](03-high-critical-vuln-hunting.md)
- [04-anti-duplicate-and-reporting.md](04-anti-duplicate-and-reporting.md)
- [06-tech-stack-playbooks.md](06-tech-stack-playbooks.md)
- [07-custom-nuclei-templates.md](07-custom-nuclei-templates.md)
- [08-agent-execution-ops.md](08-agent-execution-ops.md)
- [`pentest-deep-analysis`](../.agents/skills/pentest-deep-analysis/SKILL.md)
