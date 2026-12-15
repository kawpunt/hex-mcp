---
name: source-code-audit
description: >-
  Use during authorized white-box code reviews, open-source target audits, or
  recovered .js.map source analysis to index routes, missing auth checks, and
  dangerous sinks (SQLi/ORM, Command Exec, Deserialization, SSRF, SSTI, Path Traversal).
---

# White-Box Source-Code Audit Skill

Speed up source-to-sink and route-to-auth auditing by indexing high-risk locations offline before reading full files.

## Required Reading

1. [10-source-code-audit.md](../../../playbook/10-source-code-audit.md) — Two-pass audit methodology (Route->Auth and Sink->Source).
2. [code-review.md](../../../playbook/resources/pentest-book/others/code-review.md) — Language-specific review checklist.

## Workflow

1. **Index Sinks & Routes Offline:**
   ```bash
   python .agents/skills/source-code-audit/scripts/audit_sinks.py scan \
     --input engagements/<target>/recon/src/ --max-findings 300 \
     -o engagements/<target>/findings/source_audit_candidates.md
   ```
2. **Trace Input & Auth Controls:** For each `P1`–`P3` candidate and `Route Definition`, read the surrounding handler and middleware to verify:
   - Whether user-controlled request data actually reaches the sink without parameterization/validation.
   - Whether tenant ownership and role permissions are enforced consistently on every route.
3. **Verify Safely:** Confirm exploitable paths with minimal non-destructive PoCs and document with `bug-bounty-triage`.

## Verification

- Never report raw grep/regex matches as vulnerabilities; cite exact `file:line` dataflow from untrusted input to sink.
