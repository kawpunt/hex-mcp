---
name: bug-bounty-triage
description: >-
  Use when prioritizing targets to avoid duplicate bug bounty reports, evaluating
  whether Low or Medium findings chain into High or Critical impact, filtering out
  informational noise, or writing triager-ready security reports.
---

# Bug Bounty Triage & Reporting Skill

Maximize acceptance rate, avoid duplicates, and elevate legitimate exploit chains. A report is a byproduct — money impact is the deliverable. CVSS is optional; use it only when a triager needs it.

## Required Reading

1. Read [04-anti-duplicate-and-reporting.md](../../../playbook/04-anti-duplicate-and-reporting.md) before finalizing triage decisions or writing a report.

## Workflow

1. **Duplicate Risk Check:** Verify the finding is not on an over-scanned generic endpoint without a distinct root cause, or check if pivoting to legacy APIs, staging, acquisitions, or non-standard ports reveals unpatched exposure.
2. **Noise Filter:** Reject standalone submissions for informational noise (missing headers, generic banners, static clickjacking, unverified regex secret hits, logout CSRF) unless explicitly in scope or chained.
3. **Impact Chaining Check:** If a bug is Low/Medium (e.g., Open Redirect, Self-XSS, CORS misconfiguration, Info Leak, Blind SSRF), test whether it legitimately chains with another in-scope behavior (OAuth flow, Login CSRF, internal metadata, credentialed endpoint) to demonstrate High or Critical impact.
4. **Report Drafting (only when asked or when disclosing):** Use [`scripts/report_helper.py`](./scripts/report_helper.py) and [04-anti-duplicate-and-reporting.md](../../../playbook/04-anti-duplicate-and-reporting.md) to compute CVSS v3.1, sanitize captured HTTP tokens/cookies, and render Markdown:
   - `python .agents/skills/bug-bounty-triage/scripts/report_helper.py cvss --vector "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"`
   - `python .agents/skills/bug-bounty-triage/scripts/report_helper.py sanitize --input raw_http.txt -o evidence_clean.txt`
   - `python .agents/skills/bug-bounty-triage/scripts/report_helper.py render --title "..." --asset "..." --vector "..." --summary "..." --poc evidence_clean.txt --impact "..." --remediation "..." -o report.md`

## Verification

- Confirm all commands, HTTP requests, and observed responses in the report match actual verified evidence with no fabricated outputs.
