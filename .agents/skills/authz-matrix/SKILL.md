---
name: authz-matrix
description: >-
  Use when systematically testing IDOR/BOLA, BFLA, multi-tenant isolation, or
  API version differentials (v1 vs v2, mobile vs web) across Unauth, UserA,
  UserB, and Admin roles using structured test matrices and response diffs.
---

# Authorization Matrix & Differential Testing Skill

Eliminate missed IDOR/BOLA and BFLA flaws by tracking every high-risk endpoint across all privilege levels and API versions.

## Required Reading

1. [03-high-critical-vuln-hunting.md](../../../playbook/03-high-critical-vuln-hunting.md) — Track 1 Authentication & Access Control.

## Workflow

1. **Generate Role Matrix (`init`):** Build `authz_matrix.md` directly from an `openapi.json` spec or plain `METHOD /path` list using [`scripts/authz_matrix.py`](./scripts/authz_matrix.py):
   ```bash
   python .agents/skills/authz-matrix/scripts/authz_matrix.py init \
     --endpoints engagements/<target>/recon/openapi.json \
     --roles "Unauth,UserA,UserB,Admin" \
     -o engagements/<target>/findings/authz_matrix.md
   ```
2. **Test Safely with Controlled Accounts:** Create two test accounts you own (`UserA`, `UserB`) plus a lower-privilege vs admin pair where available. Replay state-changing (`POST`, `PUT`, `PATCH`, `DELETE`) and ID-bearing `GET` routes across accounts and across `/api/v1/` vs `/api/v2/`.
3. **Compare Captured Responses (`diff`):** Save sanitized HTTP responses for `UserA` vs `UserB`/`Unauth` and run `diff` with harmless canary markers owned by `UserA`:
   ```bash
   python .agents/skills/authz-matrix/scripts/authz_matrix.py diff \
     --baseline engagements/<target>/evidence/userA_resp.txt \
     --test engagements/<target>/evidence/userB_resp.txt \
     --sensitive-markers "canary_org_a,userA@test.local"
   ```
4. **Triage:** If `POTENTIAL_LEAK` or unexpected `IDENTICAL_BODY` (`200 OK`) occurs on cross-tenant/admin actions, pass evidence to `bug-bounty-triage` for sanitization and reporting.

## Verification

- Confirm every high-risk route in `authz_matrix.md` records explicit observed statuses (`403`/`401` expected vs actual `200`/`204`).
