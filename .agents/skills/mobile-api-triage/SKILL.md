---
name: mobile-api-triage
description: >-
  Use when analyzing decompiled Android APKs or iOS IPAs offline to extract
  hidden /mobile-api/ and /api/v1/ endpoints, AndroidManifest flags (debuggable,
  allowBackup, exported components, deep links), cloud/Firebase URLs, and
  redacted secret candidates.
---

# Mobile & API Backend Static Triage Skill

Mine decompiled mobile client sources for uncontested backend APIs and manifest misconfigurations.

## Required Reading

1. [09-mobile-api-triage.md](../../../playbook/09-mobile-api-triage.md) — Mobile static triage workflow and safety guidelines.
2. [android.md](../../../playbook/resources/pentest-book/mobile/android.md) / [ios.md](../../../playbook/resources/pentest-book/mobile/ios.md) — Platform-specific deep checks.

## Workflow

1. **Decompile Authorized Binary:** Extract APK (`jadx`/`apktool`) or IPA locally under `engagements/<target>/recon/`.
2. **Run Offline Static Triage:**
   ```bash
   python .agents/skills/mobile-api-triage/scripts/triage_mobile.py scan \
     --input engagements/<target>/recon/apk_src/ \
     --endpoints-out engagements/<target>/recon/mobile_endpoints.txt \
     -o engagements/<target>/recon/mobile_triage.md
   ```
3. **Validate Scope & Hand Off:** Filter extracted URLs with `engagement-manager` (`check-scope`), then pass `/mobile-api/` and `/api/v1/` routes to `authz-matrix` or `pentest-high-critical`.

## Verification

- Confirm `AndroidManifest.xml` flags, deep links, endpoints, and redacted `UNVERIFIED` secret candidates are clearly separated before active testing.
