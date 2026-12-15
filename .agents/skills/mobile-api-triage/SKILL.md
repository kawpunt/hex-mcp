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

1. **Decompile the Binary:** Extract APK (`jadx`/`apktool`) or IPA locally under `engagements/<target>/recon/`.
2. **Run Offline Static Triage:**
   ```bash
   python .agents/skills/mobile-api-triage/scripts/triage_mobile.py scan \
     --input engagements/<target>/recon/apk_src/ \
     --endpoints-out engagements/<target>/recon/mobile_endpoints.txt \
     -o engagements/<target>/recon/mobile_triage.md
   ```
3. **Hand Off:** Pass `/mobile-api/` and `/api/v1/` routes straight to `authz-matrix` or `pentest-high-critical`; filter with `check-scope` only if the list is large.

## Verification

- Confirm `AndroidManifest.xml` flags, deep links, endpoints, and redacted `UNVERIFIED` secret candidates are clearly separated before active testing.
