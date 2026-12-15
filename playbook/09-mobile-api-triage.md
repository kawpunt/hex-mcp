# 09 — Mobile & API Backend Static Triage (Android / iOS)

Mobile apps often communicate with older, undocumented `/api/v1/` or `/mobile-api/` endpoints that have weaker authorization controls and less hunter coverage than the primary web app.

> [!IMPORTANT]
> Only decompile and analyze official mobile binaries belonging to explicitly authorized targets. Never publish or retain unredacted keys, and verify any candidate token or endpoint strictly within scope.

---

## 1. Decompile & Stage Locally

- **Android (`.apk` / `.aab`):** Decompile with `jadx -d out/apk_src target.apk` or `apktool d target.apk -o out/apktool/`.
- **iOS (`.ipa`):** Unzip the archive (`unzip target.ipa -d out/ipa/`) and inspect `Payload/*.app/` (`Info.plist`, `.strings`, embedded JSON/config files, and `strings` output).

---

## 2. High-Signal Mobile Checks

1. **`AndroidManifest.xml` Exposure:**
   - `android:debuggable="true"` or `android:allowBackup="true"` on production builds.
   - `android:usesCleartextTraffic="true"` or permissive `network_security_config.xml`.
   - Exported components (`android:exported="true"` or implicit `<intent-filter>` without signature permissions) and custom deep-link URL schemes (`myapp://callback`).
2. **Hidden Mobile API Routes & Legacy Versions:**
   - Extract Retrofit/OkHttp/GraphQL base URLs and path annotations (`/mobile-api/`, `/api/v1/`, `/internal/`).
   - Feed extracted routes into [`authz-matrix`](../.agents/skills/authz-matrix/SKILL.md) and compare mobile API enforcement against the web app (`/v2/`).
3. **Cloud & Firebase Endpoints:**
   - Check discovered `.firebaseio.com`, `s3.amazonaws.com`, `storage.googleapis.com`, and `blob.core.windows.net` URLs for unauthenticated read/write misconfigurations.
4. **Hardcoded Keys & Cert Pinning:**
   - Triage any extracted `AKIA...`, `AIza...`, `sk_live_...`, or client secrets safely (many `AIza` keys are public client IDs—only report if scoped to sensitive/paid APIs or unauthorized backend data).
   - Note certificate-pinning implementations when setting up authorized proxy interception on owned test devices.

---

## 3. Offline Triage CLI (`triage_mobile.py`)

Run [`triage_mobile.py`](../.agents/skills/mobile-api-triage/scripts/triage_mobile.py) against the decompiled folder:

```bash
python .agents/skills/mobile-api-triage/scripts/triage_mobile.py scan \
  --input engagements/<target>/recon/apk_src/ \
  --endpoints-out engagements/<target>/recon/mobile_endpoints.txt \
  -o engagements/<target>/recon/mobile_triage.md
```

## Related References

- [03-high-critical-vuln-hunting.md](03-high-critical-vuln-hunting.md)
- [pentest-book: Android](resources/pentest-book/mobile/android.md)
- [pentest-book: iOS](resources/pentest-book/mobile/ios.md)
- [pentest-book: Mobile General](resources/pentest-book/mobile/general.md)
- [`mobile-api-triage`](../.agents/skills/mobile-api-triage/SKILL.md)
