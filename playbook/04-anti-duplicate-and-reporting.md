# 04 — Anti-Duplicate Strategy, Impact Chaining & Reporting

Finding a real vulnerability is only half the job. In bug bounties and competitive pentests, avoiding duplicates and demonstrating clear High/Critical impact determines whether a report is accepted and rewarded at top severity.

---

## 1. Duplicate Avoidance Checklist

Before spending hours on an endpoint or filing a report, apply these checks:

- **Pivot away from obvious targets:** If an endpoint is linked on the main landing page or in default SecLists wordlists, assume dozens of hunters have already tested it. Pivot to acquisitions, `stg-`/`uat-`/`sandbox-`, non-standard ports, raw origin IPs, and `/api/v1/` or mobile endpoints.
- **Go deeper into authenticated workflows:** Automated scanners stop at login walls. Test multi-step state machines (billing, team invites, role changes, SSO provisioning, webhook integrations, import/export jobs).
- **Test differential behavior:** Compare `mobile-api` vs `web-api`, `/v1/` vs `/v2/`, GraphQL vs REST, and `staging` vs `production` for missing authorization or input validation.
- **Search past disclosures first:** Check public disclosures/changelogs for the target to avoid re-reporting known fixed patterns—or to spot **incomplete fixes** (bypassing an earlier patch).
- **Verify root cause, not just symptom:** Two symptoms on different URLs may share one backend parser/controller. Identify the root cause so you file one strong report instead of multiple low-value dupes.

---

## 2. Severity Elevation & Legitimate Impact Chaining

When you find a Low or Medium primitive, check if it legitimately chains into a **High** or **Critical** impact **on an in-scope asset** before reporting it standalone:

| Initial Low/Medium Finding | Realistic Escalation / Chain | Resulting Impact |
| :--- | :--- | :--- |
| **Open Redirect** | Chain with OAuth `redirect_uri` validation weakness or `Referer` token leak | **High/Critical:** OAuth Token Theft / Account Takeover |
| **Self-XSS** | Chain with Login CSRF, weak cookie scoping, or shared admin/support view (Blind XSS) | **High:** Stored XSS / Session Hijacking |
| **CORS Misconfiguration** | Combine `Access-Control-Allow-Credentials: true` + reflected `Origin` on authenticated API | **High:** Cross-origin PII / Token Exfiltration |
| **Info Disclosure (Stack Trace / Source / `.git`)** | Extract internal endpoints, secret keys, or signing salts -> forge JWT / auth bypass | **High/Critical:** Auth Bypass / RCE |
| **SSRF (Blind / Internal)** | Reach internal metadata service or internal admin port (`8080`/`9200`) lacking auth | **High/Critical:** Cloud Credential / Internal Service Access |
| **HTML Injection / CRLF** | Inject `Set-Cookie` (session fixation) or poison reverse-proxy cache | **Medium/High:** Cache Poisoning / Account Takeover |
| **Rate-Limit Missing on OTP / Reset** | Confirm small token space (4–6 digits) + no IP/account lockout on sensitive flow | **High:** Account Takeover (prove with controlled test account only) |

---

## 3. Noise Filter (Skip or Deprioritize Unless Chained)

Do **not** submit standalone reports for typical out-of-scope / informational noise unless explicit program policy asks for them or you have a working exploit chain:

- Missing security headers (`X-Frame-Options`, `CSP`, `HSTS`, `X-Content-Type-Options`) without a demonstrated exploit.
- Generic server/framework version banners (`Server: nginx/1.x`, `X-Powered-By`) without a verified CVE PoC.
- Clickjacking on static/non-sensitive pages or logout CSRF.
- Rate-limiting gaps on non-security forms (newsletter signup, contact us) or theoretical brute-force against high-entropy passwords.
- Self-XSS, tabnabbing, or mixed content without chained account/data impact.
- SPF/DMARC/DKIM misconfigurations (almost universally excluded or informational).
- Unverified secret pattern matches (always confirm a key is active/scoped safely—never report dummy/example/public keys).

---

## 4. Triager-Ready High-Signal Report Template

Keep reports concise, reproducible in under 5 minutes by a triager, and strictly grounded in observed evidence.

```markdown
## Title
[Vulnerability Class] in [Component/Endpoint] allows [Concrete Impact] (e.g., Pre-Auth Account Takeover / Cross-Tenant IDOR / SSRF to Internal Metadata)

## Severity & Justification
- **Proposed Severity:** Critical / High (CVSS v3.1: X.X — `AV:N/AC:L/...`)
- **Affected Asset:** `https://api-v1.example.com/api/v1/users/{id}` (Confirmed In-Scope)

## Summary & Root Cause
1–2 sentences explaining *what* is broken and *why* (e.g., missing tenant ownership check on legacy `/api/v1/` controller while `/api/v2/` enforces `req.user.orgId`).

## Minimal Non-Destructive Proof of Concept (PoC)
Prerequisites: Two test accounts (`Account A` and `Account B`) created by the researcher.

1. Authenticate as `Account A` (`user_id=1001`) and capture the bearer token.
2. Send the following request targeting `Account B` (`user_id=1002`):
   ```http
   GET /api/v1/users/1002/export HTTP/1.1
   Host: api-v1.example.com
   Authorization: Bearer <ACCOUNT_A_TOKEN>
   ```
3. **Observed Result:** HTTP `200 OK` returns `Account B`'s profile and API key metadata (sanitized snippet attached).
4. **Expected Result:** HTTP `403 Forbidden`.

## Impact
Explain the realistic business and security impact (e.g., any authenticated user can enumerate sequential IDs and read cross-tenant PII and API tokens).

## Remediation
- Enforce server-side object/tenant ownership validation in the shared authorization middleware across all API versions (`/v1/` and `/v2/`).
- Deprecate or apply parity security controls to legacy mobile/v1 routes.
```

## Related References

- [pentest-book: Reporting](resources/pentest-book/others/reporting.md)
- [pentest-book: Bug Bounty Notes](resources/pentest-book/others/bugbounty.md)
