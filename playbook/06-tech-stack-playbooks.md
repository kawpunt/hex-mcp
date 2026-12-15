# 06 — Tech-Stack Playbook Router

Map fingerprinted technologies (`httpx -td`, response headers, JS/HTML clues) directly to surgical **High** and **Critical** checks instead of generic noise.

> [!IMPORTANT]
> Confirm target scope before testing and keep all checks non-destructive (read-only metadata, benign probes, controlled test accounts).

---

## 1. Java / Spring Boot / Tomcat / Struts

**Fingerprint Signals:** `X-Application-Context`, `JSESSIONID`, `Whitelabel Error Page`, `.jsp`/`.do`/`.action`, Spring Boot JSON error bodies.

- **Priority Checks:**
  1. **Spring Boot Actuators:** Check `/actuator`, `/actuator/env`, `/actuator/heapdump`, `/actuator/mappings`, `/actuator/jolokia`, `/cloudfoundryapplication`. (Do not download/retain sensitive heapdumps unless authorized; confirm endpoint exposure safely.)
  2. **Path Normalization & Reverse Proxy Mismatches:** Test `/..;/` and matrix parameters (`/admin;jsessionid=x/`, `/api/..;/actuator/health`) when Nginx/Apache fronts Tomcat/Spring.
  3. **SpEL / Template Injection & Deserialization:** Probe template/expression parameters safely (`${7*7}`, `#{7*7}`), check `Content-Type: application/x-java-serialized-object` or Jackson polymorphic typing, and review Struts/OGNL legacy acquisitions.
- **Local References:**
  - [`PayloadsAllTheThings/Insecure Management Interface`](resources/PayloadsAllTheThings/Insecure%20Management%20Interface/README.md)
  - [`PayloadsAllTheThings/Insecure Deserialization`](resources/PayloadsAllTheThings/Insecure%20Deserialization/README.md)
  - [`PayloadsAllTheThings/Server Side Template Injection`](resources/PayloadsAllTheThings/Server%20Side%20Template%20Injection/README.md)
  - [`PayloadsAllTheThings/Reverse Proxy Misconfigurations`](resources/PayloadsAllTheThings/Reverse%20Proxy%20Misconfigurations/README.md)

---

## 2. Node.js / Express / Next.js / React SPA

**Fingerprint Signals:** `X-Powered-By: Express`, `/_next/static/`, `__NEXT_DATA__`, `.chunk.js`, `.js.map`.

- **Priority Checks:**
  1. **Source Maps & Client Bundles:** Check if `.js.map` files are served alongside `.js` bundles; mine routes, internal hostnames, and hardcoded tokens via [`js-api-analysis`](../.agents/skills/js-api-analysis/SKILL.md).
  2. **Next.js Middleware & Image Optimizer:** Check Next.js image proxy endpoints (`/_next/image?url=...`) for SSRF/open-redirect chaining and test protected routes for middleware header/path bypasses (`x-middleware-subrequest` on unpatched builds, trailing-slash or `_next/data` auth gaps).
  3. **Prototype Pollution & SSRF:** Probe JSON merge/query parsers (`__proto__`, `constructor[prototype]`) and server-side PDF/screenshot/URL-preview workers (`Puppeteer`/`Playwright`).
- **Local References:**
  - [`PayloadsAllTheThings/Prototype Pollution`](resources/PayloadsAllTheThings/Prototype%20Pollution/README.md)
  - [`PayloadsAllTheThings/Server Side Request Forgery`](resources/PayloadsAllTheThings/Server%20Side%20Request%20Forgery/README.md)
  - [`PayloadsAllTheThings/Headless Browser`](resources/PayloadsAllTheThings/Headless%20Browser/README.md)

---

## 3. GraphQL Backends

**Fingerprint Signals:** `/graphql`, `/api/graphql`, `/v1/graphql`, `graphql-ws`, errors mentioning `Syntax Error: Expected Name`.

- **Priority Checks:**
  1. **Schema Recovery:** Test introspection (`__schema`); if disabled, check GraphQL field suggestions in error messages or inspect client JS bundles.
  2. **Authorization & IDOR/BFLA:** Test every `Query` and `Mutation` across `Unauth`, `User A`, `User B`, and `Admin` roles—mutations frequently lack resolver-level ownership or role checks.
  3. **Batching & Alias Abuse:** Test array query batching or query aliases (`a0: verifyOtp(...) a1: verifyOtp(...)`) on MFA/OTP/reset endpoints for rate-limit bypasses (verify safely on test accounts only).
- **Local References:**
  - [`PayloadsAllTheThings/GraphQL Injection`](resources/PayloadsAllTheThings/GraphQL%20Injection/README.md)
  - [`PayloadsAllTheThings/Insecure Direct Object References`](resources/PayloadsAllTheThings/Insecure%20Direct%20Object%20References/README.md)

---

## 4. Cloud Infrastructure (AWS / GCP / Azure)

**Fingerprint Signals:** `X-Amz-Request-Id`, `x-goog-*`, `x-ms-request-id`, `s3.amazonaws.com`, `blob.core.windows.net`, `storage.googleapis.com`, Cognito/IAM URLs.

- **Priority Checks:**
  1. **SSRF to Cloud Metadata:** On SSRF candidates, verify IMDSv1 (`169.254.169.254`), GCP (`metadata.google.internal` + `Metadata-Flavor: Google`), or Azure (`169.254.169.254/metadata/instance` + `Metadata: true`) access using non-sensitive endpoints (e.g., instance ID / hostname / role name).
  2. **Storage Bucket ACLs:** Check discovered S3/GCS/Azure containers for unauthenticated listing or public write (test safely with non-destructive read metadata or program-permitted PoC only).
  3. **Leaked Cloud Keys & Cognito Misconfigs:** Check JS bundles/repos for `AKIA`/`AIza` tokens and test Cognito self-signup or unauthenticated identity pool role escalation.
- **Local References:**
  - [`pentest-book: Cloud Enumeration`](resources/pentest-book/enumeration/cloud/README.md)
  - [`PayloadsAllTheThings/API Key Leaks`](resources/PayloadsAllTheThings/API%20Key%20Leaks/README.md)
  - [`PayloadsAllTheThings/Server Side Request Forgery`](resources/PayloadsAllTheThings/Server%20Side%20Request%20Forgery/README.md)

---

## 5. Reverse Proxies & CDNs (Nginx / Apache / Cloudflare / Fastly)

**Fingerprint Signals:** `Server: nginx`, `cf-ray`, `X-Cache: HIT/MISS`, `Via: varnish`, `X-Served-By`.

- **Priority Checks:**
  1. **Nginx Off-by-Slash & Path Normalization:** Test `/static../` alias traversal on `/static/`, `/assets/`, `/media/`.
  2. **Header Spoofing & ACL Bypass:** Test `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For: 127.0.0.1`, `X-Custom-IP-Authorization` on `403`/`401` admin routes.
  3. **Web Cache Deception & Request Smuggling:** Test appending `.css`/`.js`/`;foo.css` to authenticated profile/API endpoints when `X-Cache` is present; check `CL.TE`/`TE.CL`/`H2.CL` on multi-tier proxies.
  4. **Direct Origin Bypass:** Hit origin IPs from ASN/cert recon directly with `Host: target.com` to bypass WAF rules.
- **Local References:**
  - [`PayloadsAllTheThings/Reverse Proxy Misconfigurations`](resources/PayloadsAllTheThings/Reverse%20Proxy%20Misconfigurations/README.md)
  - [`PayloadsAllTheThings/Request Smuggling`](resources/PayloadsAllTheThings/Request%20Smuggling/README.md)
  - [`PayloadsAllTheThings/Web Cache Deception`](resources/PayloadsAllTheThings/Web%20Cache%20Deception/README.md)

---

## 6. PHP / Python / .NET

**Fingerprint Signals:** `PHPSESSID`, `csrftoken`, `Werkzeug`, `ASP.NET_SessionId`, `__VIEWSTATE`, `X-AspNet-Version`.

- **Priority Checks:**
  1. **PHP:** File inclusion/LFI (`?page=`, `?file=`, `php://filter`), type juggling (`==` loose comparison on auth/tokens), file upload extension/MIME bypasses, legacy SQLi.
  2. **Python (Django / Flask / FastAPI):** Jinja2 SSTI (`{{7*7}}`), exposed `/console` (Werkzeug), `/docs` / `/openapi.json` unauthenticated admin routes, pickle/YAML deserialization.
  3. **.NET (IIS / ASP.NET):** Short-filename enumeration (`~1`), exposed `elmah.axd` / `trace.axd`, ViewState deserialization if MAC/key leaked, IIS path/extension parsing quirks.
- **Local References:**
  - [`PayloadsAllTheThings/File Inclusion`](resources/PayloadsAllTheThings/File%20Inclusion/README.md)
  - [`PayloadsAllTheThings/Upload Insecure Files`](resources/PayloadsAllTheThings/Upload%20Insecure%20Files/README.md)
  - [`PayloadsAllTheThings/SQL Injection`](resources/PayloadsAllTheThings/SQL%20Injection/README.md)
  - [`PayloadsAllTheThings/Type Juggling`](resources/PayloadsAllTheThings/Type%20Juggling/README.md)
