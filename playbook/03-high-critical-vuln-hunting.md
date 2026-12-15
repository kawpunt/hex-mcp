# 03 — High & Critical Vulnerability Hunting Guide

Prioritize **High** and **Critical** vulnerability classes over low-severity informational issues. Every link below points to verified local files in `playbook/resources/`—read only the specific section needed for the current target.

> [!CAUTION]
> **Minimal-Impact Verification Only:** Prove exploitability safely without modifying production data, exfiltrating real user PII, deleting resources, or causing Denial of Service. Stop as soon as impact is conclusively demonstrated (e.g., reading a controlled canary, verifying two-account IDOR on test accounts you own, or confirming `whoami`/hostname or DNS callback to your own collaborator).

---

## Track 1: Authentication & Access Control (High/Critical)

High-probability flaws on legacy APIs, mobile backends, multi-tenant SaaS, and admin portals.

### 1.1 IDOR / BOLA & Broken Function Level Authorization (BFLA)
- **Where to look:** `/api/v1/`, `/mobile-api/`, numeric/predictable IDs, UUIDs leaked in earlier responses, GraphQL object queries, export/download endpoints.
- **Method:**
  1. Create two test accounts (`Account A` and `Account B`) at the same privilege level (for IDOR/BOLA) and one lower-privilege vs. admin role (for BFLA).
  2. Replay `Account A` requests using `Account B` tokens/cookies; test `PUT`, `PATCH`, `DELETE`, `POST` as well as `GET`.
  3. Test HTTP method switching, trailing slashes, parameter pollution (`?id=A&id=B`), array wrapping (`{"id":[B]}`), and legacy API version fallback (`/v2/` -> `/v1/`).
- **Local Reference:** [`PayloadsAllTheThings/Insecure Direct Object References`](resources/PayloadsAllTheThings/Insecure%20Direct%20Object%20References/README.md)

### 1.2 Authentication Bypass, OAuth/SSO, JWT & Account Takeover
- **Where to look:** Password reset flows, OTP/2FA endpoints, OAuth `redirect_uri`/`state`, SAML assertions, JWT `alg`/`kid`/`jku` handling, reverse-proxy header trust (`X-Original-URL`, `X-Forwarded-For`).
- **Method:**
  - Check JWT signature enforcement (`alg: none`, key confusion RS256->HS256, `kid` path traversal/SQLi, weak secrets).
  - Check OAuth `redirect_uri` validation bypasses (subdomain/path traversal/open redirect chaining) and missing `state` CSRF protection.
  - Check password reset token leakage via `Host` header poisoning or response reflection, and 2FA bypass via direct step skipping or response manipulation.
- **Local References:**
  - [`PayloadsAllTheThings/Account Takeover`](resources/PayloadsAllTheThings/Account%20Takeover/README.md)
  - [`PayloadsAllTheThings/OAuth Misconfiguration`](resources/PayloadsAllTheThings/OAuth%20Misconfiguration/README.md)
  - [`PayloadsAllTheThings/JSON Web Token`](resources/PayloadsAllTheThings/JSON%20Web%20Token/README.md)
  - [`PayloadsAllTheThings/SAML Injection`](resources/PayloadsAllTheThings/SAML%20Injection/README.md)
  - [`PayloadsAllTheThings/Reverse Proxy Misconfigurations`](resources/PayloadsAllTheThings/Reverse%20Proxy%20Misconfigurations/README.md)

---

## Track 2: Server-Side Injection & RCE (Critical)

### 2.1 Server-Side Request Forgery (SSRF)
- **Where to look:** Webhooks, URL previewers, PDF/HTML converters, image/avatar fetchers, import-by-URL, OAuth dynamic client registration, XML external entities.
- **Method:**
  - Test out-of-band DNS/HTTP interaction first using an authorized callback server.
  - Test cloud metadata endpoints (`169.254.169.254`, IMDSv1/v2, GCP `metadata.google.internal`, Azure `169.254.169.254/metadata/instance`), internal service ports (`127.0.0.1`, `localhost`, `[::1]`), and parser differentials / DNS rebinding / redirect chains.
  - Note: Only prove access to non-sensitive metadata (e.g., instance ID / role name) rather than pivoting or dumping secrets.
- **Local References:**
  - [`PayloadsAllTheThings/Server Side Request Forgery`](resources/PayloadsAllTheThings/Server%20Side%20Request%20Forgery/README.md)
  - [`PayloadsAllTheThings/DNS Rebinding`](resources/PayloadsAllTheThings/DNS%20Rebinding/README.md)

### 2.2 SQL Injection & NoSQL Injection
- **Where to look:** Legacy acquisitions, search/sort/filter parameters (`order_by`, `sort`, `dir`), reporting endpoints, authentication forms, JSON query operators (`$ne`, `$gt`, `$where`).
- **Method:**
  - Probe safely with boolean/syntax boundary checks and time-based/out-of-band confirmation before escalating.
  - Confirm DB version/user safely (`SELECT @@version`, `SELECT user()`); never dump user tables.
- **Local References:**
  - [`PayloadsAllTheThings/SQL Injection`](resources/PayloadsAllTheThings/SQL%20Injection/README.md)
  - [`PayloadsAllTheThings/NoSQL Injection`](resources/PayloadsAllTheThings/NoSQL%20Injection/README.md)
  - [`PayloadsAllTheThings/ORM Leak`](resources/PayloadsAllTheThings/ORM%20Leak/README.md)

### 2.3 SSTI, Command Injection, Deserialization, XXE & File Upload
- **Where to look:** Email/PDF/report templates (SSTI), diagnostic/network utilities & filename handling (Command Injection), Java/PHP/.NET/Python serialized blobs (Deserialization), XML/SVG/DOCX parsers (XXE), avatar/attachment/archive uploaders (File Upload / Zip Slip).
- **Method:**
  - For SSTI, use benign math probes (`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`) to identify the template engine before verifying execution context.
  - For XXE, test benign file disclosure (e.g., `/etc/hostname` or DTD OOB ping) without billion-laughs DoS.
  - For File Upload, test extension/MIME bypasses, path traversal (`../`), SVG XSS, and archive extraction traversal (Zip Slip) with harmless proof files.
- **Local References:**
  - [`PayloadsAllTheThings/Server Side Template Injection`](resources/PayloadsAllTheThings/Server%20Side%20Template%20Injection/README.md)
  - [`PayloadsAllTheThings/Command Injection`](resources/PayloadsAllTheThings/Command%20Injection/README.md)
  - [`PayloadsAllTheThings/Insecure Deserialization`](resources/PayloadsAllTheThings/Insecure%20Deserialization/README.md)
  - [`PayloadsAllTheThings/XXE Injection`](resources/PayloadsAllTheThings/XXE%20Injection/README.md)
  - [`PayloadsAllTheThings/Upload Insecure Files`](resources/PayloadsAllTheThings/Upload%20Insecure%20Files/README.md)
  - [`PayloadsAllTheThings/Zip Slip`](resources/PayloadsAllTheThings/Zip%20Slip/README.md)
  - [`PayloadsAllTheThings/Directory Traversal`](resources/PayloadsAllTheThings/Directory%20Traversal/README.md)
  - [`PayloadsAllTheThings/File Inclusion`](resources/PayloadsAllTheThings/File%20Inclusion/README.md)

---

## Track 3: API, GraphQL, Smuggling & Business Logic (High/Critical)

### 3.1 Mass Assignment, Race Conditions & Business Logic Errors
- **Where to look:** User profile updates (`role`, `is_admin`, `plan`, `verified`), invite/team endpoints, checkout/coupons/credits/wallet transfers, single-use tokens.
- **Method:**
  - Inspect API responses and Swagger/JS schemas for privileged fields (`roleId`, `permissions`, `balance`, `status`) and inject them into `POST`/`PUT`/`PATCH` bodies.
  - Test single-packet / concurrent requests on financial transfers, voucher redemption, or limit-enforced actions (`Race Condition`).
- **Local References:**
  - [`PayloadsAllTheThings/Mass Assignment`](resources/PayloadsAllTheThings/Mass%20Assignment/README.md)
  - [`PayloadsAllTheThings/Race Condition`](resources/PayloadsAllTheThings/Race%20Condition/README.md)
  - [`PayloadsAllTheThings/Business Logic Errors`](resources/PayloadsAllTheThings/Business%20Logic%20Errors/README.md)

### 3.2 GraphQL, Request Smuggling & Web Cache Deception
- **Where to look:** `/graphql`, `/api/graphql`, multi-tier CDN/reverse-proxy architectures, static-extension routing rules.
- **Method:**
  - Check GraphQL introspection, field suggestions, batching/alias rate-limit bypasses, and authorization checks on nested resolvers/mutations.
  - Check HTTP Request Smuggling (`CL.TE`, `TE.CL`, `H2.CL`) and Web Cache Deception (`/account/settings/nonexistent.css`) on proxy/origin boundaries.
- **Local References:**
  - [`PayloadsAllTheThings/GraphQL Injection`](resources/PayloadsAllTheThings/GraphQL%20Injection/README.md)
  - [`PayloadsAllTheThings/Request Smuggling`](resources/PayloadsAllTheThings/Request%20Smuggling/README.md)
  - [`PayloadsAllTheThings/Web Cache Deception`](resources/PayloadsAllTheThings/Web%20Cache%20Deception/README.md)
  - [`PayloadsAllTheThings/Hidden Parameters`](resources/PayloadsAllTheThings/Hidden%20Parameters/README.md)

---

## Track 4: Infrastructure, Cloud & Leaked Secrets (High/Critical)

- **Where to look:** Raw ASN IPs, non-standard ports (`8080`, `8443`, `3000`, `5000`, `9000`, `9200`), public GitHub/GitLab repos, JS bundles, cloud buckets, dangling CNAMEs.
- **Targets & Checks:**
  - Exposed management interfaces (Jenkins, Docker API, Kubernetes dashboards, Kibana, Redis, Elasticsearch, Spring Boot `/actuator/env`, `/actuator/heapdump`).
  - Public or overly permissive S3/Azure Blob/GCP buckets (check `LIST`/`PUT` non-destructively; never modify or delete existing objects).
  - Hardcoded cloud/API keys (`AWS`, `GCP`, `Stripe`, `GitHub`, `Slack`, `JWT secrets`) — verify key scope with safe read-only identity checks (e.g., `aws sts get-caller-identity` only if explicitly permitted by scope).
  - Subdomain takeovers (do not claim production domains maliciously unless program policy allows benign proof; follow program PoC rules strictly).
- **Local References:**
  - [`PayloadsAllTheThings/Insecure Management Interface`](resources/PayloadsAllTheThings/Insecure%20Management%20Interface/README.md)
  - [`PayloadsAllTheThings/API Key Leaks`](resources/PayloadsAllTheThings/API%20Key%20Leaks/README.md)
  - [`PayloadsAllTheThings/Insecure Source Code Management`](resources/PayloadsAllTheThings/Insecure%20Source%20Code%20Management/README.md)
  - [`PayloadsAllTheThings/Dependency Confusion`](resources/PayloadsAllTheThings/Dependency%20Confusion/README.md)
  - [`pentest-book: Cloud Enumeration`](resources/pentest-book/enumeration/cloud/README.md)
  - [`pentest-book: Web Exploits`](resources/pentest-book/exploitation/web-exploits.md)
  - [`pentest-book: Web Checklist`](resources/pentest-book/others/web-checklist.md)
