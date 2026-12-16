# 01 — High-Value Attack Surfaces (Low Duplicate Rate)

Most automated scanners and casual hunters swarm the primary marketing domain (`www.target.com`, `app.target.com`) on ports `80/443`. Focusing on overlooked infrastructure and auxiliary codebases drastically lowers duplicate rates while increasing the probability of **High** and **Critical** findings.

> [!NOTE]
> Always verify that subsidiaries, acquired domains, raw ASN IP ranges, staging hosts, and third-party repositories fall explicitly within the program's scope before active probing.

## High-Value Surface Matrix

| Attack Surface | Why It Avoids Duplicates | High-Chance Critical Vulns | First-Check Signals |
| :--- | :--- | :--- | :--- |
| **Acquisitions & Subsidiaries** | Newly acquired companies take months to integrate into parent security posture and rarely appear in basic subdomain wordlists. | Unpatched CVEs (RCE), legacy SQLi, weak/broken authentication. | Distinct tech stack, old copyrights, separate SSO/login flows, different registrar/ASN. |
| **Dev, Staging & QA Environments** | Often hidden behind obscure naming (`uat-`, `stg-`, `sandbox-`, `preprod-`) and lack WAFs or strict access controls. | Exposed debug modes, default credentials, SSRF, hardcoded API keys. | Stack traces, verbose headers, self-signed certs, relaxed CORS, swagger enabled. |
| **Origin IPs & ASN Ranges** | Most hunters only scan domains on ports `80/443`. Scanning authorized raw IP blocks bypasses CDNs/WAFs (Cloudflare, Akamai). | Unauthenticated databases (Redis, Elasticsearch), exposed Jenkins/Docker APIs, direct WAF bypasses. | Direct IP returns same title/favicon hash without CDN headers; open DB/management ports. |
| **Non-Standard Ports** | Automated recon often skips ports like `8080`, `8443`, `3000`, `5000`, `9000`, and `9200`. | Internal admin panels, Swagger/OpenAPI docs, GraphQL playgrounds, exposed metrics/actuators. | Spring Boot `/actuator`, `/swagger-ui`, `/graphql`, `/metrics`, dev servers on high ports. |
| **Legacy APIs & Mobile Backends** | Mobile apps often hit older, undocumented API versions (`/api/v1/`, `/mobile-api/`) that receive less scrutiny than the web app. | IDOR / BOLA, Broken Function Level Authorization (BFLA), mass assignment. | Missing rate limits, legacy auth tokens, v1 lacking checks enforced in v2/v3. |
| **GitHub / GitLab & Cloud Assets** | Developers accidentally push internal scripts, `.env` files, or misconfigured S3/Azure buckets. | Hardcoded cloud credentials (AWS/GCP), internal source code leaks, subdomain takeovers. | Public org repos/gists, JS bundle bucket URLs, dangling CNAMEs to unclaimed SaaS/cloud. |

---

## Operational Checklists per Surface

### 1. Acquisitions & Subsidiaries
- Confirm subsidiary/acquisition scope in the Rules of Engagement (e.g., wildcard `"all acquired entities"` vs. named domains only).
- Pivot from parent org names via Crunchbase, Wikipedia, LinkedIn, SEC/company filings, and Reverse WHOIS / TLS org fields.
- Fingerprint legacy stacks (PHP, older Java/Spring/Struts, ColdFusion, old WordPress/Drupal plugins) for known high-impact CVEs and pre-auth flaws.

### 2. Dev, Staging & QA Environments
- Permute discovered subdomains with environment prefixes/suffixes: `dev-`, `stg-`, `stage-`, `uat-`, `qa-`, `sandbox-`, `preprod-`, `internal-`, `test-`, `-v1`, `-beta`.
- Check for IP-allowlist bypasses, shared SSO trust with production, debug endpoints (`/debug`, `/_profiler`, `/phpinfo.php`, `/actuator/env`), and relaxed WAF rules.
- Verify whether findings on staging impact production data, shared identity providers, or internal networks before reporting.

### 3. Origin IPs & ASN Ranges
- Map in-scope ASNs and CIDR ranges; compare SSL certificates, favicon hashes (`mmh3`), and HTML titles against CDN-fronted domains.
- Test direct HTTP/HTTPS access with `Host: <target-domain>` to confirm origin exposure behind Cloudflare/Akamai/Fastly.
- Check exposed management/data services on raw IPs (never dump sensitive customer records; verify access safely with minimal metadata commands).

### 4. Non-Standard Ports
- Probe ports beyond `80/443`: `8000`, `8008`, `8080`, `8081`, `8443`, `8888`, `3000`, `4000`, `5000`, `5601`, `7001`, `8090`, `9000`, `9090`, `9200`, `15672`.
- Look for unauthenticated dashboards, GraphQL/Swagger UIs, Prometheus/Grafana/Kibana, Jenkins, and Spring Boot Actuators.

### 5. Legacy APIs & Mobile Backends
- Inspect mobile binaries (APK/IPA), JS bundles, and Wayback/GAU archives for `/api/v1/`, `/v2/`, `/mobile/`, `/internal/`, `/graphql`.
- Perform differential authorization testing: compare a high-privilege or current-version endpoint against legacy endpoints (`v1` vs `v2`) across two test accounts.

### 6. GitHub / GitLab & Cloud Assets
- Search organization repositories, employee public repos (if in scope), commit history, and CI workflow files for leaked tokens, `.env` files, and internal hostnames.
- Audit cloud storage references (`s3.amazonaws.com`, `blob.core.windows.net`, `storage.googleapis.com`) found in HTML/JS/mobile apps for public listing/write or takeover risks.
- Check DNS CNAME records for dangling third-party services (S3, GitHub Pages, Heroku, Azure App Service, Zendesk, etc.).

---

## Entry-Ease Score

Score how easy it is to **get in** before scoring impact. Test highest first; a hard 10/12 loses to an easy 6/12.

| Signal | 0 | 2 | 4 |
| :--- | :--- | :--- | :--- |
| Admin/BO surface | none | login only | documented API, Swagger/actuator exposed |
| Auth strength | 2FA + WAF + lockout | password only | default/seeded creds, no 2FA |
| Framework age | current | 1–2 minors behind | known CVE in banner/asset fingerprint |
| Credential surface | none leaked | email/brand clue | `.env`/`.git`/JS leak, reused DB creds |
| Reachability | CDN-only | rate-limited | direct origin IP, non-standard port |

## Target Scoring Rubric (Prioritize Before Testing)

Score every discovered live asset from `0` to `12` to decide where to invest manual testing time:

| Criterion | 0 pts | 1 pt | 2 pts |
| :--- | :--- | :--- | :--- |
| **Hunter Saturation** | Main `www` / `app` domain | Known public subdomain | Acquisition, staging, non-standard port, or legacy API |
| **Auth / Role Complexity** | Static marketing site | Single-role login | Multi-tenant, RBAC, SSO/OAuth, payments, or admin actions |
| **Input & Parser Surface** | Read-only HTML | Standard JSON/form inputs | File uploads, webhooks/URL fetchers, XML/PDF/export, GraphQL |
| **WAF / Edge Protection** | Strict managed WAF + CDN | Partial/rate-limited WAF | Direct origin IP, dev/staging without WAF, or raw API host |
| **Data & Action Criticality** | Public data only | User preferences | PII, financial transactions, API keys, infra control, RCE path |
| **Change / Age Signal** | Well-hardened modern service | Periodic updates | Newly acquired, newly deployed, or unmaintained legacy app |

**Priority Tiers:**
- **9–12 pts (Immediate Deep Dive):** Test manually first for Auth Bypass, IDOR/BOLA, SSRF, SQLi, RCE, and Business Logic.
- **5–8 pts (Targeted Scan + Auth Matrix):** Run endpoint discovery, JS analysis, and multi-account access control checks.
- **0–4 pts (Skip / Deprioritize):** Avoid wasting hours on static or heavily picked-over surfaces unless chaining with another finding.

## Related References

- [02-recon-discovery-pipeline.md](02-recon-discovery-pipeline.md)
- [pentest-book: Bug Bounty Methodology](resources/pentest-book/others/bugbounty.md)
- [pentest-book: Cloud Enumeration](resources/pentest-book/enumeration/cloud/README.md)
