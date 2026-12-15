# 02 — Recon & Discovery Pipeline

Use this 5-phase pipeline as the standard reconnaissance workflow for wide-scope authorized targets. The goal is not maximum raw volume—it is surfacing **uncontested, high-value assets** mapped to [01-high-value-attack-surfaces.md](01-high-value-attack-surfaces.md).

> [!IMPORTANT]
> **Before Phase 1:** Load the program scope / RoE. Record explicit out-of-scope domains, third-party SaaS exclusions, required custom HTTP headers (e.g., `X-Bug-Bounty`), and maximum request-rate limits.

---

## Phase 1: Root & Infrastructure Discovery (Go Wide)

**Objective:** Discover subsidiaries, ASNs, raw IP ranges, and unlinked root domains owned by the target organization.

1. **Acquisitions & Subsidiaries**
   - Check Crunchbase, Wikipedia, LinkedIn, and corporate press releases/filings to identify acquired brands and subsidiary root domains.
   - Verify each discovered subsidiary is covered by the target scope before probing.
2. **ASN & IP Ranges**
   - Look up organization ASNs via `bgp.he.net` or `asnmap` to enumerate owned IP blocks (`CIDR` ranges).
   - Command template:
     ```bash
     asnmap -org "Target Org Name" -silent -o out/asn_cidrs.txt
     ```
3. **Reverse WHOIS & Organization Certificates**
   - Query Shodan, Censys, and `crt.sh` by **Organization Name** (not just domain) to uncover domains sharing TLS certificate subjects/SANs or WHOIS org metadata.
   - Example `crt.sh` query (by org or root pattern):
     ```bash
     curl -s "https://crt.sh/?O=Target+Org+Name&output=json" | jq -r '.[].name_value' | sort -u > out/crt_orgs.txt
     ```

**Phase 1 Output:** `out/root_domains.txt`, `out/asn_cidrs.txt`, `out/org_certs.txt`.

---

## Phase 2: Deep Subdomain Enumeration (Go Deep)

**Objective:** Go beyond public passive lists (which every hunter has) using custom wordlists and permutations.

1. **Passive Enumeration**
   - Combine multiple passive sources (`subfinder`, `amass enum -passive`, `assetfinder`):
     ```bash
     subfinder -dL out/root_domains.txt -all -silent -o out/subs_passive_sf.txt
     assetfinder --subs-only target.com > out/subs_passive_af.txt
     amass enum -passive -df out/root_domains.txt -o out/subs_passive_amass.txt
     cat out/subs_passive_*.txt | sort -u > out/subs_passive.txt
     ```
2. **Active Brute-Force & Permutations (Crucial for Avoiding Dupes)**
   - Generate target-specific permutations from passive findings using `alterx` (e.g., if `api-dev.target.com` exists, test `api-stg`, `api-uat`, `api-v2`, `api-qa`, `api-sandbox`).
   - Resolve cleanly with trusted resolvers using `puredns` (which handles wildcard DNS filtering):
     ```bash
     alterx -l out/subs_passive.txt -enrich -silent | puredns resolve -r resolvers.txt -w out/subs_resolved.txt
     ```
3. **DNS Record Enrichment**
   - Check `CNAME`, `A`, `AAAA`, and `TXT` records (with `dnsx`) to flag potential **subdomain takeovers** (dangling CNAMEs) and separate CDN-fronted hosts from direct origin IPs.
     ```bash
     dnsx -l out/subs_resolved.txt -a -cname -resp -silent -o out/dns_records.txt
     ```

**Phase 2 Output:** `out/subs_resolved.txt`, `out/dns_records.txt`.

---

## Phase 3: Port Scanning & HTTP Probing

**Objective:** Isolate non-standard ports, direct origin services, and forgotten portals.

1. **Port Scanning (Non-Standard Ports & Origin IPs)**
   - Run `naabu` or `masscan` against resolved origin IPs and in-scope ASN ranges for the top `1,000+` ports.
   - Tip: Exclude `80,443` in a separate pass to isolate non-standard services (`8080`, `8443`, `3000`, `5000`, `9000`, `9200`, etc.) first:
     ```bash
     naabu -list out/origin_ips.txt -top-ports 1000 -exclude-ports 80,443 -rate 500 -silent -o out/nonstandard_ports.txt
     ```
2. **HTTP Probing**
   - Pipe all discovered hosts and `host:port` targets into `httpx` with status code, title, tech detection, and content length:
     ```bash
     httpx -l out/hosts_and_ports.txt -sc -title -td -cl -location -silent -rl 50 -o out/live_http.txt
     ```
3. **Visual Triage**
   - Capture screenshots with `gowitness` (or `eyewitness`) on live URLs. Manually reviewing screenshots quickly spots forgotten admin logins, custom stack-trace error pages, dev dashboards, and exposed Swagger/GraphQL UIs:
     ```bash
     gowitness scan file -f out/live_urls.txt --threads 5
     ```

**Phase 3 Output:** `out/nonstandard_ports.txt`, `out/live_http.txt`, `screenshots/`.

---

## Phase 4: JavaScript & Endpoint Extraction

**Objective:** Extract hidden APIs, legacy versions, internal hostnames, and leaked secrets from client-side code and archives.

1. **Active Crawling & Historical URLs**
   - Combine `katana` (active JS-aware crawling) with `gau` / `waybackurls` (historical endpoints):
     ```bash
     katana -list out/live_urls.txt -jc -d 3 -rl 30 -silent -o out/urls_katana.txt
     cat out/root_domains.txt | gau --threads 5 > out/urls_gau.txt
     cat out/urls_katana.txt out/urls_gau.txt | sort -u > out/urls_all.txt
     ```
2. **JavaScript Analysis & Secret Scanning**
   - Isolate `.js` URLs (`grep -iE '\.js(\?|$)' out/urls_all.txt`), fetch live bundles, and extract endpoints/internal paths (`LinkFinder`) plus credentials/tokens (`trufflehog`):
     ```bash
     # Endpoint discovery in downloaded JS files
     python3 linkfinder.py -i "out/js/*.js" -o cli > out/js_endpoints.txt

     # Secret scanning on downloaded JS / public repo clones
     trufflehog filesystem out/js/ --only-verified
     ```
3. **High-Signal Endpoint Filtering**
   - Grep `out/urls_all.txt` and `out/js_endpoints.txt` for:
     - Legacy/mobile APIs: `/api/v1`, `/api/v2`, `/mobile-api`, `/internal`, `/graphql`
     - Admin/debug paths: `/admin`, `/swagger`, `/openapi`, `/actuator`, `/metrics`, `/debug`
     - High-risk parameters: `url=`, `redirect=`, `next=`, `file=`, `path=`, `template=`, `id=`, `account_id=`, `user_id=`, `cmd=`, `query=`

**Phase 4 Output:** `out/urls_all.txt`, `out/js_endpoints.txt`, `out/verified_secrets.txt`.

> [!TIP]
> Feed `out/urls_all.txt` and `out/js/*.js` into the offline wordlist generator in [05-custom-wordlist-crafting.md](05-custom-wordlist-crafting.md) (`extract`, `ffuf-paths`, `ffuf-params`) to fuzz hidden routes and parameters tailored to the target's exact vocabulary.

---

## Phase 5: Surface-to-Vulnerability Handoff

Tag every prioritized target with its surface category from [01-high-value-attack-surfaces.md](01-high-value-attack-surfaces.md) and route it directly to [03-high-critical-vuln-hunting.md](03-high-critical-vuln-hunting.md):

| Discovered Signal | Surface Tag | Next Testing Track (`03-high-critical-vuln-hunting.md`) |
| :--- | :--- | :--- |
| Subsidiary / old brand domain | Acquisitions & Subsidiaries | Known CVEs/RCE, legacy SQLi, weak auth |
| `uat-`, `stg-`, `sandbox-`, `preprod-` | Dev / Staging / QA | Debug endpoints, default creds, SSRF, WAF-less injection |
| Raw ASN IP returning app or DB port | Origin IPs & ASN Ranges | Direct-to-origin WAF bypass, exposed DB/Jenkins/Docker |
| Port `8080/8443/3000/5000/9000/9200` | Non-Standard Ports | Swagger/GraphQL authz, Actuators, admin panels |
| `/api/v1/`, `/mobile-api/` | Legacy & Mobile APIs | IDOR/BOLA, BFLA, Mass Assignment, version diffing |
| `.env`, bucket URL, dangling CNAME | GitHub & Cloud Assets | Secret validation, S3/Azure/GCP ACLs, Subdomain Takeover |

## Related References

- [05-custom-wordlist-crafting.md](05-custom-wordlist-crafting.md)
- [pentest-book: Domain Enumeration](resources/pentest-book/recon/domain-enum.md)
- [pentest-book: Subdomain Enumeration](resources/pentest-book/recon/subdomain-enum/README.md)
- [pentest-book: Web Recon](resources/pentest-book/recon/webs-recon.md)
- [pentest-book: Host Scanning](resources/pentest-book/recon/host-scanning.md)
- [pentest-book: Web Enumeration](resources/pentest-book/enumeration/web/README.md)
