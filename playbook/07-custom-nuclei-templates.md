# 07 — Custom `nuclei` Templates & Regression Checks

Stock public `nuclei` templates are run by thousands of scanners and produce mostly duplicates. Writing small, custom, **non-destructive** templates for newly discovered acquisition stacks, staging exposures, exposed API specs, or incomplete patch regressions scales unique **High/Critical** discoveries across wide scopes.

> [!IMPORTANT]
> Only run custom templates against verified in-scope targets. Always configure explicit rate limits (`-rl`), low concurrency (`-c`), and required program identification headers (`-H`).

---

## 1. When to Author a Custom Template

- **Acquisition / Legacy Fingerprint:** You discover an unpatched service or custom admin path on one subsidiary and want to check all `200+` acquired hosts/ASN IPs cleanly.
- **Internal Swagger / Actuator / GraphQL Patterns:** You notice a target-specific URL convention (e.g., `/internal-api/v1/swagger.json`, `/svc-health/env`).
- **Patch Regression / Incomplete Fix:** A program fixed a bug on `www` or `/v2/`, and you want to verify whether `/v1/`, `stg-`, or regional domains remain unpatched.

---

## 2. Minimal, Low-False-Positive YAML Skeleton

Keep matchers strict (`matchers-condition: and`) so generic `200 OK` SPA catch-all pages never trigger false positives:

```yaml
id: custom-target-exposed-openapi

info:
  name: Exposed Internal OpenAPI Specification
  author: researcher
  severity: medium
  description: Detects unauthenticated internal OpenAPI/Swagger specs with unique target identifiers.
  tags: custom,exposure,api

http:
  - method: GET
    path:
      - "{{BaseURL}}/internal/v1/openapi.json"
      - "{{BaseURL}}/api-docs/swagger.json"

    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200

      - type: word
        part: header
        words:
          - "application/json"

      - type: word
        part: body
        condition: and
        words:
          - '"openapi"'
          - '"paths"'
          - '"/internal/'
```

---

## 3. Anti-False-Positive & Safety Checklist

Before running a template across multiple hosts:
1. **SPA Catch-All Guard:** Always match `Content-Type` header (`application/json`, `text/plain`, `application/xml`) AND multiple unique body keys—never match HTTP `200` alone.
2. **Non-Destructive Probes Only:** Prefer `GET` / `HEAD` or benign read-only probes. Never put destructive `DELETE`/`POST` state mutations or heavy fuzz payloads inside wide-scope templates.
3. **Single-Host Dry Run First:** Validate against one known positive/negative host (`nuclei -u https://stg.target.com -t custom.yaml -debug`) before running on a full `live_http.txt` list.
4. **Rate-Limited Execution:**
   ```bash
   nuclei -l out/in_scope_urls.txt -t engagements/<target>/custom-templates/ \
     -rl 25 -c 5 -H "X-Bug-Bounty: <handle>" -o out/custom_nuclei_hits.txt
   ```

## Related References

- [02-recon-discovery-pipeline.md](02-recon-discovery-pipeline.md)
- [04-anti-duplicate-and-reporting.md](04-anti-duplicate-and-reporting.md)
- [06-tech-stack-playbooks.md](06-tech-stack-playbooks.md)
