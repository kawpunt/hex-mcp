# 10 — White-Box Source-Code Audit (Route -> Auth -> Dangerous Sinks)

When source code is available (open-source repos, authorized white-box reviews, or recovered `.js.map` bundles), trace **entry routes → authentication/authorization middleware → dangerous sinks** instead of relying purely on black-box scanning.

> [!IMPORTANT]
> Automated regex sink matching produces candidates, **not** confirmed vulnerabilities. Always trace user-controlled input from the route/handler into the sink and verify sanitization/authz before reporting.

---

## 1. Two-Pass Audit Method

### Pass A: Route -> Auth & Ownership Audit (IDOR / BFLA)
1. List all HTTP/GraphQL route handlers (`@GetMapping`, `router.get/post`, `@app.route`, `http.HandleFunc`, `[HttpPost]`).
2. Check whether authentication middleware (`requireAuth`, `@PreAuthorize`, `Depends(get_current_user)`) is applied consistently—especially on `/v1/`, `/internal/`, `/admin/`, and `DELETE`/`PUT`/`PATCH` routes.
3. Check object-lookup queries (`findById(req.params.id)` vs `findOne({ id, orgId: req.user.orgId })`) for cross-tenant IDOR/BOLA.

### Pass B: Dangerous Sink-to-Source Tracing
- **SQLi / ORM Injection:** String concatenation/interpolation inside `.query(...)`, `.execute(...)`, `.raw(...)`, `$where`, or dynamic `ORDER BY` fields.
- **Command Execution:** `subprocess.*(..., shell=True)`, `os.system`, `child_process.exec`, `Runtime.getRuntime().exec`, `exec`/`shell_exec`.
- **Deserialization:** `pickle.loads`, `yaml.load(..., Loader=Loader)` / `yaml.unsafe_load`, `ObjectInputStream.readObject`, PHP `unserialize`, `BinaryFormatter`.
- **SSRF:** User-controlled URLs passed directly into `requests.get`, `fetch`, `axios`, `urllib`, `RestTemplate`, `http.Get`, `curl_exec` without private-IP/redirect validation.
- **SSTI / Template Injection:** `render_template_string`, `jinja2.Template(...)`, `ejs.render` with unescaped user input.
- **Path Traversal:** `path.join` / `os.path.join` / `sendFile` / `FileInputStream` with unvalidated filenames without `realpath` prefix checks.
- **Auth / JWT Weaknesses:** `jwt.decode(..., verify=False)`, `verify_signature: false`, hardcoded JWT secrets, `algorithm="none"`.

---

## 2. Offline Sink & Route Scanner (`audit_sinks.py`)

Run [`audit_sinks.py`](../.agents/skills/source-code-audit/scripts/audit_sinks.py) to index high-risk lines (`file:line`) before manual code review:

```bash
python .agents/skills/source-code-audit/scripts/audit_sinks.py scan \
  --input engagements/<target>/recon/src/ --max-findings 300 \
  -o engagements/<target>/findings/source_audit_candidates.md
```

## Related References

- [03-high-critical-vuln-hunting.md](03-high-critical-vuln-hunting.md)
- [06-tech-stack-playbooks.md](06-tech-stack-playbooks.md)
- [pentest-book: Code Review](resources/pentest-book/others/code-review.md)
- [`source-code-audit`](../.agents/skills/source-code-audit/SKILL.md)
