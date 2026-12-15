# 05 — Custom Wordlist Crafting (`ffuf`, Parameters, VHosts & Password Audits)

Generic wordlists (SecLists, Dirb, rockyou) find only what automated scanners and other hunters have already checked. Crafting compact, target-specific wordlists from recon artifacts (JS bundles, Swagger/OpenAPI specs, HTML, subdomains, brand/product names, and tech stacks) uncovers unindexed endpoints, legacy APIs, hidden parameters, virtual hosts, and policy-compliant audit candidates with **much lower duplicate rates**.

> [!IMPORTANT]
> **Authorization, Rate-Limit & Lockout Gate:** Only run fuzzing or password-audit wordlists against explicitly authorized in-scope targets. Always respect program rate limits (`ffuf -rate`), use auto-calibration (`-ac`) to avoid false-positive floods, and verify account-lockout / MFA policies before testing any authentication endpoint.

---

## 1. When to Craft Each Wordlist Type

| Goal | Target Inputs to Mine | Tool Pairing |
| :--- | :--- | :--- |
| **Content / API / Backup Paths** | Brand/product nouns, detected stack (`php`, `java`, `node`, `python`, `dotnet`, `go`), JS route prefixes | `ffuf -w paths.txt -u https://target/FUZZ -ac -rate 50` |
| **Hidden Query / Body Parameters** | JS variable names, JSON response keys, GraphQL fields, high-signal seeds (`id`, `url`, `role`, `debug`) | `ffuf -w params.txt -u "https://target/api/user?FUZZ=1" -ac` |
| **VHosts & Subdomain Permutations** | Org/service tokens + env labels (`dev`, `stg`, `uat`, `sandbox`, `preprod`, `internal`, `legacy`) | `ffuf -w vhosts.txt -u https://ORIGIN_IP -H "Host: FUZZ" -ac` |
| **Corpus Token Extraction** | Local `out/urls_all.txt`, `out/js/*.js`, HTML snapshots, API docs | Feed extracted tokens into `ffuf-paths` or `ffuf-params` |
| **Username & Password-Policy Audit** | Authorized employee names, org/product names, observed password policy (`min_len`, complexity rules) | Authorized audit / lockout-safe spray only (`--limit`) |

---

## 2. Crafting Rules & Heuristics

### 2.1 `ffuf` Content, API & Backup Paths (`ffuf-paths`)
- **Stack-specific extensions:** Do not spray `.aspx` at a Node/Express server or `.php` at Spring Boot. Match extensions to fingerprinted tech (`httpx -td`).
- **API version fallback:** If `/api/v2/invoices` exists, always generate `/api/v1/invoices`, `/api/v3/invoices`, `/mobile-api/invoices`, and `/internal/invoices`.
- **Backup & config suffixes:** Combine key application nouns (`config`, `db`, `users`, `billing`, `admin`, `backup`, `dump`) with `.bak`, `.old`, `.orig`, `.sql`, `.zip`, `.tar.gz`, `.json`, `.yml`, `.env`.

### 2.2 `ffuf` Hidden Parameters (`ffuf-params`)
- Extract `camelCase` and `snake_case` identifiers directly from target JS bundles and JSON payloads.
- Combine domain nouns with high-impact authorization, SSRF, traversal, and debug suffixes: `_id`, `Id`, `_url`, `Url`, `_file`, `_path`, `is_`, `_token`, `_role`, `debug`, `fields`, `filter`, `callback`, `redirect`.

### 2.3 `ffuf` VHosts & Environment Permutations (`ffuf-vhosts`)
- Combine target service names (`api`, `auth`, `portal`, `billing`, `admin`, `cdn`, `app`, `<brand>`) with low-duplicate environment prefixes/suffixes (`dev`, `stg`, `stage`, `uat`, `qa`, `sandbox`, `preprod`, `internal`, `legacy`, `beta`, `v1`, `v2`).
- Test discovered VHosts directly against origin IPs from [02-recon-discovery-pipeline.md](02-recon-discovery-pipeline.md) to uncover unlinked internal apps behind reverse proxies.

### 2.4 Offline Corpus Extraction (`extract`)
- Mine local recon artifacts (`out/urls_all.txt`, `out/js/*.js`, HTML files) offline without sending extra traffic.
- Split URL path segments, query keys, and camelCase/snake_case identifiers into clean deduplicated lists.

### 2.5 Password-Policy Audit & Usernames (`passwords`, `usernames`)
- **Strict Policy Filtering:** Always filter candidates using the target's observed password policy (`--min-len`, `--require-upper`, `--require-lower`, `--require-digit`, `--require-special`) so zero invalid candidates waste lockout attempts.
- **Keep Lists Compact:** Order highest-probability patterns first (`OrgYear!`, `OrgSeasonYear!`, `Product123!`) and cap with `--limit`. Never run unapproved high-volume spraying against live accounts.
- **Username Formatting:** Generate `first.last`, `flast`, `firstl`, `first_last`, `first-last` (optionally with `@domain`) from authorized engagement rosters.

---

## 3. Offline Wordlist Generator CLI (`craft_wordlist.py`)

Use the offline Python CLI at [`.agents/skills/wordlist-crafting/scripts/craft_wordlist.py`](../.agents/skills/wordlist-crafting/scripts/craft_wordlist.py) (100% stdlib, zero network calls). Passing `@filepath` to `--keywords` loads one keyword per line from a local file.

```bash
# 1. Craft stack-aware ffuf path + API + backup wordlist
python .agents/skills/wordlist-crafting/scripts/craft_wordlist.py ffuf-paths \
  --keywords "billing,invoice,ledger,partner,webhook" \
  --stack java --include-backups --limit 5000 -o out/ffuf_paths.txt

# 2. Extract tokens/paths/params offline from local JS & URLs
python .agents/skills/wordlist-crafting/scripts/craft_wordlist.py extract \
  --input out/urls_all.txt out/js/ --mode all --limit 10000 -o out/corpus_tokens.txt

# 3. Craft hidden parameter wordlist from target keywords + JS corpus
python .agents/skills/wordlist-crafting/scripts/craft_wordlist.py ffuf-params \
  --keywords "tenant,account,export,webhook" --corpus out/js/ --limit 3000 -o out/ffuf_params.txt

# 4. Craft VHost / staging permutation list
python .agents/skills/wordlist-crafting/scripts/craft_wordlist.py ffuf-vhosts \
  --domain target.com --keywords "api,portal,billing,auth" --limit 2000 -o out/vhosts.txt

# 5. Craft policy-compliant password-audit candidates (lockout-safe small cap)
python .agents/skills/wordlist-crafting/scripts/craft_wordlist.py passwords \
  --keywords "AcmeCorp,AcmePay" --years "2025,2026" --seasons --leet \
  --min-len 10 --require-upper --require-lower --require-digit --require-special \
  --limit 500 -o out/audit_passwords.txt

# 6. Generate corporate username formats
python .agents/skills/wordlist-crafting/scripts/craft_wordlist.py usernames \
  --names "Alice Smith,Bob Jones" --domain target.com -o out/usernames.txt

# 7. Merge, clean, lowercase, and deduplicate existing wordlists
python .agents/skills/wordlist-crafting/scripts/craft_wordlist.py clean \
  --inputs out/corpus_tokens.txt out/ffuf_paths.txt --lower --min-len 3 -o out/merged_paths.txt
```

---

## 4. Safe `ffuf` Execution Templates

Always include `-ac` (auto-calibrate baseline responses), `-rate` (stay under program limits), and any required bug bounty header:

```bash
# Path & API fuzzing
ffuf -u "https://api-stg.target.com/FUZZ" -w out/ffuf_paths.txt \
  -ac -rate 40 -t 10 -H "X-Bug-Bounty: <handle>" -o out/ffuf_paths.json -of json

# Hidden GET parameter fuzzing
ffuf -u "https://api-stg.target.com/api/v1/profile?FUZZ=1" -w out/ffuf_params.txt \
  -ac -rate 40 -t 10 -H "X-Bug-Bounty: <handle>" -o out/ffuf_params.json -of json

# Virtual Host (VHost) fuzzing against direct origin IP
ffuf -u "https://203.0.113.10" -H "Host: FUZZ" -w out/vhosts.txt \
  -ac -rate 30 -t 10 -H "X-Bug-Bounty: <handle>" -o out/ffuf_vhosts.json -of json
```

## Related References

- [02-recon-discovery-pipeline.md](02-recon-discovery-pipeline.md)
- [pentest-book: Wordlist Reference](resources/pentest-book/others/wordlist-reference.md)
- [pentest-book: Web Fuzzers Comparison](resources/pentest-book/others/web-fuzzers-comparision.md)
- [pentest-book: Password Cracking & Mutations](resources/pentest-book/others/password-cracking.md)
