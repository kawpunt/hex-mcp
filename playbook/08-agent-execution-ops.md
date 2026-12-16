# 08 — Agent Execution Discipline (Anti-Grind & Anti-Repeat Ops)

Lab benchmarks show that the biggest bottleneck in AI-driven assessments is rarely missing vulnerability knowledge—it is **serial waiting, repeated commands, dead-surface grinding, TTY/CLI hangs, and unthrottled 429 retries**. Follow these guardrails on every engagement. The hard caps in §0 override everything else. Run the working loop (LOOK → PICK → HIT → JUDGE → ESCALATE/PIVOT) from [AGENTS.md](../AGENTS.md) §0 on every turn.

---

## 0. No Brute Force

- **Login:** `<= 10` credential pairs per panel per run, then drop the panel. Never rockyou, never a list over `200`. CAPTCHA / lockout / 2FA → stop guessing that panel.
- **Fuzz:** `<= 1,000` words first pass (`200` on admin/BO), stop at `100` consecutive 404s or `0` hits.
- **Order:** default or leaked creds → unauth API/misconfig → known CVE → auth bypass → injection → fuzz last.
- **Pivot:** `3` failed primitives or `15` minutes without a signal → `DEAD_SURFACE`, switch target.

## 1. Stop-Loss & Pivot Budget (Anti-Grind Gate)

Do not burn hundreds of tool calls on empty surfaces or dead candidate pools:

- **Per-Target Budget:** `3` failed primitives or **`15` minutes** without a new confirmed signal (status/length diff, new live endpoint, leaked asset, tech/auth clue) → record `DEAD_SURFACE` in `mission.md` and switch target. Fuzzing is never the first primitive — see [§0](#0-no-brute-force).
- **Diminishing-Returns Kill Switch:** If **`10–15` consecutive probes/candidates** from a pool return `0%` valid hits (`404`, expired, or invalid), stop querying that pool immediately rather than sweeping hundreds more.
- **Tiered Wordlist Discipline:** Always start with compact, target-tailored wordlists (`200–1,000` entries crafted via [05-custom-wordlist-crafting.md](05-custom-wordlist-crafting.md)) instead of firing `3,000+` generic brute-force requests blindly. Escalate wordlist size only after observing a live signal.

---

## 2. Zero-Repeat Execution Ledger (`state/ledger.json`)

Never run the same scan, wordlist, or dork twice across long sessions or context compactions:

1. Before running any active command, query the engagement ledger via [`engagement-manager`](../.agents/skills/engagement-manager/SKILL.md):
   ```bash
   python .agents/skills/engagement-manager/scripts/engagement_cli.py ledger check \
     --engagement engagements/<target> --key "ffuf:api-stg:paths-v1"
   ```
   - Exit `2` (`ALREADY_RUN`): Do **not** re-run unless parameters or target changed; reuse cached output.
2. Immediately after completion, record the result:
   ```bash
   python .agents/skills/engagement-manager/scripts/engagement_cli.py ledger record \
     --engagement engagements/<target> --key "ffuf:api-stg:paths-v1" \
     --target "https://api-stg.target.com" --phase "fuzz" --status empty --hits 0
   ```
   - `3` consecutive zero-hit runs on the same `(target, phase)` trigger a `[STOP-LOSS WARNING]`—mark the surface `DEAD_SURFACE` and move on.

---

## 3. Parallel Fan-Out & Zero Dead-Wait

- **Split Independent Tracks:** Fan out independent work concurrently (subagents or parallel tasks per service/track: e.g., Web/API fuzzing, Non-Standard Ports, JS/OpenAPI offline analysis, Authz Matrix) instead of running one serial blocking command at a time.
- **Overlap Offline & Async Work:** While background scans run, execute offline analysis (`analyze_js_api.py`, `craft_wordlist.py`, `authz_matrix.py`, `report_helper.py`) instead of sitting idle on `wait`.
- **Mandatory Timeouts:** Pass explicit timeouts and rate flags (`-timeout`, `-max-time`, `-rl`) on every network command so a single slow host or dork cannot block for `150–200s`.

---

## 4. Non-Interactive CLI Discipline & 2-Strike Tool Fallback

Agent shells do not provide a full interactive TTY:

- **Non-Interactive Only:** Never invoke interactive prompts (`getpass`, `termios`, password-prompting CLIs) without non-interactive flags/env vars or explicit timeouts.
- **2-Strike Fallback Rule:** If the same CLI tool fails **twice in a row** due to TTY, driver, or environment issues:
  1. Stop retrying that CLI immediately.
  2. Switch to an alternative library, non-interactive tool, or scriptable path.
  3. If no clean fallback exists, log `TOOL_BLOCKED` in `mission.md` and `ledger record --status blocked`, and pivot to another track.

---

## 5. 429 / Quota / Empty-Source Circuit Breaker

Stop hammering blocked or rate-limited external sources:

- **Trigger Conditions:**
  - `2x HTTP 429` from the same source, OR
  - `1x Quota Exceeded` error, OR
  - `2x` consecutive empty responses taking `> 30s`
- **Action:** Disable the source for the engagement and switch to local/alternative sources (`crt.sh`, Censys, Shodan, Wayback/GAU, downloaded JS):
  ```bash
  python .agents/skills/engagement-manager/scripts/engagement_cli.py ledger disable-source \
    --engagement engagements/<target> --source "grep.app" --reason "429 x2"
  ```

---

## 6. Single-Hypothesis Mission Charter & Pre-Filter Before Probe

- **1 Active Hypothesis (`mission.md`):** Keep `engagements/<target>/mission.md` updated with one active hypothesis, explicit stop criteria, and short checkpoint notes. Never switch direction repeatedly without closing or parking the current hypothesis cleanly.
- **Pre-Filter Offline First:** Always run `check-scope`, `craft_wordlist.py clean`, and format/length/regex filtering **before** sending active HTTP or API checks.

---

## 7. Typed Failure Taxonomy & Recovery Ladder

Classify every tool or network failure into a concrete recovery action instead of blindly retrying:

| Failure Class | Trigger / Meaning | Immediate Recovery Action |
| :--- | :--- | :--- |
| `SCOPE_EXCLUDED` | Target failed `check-scope` or matched `out_of_scope`. | Drop target immediately; never probe excluded hosts. |
| `ALREADY_RUN` | Action key exists in `state/ledger.json`. | Reuse existing output/evidence; do not re-run unchanged. |
| `SOURCE_DISABLED` | External source tripped circuit breaker. | Switch to alternate source (`crt.sh`, Censys, Wayback, local JS). |
| `RATE_LIMITED_429` | `2x HTTP 429` or `1x Quota Exceeded`. | Lower `-rate`, wait, or run `ledger disable-source` and pivot. |
| `WAF_BLOCKED` | Edge WAF blocking generic payloads on `80/443`. | Pivot to origin IP (if in scope), `stg-`/`uat-`, or `/api/v1/`. |
| `TOOL_ENV_BROKEN` | `2x` CLI/TTY/PATH errors (`getpass`, missing binary). | Stop retrying CLI; switch to stdlib/scriptable fallback or log `TOOL_BLOCKED`. |
| `CLIENT_TIMEOUT` | Slow command/hang (`> 30s` empty or timeout). | Reduce wordlist/scope size, enforce explicit `-timeout`, or split work. |
| `DEAD_SURFACE` | `25–30` calls / `10` min or `10–15` probes with `0` hits. | Close hypothesis in `mission.md` and pivot to next surface. |

---

## 8. Evidence Envelope & `32 KiB` Context Budget (`mcp/hex_mcp.py`)

When running via the local MCP server ([`../mcp/hex_mcp.py`](../mcp/hex_mcp.py)):

- **Retained Full Evidence + Bounded Reply:** Heavy analysis tools (`hex_analyze_api`, `hex_triage_mobile`, `hex_audit_source`) write complete JSON to `evidence_path` on disk and return only a `<= 32 KiB` summary envelope (`summary`, `coverage`, `limitations`, `sections`, `preview`).
- **Paginate Instead of Re-Parsing:** Use `hex_query_evidence(evidence_path, section, offset, limit, fields, filter_contains)` to inspect full tables cleanly without blowing the context window.
- **Examined Coverage Honesty:** An empty result proves absence **only within the examined scope** (`coverage` + `limitations`); never claim global absence outside examined inputs.

## Related References

- [01-high-value-attack-surfaces.md](01-high-value-attack-surfaces.md)
- [02-recon-discovery-pipeline.md](02-recon-discovery-pipeline.md)
- [05-custom-wordlist-crafting.md](05-custom-wordlist-crafting.md)
- [`engagement-manager`](../.agents/skills/engagement-manager/SKILL.md)
