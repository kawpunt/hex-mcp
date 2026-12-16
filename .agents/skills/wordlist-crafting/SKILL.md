---
name: wordlist-crafting
description: >-
  Use when crafting custom, target-specific wordlists for ffuf (directories, API
  routes, parameters, virtual hosts), subdomain permutations, JS/URL corpus token
  extraction, corporate usernames, or policy-filtered password-audit wordlists.
---

# Wordlist Crafting Skill

Generate compact, high-signal, target-tailored wordlists using local recon data and [`scripts/craft_wordlist.py`](./scripts/craft_wordlist.py) instead of relying solely on generic public lists.

## Required Reading

1. Read [05-custom-wordlist-crafting.md](../../../playbook/05-custom-wordlist-crafting.md) for crafting rules, stack presets, and safe `ffuf` templates.
2. Consult [wordlist-reference.md](../../../playbook/resources/pentest-book/others/wordlist-reference.md) when pairing custom lists with standard SecLists/Assetnote baselines.

## Workflow

1. **Rate Limits & Lockout Policy:** No scope confirmation needed. Note request-rate caps (`ffuf -rate`) and account-lockout / MFA rules before generating or running any wordlist. Hard caps: `<= 10` login pairs per panel, `<= 200` password candidates, `<= 1,000` paths (`200` for admin/BO). Fuzzing is last resort, not first move.
2. **Gather Target Context:** Collect fingerprinted tech stack (`php`, `java`, `node`, `python`, `dotnet`, `go`), brand/product nouns, API versions (`/api/v1/`, `/api/v2/`), local recon artifacts (`out/urls_all.txt`, `out/js/`), and observed password-complexity rules.
3. **Craft Targeted Wordlist Offline:** Run [`scripts/craft_wordlist.py`](./scripts/craft_wordlist.py) with the matching subcommand:
   - `ffuf-paths` — target keywords + stack extensions + API versions + backup suffixes
   - `ffuf-params` — high-signal parameter names + JS/JSON corpus identifiers
   - `ffuf-vhosts` — environment (`dev`, `stg`, `uat`, `sandbox`, `preprod`, `internal`) + service permutations
   - `extract` — offline token, path segment, and parameter mining from local HTML/JS/URL files
   - `passwords` — lockout-safe, policy-filtered audit candidates (`--min-len`, `--require-upper`, `--require-lower`, `--require-digit`, `--require-special`, `--limit`)
   - `usernames` — corporate name patterns (`first.last`, `flast`, `firstl`, `first_last`)
   - `clean` — merge, normalize, filter, and deduplicate existing wordlists
4. **Inspect & Pair Safely:** Review sample entries and entry count before fuzzing, and run `ffuf` with `-ac` (auto-calibration), `-rate`, and required program headers.

## Verification

- Confirm the generated wordlist is non-empty, deduplicated, free of blank lines, and stays within the intended `--limit`.
- For `passwords`, confirm every generated entry satisfies the configured policy flags (`--min-len`, character-class requirements).
