# Architecture

## Pipeline

```text
input TXT/CSV
   │
   ▼
scan.py: parse + normalize
   │
   ├─► endpoints.json
   ├─► nuclei_targets.txt
   └─► parsed_endpoints.csv
          │
          ├─► nuclei
          └─► ffuf
                 │
                 ▼
          Markdown / JSON / CSV reports
```

## Modules

| File | Responsibility |
|------|----------------|
| `scan.py` | Parsing, normalization, orchestration, reports |
| `ffuf-scan.ps1` | Calibrated ffuf run with rate limits |
| `waf-matrix.ps1` | Low-rate WAF coverage matrix with scope gates |
| `wordlist_common.txt` | Small built-in wordlist for demos |

## Stages

1. **Parse** — read TXT/CSV, resolve relative paths, deduplicate.
2. **Filter** — apply `--allow-hosts` and `--kinds`.
3. **Nuclei** — run templates with severity and rate limits.
4. **ffuf** — discover paths and API endpoints.
5. **Report** — build Markdown, JSON and CSV artifacts.

`--parse-only` stops after stage 2. `--report-only` rebuilds stage 5 from
existing artifacts.

## Safety gates

- Active scanning requires `--yes`.
- `--allow-hosts` restricts targets.
- `waf-matrix.ps1` requires `-Authorized` and a scope file with
  `"authorized": true`.
- Reports and runtime data are excluded from git.
