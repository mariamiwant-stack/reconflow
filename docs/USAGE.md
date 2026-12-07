# Usage

## Input

One URL per line in TXT, or CSV with URL-like values. Relative paths are
resolved with `--base-host` or `--default-scheme`.

Example:

```text
https://example.com/
https://example.com/api/v1/users
https://example.com/admin
```

## Parse only

```powershell
python scan.py -i .\endpoints.txt --parse-only
```

This creates `out\endpoints.json`, `out\nuclei_targets.txt` and
`out\parsed_endpoints.csv` without sending active requests.

## Active scan

```powershell
python scan.py -i .\endpoints.txt --allow-hosts example.com --yes
```

Use `--severity critical,high` to narrow nuclei results, `--rate-limit` and
`--threads` to control load, and `--skip-nuclei` or `--skip-ffuf` to run one
stage only.

## Rebuild reports

```powershell
python scan.py --report-only
```

## WAF matrix

Copy `examples\waf-scope.example.json` to `waf-scope.json`, fill the scope and
set `"authorized": true`. Then:

```powershell
.\waf-matrix.ps1 -ScopeFile .\waf-scope.json -Authorized
```

Without the flag and the scope confirmation the script prints a dry-run plan.

## Reports

- `00_parse_report.md` — input and normalization summary.
- `01_report_nuclei.md` — nuclei findings.
- `02_report_ffuf.md` — ffuf discoveries.
- `03_run_log.md` — command log.
- `ffuf/` — raw ffuf JSON.

Review reports before sharing: they can contain internal URLs and response
fragments.
