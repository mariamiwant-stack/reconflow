# Troubleshooting

## `nuclei` or `ffuf` is not found

Install the tools and add them to `PATH`, or pass explicit paths:

```powershell
python scan.py -i .\endpoints.txt --nuclei C:\tools\nuclei.exe --ffuf C:\tools\ffuf.exe --yes
```

## WAF blocks requests

Lower the rate and concurrency:

```powershell
python scan.py -i .\endpoints.txt --allow-hosts example.com --rate-limit 5 --threads 5 --yes
```

A WAF challenge can make results empty; this is not proof that no endpoints
exist.

## TLS errors

For ffuf only:

```powershell
python scan.py -i .\endpoints.txt --insecure --yes
```

## Empty or broken input

- Use UTF-8 files.
- Put one URL per line in TXT.
- Check that relative paths have `--base-host` or `--default-scheme`.

## PowerShell script is blocked

Start PowerShell with a process-scoped policy:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\waf-matrix.ps1 -ScopeFile .\waf-scope.json
```

## `--yes` does nothing

`--yes` only confirms active stages. If `--parse-only` is set, scanners are
skipped by design.
