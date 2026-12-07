# Setup

## Requirements

- Python 3.10 or newer.
- `nuclei` in `PATH`.
- `ffuf` in `PATH`.
- PowerShell 5.1+ for `.ps1` modules.

## Verify

```powershell
python --version
nuclei -version
ffuf -V
```

## Install

```powershell
git clone https://github.com/mariamiwant-stack/reconflow.git
cd reconflow
```

No Python packages are required.

## First run

```powershell
Copy-Item .\examples\endpoints.sample.txt .\endpoints.txt
python scan.py -i .\endpoints.txt --parse-only
```

Inspect `out\endpoints.json` and `out\nuclei_targets.txt`. Then run active
stages for authorized hosts:

```powershell
python scan.py -i .\endpoints.txt --allow-hosts example.com --yes
```

## WAF matrix

```powershell
Copy-Item .\examples\waf-scope.example.json .\waf-scope.json
# edit scope: targets, policyUrl, authorized=true
.\waf-matrix.ps1 -ScopeFile .\waf-scope.json -Authorized
```

## Help

```powershell
python scan.py --help
```
