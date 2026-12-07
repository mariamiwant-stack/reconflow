# Security model

## Scope

ReconFlow is a reconnaissance pipeline for authorized engagements. It does not
exploit vulnerabilities or bypass authentication.

## Controls

| Control | Effect |
|---------|--------|
| `--yes` | Required for active nuclei/ffuf stages |
| `--allow-hosts` | Restricts active targets |
| `waf-scope.json` + `-Authorized` | Required for the WAF matrix |
| `--parse-only` | No active requests |
| `.gitignore` | Keeps reports, logs and scope out of git |

## Data handling

`out/`, `waf-out/`, `endpoints.txt`, `hdr-a.txt`, `err-a.html` and
`waf-scope.json` are excluded from git. They can contain internal URLs,
response fragments and target metadata. Review before sharing.

## External tools

`nuclei` and `ffuf` run with the flags passed by `scan.py`. Their own licenses
and templates apply. Do not run untrusted templates against production systems.

## Reporting

Open a private GitHub Security Advisory for vulnerabilities in ReconFlow.
