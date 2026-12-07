# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.0.x   | yes       |

## Authorized use

ReconFlow is for systems you own or for engagements with written authorization.
Active stages require the `--yes` flag; use `--allow-hosts` to restrict the
scope. The WAF matrix requires `-Authorized`, `"authorized": true` in the scope
file and a filled `policyUrl`.

## What the tool does

- Parses endpoint lists.
- Sends reconnaissance requests through `nuclei` and `ffuf`.
- Builds reports.
- Runs a low-rate WAF coverage matrix after explicit confirmation.

It does not bypass authentication, exploit vulnerabilities or modify target
state.

## Data

Reports and `endpoints.json` can contain internal URLs and response fragments.
They are written to `out/` and excluded from git. Do not commit scan results or
share them without review.

## Reporting

Open a private GitHub Security Advisory for vulnerabilities in ReconFlow.
