# OMG Security Supply-Chain Gate

[![OMG Security](https://security.getomg.dev/badge/github-actions/actions/checkout.svg)](https://security.getomg.dev/github-actions-security)

Deterministic pre-CVE malware, CISA KEV, EPSS, and reachable vulnerability gate for pull requests and CI pipelines — powered by [OMG Security](https://security.getomg.dev).

- **52 ecosystems supported** (npm, PyPI, Cargo, Go, Maven, NuGet, RubyGems, Packagist, GitHub Actions, Dockerfiles, and Linux distros)
- **Zero-config free public tier** (no API key required for up to 60 req/min)
- **Fail-closed guarantees** — incomplete scans or network errors never silently pass
- **PR summary comments & SARIF 2.1.0** upload to GitHub Code Scanning
- **Monorepo workspace support** (`workspaces: 'true'`) and policy-as-code (`.omg-security.json`)

## Quickstart

```yaml
name: OMG Security Gate
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run OMG Security Gate
        uses: omg-cli/omg-security-action@v1
        with:
          preset: strict_malware # strict_malware | balanced | monitor_only
          upload-sarif: 'true'
          # Optional: add OMG_API_KEY from https://security.getomg.dev/account for higher limits
          # api-key: ${{ secrets.OMG_API_KEY }}
```

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `directory` | `.` | Project directory to scan |
| `preset` | `strict_malware` | Policy preset (`strict_malware`, `balanced`, `monitor_only`) |
| `api-key` | `''` | Optional OMG Security API key (omit for free public API) |
| `post-pr-comment` | `'true'` | Post or update a concise PR summary comment |
| `fail-on-warn` | `'false'` | Fail the workflow on warning-level findings |
| `upload-sarif` | `'false'` | Upload SARIF 2.1.0 report to GitHub Code Scanning |
| `remediate-dry-run` | `'false'` | Print upgrade/remediation plan in CI logs |
| `workspaces` | `'false'` | Scan monorepo workspaces independently |

## Links

- [OMG Security Dashboard & Free API Keys](https://security.getomg.dev/account)
- [CI/CD & GitHub Actions Docs](https://security.getomg.dev/docs/ci-cd/)
- [Policy-as-Code Guide](https://security.getomg.dev/docs/policy-as-code/)
- [Live Firehose Detections & Proof](https://security.getomg.dev/proof)
