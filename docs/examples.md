# Examples

## Basic Usage

### Using OAuth 2.0 (Recommended)

```yaml
stream: myorg/okta-posture

collectors:
  okta:
    source: locktivity/epack-collector-okta@^0.5
    config:
      org_domain: company.okta.com
      client_id: 0oa1234567890abcdef
      key_id: abc123xyz
      level: trust   # optional: trust (default) | audit | internal — see levels.md
    secrets:
      - OKTA_PRIVATE_KEY
```

Then run:

```bash
export OKTA_PRIVATE_KEY="$(cat /path/to/private-key.pem)"
epack collect
```

See [Configuration](configuration.md) for OAuth 2.0 setup instructions.

### Using API Token (Legacy)

```yaml
stream: myorg/okta-posture

collectors:
  okta:
    source: locktivity/epack-collector-okta@^0.5
    config:
      org_domain: company.okta.com
    secrets:
      - OKTA_API_TOKEN
```

Then run:

```bash
export OKTA_API_TOKEN=00abcdef...
epack collect
```

## Sample Output

```json
{
  "protocol_version": 1,
  "data": {
    "schema_version": "1.0.0",
    "collected_at": "2026-02-25T14:00:00Z",
    "collected_at_level": "trust",
    "org_domain": "company.okta.com",
    "posture": {
      "mfa_coverage": 87,
      "mfa_enrolled_users_count": 351,
      "mfa_phishing_resistant": 20,
      "mfa_phishing_resistant_users_count": 83,
      "sso_coverage": 89
    },
    "users": {
      "total_count": 412,
      "enabled_count": 399,
      "password_expired": 2,
      "password_expired_count": 9,
      "locked_out": 0,
      "locked_out_count": 1,
      "inactive": 15,
      "inactive_count": 62,
      "suspended": 3,
      "suspended_count": 13
    },
    "apps": {
      "total_count": 37,
      "sso_count": 33,
      "provisioning_enabled": 40,
      "provisioning_enabled_count": 15,
      "deprovisioning_enabled": 29,
      "deprovisioning_enabled_count": 11
    },
    "privileged_access": {
      "privileged_users_count": 6,
      "super_admin_count": 2,
      "standing_privileged_users_count": 6,
      "privileged_mfa_coverage_pct": 100,
      "privileged_mfa_enrolled_count": 6,
      "privileged_phishing_resistant_pct": 50,
      "privileged_phishing_resistant_count": 3
    },
    "policy": {
      "policy_count": 2,
      "mfa_required_all": false,
      "mfa_required_except_exclusions": false,
      "mfa_required_any": true,
      "mfa_required_coverage_pct": 34,
      "mfa_required_users_count": 136,
      "session_lifetime_min_minutes": 15,
      "session_lifetime_max_minutes": 1440,
      "idle_timeout_min_minutes": 5,
      "idle_timeout_max_minutes": 120
    }
  }
}
```

This is `trust`-level output (org-level aggregates; coverage values are percentages
0-100). The `audit` and `internal` levels add per-entity inventories and extra
surfaces. See [Overview](overview.md) for metric descriptions and [levels.md](levels.md)
for the per-level breakdown.

## CI/CD Integration

### GitHub Actions (with OAuth 2.0)

```yaml
name: Collect Evidence

on:
  schedule:
    - cron: "0 0 * * 1"  # Weekly on Monday
  workflow_dispatch:

jobs:
  collect:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install epack
        run: |
          curl -sSL https://github.com/locktivity/epack/releases/latest/download/epack-linux-amd64 -o epack
          chmod +x epack
          sudo mv epack /usr/local/bin/

      - name: Collect evidence
        run: epack collect --frozen
        env:
          OKTA_PRIVATE_KEY: ${{ secrets.OKTA_PRIVATE_KEY }}

      - name: Upload pack
        uses: actions/upload-artifact@v4
        with:
          name: evidence-pack
          path: packs/*.epack
```

Store the Okta private key as a repository secret named `OKTA_PRIVATE_KEY`.

## Multiple Okta Organizations

To collect from multiple Okta orgs, define separate collectors:

```yaml
stream: mycompany/identity-posture

collectors:
  okta-prod:
    source: locktivity/epack-collector-okta@^0.5
    config:
      org_domain: company.okta.com
      client_id: 0oa1234567890abcdef
      key_id: prodkey123
    secrets:
      - OKTA_PROD_PRIVATE_KEY

  okta-preview:
    source: locktivity/epack-collector-okta@^0.5
    config:
      org_domain: company.oktapreview.com
      client_id: 0oa0987654321fedcba
      key_id: previewkey456
    secrets:
      - OKTA_PREVIEW_PRIVATE_KEY
```

Then set both environment variables:

```bash
export OKTA_PROD_PRIVATE_KEY="$(cat prod-key.pem)"
export OKTA_PREVIEW_PRIVATE_KEY="$(cat preview-key.pem)"
epack collect
```
