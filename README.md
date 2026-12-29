# epack-collector-okta

Okta organization security posture collector for [epack](https://github.com/locktivity/epack).

## Overview

This collector gathers security posture metrics from an Okta organization, including:

- **Posture**: MFA coverage, phishing-resistant MFA, SSO coverage
- **Users**: Account health (expired passwords, lockouts, inactive and suspended accounts)
- **Apps**: Provisioning and deprovisioning automation
- **Privileged Access**: Admin role coverage, super admins, and privileged MFA strength
- **Policy**: MFA coverage evaluation, session settings
- **Device access**: Managed-device enforcement and device-assurance policies
- **Groups, network zones, identity providers, hooks, API tokens, org settings, and a security-relevant system-log slice** (surfaced at `audit` / `internal`)

## Collection levels

The collector supports three cumulative levels, selected by the `level` key in
`epack.yaml`. Each higher level is a strict superset of the one below it.

- **trust** (default): org-level aggregates only (counts, percentages, on/off flags). No user logins, app names, policy details, or system-log events. Matches the collector's long-standing output.
- **audit**: adds per-entity detail for an auditor: users with their MFA status, admins with their roles, groups with their members, apps, network zones, IdPs, hooks, and API tokens with who created them. Also adds each policy's rules and 7-day counts of security-relevant system-log events. Login is the only user identifier; profile attributes beyond login are excluded.
- **internal**: adds the rawest data for ongoing internal monitoring and review: per-user factor lists and activity timestamps, network-zone and IdP definitions, hook endpoint hosts, and the security-relevant system-log event slice.

User profile attributes beyond login, password hashes, session tokens, IdP
signing keys / client secrets, hook authentication headers, and full hook / SSO
URLs are **never** emitted at any level. See [docs/levels.md](docs/levels.md)
for the full per-surface, per-level breakdown.

For very large orgs, inventories are capped (50,000 users, 5,000
apps, 10,000 groups, 200,000 total group-membership rows, 5,000 system-log
events); a `*_truncated` flag and dropped-row count mark any cap that fires.
Recommend `--timeout 30m` for orgs over 10,000 users at `audit` and `internal`.

```yaml
collectors:
  okta:
    source: locktivity/epack-collector-okta@^0.5
    config:
      level: audit   # trust | audit | internal
      org_domain: company.okta.com
```

## Installation

```bash
go install github.com/locktivity/epack-collector-okta/cmd/epack-collector-okta@latest
```

Or build from source:

```bash
make build
```

## Configuration

### epack.yaml

```yaml
collectors:
  okta:
    source: locktivity/epack-collector-okta@^0.2
    level: trust                           # trust | audit | internal
    config:
      org_domain: company.okta.com
      client_id: 0oa1234567890abcdef
      key_id: abc123xyz                    # From Okta public key settings
    secrets:
      - OKTA_PRIVATE_KEY
```

### Authentication

#### OAuth 2.0 (Recommended)

1. Create an OAuth 2.0 service app in Okta Admin Console
2. Configure public key authentication and generate a key pair
3. Uncheck **Require Demonstrating Proof of Possession (DPoP)**
4. Download the private key in **PEM format** (not JWK/JSON)
5. Copy the **Key ID** from the public key settings (General → Client Credentials → Public Keys)
6. Grant the API scopes for the levels you intend to run (see [Required OAuth scopes](#required-oauth-scopes))
7. Assign **Read Only Administrator** role to the service app (Security → Administrators). The API-token surface at `audit` / `internal` additionally requires a **Super Administrator**-equivalent role.
8. Set `OKTA_PRIVATE_KEY` environment variable:
   ```bash
   export OKTA_PRIVATE_KEY="$(cat ~/.okta/epack-private-key.pem)"
   ```

### Required OAuth scopes

The collector requests the scopes for the level it runs at; each level includes
the scopes of the levels below it. A scope the service app has not been granted
is dropped from the issued token, and the values that need it are then left out,
with a gap in the collector result and a `diagnostics.warnings` entry. Grant the
scopes for your level **before** running to collect every surface.

| Scope | Levels | Surface |
|---|---|---|
| `okta.users.read` | trust+ | Users, their factors and groups, posture, privileged access, policy coverage, org settings' `self_service_recovery_enabled` (audit+) |
| `okta.groups.read` | trust+ | Group resolution, groups surface, policy scope summaries (audit+) |
| `okta.apps.read` | trust+ | Apps |
| `okta.policies.read` | trust+ | Policy, IdP routing rules; org settings' `self_service_recovery_enabled` (audit+) |
| `okta.roles.read` | trust+ | Privileged access (role assignments, custom roles); listing role assignments needs a Super Administrator-level role |
| `okta.deviceAssurance.read` | trust+ | Device access (requires the Device Assurance feature) |
| `okta.authenticators.read` | audit+ | Per-factor-type counts |
| `okta.networkZones.read` | audit+ | Network zones |
| `okta.idps.read` | audit+ | Identity providers, which name the providers users sign in through |
| `okta.eventHooks.read` | audit+ | Event hooks |
| `okta.inlineHooks.read` | audit+ | Inline hooks |
| `okta.logs.read` | audit+ | System log |
| `okta.orgs.read` | audit+ | Org settings |
| `okta.apiTokens.read` | audit+ | API tokens (also requires a Super Administrator-level role) |

When a scope is missing or a feature is not licensed (for example custom admin
roles without Okta Identity Governance), the affected values are left out rather
than failing the run (see [Partial collection and exit codes](#partial-collection-and-exit-codes)).

#### API Token (Legacy)

1. Create an API token in Okta Admin Console
2. Set `OKTA_API_TOKEN` environment variable

The SSWS API-token path is deprecated; prefer an OAuth 2.0 service app. With an
SSWS token, surface access is governed by the token owner's assigned admin role
rather than OAuth scopes: a **Read Only Administrator** covers most surfaces at
`trust` and `audit`, while the API-token and admin-role inventories at `audit` /
`internal` require a **Super Administrator**-equivalent role. Migrate to an OAuth
service app to use the scope-based model above.

## Output Schema

See [docs/schema/v1.0.0.json](docs/schema/v1.0.0.json) for the full JSON schema.

Each percentage sits beside the count it is computed from, such as
`posture.mfa_enrolled_users_count` for `posture.mfa_coverage`, and is rounded
down: 87 is `floor(100 × 351 ÷ 399)`. The schema names each percentage's count
and population, and the SDK checks the arithmetic every time the collector
emits. `mfa_required_all`, `managed_device_required` and
`managed_device_required_for_admins` name their counts too, and are true when
the count is the whole population.

### Partial collection and exit codes

The run fails only when the configuration is invalid or the sign-in fails. The
sign-in proves the credential before any surface is read: an API token reads the
user it belongs to (`GET /api/v1/users/me`), and a service app exchanges its
signed assertion at the org's token endpoint.

| Exit | Code | When |
|---|---|---|
| 0 | | The run collected, even if some values were left out |
| 1 | `invalid_response` | The sign-in response was not what the collector expects |
| 2 | `config_invalid` | `org_domain` or the credentials are missing, `OKTA_PRIVATE_KEY` is not a PEM-encoded RSA key, or the token endpoint answered `invalid_request` or `unsupported_grant_type` |
| 3 | `auth_failed` | Okta rejected the API token or the service app's assertion |
| 3 | `permission_denied` | Okta refused a requested OAuth scope at the token exchange |
| 4 | `rate_limited`, `vendor_error`, `timeout` | The sign-in could not reach Okta |

After the sign-in, a value the collector cannot read is left out rather than
written as 0, false, or an empty list: a top-level metric is `null`, and an
inventory or a whole surface is absent. The artifact
`artifacts/okta.collector-result.json` lists a gap for each value left out, with
a code such as `permission_denied`, `rate_limited`, or `not_licensed`, along with
the API operations the collector called and the identity it signed in as. The
`diagnostics.warnings` entries remain. A percentage is also `null` when its
population is empty, such as `sso_coverage` in an org with no apps of its own;
`users.enabled_count`, `users.total_count` and `apps.total_count` give those
populations, and the percentage's count is 0.

Each gap names the call that failed, by operation and call number, and the line
of the collector that recorded it. A `permission_denied` gap names the scope to
grant, as `missing_permission`, when the service app asked for it and Okta did
not grant it. When Okta granted the scope and still refused the read, the
service app's admin role cannot read the surface, so the gap names no scope and
its warning says the app needs an admin role that can read it. A gap under an
API token names no scope either, since the token acts with its owner's admin
roles. At the audit and internal levels, each gap also carries the warning the
collector wrote for it. Each operation in the collector result lists the OAuth
scope its call needs, as `permission`.

In `artifacts/okta.idp-posture.json`, a value Okta does not report at all, such
as `weak_password_pct`, is left out with an `unsupported` gap. A value Okta
reports that is not read yet is left out with a `not_read` gap. These are
`policy.phishing_resistant_required_for_privileged`, which Okta reports in
`ACCESS_POLICY` rules, `policy.legacy_auth_blocked`, which Okta sets in each
app's sign-in policy, and `app_security.authorized_third_party_apps_count`,
which Okta reports as each user's app grants. `policy.mfa_required_coverage_pct`
and `mfa_required_user_count` get a `not_read` gap too when the sign-on policies
leave someone out and an active app has an app sign-in policy. That policy can
require MFA in its `ACCESS_POLICY` rules. `policy.mfa_required` gets one when
someone they leave out is not excluded by name. A `not_read` gap does not make
a run partial.

The collector result also lists the run's steps, from `sign_in` to
`org_settings`, with the calls each one made; a trust run has the first six. It
records how the collector signed in: `private_key_jwt` with the scopes it
requested and the scopes Okta granted, or `api_token`. A service app's sign-in
also records `read_only`, since its token carries only the read scopes the
collector asks for. At the audit and internal levels, the result's request rows
carry Okta's error code for each failed response, such as `E0000047` for a rate
limit or `E0000006` for a refused read.

### Example Output

```json
{
  "schema_version": "1.0.0",
  "collected_at": "2026-02-25T14:00:00Z",
  "collected_at_level": "trust",
  "org_domain": "company.okta.com",
  "posture": {
    "mfa_coverage": 85,
    "mfa_enrolled_users_count": 351,
    "mfa_phishing_resistant": 20,
    "mfa_phishing_resistant_users_count": 83,
    "sso_coverage": 89
  },
  "users": {
    "total_count": 412,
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
    "mfa_required_any": true,
    "mfa_required_coverage_pct": 33,
    "mfa_required_users_count": 136,
    "session_lifetime_min_minutes": 15,
    "session_lifetime_max_minutes": 1440,
    "idle_timeout_min_minutes": 5,
    "idle_timeout_max_minutes": 120
  }
}
```

## Development

### Build

```bash
make build
```

### Test

```bash
make test
```

### SDK Conformance Test

```bash
make sdk-test
```

### Trace map

`docs/schema/trace-map.json` links each field of the artifacts to the calls
whose failure leaves it out or changes it, the source lines behind it, and the
lines that record its gaps. The collector embeds it, and every pack carries it
in the collector's build file. After a change to the code, rewrite it and commit
the result:

```bash
make trace-map
```

CI fails when the committed map is stale.

### End-to-End Tests

E2E tests make real API requests to Okta. They are excluded from normal test runs via a build tag and require environment variables:

```bash
# Set required environment variable
export OKTA_ORG_DOMAIN=dev-12345.okta.com

# OAuth 2.0 authentication (recommended)
export OKTA_CLIENT_ID=0oa1234567890abcdef
export OKTA_KEY_ID=abc123xyz
export OKTA_PRIVATE_KEY="$(cat ~/.okta/epack-private-key.pem)"

# Or API token authentication (legacy)
export OKTA_API_TOKEN=00abc123...

# Run e2e tests
go test -v -tags=e2e ./internal/collector/...
```

The E2E tests validate:
- Basic collection works with real Okta data
- All percentage metrics are in valid 0-100 range
- Policy settings are properly captured
- Output JSON structure matches expected schema

## License

Apache-2.0
