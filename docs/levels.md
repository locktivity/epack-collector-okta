# Collection Levels

The Okta collector accepts an optional `level` config knob controlling how much
detail it gathers. There are three levels, and they are cumulative: `internal`
is a strict superset of `audit`, which is a strict superset of `trust`. No level
removes a field that a lower level produced.

## The three levels

| Level | Question it answers | What's in the artifact |
|---|---|---|
| `trust` (default) | Do they pass? | Org-level aggregates and on/off flags only. No user logins, app names, policy details, or system-log events. |
| `audit` | Where is the gap? | Per-entity rows with identifying detail: user / app / group / network-zone / IdP / hook / API-token inventories, per-policy and per-admin summaries, and 7-day counts of security-relevant system-log events. Login is the only user identifier. |
| `internal` | Who or what specifically? | Per-user factor lists and activity timestamps, group member logins, per-policy rule conditions and actions, network-zone and IdP definitions, and the security-relevant system-log event slice. |

## Configuration

Set the level in your epack.yaml under the collector's `config` block:

```yaml
collectors:
  okta:
    source: locktivity/epack-collector-okta@^0.5
    config:
      level: audit
      org_domain: company.okta.com
      client_id: 0oa1234567890abcdef
      key_id: abc123xyz
    secrets:
      - OKTA_PRIVATE_KEY
```

`level` goes under `config`. epack ignores a `level` written beside `source`
without an error, and the collector then runs at `trust`.

Default is `trust` when the key is absent or empty. Unrecognized values (typos,
future levels we don't know about) downgrade to `trust` with a stderr warning;
the collector never silently upgrades to a higher level.

The active level appears in the output artifact as the top-level
`collected_at_level` field.

`audit` and `internal` require additional OAuth scopes beyond `trust`. See
[Grant API scopes](configuration.md#step-3-grant-api-scopes). When a scope is
missing or a feature is not licensed, the affected values are left out rather
than failing the run: the collector result records a gap for each, and
`diagnostics.warnings` says what to grant.

At `trust`, a warning names no user, group, or policy by ID. A warning about
one user says "a user", and a failed call is given by its HTTP status and
Okta's error code, or by its failure code, since the error's own text can hold
the request's URL and Okta's summary, which name objects by ID. From `audit`, a
warning names the user's ID and gives the error as Okta returned it.

## What each level adds, per surface

### Posture (`posture`)

- **trust**: MFA coverage %, phishing-resistant MFA %, SSO coverage %, and the counts of users behind the two MFA percentages.
- **audit**: `per_factor_type` (enrolled-user count per active factor type), `mfa_disabled_users_count`.

### Users (`users`)

- **trust**: password-expired / locked-out / inactive / suspended percentages, each with its count of users.
- **audit**: `inventory[]` per-user rows (login, status, coarse Human/Service type, created-at).
- **internal**: each row gains last-login / last-updated / status-changed / password-changed timestamps, the enrolled-factor list, `has_active_mfa` and `has_phishing_resistant_mfa`, and group-membership IDs. The two flags restate what the factor list shows, and are left out with it, with a gap, when the user's factors could not be read. Below internal, rows carry no per-user MFA status.

### Apps (`apps`)

- **trust**: provisioning / deprovisioning automation percentages, with the counts of apps behind them and behind SSO coverage. Inactive apps are left out of the counts and percentages. So are API service apps and Okta's own Admin Console, Dashboard and Browser Plugin apps.
- **audit**: `inventory[]` per-app rows (label, name, type, sign-on mode, status, SSO-configured, provisioning-configured), including the apps left out of the counts. An API service app has the type `SERVICE`.

### Privileged access (`privileged_access`)

- **trust**: privileged-user / super-admin / standing-privileged counts, privileged MFA + phishing-resistant coverage, each with its count of admins.
- **audit**: `inventory[]` per-privileged-user (login + assigned role names), `custom_roles[]` (custom admin roles; Okta Identity Governance feature, absent when not licensed; Okta's built-in Workflows Administrator role is left out).
- **internal**: each privileged-user row gains role-assignment source (direct / group / mixed), last-login, `has_active_mfa`, and `has_phishing_resistant_mfa`.

### Policy (`policy`)

- **trust**: active policy count, MFA-required flags + coverage % with the count of users an MFA requirement covers, session-lifetime and idle-timeout min/max.
- **audit**: `policies[]` per-policy summary (name, type, status, priority, rule count, scope summary) for sign-on and MFA-enroll policies. A policy that includes the built-in Everyone group, as each default policy does, has the scope summary `everyone`.
- **internal**: each policy gains `rules[]` with conditions (network, groups, device) and actions (access, require-factor, session limits, enroll mode).

### Device access (`device_access`)

- **trust**: managed-device-required flags + coverage % with the counts of users and admins a managed device requirement covers, device-assurance-policy count.
- **audit**: `policies[]` per-device-assurance-policy summary (name, platform, status, min OS version, disk-encryption / screen-lock / jailbreak requirement flags).

The surfaces below are **not collected at trust**. They first appear at
`audit`, and so do their OAuth scopes, with one exception: `okta.groups.read`.
A trust run requests it too, because it reads the members of the groups that
sign-on policies apply to, to count the people those policies cover.

### Groups (`groups`)

- **trust**: omitted.
- **audit**: total count, count by source, and `inventory[]` per-group rows (id, name, type, source, description, member count, created-at). The member count is Okta's group statistics.
- **internal**: each group gains `member_logins[]` (capped; see Truncation), and its member count becomes the number of members read, so the two agree. A group past the cap keeps the statistics.

### Network zones (`network_zones`)

- **trust**: omitted.
- **audit**: counts by type, gateway / proxy zone counts, and `inventory[]` per-zone rows (id, name, type, status, usage).
- **internal**: each zone gains gateway / proxy / location / ASN definitions. A `DYNAMIC_V2` zone's locations and ASNs are its include lists. When the zone also excludes locations or ASNs, that field is left out with a gap.

### Identity providers (`identity_providers`)

- **trust**: omitted.
- **audit**: count by protocol and `inventory[]` per-IdP rows (id, name, type, status, issuer host — host only).
- **internal**: each IdP gains signing-cert thumbprint (kid), JIT-provisioning flag, group-mapping count.

### API tokens (`api_tokens`)

- **trust**: omitted.
- **audit**: active SSWS-token count, recently-used (30d) count, and `inventory[]` per-token rows (id, name, status, created-at).
- **internal**: each token gains created-by login, last-used, network-zone-scoped flag.

Reading API tokens needs `okta.apiTokens.read` and the SUPER_ADMIN role; on denial the surface is omitted with a gap and a diagnostic.

### Hooks (`hooks`)

- **trust**: omitted.
- **audit**: event-hook / inline-hook counts, active / inactive counts, and per-hook rows (name, type, status, subscribed events).
- **internal**: each hook gains endpoint host (host only) and channel type.

### System log (`system_log`)

- **trust**: omitted.
- **audit**: `count_by_category` of security-relevant events over the last 7 days.
- **internal**: `events[]` slice (event type, published, actor login + type, targets, outcome, client IP, user agent). Capped; see Truncation.

### Org settings (`org_settings`)

- **trust**: omitted.
- **audit**: subdomain, status, and `self_service_recovery_enabled`. It is true when the password policy rule that applies to at least one person allows self-service password reset or account unlock. Each person gets the first matching rule of their first matching password policy.
- **internal**: system-notification contact logins.

## Artifact contract: what a missing value means

A field gated by level is absent below its level; `collected_at_level` records
the level that ran. At or above its level, a value the collector could not read
is left out too: a top-level metric is `null`, and an inventory or a whole
surface is absent. The collector result artifact,
`artifacts/okta.collector-result.json`, lists a gap for each value left out, so
"not collected" never reads as "none found". An inventory with no rows is also
absent; with no gap for it, none were found. `privileged_access.custom_roles` is
an empty list when the org has no custom admin roles.

Every percentage is `floor(100 × count ÷ population)`, with its count beside it,
so its arithmetic can be redone from the artifact: `mfa_coverage` is
`mfa_enrolled_users_count` of `users.enabled_count`. A count left out with a gap
leaves its percentage out with the same gap. Over a population of 0, the count
is 0 and the percentage is `null`. At audit and internal, the status-based
user counts, `users.total_count` and `users.enabled_count` also match the rows
of the user inventory,
unless the inventory was cut short (see Truncation); the MFA counts match the
rows' MFA flags at internal. Inactive apps, API service apps and Okta's own
default apps are left out of the app counts and listed in the app inventory.

## Truncation

Internal-level inventories are capped for very large orgs to keep artifacts
within the per-collector size limit:

| Surface | Cap | Sort (most-significant kept) |
|---|---|---|
| Users | 50,000 | ACTIVE first, then login ascending |
| Apps | 5,000 | ACTIVE first, then label ascending |
| Groups | 10,000 groups | member count descending |
| Group memberships | 200,000 total member rows | largest groups first |
| System log | 5,000 events | published descending |

When a cap fires, the surface sets a `*_truncated` flag and a dropped-row count.
A group's member logins are emitted whole or not at all: once a group does not
fit, it and every smaller group have none. For orgs over 10,000 users, run
`internal` with `--timeout 30m`.

## Never emitted, at any level

User profile attributes beyond login (first / last name, phone, secondary email,
custom-schema values), password hashes, recovery-question answers, session
tokens, federation signing keys and client secrets, hook authentication headers
and secrets, full hook / SSO URLs, and system-log debug-context payloads are
never collected.
