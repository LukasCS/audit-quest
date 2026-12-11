# Cloud description file

Audit Quest does not call a cloud provider. It reads a JSON file that describes
one account. The two files in this folder are made-up examples, not real
accounts: `cloud-good.json` passes every cloud check and `cloud-bad.json` fails
or warns on every cloud check.

To check a real account, write such a file from your provider's own exports
(for AWS, for example, the IAM credential report, `describe-trails`,
`get-public-access-block`, `describe-security-groups` and
`describe-db-instances`). Every section is optional; a missing section makes
the checks that need it show "not applicable".

| Field | Meaning | Checks |
|---|---|---|
| `generated_at` | Day the description was taken, `YYYY-MM-DD`. Required. Ages are counted from it. | C03, C04 |
| `account` | Name shown in the report. | |
| `iam.root.mfa`, `iam.root.access_keys` | Whether the root account has MFA, and how many access keys it has. | C01 |
| `iam.password_policy.min_length` | Shortest password allowed. | C06 |
| `iam.groups[]` | `name`, `policies[]`. A group with `AdministratorAccess` makes its members administrators. | C05 |
| `iam.users[]` | `name`, `console` (can sign in to the web console), `mfa`, `last_activity` (date or null), `groups[]`, `policies[]`, `access_keys[]` with `id`, `created`, `active`. | C02, C03, C04, C05 |
| `audit_trail[]` | `name`, `logging`, `multi_region`, `log_validation`. | C07 |
| `threat_detection` | `enabled`, `alerts_to` (who gets the alerts). | C08 |
| `buckets[]` | `name`, `block_public_access`, `encryption` (null when off), `versioning`. | C09, C10, C11 |
| `firewall_rules[]` | `id`, `ingress[]` with `port` or `from_port`/`to_port`, and `source` (a CIDR). | C12 |
| `databases[]` | `name`, `encrypted`, `backup_retention_days`, `public`. | C13, C14, C15 |
| `keys[]` | `id`, `rotation`. | C16 |
