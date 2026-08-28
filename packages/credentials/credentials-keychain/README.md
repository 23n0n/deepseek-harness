# dsh-credentials-keychain

macOS **Keychain**-backed [credentials](../credentials/README.md) provider for the
DeepSeek Harness. It is the OS-keychain counterpart the
[file-backed provider](../credentials-local/README.md) calls "the deferred answer"
for deployments that must keep provider keys out of their own agent processes.

## Why

The file provider keeps `$DSH_HOME/.credentials.yaml` at `0600` — that stops other
OS *users*, but **not** the harness's own model processes, which run as the same user
and can read it. A Keychain item is protected by the user's login-keychain ACL, which
a same-user process cannot read without the user's session authorizing it. Secrets
never touch disk in plaintext.

## Config

| Field | Default | Meaning |
|---|---|---|
| `service` | `dsh-credentials` | Keychain service name holding every DSH item |
| `keychain` | *(login keychain)* | Keychain database path to target |

## Mapping

- A **reference** (env-style name, e.g. `DEEPSEEK_API_KEY`) maps to a generic-password
  item on `service` with `account` = the reference name.
- A **record** (`<scope>/<id>`) maps to a generic-password item with
  `account` = `record:<scope>/<id>`, storing the JSON payload.

## Resolution

The inherited process environment wins for references (single-run override), then the
Keychain. `set`/`unset` write to the Keychain and fan out
`credentials/reference-updated`; records fan out `credentials/record-updated`.

## Security notes

- Values are written through `security add-generic-password` **stdin**, never argv, so
  the secret does not appear in `ps`.
- Non-macOS platforms fail loud at construction.
- Keychain has no cheap external-edit watch; unlike the file provider there is no
  hot-reload of items changed outside the harness. Manual edits are picked up on the
  next `resolve` call, which reads the Keychain per operation.

## Platform

macOS only (uses `/usr/bin/security`).
