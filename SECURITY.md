# Security Policy

## Supported Versions

Security fixes are provided for the latest minor release line of `xplan-cli` (`xplan`):

| Version | Supported |
| --- | --- |
| `0.3.x` | Yes |
| `< 0.3.0` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories for `yongteak/xplan-cli`:

1. Navigate to the repository **Security** tab and select **Report a vulnerability** (Private Vulnerability Reporting).
2. Include the affected `xplan --version`, operating system, reproduction steps, and potential impact.
3. Avoid including live Personal Access Tokens (`xp_pat_...`), passwords, or production database dumps in your report.

We aim to acknowledge reports within 72 hours and coordinate disclosure once a fix is verified.

## Credential Safety and Security Boundaries

`xplan-cli` enforces the following security invariants:

- **Zero Plaintext Credential Storage**: Interactive logins store `xp_pat_` tokens only in the native OS keyring (`com.xplanflow.cli` on macOS Keychain, Windows Credential Manager, or Linux Secret Service). Profile configuration files (`~/.config/xplanflow/config.toml`, mode `0600`) contain only non-sensitive metadata (`api_base_url`, profile name, workspace/plan IDs, and truncated token hint).
- **Fail-Closed Behavior**: When the OS keyring is unavailable or locked (such as headless containers), `xplan` returns `secret_store_error` and never silently falls back to plaintext files. Use the `XPLAN_PAT` environment variable in CI or headless environments.
- **Token Redaction**: Diagnostic output, error payloads, and logs sanitize `xp_pat_` token patterns to `xp_pat_***`.
- **Server-Side Authorization**: RBAC roles, private plan visibility (D4), financial visibility (`cost.view`, S4), and PAT scope intersections (`read`, `write`, `admin`) are enforced on the XPlanFlow v2 HTTP API server.
- **Client Session Isolation**: CLI device tokens (`clientType="cli"`) are tracked and revocable independently from Web sessions and Desktop app sessions, and the Client CLI never reads local Desktop `.db` files directly.
- **Zero Embedded Frontend**: The `xplan` binary never bundles web UI static assets (`embedsFrontendDist: false`).
- **Release Integrity**: Official release artifacts include a `SHA256SUMS` manifest. Always verify archive checksums (performed automatically by `install.sh` and Homebrew).
