# Security Policy

## Supported Versions

DevLogs is under active pre-1.0 development. Security fixes target the default branch:

| Version | Supported |
| ------- | --------- |
| `master` (pre-1.0) | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

- **Primary:** Submit a private report via [GitHub Security Advisories](https://github.com/tugascript/devlogs/security/advisories/new).

Include:
- A clear description of the vulnerability and potential impact.
- Steps to reproduce or a proof of concept.
- Affected component (`idp/`, `mailer/`, config, or docs), commit/branch, and environment details.
- Do **not** include real production secrets, private keys, or live user credentials in your report.

## Security-Sensitive Scope

Areas of particular sensitivity in DevLogs include:

- **OAuth 2.0 / OIDC & Dynamic Client Registration (RFC 7591 / RFC 7592):** authorization flows, implicit ID token flow, redirect URI validation, software statement verification, initial access tokens, and domain verification.
- **Token & Session Security:** JWT issuance/verification, JWKS publishing, refresh token whitelisting and grant scoping, 2FA/TOTP enforcement, and cookie encryption (`encryptcookie`).
- **Key Management & Cryptography:** OpenBao Transit KEK authentication (AppRole vs dev token), envelope-encrypted DEK lifecycle/rotation, HMAC secrets, and immediate in-memory wiping of sensitive bytes and private keys (`utils.WipeBytes`, `utils.WipeES256PrivateKey`).
- **Multi-Tenant Isolation:** host-aware routing (`HostMiddleware` / `HostAwareRoute`) and account-scoped database queries.
- **Database & API Boundaries:** SQL query parameterization (`sqlc`), authorization checks, input validation, rate limiting, and CORS configuration.
- **Logging & Diagnostics:** ensuring request/error logs never leak tokens, passwords, client secrets, DEKs, private JWKs, or OpenBao credentials.
