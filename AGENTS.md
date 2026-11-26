# AGENTS.md

## Project

DevLogs is a self-hostable, multi-tenant Identity Provider (OAuth2/OIDC-oriented). Work in progress — check `project.md` for current status before inventing unfinished features (KMS service, full user auth per app type, Passkeys, etc.).

| Path | Role |
|------|------|
| `idp/` | Main API (`github.com/tugascript/devlogs/idp`) |
| `mailer/` | Email worker (`github.com/tugascript/devlogs/mailer`) |
| `docker-compose.yml` | Local Postgres 17, Valkey/Redis, OpenBao, MailHog |

License: MPL 2.0. Owner: `@tugascript`.

## Stack

- Go 1.26, Fiber v3, pgx/v5, sqlc, Redis/Valkey, OpenBao (KEK), JWT, TOTP
- Schema source: `idp/initial_schema.dbml` → migrations under `idp/internal/providers/database/migrations/`
- Queries: `idp/internal/providers/database/queries/*.sql` → generated Go via sqlc

## Commands

Infra (repo root):

```bash
docker compose up -d
```

IDP (`idp/`):

```bash
make run          # go run cmd/api/main.go (needs idp/.env)
make watch        # air live reload
make test         # go test ./tests
make test-verbose
make sqlc         # regenerate DB bindings after editing queries/*.sql
make migrate-test-up
make migrate-test-down
make build
```

Mailer (`mailer/`): `make run` / `make build`.

## Architecture (idp)

Request flow: `server/routes` → `controllers` → `services` → `providers` (database, cache, crypto, tokens, oauth, mailer).

- Controllers: thin HTTP; use `getRequestID`, `buildLogger`, `logRequest`/`logResponse`, map `*exceptions.ServiceError` via `serviceErrorResponse`.
- Services: business logic; methods take `context.Context` + `*Options` structs; return DTOs/`*exceptions.ServiceError`.
- Paths/bodies/params live under `controllers/{paths,bodies,params}`.
- Host/account tenancy is resolved via host-aware middleware (`HostMiddleware` / `HostAwareRoute`).
- Do not put HTTPS/network I/O inside DB transactions.

## Code conventions

- New `.go` files need the MPL header (see `CONTRIBUTING.md`); use the current year and contributor name.
- Prefer `log/slog` with `utils.BuildLogger` / location constants; log with request ID.
- Errors: return `*exceptions.ServiceError` from services; do not invent ad-hoc HTTP error shapes.
- Service APIs use named `Options` structs, not long positional parameter lists.
- Edit `queries/*.sql` + run `make sqlc`; do not hand-edit generated `*.sql.go` / `models.go`.
- Schema changes: update DBML/migrations carefully; keep sqlc and tests in sync.
- Match existing naming and package layout; avoid drive-by refactors.

## Testing

- Integration-style tests live in `idp/tests/` and expect local Postgres (`idp_test`), Valkey, and OpenBao from compose + `idp/.env`.
- Add/adjust tests for behavior changes; reuse helpers in `common_test.go`.
- Prefer focused service/controller unit tests next to code when mocking is enough (`*_test.go` in package).

## Git / PRs

- Conventional commits: `feat:`, `fix:`, `refactor:`, `chore:` (optional scope, e.g. `feat(oauth): …`).
- Do not commit secrets, `.env`, or `postgres_data` / `openbao_data`.
- PRs follow `.github/PULL_REQUEST_TEMPLATE.md`; include tests for fixes/features.

## Boundaries

- Never commit or print secrets (client secrets, KEKs/DEKs, OpenBao tokens, JWKs private material).
- Wipe sensitive material from memory patterns already used in crypto/token code; do not reintroduce long-lived secret caches.
- Treat OAuth/OIDC dynamic registration and CIMD as standards-sensitive — prefer matching RFCs/specs and existing well-known endpoints over inventing fields.
- Ask before large new packages (e.g. standalone KMS) or dependency additions.
