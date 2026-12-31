# Agent Guidance

DevLogs is an open-source, self-hostable, multi-tenant Identity Provider (OAuth 2.0 / OIDC) written in Go (`idp/`, `mailer/`, plus planned `kms/` and `scripts/`). License: MPL 2.0. Owner: `@tugascript`.

Check [`PROJECT_STATE.md`](PROJECT_STATE.md) for what is implemented right now and [`project.md`](project.md) for the roadmap before assuming a feature exists or inventing unfinished behavior.

## Code Organization and Architectural Layers

### IDP (`idp/`, module `github.com/tugascript/devlogs/idp`)

Follow the strict layered flow:
`server/routes -> controllers -> services -> providers`.

- **`cmd/api/main.go` & `internal/config/`**:
  - Environment-driven configuration loaded via `config.NewConfig` (`godotenv` + strict env parsing).
  - Fails fast (panics) on missing or invalid required variables. Keep `idp/.env.example` in sync when adding, removing, or renaming env vars.
- **`internal/server/` & `internal/server/routes/`**:
  - `FiberServer` wires dependencies and registers the global middleware chain: `helmet`, `requestid` (`X-Request-ID`), Valkey-backed sliding-window `limiter`, `encryptcookie`, and `cors`.
  - Route registration lives in `internal/server/routes/` using `V1PathRouter` and `HostAwareRoute` for multi-tenant host resolution.
  - Request validation setup (`go-playground/validator/v10`) lives in `internal/server/validations/`.
  - `server.PgTypes` registers PostgreSQL custom ENUM types on every `pgxpool` connection (`AfterConnect`). Keep it in sync with migrations.
- **`internal/controllers/`**:
  - Thin HTTP layer only — never call `database`, `cache`, or `crypto` directly from controllers.
  - Request DTOs live under `controllers/bodies/`, URL/query parameter structs under `controllers/params/`, and route path constants under `controllers/paths/`.
  - Use `getRequestID`, `c.buildLogger(requestID, location, method)`, and `logRequest`/`logResponse` for structured tracing.
  - Map errors through existing helpers: `serviceErrorResponse` (`*exceptions.ServiceError`), `serviceErrorWithFieldsResponse` (`*exceptions.ServicErrorWithFields`), `oauthErrorResponse`, and `dynamicRegistrationServiceError`. Do not invent ad-hoc error JSON shapes.
- **`internal/services/`**:
  - Encapsulates business logic, domain rules, and database transaction coordination.
  - Service methods take `context.Context` and a named `<Method>Options` struct (avoid long positional parameter lists) and return DTOs (`internal/services/dtos/`) plus `*exceptions.ServiceError` (or `*exceptions.ServicErrorWithFields`).
  - HTML templates used by auth/error flows live in `internal/services/templates/`.
  - Use `registrationKeyServices` when key material must commit independently so a rolled-back registration transaction never leaves cached, uncommitted keys.
  - **Never perform HTTPS or external network I/O inside a database transaction.**
- **`internal/providers/`**:
  - **`database/`**: `Database` wraps sqlc `*Queries` and `*pgxpool.Pool` (`BeginTx`, `InTransaction` for nested savepoints, `FinalizeTx`). Map pgx errors via `exceptions.FromDBError`. Schema source is `idp/initial_schema.dbml` -> migrations in `internal/providers/database/migrations/`; SQL queries live in `internal/providers/database/queries/*.sql`; regenerate Go bindings via `make -C idp sqlc`. **Never hand-edit generated `*.sql.go` or `models.go` files.**
  - **`cache/`**: Valkey/Redis distributed cache for KEK UUIDs (`kek.go`), encrypted DEK ciphertexts (`dek.go`), public/private JWKs as configured, JWKS, account usernames, well-known OIDC configs, and OAuth states/codes. **Do not reintroduce in-process plaintext KEK/DEK caches or unbounded/0-TTL secret caches.**
  - **`crypto/`**: OpenBao Transit KEK (`kek.go`, AppRole in `ENV=production`, dev token otherwise), envelope-encrypted DEKs (`dek.go`), HMAC (`hmac.go`), JWK (`jwk.go`), and TOTP (`totp.go`). Always wipe sensitive bytes and private keys (`defer utils.WipeBytes(...)`, `defer utils.WipeES256PrivateKey(...)`).
  - **`tokens/`, `oauth/`, `mailer/`**: Single-responsibility adapters for JWT issuance/verification, external OAuth providers (GitHub, Google, Facebook, Apple, Microsoft), and Redis pub/sub email publishing.
- **`internal/exceptions/` & `internal/utils/`**:
  - Canonical error codes, HTTP/OAuth error mappers, and shared helpers (encoding, hashing, random secrets, logging, memory wiping, slice/string/time helpers).

### Mailer (`mailer/`, module `github.com/tugascript/devlogs/mailer`)

- `cmd/service/main.go` boots configuration (`./.env`), Valkey/Redis client, SMTP mailer, and queue worker with signal-aware graceful shutdown.
- Keep `internal/redis/` (transport), `internal/queue/` (payload parsing and validation), `internal/email/` (SMTP delivery), and `internal/utils/` (config, logging, retry backoff) separated.

### Future Modules (`kms/`, `scripts/`)

- Planned modules should follow standard Go module layout (`cmd/<binary>/main.go`, `internal/...`), include MPL 2.0 headers, use structured `log/slog`, and colocate unit tests (`*_test.go`). Ask before introducing large new modules or adding third-party dependencies.

## Security and Data Persistence Invariants

- **Secrets**: Never commit, print, or log `.env` files, client secrets, KEKs/DEKs, OpenBao tokens or AppRole credentials, private JWK material, HMAC secrets, or cookie secrets.
- **Memory wiping**: Release sensitive byte slices and private keys immediately after use with `defer utils.WipeBytes(ctx, logger, b)` and `defer utils.WipeES256PrivateKey(ctx, logger, key)`.
- **Multi-tenancy**: Preserve account/host scoping through `HostMiddleware`, `HostAwareRoute`, and account-scoped SQL queries. Do not weaken tenant isolation.
- **IDs & schema**: Primary/foreign key serial IDs are `int64` (`bigserial`). When changing schema, update `idp/initial_schema.dbml`, migrations, `queries/*.sql`, `server.PgTypes` (if enums change), regenerate via `make -C idp sqlc`, and update tests in the same change.
- **Standards sensitivity**: Treat OAuth 2.0, OIDC, Dynamic Client Registration (RFC 7591 / RFC 7592), and Client ID Metadata Documents (CIMD) as standards-sensitive — align with the RFCs and existing well-known discovery endpoints rather than inventing custom fields.
- **Test DB isolation**: Integration tests in `idp/tests/` load `idp/.env` via `godotenv.Load` (which preserves pre-set env vars) and run destructive cleanup (`DeleteAllAccounts`: `DELETE FROM "accounts"`). Always run them via `make test-integration` (which overrides `DATABASE_URL` with `TEST_DATABASE_URL`, defaulting to `idp_test`), or explicitly export `DATABASE_URL` to `idp_test` when invoking `go test ./tests` directly. Never target `idp` or a production database.

## Guardrails on Incomplete Features

- Do not present roadmap items from [`project.md`](project.md) as implemented features.
- Currently unfinished or not yet on `master`:
  - OAuth Client ID Metadata Documents (CIMD) and user authorization-code exchange (in progress on a separate feature branch, not merged into `master`).
  - Full user authentication flows across every app type (`web`, `native`, public SPA, service clients).
  - Custom external OAuth providers, Passkeys (WebAuthn), Dynamic OIDC configs, and account key generation.
  - Standalone `kms/` gRPC + mTLS service.
  - `mailer/` migration from Redis/Valkey pub/sub to RabbitMQ and templated emails.
  - Cleanup and bootstrap scripts under `scripts/`.
- Dynamic Registration against OpenID and OAuth 2.0 standards is flagged for extra human review in [`project.md`](project.md).
- Ask before adding new dependencies or large new packages.

## Coding Practice

- Follow Effective Go and keep all Go files formatted with `gofmt`.
- Every new `.go` file MUST begin with the MPL 2.0 copyright header (see [`CONTRIBUTING.md`](CONTRIBUTING.md#file-headers)).
- Use `log/slog` with `utils.BuildLogger` and package-level location constants; attach request IDs across controller and service logs.
- Reuse existing helpers, DTOs, error mappers, and query patterns before adding new abstractions. Keep changes minimal and avoid drive-by refactors.

## Testing and Verification Baseline

- **Unit tests** (fast, no infra): colocate `*_test.go` next to code in `idp/internal/...` and `mailer/internal/...`.
- **Integration tests** (infra-backed): live in `idp/tests/`, reuse helpers in `idp/tests/common_test.go`, and require local Postgres (`idp_test`), Valkey, and OpenBao from `docker-compose.yml` plus `idp/.env`. `make test-integration` overrides `DATABASE_URL` using `TEST_DATABASE_URL` (default: `idp_test`).

Run the standard verification baseline from the repo root before finishing any coding task:

```sh
make check
```

`make check` runs `git diff --check`, `gofmt` check, `go vet`, unit tests (`idp/internal/...` and `mailer/...`), and `go build ./...` for both modules.

When modifying `idp/` HTTP routes, auth/OAuth flows, database queries/migrations, caching, or crypto, also run the integration suite against local infra (`make test-integration` overrides `DATABASE_URL` via `TEST_DATABASE_URL`, defaulting to `idp_test`; override `TEST_DATABASE_URL=...` for a custom local test database):

```sh
make infra-up
make -C idp migrate-test-up
make test-integration
```

Always report which checks ran and which did not (for example, if local infra was unavailable).

## Worktrees, Commits, and Pull Requests

- **Worktrees**: Manage isolated checkouts under `.tree/` via the root `Makefile`:
  ```sh
  make worktree tugascript/my-feature
  make worktree-list
  make worktree-rm tugascript/my-feature
  ```
  Local `idp/.env` and `mailer/.env` are copied into new worktrees automatically when present.
- **Commit messages**: Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) (`feat`, `fix`, `build`, `chore`, `ci`, `docs`, `refactor`, `perf`, `test`, `style`, with optional scope). When AI agents contribute, add a `Co-authored-by` trailer while keeping a human as commit owner:
  ```text
  feat(oauth): validate redirect_uri host rules

  Co-authored-by: <Agent Name> <<Agent Email>>
  ```
- **Pull requests**: Use [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md). Keep descriptions concise with full context (current behavior, new behavior, issue link when relevant). Check only the boxes that apply and uncomment the agent signature footer replacing `<provider>` and `<provider-url>`.

## Project References and State Tracking

- [`PROJECT_STATE.md`](PROJECT_STATE.md) — Code-grounded capabilities, schema/module facts, invariants, known gaps, and dated test evidence. **Update `PROJECT_STATE.md` whenever behavior, schema, routes, or limitations change.**
- [`project.md`](project.md) — Delivery plan, prioritized roadmap, architectural decisions, and Definition of Done.
- [`README.md`](README.md) — Product overview, setup instructions, and [App organization](README.md#app-organization).
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Collaboration guidelines, branch naming, commits, MPL 2.0 headers, and agent checklist.
- [`SECURITY.md`](SECURITY.md) — Vulnerability reporting process and security-sensitive scope.
