# DevLogs: Current Project State

Reviewed on **2 January 2027** on `tugascript/oauth-client-id-metadata-document` (rebased onto `master` `742a986`).
Test results below retain their stated dates.

This file records what the code does **now**. See [`README.md`](README.md) for the product overview and setup, and [`project.md`](project.md) for the delivery plan and roadmap.

> **Maintenance rule for contributors and agents:** Update this file (facts, capabilities, invariants, known gaps, and dated verification evidence) whenever behavior, schema, routes, or limitations change.

## At a glance

DevLogs is an open-source, self-hostable, multi-tenant Identity Provider (OAuth 2.0 / OIDC) written in Go. The repository currently contains two working Go modules — `idp/` (Fiber v3 HTTP API backed by PostgreSQL 17, sqlc, Valkey, and OpenBao) and `mailer/` (Valkey/Redis pub/sub SMTP worker) — plus local development infrastructure via `docker-compose.yml` (Postgres 17, Valkey, OpenBao dev server, and MailHog).

The core `idp/` API covers multi-tenant accounts and standard authentication, refresh token whitelisting with grants, multiple 2FA/TOTP configurations, multiple-secret account credentials and M2M grants (`client_credentials`, JWT bearer), OpenBao Transit KEK + envelope-encrypted DEK management with rotation and secret wiping, web/native app management, OIDC discovery/JWKS/implicit ID token flow, and RFC 7591 / RFC 7592 Dynamic Client Registration (with domain verification, initial access tokens, and software statements). It is under active pre-1.0 development; `kms/` and `scripts/` have not been created yet.

## Repository facts (`tugascript/oauth-client-id-metadata-document`, based on `master` `742a986`)

- **`idp/`** (`github.com/tugascript/devlogs/idp`, `go 1.26.7`):
  - **285 `.go` files** total: 260 production `.go` files, **16 unit test/benchmark files** under `idp/internal/` (70 top-level `Test*` functions and 4 `Benchmark*` functions across 7 packages), **9 test files** under `idp/tests/` (52 top-level `Test*` functions, including `common_test.go`);
  - **13 non-test route files** under `idp/internal/server/routes/` (15 route registrations in `idp/internal/server/routes.go`);
  - `controllers/bodies/` (16 files), `controllers/params/` (11 files), `controllers/paths/` (14 files), `services/dtos/` (21 files, incl. `well_known_test.go`), `services/templates/` (5 files);
  - **43 PostgreSQL tables** and **30 custom ENUM types** (registered in `idp/internal/server/server.go` via `PgTypes` and `pgxpool` `AfterConnect`);
  - **1 initial migration pair** (`idp/internal/providers/database/migrations/20241213231542_create_initial_schema.{up,down}.sql`), sourced from `idp/initial_schema.dbml`;
  - **38 sqlc query files** under `idp/internal/providers/database/queries/*.sql`, configured by `idp/sqlc.yaml` (`pgx/v5`, `emit_empty_slices: true`, `timestamptz` -> `time.Time`, `uuid` -> `github.com/google/uuid.UUID`);
  - Serial primary/foreign key IDs migrated from `int32` to `int64` (`bigserial`) in commit `0379d7d`;
  - Environment config (`idp/internal/config/config.go`): **46 required** variables and **10 optional** external OAuth provider variables (mirrored in `idp/.env.example`).
- **`mailer/`** (`github.com/tugascript/devlogs/mailer`, `go 1.26.7`):
  - **9 `.go` files** total, **0 test files**;
  - Environment config (`mailer/internal/utils/config.go`): **10 required** variables (mirrored in `mailer/.env.example`).
- **CI & tooling**:
  - Root `Makefile` manages `.tree/<branch>` worktrees (auto-copying local `.env` files), infra compose (`podman`/`docker`), and verification (`make check`);
  - GitHub Actions workflow in `.github/workflows/ci.yml` runs `git diff --check`, `gofmt` check, `go vet`, unit tests (`idp/internal/...` and `mailer/...`), and builds (`idp/` and `mailer/`).
- **Not yet in repo**: `kms/` and `scripts/` modules.

## Implemented capabilities (code-grounded)

### IDP (`idp/`)

- **Accounts & standard auth**: registration, login, session management, whitelisted refresh tokens with grants, multiple 2FA/TOTP types, account HMAC secrets, external OAuth provider configuration (GitHub, Google, Facebook, Apple, Microsoft — optional via env vars).
- **Account credentials & M2M auth**: multiple secrets/keys per credential, `client_credentials` and `urn:ietf:params:oauth:grant-type:jwt-bearer` grants.
- **Cryptography & key management**: OpenBao Transit KEK integration (AppRole auth when `ENV=production`, dev token otherwise), envelope-encrypted DEKs, KEK rotation and DEK re-encryption, JWK generation/storage, TOTP support, and explicit in-memory wiping (`utils.WipeBytes` / `utils.WipeES256PrivateKey`). In-process local plaintext KEK/DEK caches were removed; Valkey still caches KEK UUIDs (`cache/kek.go`) and encrypted DEK ciphertexts (`cache/dek.go`).
- **Applications**: `web` and `native` app creation and management, app designs, app secrets and keys.
- **OAuth 2.0 / OIDC**: JWKS endpoints, OIDC config & well-known discovery endpoints (serving `/v1/auth/oauth2/{auth,token,register}` and advertising `client_id_metadata_document_supported: true` with cached ETag/`304` responses on `/.well-known/oauth-authorization-server`), implicit ID token flow (`3809b5d`), Client ID Metadata Documents (CIMD) resolution with Valkey caching (15-min max TTL, 30s negative caching, graceful fallback on cache write errors), in-process singleflight coalescing, 16-slot global fetch semaphore, shared bounded HTTP client, pre-parsed SSRF prefix filters, `jwks_uri` materialization (clearing `jwks_uri` before caching), strict `redirect_uris`/dot-segment/2048-char validation with RFC 8252 §7.3 loopback IP port matching, public-only JWKS checks (`<=16` keys, rejecting private/symmetric fields), and atomic Valkey `SET NX` `private_key_jwt` `jti` replay protection, user OAuth `authorization_code` start/callback/token exchange and `refresh_token` grant (registered apps `<=22` chars with precedence and CIMD fallback supporting `none` with strict PKCE `S256` and `private_key_jwt`, hashed host-only user refresh cookies, sanitized tenant-scoped callback error redirects, user `activity_status` enforcement, and atomic Valkey `GETDEL` single-use OAuth state/code context binding with `redirect_uri`), and Dynamic Client Registration (RFC 7591 / RFC 7592) for accounts and apps including domain verification, initial access tokens (IATs), and software statements.
- **Users & app users**: foundational user/app-user controllers, services, and SQL queries.
- **Health**: health check endpoint (`internal/controllers/health.go`, `internal/services/health.go`).
- **Global HTTP middleware** (`internal/server/server.go`): `helmet`, `requestid` (`X-Request-ID`), Valkey-backed sliding-window `limiter`, `encryptcookie`, and `cors`.

### Mailer (`mailer/`)

- Valkey/Redis pub/sub email consumer (`internal/redis/`, `internal/queue/`), payload validation (`go-playground/validator/v10`), SMTP delivery (`internal/email/`), exponential retry backoff, and signal-aware graceful shutdown (`cmd/service/main.go`).

## Security and architecture invariants

- **Strict layering**: `idp/` enforces `server/routes -> controllers -> services -> providers`. Controllers remain thin HTTP wrappers; services take named `*Options` structs and return `*exceptions.ServiceError` (or `*exceptions.ServicErrorWithFields`).
- **No network I/O inside DB transactions**: HTTPS/external calls stay outside `BeginTx` / `FinalizeTx`.
- **Independent key commits**: `registrationKeyServices` commits key material independently so a rolled-back registration transaction never leaves cached, uncommitted keys.
- **Secret wiping**: Sensitive byte slices and ES256 private keys are released immediately via `defer utils.WipeBytes(...)` and `defer utils.WipeES256PrivateKey(...)`.
- **Multi-tenant scoping**: Host-aware middleware (`HostMiddleware` / `HostAwareRoute`) and account-scoped SQL queries isolate tenants.
- **ID & enum consistency**: Serial IDs are `int64` (`bigserial`), and `server.PgTypes` stays synchronized with the 30 PostgreSQL ENUMs in migrations.
- **Test DB isolation**: Integration tests in `idp/tests/` run destructive cleanup (`DeleteAllAccounts`: `DELETE FROM "accounts"`). `make test-integration` overrides `DATABASE_URL` with `TEST_DATABASE_URL` (defaulting to `idp_test`, created by `init-db.sh`); direct `go test ./tests` runs must explicitly set `DATABASE_URL` to `idp_test` and never target `idp` or a production database.

## Known gaps and WIP

- **Per-app-type user authentication**: User OAuth `authorization_code` flow (registered apps + CIMD fallback) and implicit ID token flow are implemented; registered-app `/v1/auth/oauth2/token` exchanges currently require an App Bearer token (rather than client secret / `private_key_jwt` client auth), and remaining per-app-type flows for `web` (public SPA clients and service clients using `client_credentials` or JWT bearer grants) and `native` apps are still on the roadmap.
- **CIMD tenant policy & consent**: CIMD resolution is currently enabled globally for every tenant without a per-account opt-in flag, client host allow-list, or interactive user consent screen.
- **External OAuth email verification & auto-linking**: Pre-existing `providers/oauth/{github,facebook}.go` hard-code `IsVerified: true`, and `saveExtUser` auto-creates users and links existing accounts by email without a per-tenant registration policy gate.
- **Unfinished IDP roadmap items**: Custom external providers, account key generation, Passkeys (WebAuthn), dynamic OIDC configs, and extracting signing/encryption/decryption into a standalone `kms/` service.
- **Dynamic Registration RFC audit**: Flagged for extra human review against OpenID and OAuth 2.0 standards in [`project.md`](project.md).
- **Known code TODOs / hygiene**:
  - `idp/internal/server/server.go`: rate limiter has `TODO: fix this to be account based` (currently global), and CORS defaults to `AllowOrigins: ["*"]` with `AllowCredentials: false`.
  - `idp/internal/server/routes.go`: `TODO: separate global and app routes`.
  - `idp/internal/providers/cache/{kek,dek}.go` is still called by `services/{keks,deks}.go` to cache KEK UUIDs and encrypted DEK ciphertexts in Valkey, while `idp/internal/config/config.go` omits `KEK_CACHE_TTL_SEC`, `DECRYPT_DEK_CACHE_TTL_SEC`, and `ENCRYPT_DEK_CACHE_TTL_SEC` from `variables`/`numerics`, causing `NewDistributedCache` to pass `0` (non-expiring TTL in Valkey).
  - `mailer/` currently has **0 test files**, uses Redis/Valkey pub/sub (not yet RabbitMQ), sends full email bodies (not yet templates), and has a pre-existing argument swap in `mailer/cmd/service/main.go` calling `email.NewMail(username, password, port, host, name)` with `(Host, Port)` reversed.
  - `idp/internal/exceptions/services.go` spells `ServicErrorWithFields` (missing `e`); preserve existing symbol unless refactoring separately.
- **Missing modules**: `kms/` and `scripts/` (cleanup/bootstrap scripts) do not exist yet.

## Verification evidence

### Branch verification — 2 January 2027 (`tugascript/oauth-client-id-metadata-document`, based on `master` `742a986`)

Executed on Linux (`go version go1.27.5-X:nodwarf5 linux/amd64`):

- `make fmt && make check` — passed (`git diff --check && git diff --cached --check`, `fmt-check`, `vet`, `test-unit`, `build`);
- `cd idp && go test -race ./internal/...` — passed (7 packages with tests, 16 unit test/bench files, 70 top-level `Test*` funcs, zero races);
- `cd idp && go test -bench=. -benchmem -run=^$ ./internal/services` — passed (`BenchmarkIsPublicCIMDAddress`: `161.8 ns/op, 0 B/op, 0 allocs/op`; `BenchmarkVerifyCIMDTokenAuthValidES256`: `65441 ns/op, 6670 B/op, 128 allocs/op`; `BenchmarkVerifyCIMDTokenAuthInvalidNoKid16Keys`: `300113 ns/op, 34926 B/op, 624 allocs/op`; `BenchmarkFetchCIMDClientMetadata`: `47544 ns/op, 10326 B/op, 104 allocs/op`);
- `cd idp && go test -c -o /dev/null ./tests` — passed (all 9 integration test files compile cleanly);
- `make test-integration` (`idp/tests/` — 52 top-level `Test*` funcs) — **not run** in this environment (requires live Postgres `idp_test`, Valkey, OpenBao, and local `idp/.env`).

### Previous branch verification — 31 December 2026 (`tugascript/oauth-client-id-metadata-document`, based on `master` `742a986`)

Executed on Linux (`go version go1.27.5-X:nodwarf5 linux/amd64`):

- `make check` — passed (`git diff --check && git diff --cached --check`, `fmt-check`, `vet`, `test-unit`, `build`);
- `cd idp && go test -race ./internal/...` — passed (7 packages with tests, 14 unit test files, 55 top-level `Test*` funcs, zero races);
- `cd idp && go test -c -o /dev/null ./tests` — passed (all 9 integration test files compile cleanly);
- `make test-integration` (`idp/tests/` — 52 top-level `Test*` funcs) — **not run** in this environment (requires live Postgres `idp_test`, Valkey, OpenBao, and local `idp/.env`).

### Host baseline — 31 December 2026 (`tugascript/agents-go-brrrr`, based on `master` `0379d7d`)

Executed via `make check` on Linux (`go version go1.27.5-X:nodwarf5 linux/amd64`):

- `git diff --check` — passed (0 whitespace errors);
- `make fmt-check` (`gofmt -l idp mailer`) — passed after formatting 3 pre-existing trailing blank lines (`dynamic_registration_software_statements.go`, `helpers.go`, `registration_metadata_test.go`);
- `make vet` (`idp/` and `mailer/`) — passed;
- `make test-unit` (`idp/internal/...` — 6 packages with tests, 36 top-level `Test*` funcs; `mailer/...` — 0 test files) — passed;
- `make build` (`idp/` and `mailer/` `go build ./...`) — passed;
- `make test-integration` (`idp/tests/` — 52 top-level `Test*` funcs) — **not run** in this environment (requires live Postgres `idp_test`, Valkey, OpenBao, and local `idp/.env`).

## Next work

See [`project.md`](project.md) for the prioritized roadmap, architectural decisions, and Definition of Done across `idp/`, `mailer/`, `kms/`, and `scripts/`.
