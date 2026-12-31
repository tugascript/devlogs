# DevLogs

An open-source, self-hostable, multi-tenant Identity Provider (OAuth 2.0 / OIDC) written in Go with a developer-first API and a focus on extensibility.

> **Status:** Active pre-1.0 development. See [`PROJECT_STATE.md`](PROJECT_STATE.md) for code-grounded capabilities and [`project.md`](project.md) for the roadmap.

## Features

- [x] Multi-tenancy with host-aware account routing
- [x] Account authentication, refresh token whitelisting with grants, and multiple 2FA/TOTP types
- [x] Multiple-secret account credentials and M2M grants (`client_credentials`, JWT bearer)
- [x] OpenBao Transit KEK integration, DEK envelope encryption, rotation, and secret wiping
- [x] Web and native application management with designs, secrets, and keys
- [x] OAuth 2.0 / OIDC discovery, JWKS, implicit ID token flow, and RFC 7591 / RFC 7592 Dynamic Client Registration
- [ ] OAuth Client ID Metadata Documents (CIMD) and full per-app-type user authentication flows
- [ ] Passkeys (WebAuthn), custom external providers, dynamic OIDC configs
- [ ] Standalone KMS service (`kms/`) and cleanup/bootstrap scripts (`scripts/`)

## App organization

```text
.
├── idp/                                    # Main API (github.com/tugascript/devlogs/idp)
│   ├── cmd/api/main.go                     # API entrypoint
│   ├── internal/
│   │   ├── config/                         # Env parsing & typed config structs
│   │   ├── server/                         # Fiber setup, middleware, PgTypes, validations/
│   │   │   └── routes/                     # Route registration (V1PathRouter, HostAwareRoute)
│   │   ├── controllers/                    # Thin HTTP handlers (+ bodies/, params/, paths/)
│   │   ├── services/                       # Business logic & transactions (+ dtos/, templates/)
│   │   ├── providers/                      # database/ (sqlc), cache/, crypto/, tokens/, oauth/, mailer/
│   │   ├── exceptions/                     # ServiceError codes & HTTP/OAuth/DB error mappers
│   │   └── utils/                          # Shared logging, crypto wiping, encoding, helpers
│   ├── tests/                              # Infra-backed integration tests (uses idp_test)
│   ├── initial_schema.dbml                 # Database schema source
│   ├── sqlc.yaml                           # sqlc code generation config
│   ├── .env.example                        # Safe IDP env template
│   └── Makefile                            # IDP-specific targets (run, watch, sqlc, migrate-*)
├── mailer/                                 # Email worker (github.com/tugascript/devlogs/mailer)
│   ├── cmd/service/main.go                 # Worker entrypoint (graceful shutdown)
│   ├── internal/
│   │   ├── email/                          # SMTP sender
│   │   ├── queue/                          # Pub/sub consumer & payload validation
│   │   ├── redis/                          # Redis/Valkey client & retry backoff
│   │   └── utils/                          # Config, logger, backoff helpers
│   ├── .env.example                        # Safe mailer env template
│   └── Makefile                            # Mailer build/run targets
├── .github/
│   ├── workflows/ci.yml                    # GitHub Actions verify workflow
│   ├── CODEOWNERS
│   └── PULL_REQUEST_TEMPLATE.md
├── docker-compose.yml                      # Local Postgres 17, Valkey, OpenBao, MailHog
├── init-db.sh                              # Creates `idp` and `idp_test` Postgres databases
├── Makefile                                # Root worktree, infra, and verification targets
├── AGENTS.md                               # Guidance for coding agents & conventions
├── PROJECT_STATE.md                        # Code-grounded current state snapshot
├── project.md                              # Delivery plan & roadmap
├── CONTRIBUTING.md                         # Human & agent contribution guidelines
└── SECURITY.md                             # Vulnerability reporting & security scope
```

## Prerequisites

- Go `1.26.7+` (for `idp/`; `mailer/` currently declares `go 1.23.4`)
- Podman Compose or Docker Compose (for local Postgres 17, Valkey, OpenBao, and MailHog)
- [`golang-migrate`](https://github.com/golang-migrate/migrate) (for running database migrations)
- [`sqlc`](https://sqlc.dev/) (when modifying SQL queries in `idp/internal/providers/database/queries/`)
- Optional: `dbml2sql` (for generating SQL from `idp/initial_schema.dbml`), `air` (for live reload via `make -C idp watch`)

## Local Setup

1. Copy the environment templates and adjust values as needed (generate `COOKIE_SECRET` in `idp/.env` with `openssl rand -base64 32` — Fiber v3 `encryptcookie` panics on startup with the placeholder):

   ```sh
   cp idp/.env.example idp/.env
   cp mailer/.env.example mailer/.env
   ```

2. Start local infrastructure (Postgres 17, Valkey, OpenBao dev server, MailHog):

   ```sh
   make infra-up
   ```

   `init-db.sh` initializes both the `idp` and `idp_test` databases on first Postgres startup.

3. Apply database migrations to `idp` (for running the API) and `idp_test` (for integration tests):

   ```sh
   migrate -path idp/internal/providers/database/migrations -database "postgres://postgres:postgres@127.0.0.1:5432/idp?sslmode=disable" up
   make -C idp migrate-test-up
   ```

4. Run the services:

   ```sh
   make -C idp run
   make -C mailer run
   ```

   When finished, stop local containers with `make infra-down`.

## Database Schema & sqlc

- Schema source: `idp/initial_schema.dbml`
- Migrations: `idp/internal/providers/database/migrations/`
- Queries: `idp/internal/providers/database/queries/*.sql`
- Generated bindings: `idp/internal/providers/database/*.sql.go` and `models.go` (do **not** edit by hand)

After modifying queries, regenerate Go bindings:

```sh
make -C idp sqlc
```

Keep `PgTypes` in `idp/internal/server/server.go` in sync whenever PostgreSQL ENUM types change.

## Testing & Verification

Run the fast, infra-free verification baseline from the repository root:

```sh
make check
```

This runs:
- `git diff --check`
- `make fmt-check` (`gofmt -l idp mailer`)
- `make vet` (`go vet ./...` in `idp/` and `mailer/`)
- `make test-unit` (`go test ./internal/...` in `idp/` and `go test ./...` in `mailer/`)
- `make build` (`go build ./...` in `idp/` and `mailer/`)

Run the infra-backed integration test suite (requires `make infra-up`, `make -C idp migrate-test-up`, and `idp/.env`). `make test-integration` overrides `DATABASE_URL` using `TEST_DATABASE_URL` (default: `postgres://postgres:postgres@127.0.0.1:5432/idp_test?sslmode=disable`) so local `idp` dev data is not wiped by `DeleteAllAccounts`. If running `go test ./tests` directly, explicitly pass `DATABASE_URL` pointing to `idp_test`:

```sh
make test-integration
```

## Worktrees & Contributing

Parallel development uses isolated git worktrees under `.tree/`:

```sh
make worktree tugascript/my-feature
make worktree-list
make worktree-rm tugascript/my-feature
```

Local `idp/.env` and `mailer/.env` files are copied automatically into new worktrees when present.

See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`AGENTS.md`](AGENTS.md), [`PROJECT_STATE.md`](PROJECT_STATE.md), [`project.md`](project.md), and [`SECURITY.md`](SECURITY.md) before opening a pull request.

## Deployment

Production deployment manifests (Dockerfile, Kubernetes charts, managed-service guides) are not yet included in this repository. When self-hosting `idp/` and `mailer/`, ensure:

- `ENV=production` is set and OpenBao authenticates via AppRole (`OPENBAO_ROLE_ID` and `OPENBAO_SECRET_ID`) rather than a dev token;
- TLS terminates cleanly in front of `idp/` and secure cookies/secrets are generated with strong randomness;
- CORS origins and account-scoped rate limiting are hardened for your environment (see known gaps in [`PROJECT_STATE.md`](PROJECT_STATE.md)).

## License

Licensed under the Mozilla Public License 2.0. See [`LICENSE`](LICENSE) for details.
