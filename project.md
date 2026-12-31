# DevLogs: Delivery Plan

Last aligned with the codebase, [`PROJECT_STATE.md`](PROJECT_STATE.md), and [`README.md`](README.md) on **31 December 2026** (`tugascript/oauth-client-id-metadata-document`, based on `master` `742a986`).
For what is implemented right now, see [`PROJECT_STATE.md`](PROJECT_STATE.md).

## Product objective

Build an open-source, self-hostable, multi-tenant Identity Provider (OAuth 2.0 / OIDC) with a developer-first API, strong cryptographic hygiene (OpenBao Transit KEK + envelope-encrypted DEKs + secret wiping), and clean extensibility across independent Go services (`idp/`, `mailer/`, and future `kms/` and `scripts/`).

## Delivery roadmap

### IDP (`idp/`)

#### Done
- [x] Account standard authentication
- [x] Multiple-secret account keys/credentials
- [x] Fix all outstanding errors
- [x] Accounts fix standard authentication
- [x] Test account standard authentication & account operations
- [x] Test multiple-secret account credentials
- [x] Account KEK OpenBao integration
- [x] Account KEK rotation & DEK re-encryption
- [x] Accounts M2M auth (`client_credentials`, JWT bearer)
- [x] Remove local cache & wipe secrets from memory after use
- [x] Multiple app types creation (`web`, `native`)
- [x] Support for multiple 2FA types
- [x] Make refresh tokens whitelisted rather than blacklisted
- [x] Add grants to control refresh tokens
- [x] OAuth Dynamic Client Registration for accounts and apps (RFC 7591 / RFC 7592)
- [x] Implicit ID token flow (`3809b5d`)
- [x] Update serial IDs from `int32` to `int64` (`bigserial`, `0379d7d`)
- [x] OAuth Client ID Metadata Document (CIMD) resolution, discovery, authorization validation, and `private_key_jwt` / `none` token auth
- [x] User OAuth `authorization_code` start, callback, and token exchange (registered apps + CIMD fallback with bidirectional state/code context binding)

#### On-going
- None

#### Todo
- [ ] User authentication for each app type:
  - [ ] `web` (including public SPA clients and service clients using `client_credentials` or JWT bearer grants)
  - [ ] `native`
- [ ] Custom external OAuth providers
- [ ] Account key generation
- [ ] Passkey (WebAuthn) support
- [ ] Dynamic OIDC configs
- [ ] Account-scoped rate limiting (`server/server.go` TODO) and separated global vs app routes (`server/routes.go` TODO)
- [ ] Fix 0-TTL distributed KEK/DEK cache behavior in `idp/internal/config/config.go` (either restore explicit TTL env vars or remove `cache/{kek,dek}.go` and their service callers together)
- [ ] Separate signing, encryption, and decryption into a standalone KMS service

#### Extra human review required
- [ ] Dynamic Registration compliance against OpenID and OAuth 2.0 standards (RFC 7591 / RFC 7592)

### Mailer (`mailer/`)

#### Done
- [x] Basic email queue (Valkey/Redis pub/sub + SMTP delivery + graceful shutdown)
- [x] Align Go version in `mailer/go.mod` with `idp/go.mod` (`go 1.26.7`)

#### On-going
- None

#### Todo
- [ ] Add unit tests under `mailer/internal/...`
- [ ] Change queue transport from Redis/Valkey pub/sub to RabbitMQ
- [ ] Use templates instead of full email bodies

### KMS (`kms/` — planned)

#### Done
- None

#### On-going
- None

#### Todo
- [ ] Add gRPC endpoints for KMS operations
- [ ] Add KMS mTLS authentication
- [ ] Add SEK, DEK, KEK generation
- [ ] Add SEK, DEK, KEK rotation
- [ ] Add SEK, DEK, KEK revocation
- [ ] Add SEK, DEK, KEK destruction
- [ ] Add DEK encryption & decryption
- [ ] Add JWKs generation & rotation
- [ ] Add JWKs revocation & destruction
- [ ] Add JWKs signing & verification
- [ ] Add JWKs public key retrieval

### Scripts (`scripts/` — planned)

#### Done
- None

#### On-going
- None

#### Todo
- [ ] Add a revoked tokens cleanup script
- [ ] Add an expired JWKs cleanup script
- [ ] Add a script to add root client JWKs for dynamic registration

## Decisions already made

### Strict layered Go architecture
`idp/` follows `server/routes -> controllers -> services -> providers` (see [`AGENTS.md`](AGENTS.md)). Controllers stay thin HTTP wrappers; business logic and transactions live in services taking named `*Options` structs and returning `*exceptions.ServiceError`; external network I/O stays outside DB transactions.

### Multi-tenant host-aware routing
Account tenancy is resolved via `HostMiddleware` and `HostAwareRoute`, paired with account-scoped SQL queries.

### Cryptographic hygiene over secret caching
OpenBao Transit manages KEKs (AppRole in `production`, dev token locally). In-process plaintext KEK/DEK caches are removed, and sensitive byte slices / ES256 private keys are wiped immediately after use (`utils.WipeBytes`, `utils.WipeES256PrivateKey`).

### Schema & code generation discipline
`idp/initial_schema.dbml` is the schema source driving migrations in `idp/internal/providers/database/migrations/`. SQL queries live in `idp/internal/providers/database/queries/*.sql` and compile to Go via `sqlc` (`make -C idp sqlc`). Serial IDs use `int64` (`bigserial`).

### Isolated worktrees and test DB
Parallel human and agent work uses git worktrees under `.tree/` via the root `Makefile`. Integration tests in `idp/tests/` run via `make test-integration` (which overrides `DATABASE_URL` via `TEST_DATABASE_URL`, defaulting to `idp_test`) — direct `go test ./tests` runs must explicitly set `DATABASE_URL` to `idp_test`, never `idp` or production databases.

## Verification baseline

Run from the repository root before and after each delivery slice:

```sh
make check
```

When changing `idp/` routes, auth/OAuth, SQL queries/migrations, cache, or crypto, also run against local compose infra (`make test-integration` overrides `DATABASE_URL` via `TEST_DATABASE_URL`, defaulting to `idp_test`):

```sh
make infra-up
make -C idp migrate-test-up
make test-integration
```

## Definition of done

A change is complete when:

1. Behavior and error states match existing conventions and relevant OAuth/OIDC RFCs.
2. Layer boundaries, multi-tenant isolation, secret wiping, and transaction rules are preserved.
3. Focused unit tests (and integration tests when relevant) cover the new behavior.
4. `make check` passes (and `make test-integration` when local infra applies).
5. [`PROJECT_STATE.md`](PROJECT_STATE.md), this roadmap, and `.env.example` files are updated whenever capabilities, schema, env vars, or priorities change.
