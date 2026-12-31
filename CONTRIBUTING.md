# Contributing to DevLogs

Thanks for contributing! This guide covers the expectations for humans and coding agents working in this repository.

For architecture, layering, security invariants, and verification commands, also read [AGENTS.md](AGENTS.md), [PROJECT_STATE.md](PROJECT_STATE.md), [project.md](project.md), [README.md](README.md), and [SECURITY.md](SECURITY.md).

## Code of collaboration

- Prefer small, focused changes over large mixed pull requests.
- Preserve multi-tenant host isolation, secret-wiping patterns, and OpenBao/OAuth security boundaries.
- Match the existing layered architecture before introducing new patterns.
- Do not expand unfinished roadmap items (KMS service, Passkeys, RabbitMQ migration, etc.) unless the change explicitly asks for that work.

## Reporting issues

When opening an issue, include:

1. Clear steps to reproduce.
2. Expected vs actual behavior.
3. Environment details: OS, Go version (`go version`), container runtime (Podman/Docker), and relevant config shape (never include real secrets).
4. Logs or stack traces when available (redacting tokens, keys, and credentials).
5. Whether the issue is a bug, regression, or documentation gap.

> For security vulnerabilities, **do not** open a public issue. Follow [SECURITY.md](SECURITY.md).

## Feature requests

Open an issue describing:

1. The problem or use case.
2. Relevant OAuth 2.0 / OIDC RFCs or standards when applicable.
3. A proposed design or API sketch, if you have one.
4. Any impact on schema, migrations, tenancy, or roadmap scope.

## Development setup

Prerequisites and full setup instructions are in [README.md](README.md).

```sh
cp idp/.env.example idp/.env
cp mailer/.env.example mailer/.env
# Replace COOKIE_SECRET in idp/.env with a Base64-encoded 16/24/32-byte key (e.g. `openssl rand -base64 32`)
make infra-up
# Migrate the `idp` database used by `make -C idp run`
migrate -path idp/internal/providers/database/migrations -database "postgres://postgres:postgres@127.0.0.1:5432/idp?sslmode=disable" up
# Migrate the `idp_test` database used by `make test-integration`
make -C idp migrate-test-up
make -C idp run
make -C mailer run
```

## Making changes

1. Fork the repository (or push from a collaborator remote) and create a branch using the naming guidance below.
2. Follow the `server/routes -> controllers -> services -> providers` layering and conventions in [AGENTS.md](AGENTS.md).
3. Keep HTTP, business logic, database, cache, and crypto responsibilities separated.
4. Add or update unit tests (`idp/internal/...`, `mailer/internal/...`) and, when applicable, integration tests (`idp/tests/`).
5. Update documentation (`PROJECT_STATE.md`, `project.md`, `README.md`, or `.env.example`) when behavior, schema, routes, or config change.
6. Use the pull request template in [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md).

### Branch names

Prefer a short kebab-case description, and include the issue number when the work tracks a GitHub issue:

```text
[<issue-number>-]<description>
```

Examples for fork-based PRs:

```text
add-worktrees-support
42-fix-oauth-redirect-validation
```

Maintainers and collaborators pushing to the shared upstream remote should prefix branches with their GitHub username so ownership stays clear:

```text
<github-username>/[<issue-number>-]<description>
```

Examples:

```text
tugascript/agents-go-brrrr
tugascript/42-fix-oauth-redirect-validation
```

### Worktrees

To work on a branch in an isolated checkout, use the root `Makefile` (creates checkouts under `.tree/` and copies local `idp/.env` / `mailer/.env` when present):

```sh
make worktree tugascript/my-feature
make worktree-list
make worktree-rm tugascript/my-feature
```

### Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/):

```text
<type>[optional scope]: <description>

[optional body]

[optional footer(s)]
```

Common types: `feat`, `fix`, `build`, `chore`, `ci`, `docs`, `refactor`, `perf`, `test`, `style`.

Examples:

```text
feat(oauth): validate client metadata document host rules
fix(auth): scope account refresh cookie domain
docs: align PROJECT_STATE.md with int64 ID migration
```

When AI agents contribute, prefer adding a `Co-authored-by` trailer, while keeping a human as the commit owner:

```text
<type>[optional scope]: <description>

Co-authored-by: <Agent Name> <<Agent Email>>
```

Example:

```text
docs: add root Makefile for worktree management

Co-authored-by: Cursor <cursoragent@cursor.com>
```

### Required checks

Run the standard baseline before opening a PR:

```sh
make check
```

This runs `git diff --check`, `gofmt` verification, `go vet ./...`, unit tests (`idp/internal/...` and `mailer/...`), and `go build ./...` for both modules.

When your change touches `idp/` routes, auth/OAuth, SQL queries/migrations, cache, or crypto, also run the integration suite against local infra:

```sh
make infra-up
make -C idp migrate-test-up
make test-integration
```

`make test-integration` overrides `DATABASE_URL` with `TEST_DATABASE_URL` (default: `postgres://postgres:postgres@127.0.0.1:5432/idp_test?sslmode=disable`), matching `migrate-test-up`. Because `idp/tests/` runs `DELETE FROM "accounts"` during cleanup, **never** run `go test ./tests` or `make -C idp test` directly without explicitly setting `DATABASE_URL` to `idp_test`.

### File headers

New `.go` files need the Mozilla Public License 2.0 header with the current year and contributor name:

```go
// Copyright (c) <year> <your name>
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
```

## Pull requests

PRs should:

1. Explain current behavior and new behavior.
2. Link related issues when they exist.
3. Note tests added (or explain why tests were not added) and checks executed.
4. Call out schema, migration, `.env`, or OAuth/OIDC standards changes.
5. Stay scoped to one logical concern when possible.

### Pull request descriptions

Use [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md). Keep descriptions minimal while retaining full context (current behavior, new behavior, and any issue link).

Only mark the checklist and PR type boxes that apply. Leave the rest unchecked; do not delete them.

Agents: uncomment the signature at the bottom of the template and replace `<provider>` and `<provider-url>`.

## Guidance for coding agents

Agents should:

1. Read `AGENTS.md`, `PROJECT_STATE.md`, `project.md`, and relevant source files before editing.
2. Prefer the smallest change that solves the requested task.
3. Preserve layered architecture, multi-tenant scoping, secret wiping, and transaction boundaries.
4. Never commit or print secrets, `.env` files, or generated local data (`postgres_data/`, `openbao_data/`).
5. Avoid inventing unrequested roadmap features (KMS, Passkeys, RabbitMQ, custom OAuth fields).
6. Update `PROJECT_STATE.md` (and `project.md` if roadmap status changes) whenever behavior, schema, routes, or limitations change.
7. Run `make check` (and `make test-integration` when local infra is available and relevant) and report clearly what was and was not run.

## License

By submitting a contribution, you agree that your contributions will be licensed under the Mozilla Public License 2.0. See the [LICENSE](LICENSE) file for details.
