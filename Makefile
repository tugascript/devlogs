.DEFAULT_GOAL := help
.PHONY: help worktree worktree-rm worktree-list worktrees \
	infra-up infra-down fmt fmt-check vet test-unit test-integration build diff-check check

PRIMARY_GOAL := $(firstword $(MAKECMDGOALS))
BRANCH_ARG := $(if $(filter worktree worktree-rm,$(PRIMARY_GOAL)),$(word 2,$(MAKECMDGOALS)),)
ifneq ($(BRANCH_ARG),)
BRANCH := $(BRANCH_ARG)
endif
FORCE ?=
TREE_ROOT := .tree
REMOVE_FLAGS := $(if $(filter-out 0 false no,$(FORCE)),--force,)
COMPOSE ?= $(shell if command -v podman >/dev/null 2>&1; then echo "podman compose"; elif docker compose version >/dev/null 2>&1; then echo "docker compose"; else echo "docker-compose"; fi)

export BRANCH TREE_ROOT

ifneq ($(BRANCH_ARG),help)
help:
	@echo "Worktree targets:"
	@echo "  make worktree <branch>              Create a worktree at .tree/<branch> (copies local .env files if present)"
	@echo "  make worktree-rm <branch>           Remove the worktree at .tree/<branch>"
	@echo "  make worktree-rm <branch> FORCE=1   Force-remove (discards local changes)"
	@echo "  make worktree-list                  List all git worktrees"
	@echo ""
	@echo "Infrastructure targets:"
	@echo "  make infra-up                       Start local Postgres, Valkey, OpenBao, and MailHog ($(COMPOSE))"
	@echo "  make infra-down                     Stop local infrastructure ($(COMPOSE))"
	@echo ""
	@echo "Verification & build targets:"
	@echo "  make fmt                            Format Go files in idp/ and mailer/"
	@echo "  make fmt-check                      Fail if any Go file needs gofmt"
	@echo "  make vet                            Run go vet across idp/ and mailer/"
	@echo "  make test-unit                      Run fast unit tests (idp/internal/... and mailer/...)"
	@echo "  make test-integration               Run infra-backed integration tests (idp/tests)"
	@echo "  make build                          Compile all packages in idp/ and mailer/"
	@echo "  make diff-check                     Run git diff --check"
	@echo "  make check                          Run diff-check, fmt-check, vet, test-unit, and build"
	@echo ""
	@echo "BRANCH=<branch> still works as a fallback for worktree commands."
endif

ifneq ($(PRIMARY_GOAL)_$(BRANCH_ARG),worktree-rm_worktree)
worktree:
	@set -e; \
	if [ -z "$$BRANCH" ]; then \
		printf '%s\n' "Branch is required (e.g. make worktree tugascript/my-feature)" >&2; \
		exit 1; \
	fi; \
	case "$$BRANCH" in \
		-*) printf '%s\n' "Invalid branch name: $$BRANCH" >&2; exit 1 ;; \
	esac; \
	if ! git check-ref-format "refs/heads/$$BRANCH" >/dev/null 2>&1; then \
		printf '%s\n' "Invalid branch name: $$BRANCH" >&2; \
		exit 1; \
	fi; \
	tree_path="$$TREE_ROOT/$$BRANCH"; \
	if [ -e "$$tree_path" ]; then \
		printf '%s\n' "Worktree path already exists: $$tree_path" >&2; \
		exit 1; \
	fi; \
	mkdir -p -- "$$TREE_ROOT"; \
	if git show-ref --verify --quiet -- "refs/heads/$$BRANCH"; then \
		git worktree add -- "$$tree_path" "$$BRANCH"; \
	else \
		remote_ref=""; \
		matches=""; \
		match_count=0; \
		set -f; \
		for remote in $$(git remote); do \
			if git show-ref --verify --quiet -- "refs/remotes/$$remote/$$BRANCH"; then \
				remote_ref="$$remote/$$BRANCH"; \
				matches="$$matches$${matches:+, }$$remote_ref"; \
				match_count=$$((match_count + 1)); \
			fi; \
		done; \
		set +f; \
		if [ "$$match_count" -eq 1 ]; then \
			git worktree add --track -b "$$BRANCH" -- "$$tree_path" "refs/remotes/$$remote_ref"; \
		elif [ "$$match_count" -gt 1 ]; then \
			printf '%s\n' "Branch '$$BRANCH' exists on multiple remotes ($$matches); create a local branch explicitly first" >&2; \
			exit 1; \
		else \
			git worktree add -b "$$BRANCH" -- "$$tree_path"; \
		fi; \
	fi; \
	if [ -f .gitignore ] && [ ! -e "$$tree_path/.gitignore" ]; then \
		cp -- .gitignore "$$tree_path/.gitignore"; \
	fi; \
	for env_file in idp/.env mailer/.env; do \
		if [ -f "$$env_file" ] && [ ! -e "$$tree_path/$$env_file" ]; then \
			mkdir -p -- "$$(dirname -- "$$tree_path/$$env_file")"; \
			cp -- "$$env_file" "$$tree_path/$$env_file"; \
			printf '%s\n' "Copied $$env_file to $$tree_path/$$env_file"; \
		fi; \
	done; \
	printf '%s\n' "Worktree ready at $$tree_path (branch $$BRANCH checked out)"
endif

ifneq ($(PRIMARY_GOAL)_$(BRANCH_ARG),worktree_worktree-rm)
worktree-rm:
	@set -e; \
	if [ -z "$$BRANCH" ]; then \
		printf '%s\n' "Branch is required (e.g. make worktree-rm tugascript/my-feature)" >&2; \
		exit 1; \
	fi; \
	case "$$BRANCH" in \
		-*) printf '%s\n' "Invalid branch name: $$BRANCH" >&2; exit 1 ;; \
	esac; \
	if ! git check-ref-format "refs/heads/$$BRANCH" >/dev/null 2>&1; then \
		printf '%s\n' "Invalid branch name: $$BRANCH" >&2; \
		exit 1; \
	fi; \
	tree_path="$$TREE_ROOT/$$BRANCH"; \
	git worktree remove $(REMOVE_FLAGS) -- "$$tree_path"; \
	rmdir -p -- "$$(dirname -- "$$tree_path")" 2>/dev/null || true
endif

WORKTREE_LIST_TARGETS := $(filter-out $(BRANCH_ARG),worktree-list worktrees)
ifneq ($(WORKTREE_LIST_TARGETS),)
$(WORKTREE_LIST_TARGETS):
	@git worktree list
endif

infra-up:
	$(COMPOSE) up -d

infra-down:
	$(COMPOSE) down

fmt:
	gofmt -w idp mailer

fmt-check:
	@unformatted="$$(gofmt -l idp mailer)"; \
	if [ -n "$$unformatted" ]; then \
		printf '%s\n' "Unformatted Go files:" "$$unformatted" >&2; \
		exit 1; \
	fi

vet:
	cd idp && go vet ./...
	cd mailer && go vet ./...

test-unit:
	cd idp && go test ./internal/...
	cd mailer && go test ./...

test-integration:
	cd idp && go test ./tests

build:
	cd idp && go build ./...
	cd mailer && go build ./...

diff-check:
	git diff --check

check: diff-check fmt-check vet test-unit build

# Ignore positional branch goal so `make worktree <branch>` does not run it as a second target.
ifneq ($(BRANCH_ARG),)
ifneq ($(BRANCH_ARG),$(PRIMARY_GOAL))
.PHONY: $(BRANCH_ARG)
$(BRANCH_ARG):
	@:
endif
endif
