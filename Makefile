# Local task runner. Run `make help` for the list.

SHELL := bash
GO_PKGS = $(shell go list ./... | grep -v '/frontend/node_modules/')
PATCHED_XRAY_GO = sh scripts/build-patched-xray.sh
FRONTEND = frontend

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

# go:embed of internal/web/dist needs the dir to exist even when the
# frontend bundle has not been built. CI stubs it the same way.
.PHONY: dist-stub
dist-stub:
	@mkdir -p internal/web/dist && touch internal/web/dist/.gitkeep

.PHONY: gen
gen: ## Regenerate Zod schemas + OpenAPI from Go sources
	cd $(FRONTEND) && npm run gen

.PHONY: gen-check
gen-check: gen ## Fail if generated files are stale
	git diff --exit-code -- frontend/src/generated frontend/public/openapi.json

.PHONY: lint-go
lint-go: dist-stub ## golangci-lint on Go sources
	golangci-lint run

.PHONY: lint-fe
lint-fe: ## oxlint on frontend sources
	cd $(FRONTEND) && npm run lint

.PHONY: audit-fe
audit-fe: ## Audit the frontend's production dependencies (needs the network)
	cd $(FRONTEND) && npm run audit

.PHONY: lint
lint: lint-go lint-fe ## All linters

.PHONY: format-check
format-check: ## oxfmt in check mode on frontend sources
	cd $(FRONTEND) && npm run format:check

.PHONY: typecheck
typecheck: ## tsc --noEmit
	cd $(FRONTEND) && npm run typecheck

.PHONY: test-go
test-go: dist-stub ## Go tests (shuffle, no cache)
	$(PATCHED_XRAY_GO) test -shuffle=on -count=1 $(GO_PKGS)

.PHONY: race
# internal/web/service runs ~10x slower under -race and overruns go test's 10m default.
race: dist-stub ## Go tests with the race detector (needs a C compiler)
	$(PATCHED_XRAY_GO) test -race -shuffle=on -count=1 -timeout 25m $(GO_PKGS)

.PHONY: node-e2e
# Two real panel processes (master + node); test-go only runs nodee2e as a skip.
NODE_E2E_BIN = $(CURDIR)/.cache/node-e2e/x-ui$(shell go env GOEXE)
node-e2e: dist-stub ## Master+node sync end to end with two real panel processes
	$(PATCHED_XRAY_GO) build -o "$(NODE_E2E_BIN)" .
	$(PATCHED_XRAY_GO) build -o "$(XRAY_E2E_BIN)" github.com/xtls/xray-core/main
	XUI_NODE_E2E_BINARY="$(NODE_E2E_BIN)" XUI_NODE_E2E_XRAY_BINARY="$(XRAY_E2E_BIN)" $(PATCHED_XRAY_GO) test -count=1 -parallel 3 -timeout 20m -v ./internal/nodee2e/

.PHONY: xray-e2e
# The core pinned in go.mod as a real child process; test-go only runs these as skips.
XRAY_E2E_BIN = $(CURDIR)/.cache/xray-e2e/xray$(shell go env GOEXE)
# Include callers of the shared real-core helpers as well as direct consumers.
XRAY_E2E_FILES = $(shell grep -rlE --include='*_test.go' 'XRAY_E2E_BINARY|startBalancerTestXray|startE2ECore' internal)
XRAY_E2E_PKGS = $(sort $(dir $(XRAY_E2E_FILES)))
XRAY_E2E_TESTS = $(shell sed -nE 's/^func (Test[A-Za-z0-9_]+).*/\1/p' $(XRAY_E2E_FILES) | paste -sd '|' -)
xray-e2e: dist-stub ## Real-core tests against the xray-core pinned in go.mod
	@test -n "$(XRAY_E2E_FILES)" && test -n "$(XRAY_E2E_TESTS)"
	$(PATCHED_XRAY_GO) build -o "$(XRAY_E2E_BIN)" github.com/xtls/xray-core/main
	XRAY_E2E_BINARY="$(XRAY_E2E_BIN)" $(PATCHED_XRAY_GO) test -count=1 -timeout 20m -v -run '^($(XRAY_E2E_TESTS))$$' $(addprefix ./,$(XRAY_E2E_PKGS))

.PHONY: test-fe
test-fe: ## Frontend tests (vitest)
	cd $(FRONTEND) && npm test

.PHONY: test
test: test-go test-fe ## All tests

.PHONY: vulncheck
vulncheck: dist-stub ## govulncheck
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

.PHONY: build-fe
build-fe: ## Build the Vite bundles into internal/web/dist
	cd $(FRONTEND) && npm run build

.PHONY: build
build: build-fe ## Build the frontend then the Go binary
	$(PATCHED_XRAY_GO) build ./...

.PHONY: build-storybook
build-storybook: ## Build the static Storybook (compile-checks all stories)
	cd $(FRONTEND) && npm run build-storybook

# Local verification covers code generation, linting, formatting, type checking,
# tests and builds. The dependency audit is separate because it needs the network.
.PHONY: verify
verify: gen-check lint format-check typecheck test build build-storybook ## Full local gate
	@echo "verify: OK"
