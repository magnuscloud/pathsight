# PathSight build targets. Run `make help` for a summary.

BINARY  := pathsight
PKG     := github.com/magnuscloud/pathsight
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X $(PKG)/internal/version.Version=$(VERSION) \
	-X $(PKG)/internal/version.Commit=$(COMMIT) \
	-X $(PKG)/internal/version.Date=$(DATE)

.PHONY: help build build-go ui test test-go test-ui test-launcher lint demo

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-10s %s\n", $$1, $$2}'

build: ui build-go ## Build the UI and a single binary with the UI embedded

build-go: ## Build the Go binary only (UI is embedded if web/dist was built)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/pathsight

ui: ## Build the React UI into web/dist
	cd web && npm ci && npm run build

test: test-go test-ui test-launcher ## Run all tests

test-go: ## Run Go tests
	go test -race ./...

test-launcher: ## Test the pathsight.cjs launcher
	node --test test/launcher.test.cjs

test-ui: ## Type-check and test the UI
	cd web && npm run typecheck && npm test

lint: ## gofmt and go vet
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "gofmt needed" && exit 1)
	go vet ./...

demo: build ## Run the demo estate (no AWS access needed)
	./bin/$(BINARY) demo
