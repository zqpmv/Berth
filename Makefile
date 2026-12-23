CADDY_BIN ?= $(shell command -v caddy)
PANEL_TEST_DSN ?=

.PHONY: build test golden up up-build down secrets release

build:
	CGO_ENABLED=0 go build -trimpath -o panel ./cmd/panel

test:
	CADDY_BIN=$(CADDY_BIN) PANEL_TEST_DSN='$(PANEL_TEST_DSN)' go test -count=1 ./...

golden: ## regenerate golden Caddy JSON files after an intended generator change
	go test ./internal/caddycfg/ -run TestGolden -update

secrets:
	./scripts/init-secrets.sh

up: secrets ## released images from GHCR
	docker compose up -d

up-build: secrets ## images built from this checkout
	docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build

down:
	docker compose down

release: ## make release VERSION=1.2.3 (see docs/development.md)
	./scripts/release.sh $(VERSION)
