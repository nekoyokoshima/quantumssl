# Local checks (spec/PIPELINES.md P9: run `make check` before pushing; CI is the safety net).
# `make check` runs exactly what the CI job "Lint and unit tests" runs.

GO      ?= go
TOOL    := $(GO) tool -modfile=tools/go.mod
COVER   := $(CURDIR)/cover.out
TARGETS := darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64
# Fuzz targets as package:target (spec/TESTING.md §5).
FUZZ    := certs:FuzzParseBytes certs:FuzzParse certs:FuzzParsePKCS7 certs:FuzzContainsPrivateKey \
           tlsprobe:FuzzParseServerHello tlsprobe:FuzzParseHelloRetryRequest tlsprobe:FuzzParseServerKeyExchange \
           tlsprobe:FuzzParseAlert tlsprobe:FuzzParseSSLv2ServerHello tlsprobe:FuzzParseCertificateMsg \
           tlsprobe:FuzzReadServerFlight tlsprobe:FuzzParseTickets tlsprobe:FuzzParseLDAPExtendedResponse \
           server/ssrf:FuzzParseHost server:FuzzUpload report:FuzzUntrusted report:FuzzReportRender
COMPOSE := docker compose -f testenv/docker-compose.yml

# The race detector needs cgo on Linux (DECISIONS D-050); builds always use CGO_ENABLED=0.
ifeq ($(shell $(GO) env GOOS),linux)
RACE_ENV := CGO_ENABLED=1
endif

.PHONY: check fmt-check vet staticcheck gosec workflows notices notices-check tools-test test-norace test covercheck build-check vuln cross fuzz generate golden screens snapshot image clean \
	testenv-pki testenv-up testenv-legacy testenv-down integration record

check: fmt-check vet staticcheck gosec workflows notices-check tools-test test-norace test covercheck ## same as the CI light job

fmt-check:
	@out="$$(gofmt -l cmd internal web testenv tools)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	$(GO) vet ./...

staticcheck:
	$(TOOL) staticcheck ./...

gosec:
	$(TOOL) gosec -quiet ./...

# The workflows: syntax (actionlint) and our hardening rules (tools/workflowcheck).
workflows:
	$(TOOL) actionlint -shellcheck= -pyflakes=
	$(GO) run -C tools ./workflowcheck "$(CURDIR)/.github/workflows"

notices: ## rewrite THIRD_PARTY_NOTICES.md (after a dependency change; review the diff)
	$(GO) run -C tools ./notices -root "$(CURDIR)"

notices-check:
	$(GO) run -C tools ./notices -root "$(CURDIR)" -check

tools-test:
	$(GO) test -C tools ./...

# Without the race detector: the timing tests (//go:build !race) run only here.
test-norace:
	$(GO) test ./...

test:
	$(RACE_ENV) $(GO) test -race -coverprofile=$(COVER) ./...

covercheck: test
	$(GO) run -C tools ./covercheck $(COVER)

build-check: cross vuln ## same as the CI build-check job (main branch)

cross:
	@for t in $(TARGETS); do \
		echo "build $$t"; \
		GOOS=$${t%/*} GOARCH=$${t#*/} CGO_ENABLED=0 $(GO) build -trimpath -o /dev/null ./cmd/quantumssl || exit 1; \
	done

vuln:
	$(TOOL) govulncheck ./...

fuzz: ## 30 s per target (run before a release; spec/TESTING.md §5)
	@for pf in $(FUZZ); do \
		p=$${pf%%:*}; f=$${pf#*:}; echo "fuzz $$p $$f"; \
		$(GO) test -run='^$$' -fuzz="^$$f\$$" -fuzztime=30s ./internal/$$p || exit 1; \
	done

generate: ## regenerate certificate fixtures (then run `make golden` and review the diff)
	$(GO) generate ./internal/certs

golden: ## rewrite golden files (review the diff before committing)
	$(GO) test ./internal/rating ./internal/cli ./internal/report ./internal/tlsprobe -update

# Screenshots of every portal page at 1280 and 375 px, with the browser checks (plan 3c §13).
# Local only, never in CI: needs Chrome (QUANTUMSSL_CHROME names another binary). One page:
# make screens SCREENS_ONLY=home. They go to a git-ignored folder; screenshots are committed only
# when the owner asks for a review (owner's final review, 6 December 2026).
SCREENS_DIR ?= screens
screens: ## screenshots for review and the browser checks (local only, needs Chrome)
	QUANTUMSSL_SCREENS_DIR="$(abspath $(SCREENS_DIR))" QUANTUMSSL_SCREENS_ONLY="$(SCREENS_ONLY)" \
		$(GO) test -tags screens -run '^TestScreens$$' -count=1 -timeout 20m ./internal/server

# The release build without a tag, signature or upload, into dist/ (.goreleaser.yaml).
RELEASE_TOOLS := $(CURDIR)/.release-tools
$(RELEASE_TOOLS): tools/release/install.sh
	tools/release/install.sh $(RELEASE_TOOLS)
	@touch $(RELEASE_TOOLS)

snapshot: $(RELEASE_TOOLS) ## archives, SBOMs and checksums as in a release
	PATH="$(RELEASE_TOOLS):$$PATH" goreleaser check
	PATH="$(RELEASE_TOOLS):$$PATH" goreleaser release --snapshot --clean --skip=sign --release-notes .release-notes/CHANGELOG.md
	cp .release-notes/CHANGELOG.md dist/

# Both architectures of the image from a snapshot build, then the smoke test of this machine's one.
image: snapshot ## the container image, local only (needs docker buildx)
	tools/release/image-context.sh
	for a in amd64 arm64; do docker buildx build --platform linux/$$a --build-arg VERSION=0.0.0-snapshot \
		--build-arg REVISION="$$(git rev-parse HEAD)" --provenance=false --load -t quantumssl:snapshot-$$a -f Dockerfile dist/image || exit 1; done
	tools/release/smoke.sh quantumssl:snapshot-$$($(GO) env GOARCH) dist

# Integration test servers (testenv/README.md; DECISIONS D-073). The PKI is regenerated each
# time: it holds private keys and is never committed.
testenv-pki:
	$(GO) run testenv/gen/main.go -out testenv/pki

testenv-up: testenv-pki ## CI servers (Alpine OpenSSL 3.5)
	$(COMPOSE) up -d --build --wait

testenv-legacy: testenv-pki ## + the SSL 3.0 server, compiled from source: local only, never in CI (D-061)
	$(COMPOSE) --profile legacy up -d --build --wait

testenv-down:
	$(COMPOSE) --profile legacy down --remove-orphans

integration: ## integration and e2e tests; needs make testenv-up (S5 runs only with make testenv-legacy)
	$(RACE_ENV) $(GO) test -race -count=1 -tags 'integration e2e' ./...

record: ## re-record the tlsprobe captures (needs make testenv-legacy); review the diff
	$(GO) test -count=1 -tags integration ./internal/tlsprobe -run TestTestenv -record

clean:
	rm -f $(COVER)
	rm -rf test-results dist .release-notes
