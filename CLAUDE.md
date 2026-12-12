# CLAUDE.md

Project: `quantumssl`, a CLI (macOS, Windows, Linux) and web portal that grades TLS endpoints and certificates against NSA advisory PP-26-4956 "Immediate Actions to Push Toward Post-Quantum", using the SSL Labs rating method adapted to that advisory.

## Where things are
The specifications, plans, decisions and progress notes are **not in this repository**. They are in the private `nekoyokoshima/quantumssl-docs`, cloned next to this folder as `../quantumssl-docs`. Every `docs/…`, `spec/…`, `SPEC §` and `D-nnn` in this file and in the code means that repository. **Never commit `docs/` or `spec/` here** (D-128); both are in `.gitignore`. Commit hashes cited in documents up to Phase 3d are in the private `nekoyokoshima/quantumssl-archive`.

## Read first (in `../quantumssl-docs`)
1. `spec/SPEC.md`: what to build, phases, security requirements.
2. `spec/pqc-rating-guide.md`: how every result is graded.
3. `docs/CSA_Immediate_Actions_Push_Toward_PQC.md`, `docs/CSI_CNSA_2.0__FAQ_v2.2.md` and `docs/NIST.IR.8547.md`: the advisory, the CNSA 2.0 FAQ and NIST IR 8547 as Markdown. Use these, not the PDFs; the PDFs are only the authority if something looks wrong.
4. `docs/references.md`: key facts from the CNSA 2.0 TLS profile, RFC 10024 and the CNSA 2.0 FAQ.
5. `spec/ssl-rating-guide.md`: where the original SSL Labs guide is, and the values used from it (baseline grade).

Repo: `github.com/nekoyokoshima/quantumssl` (Apache-2.0). CI and releases run in GitHub Actions on GitHub-hosted runners (SPEC section 12). This repository is meant to be public: no internal names, private addresses or work email addresses in files, commits or logs. Commit with the GitHub noreply address.

## Rules
- Work one phase at a time (SPEC section 14). Do not start the next phase until the current one's tests pass and `docs/PROGRESS.md` is updated.
- Every classification and grade cap cites its source (advisory section, appendix table, or rating guide section).
- Anything marked **verify** in the spec must be checked against a primary source before it is hardcoded. Log source and date in `docs/DECISIONS.md`.
- Log every assumption, conflict between documents, or deviation from the spec in `docs/DECISIONS.md`.
- Rules and rating tables are data (`rules.yaml`, `rating.yaml`), not scattered `if` statements.
- No secrets in code, config files, tests or logs. Secrets come from environment variables only. `.env.example` holds placeholders only.
- Parameterized SQL only. Validate all input. Never use a shell to run external commands.
- The portal must never accept or store private keys, and must enforce the SSRF rules in SPEC section 10.
- CGO disabled. Every change must still cross-compile for all six targets.
- Read-only tool: never write to, configure or attack a scanned system.
- CI must follow `spec/PIPELINES.md`: one light job per push, no doc-only runs, heavy suites only on release tags or manual triggers, no scheduled pipelines.
- Write and run tests as `spec/TESTING.md` says (table-driven, golden files, fuzz tests for parsers, coverage gates).

## Commands (keep this section current as the project grows)
- Before pushing (spec/PIPELINES.md P9): `make check` (same as the CI light job). Also `make build-check`, `make fuzz`, `make generate`, `make golden`.
- Toolchain: Go 1.27.5 (`toolchain go1.27.5` in go.mod). Lint and test tools are pinned in `tools/go.mod`; run them with `go tool -modfile=tools/go.mod <tool>`.
- Test: `go test ./...` (CI: `go test -race -coverprofile=cover.out ./...`; on Linux `-race` needs `CGO_ENABLED=1`, builds stay `CGO_ENABLED=0`, see DECISIONS D-050)
- Coverage gates (spec/TESTING.md §7): `go test -coverprofile=cover.out ./... && go run -C tools ./covercheck "$PWD/cover.out"`
- `RATING_GUIDE.md` is the public rating guide that `/about` links to; `TestPublicRatingGuide` compares its version and its rules with `rating.yaml`. A rule change needs both it and `spec/pqc-rating-guide.md`
- One case: `go test ./internal/rating -run 'TestCaps/R7'`
- Golden files: `make golden` (`go test ./internal/rating ./internal/cli ./internal/report ./internal/tlsprobe -update`), then review the diff. The status snapshots (`statuses.golden` in `internal/rating` and `internal/cli`, `testenv_statuses.golden`) pin every grade, score and finding status: a wording or remedy change must leave them byte-identical
- Fixtures: `go generate ./internal/certs` (writes certificates only; then `go test ./internal/cli -update` and review). One set only, leaving the others as they are: `cd internal/certs && go run ./testdata/gen -out ./testdata/certs -only hostile` (or `-only unicode`, D-109)
- Fuzz (30 s each, all 17 targets): `make fuzz`; one target: `go test -run='^$' -fuzz='^FuzzParseServerHello$' -fuzztime=30s ./internal/tlsprobe` (target list in the Makefile `FUZZ`; `report:FuzzReportRender` renders a PDF per input, so it runs a few hundred inputs a second; D-114)
- Suite table from the IANA snapshot: `go test ./internal/rules -run TestSuitesMatchIANA -update` (D-062)
- SSRF special-purpose address table from the IANA snapshots: `go test ./internal/server/ssrf -run TestSpecialPurposeMatchesIANA -update` (D-093); hand-maintained ranges and names in `internal/server/ssrf/blocklists.yaml`
- Lint: `go vet ./... && go tool -modfile=tools/go.mod staticcheck ./... && go tool -modfile=tools/go.mod gosec -quiet ./...`
- Vulns: `go tool -modfile=tools/go.mod govulncheck ./...`
- Cross-compile check: `for t in darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64; do GOOS=${t%/*} GOARCH=${t#*/} CGO_ENABLED=0 go build -o /dev/null ./cmd/quantumssl; done`
- Run the CLI: `go run ./cmd/quantumssl cert --ca-bundle internal/certs/testdata/certs/roots.pem internal/certs/testdata/certs/mldsa87.pem`
- Report formats (D-106, D-107): `--format text|json|md|html|pdf` and `--paper a4|letter` on `tls` and `cert`; `--format pdf` to a terminal exits 3, so redirect it (`... --format pdf > report.pdf`); `--out <dir>` writes `report.json`, `report.md`, `report.txt`, `report.html` and `report.pdf`
- Scan a testenv server: `go run ./cmd/quantumssl tls --i-am-authorized --yes --ca-bundle testenv/pki/roots.pem 127.0.0.1:44308` (never scan anything but testenv or 127.0.0.1 from tests)
- Assess as of another date (R15, deadlines, validity): add `--as-of 2027-03-15` (or an RFC 3339 date-time) to `tls` or `cert` (D-087)
- Refresh the pinned Chrome Root Store snapshot (R15 only, D-084): `go run -C tools ./chromeroots -commit <chromium commit> -out ../internal/certs/chrome_root_store.pem`, then update the commit in `internal/certs/chromeroots_test.go` and review the diff
- Deadlines data: `internal/rules/deadlines.yaml` (R15 reads its date from `chrome-p256-ca-distrust`, which also stands for Edge and Apple; D-086, D-152)
- Remedies (Phase 3d): every remedy text in `internal/rules/remedies.yaml` (approved wording: `docs/plans/remedies-review.md`), referenced per profile from `rules.yaml` rows and from caps and inspection rows in `rating.yaml`; the grade summary's phrases in `rating.yaml` `summary:` (rules in `internal/rating/summary.go`). After a wording change: `go test ./internal/rules -run TestRemediesTable -update` and `make golden`, then review the diffs (D-123, D-125, D-127)
- The compiled program, started as a user starts it: `go test ./cmd/quantumssl -run TestProgram` (grades, reports, a live scan of a local server, the portal); with `RELEASE_FILES=<folder> RELEASE_TAG=<tag>` it tests the program of a release for this system
- Container image from a snapshot build, both architectures, with the smoke test: `make image` (needs Docker). Deployment example: `deploy/compose.yaml`, checked by `tools/deploycheck`
- **Commit subjects decide the changelog** (`tools/release/changelog.sh`, G114): `Security:`, `Portal:`, `CLI:`, `Grades:`, `Reports:`, `Deployment:`, `Release:` and `Image:` put the commit under a heading, `Tests:`, `CI:` and `Docs:` leave it out, anything else is listed under "Other changes". Users read these lines: write what changes for them. A written note on flaws and who is affected goes into `tools/release/notes/<version>-security.md` and follows the commits under "Security" (D-153). Preview: `bash tools/release/changelog.sh 0.2.0 && cat .release-notes/CHANGELOG.md`
- Release (`.github/workflows/release.yml`): push a tag `vX.Y.Z` or `vX.Y.Z-rc.N` on a commit of `main`. The owner approves twice (environment `release`): before anything is signed or written, and on the finished draft before it is published. A summary job before each approval shows the tag, its commit and whether it is on `main`. `tools/workflowcheck` lists which job may write what, and `tools/release/release_test.go` tests the scripts with a fake `gh` and `docker`. Published releases are immutable and tags cannot move: a failed release gets the next number. Verify one as a user would: `tools/release/verify.sh <tag> <folder> <image@digest>`
- CI (GitHub Actions; do not use `bb-pipeline-status` here): status of a commit `gh run list --commit "$(git rev-parse HEAD)"`; follow a run `gh run watch <run-id> --exit-status`; output of failed steps `gh run view <run-id> --log-failed`; full suite by hand `gh workflow run full-suite.yml --ref main`; Windows by hand `gh workflow run windows.yml --ref main` (both are required on a tag, so run both before one)
- Workflows: `make workflows` (actionlint and `tools/workflowcheck`, which refuses unpinned or third-party actions, secrets, `pull_request_target`, missing permissions or time limits)
- Licences: `make notices` rewrites `THIRD_PARTY_NOTICES.md` after a dependency change; a new dependency also needs its licence in `tools/notices/notices.json`
- Linux check as in CI, with no network (D-101): `docker run --rm -v "$PWD":/src -w /src -v quantumssl-gomod:/go/pkg/mod golang:1.27.5 sh -c 'go mod download && cd tools && go mod download' && docker run --rm --network none -v "$PWD":/src -w /src -v quantumssl-gomod:/go/pkg/mod -v quantumssl-gocache:/root/.cache/go-build -e GOFLAGS=-buildvcs=false -e GOPROXY=off golang:1.27.5 make check` (D-081)
- Release build without a tag, signature or upload: `make snapshot` (GoReleaser, syft and cosign are installed by `tools/release/install.sh` by fixed version and SHA-256 into `.release-tools/`; result in `dist/`). Same commit, same archives, on any machine
- Run portal locally (Phase 3a): `QUANTUMSSL_AUTH_MODE=none QUANTUMSSL_LISTEN=127.0.0.1:8080 QUANTUMSSL_DATA_DIR="$(mktemp -d)" QUANTUMSSL_ALLOWED_TARGETS=example.com go run ./cmd/quantumssl serve` (add `QUANTUMSSL_DOWNLOADS_DIR=<folder>` to fill the Downloads page; without it the default `/srv/downloads` is missing and only a warning is logged, D-111) (A6: `none` needs a loopback address; `--listen`/`--data` override the env; all settings in `docs/plans/phase-3a.md` §3, D-095). Loopback targets are always refused, so this serves the UI only; server tests reach local TLS servers through an injected resolver and dialer (D-093)
- Screenshots and browser checks (Phase 3c, D-117, D-120): `make screens` (local only, needs Chrome; `SCREENS_ONLY=home` for one page, `QUANTUMSSL_CHROME=<binary>` for another Chrome). Writes every page at 1280 and 375 px to the git-ignored `screens/` folder and fails on overflow, small touch targets, a missing focus ring, motion under reduced motion, CSP violations, requests outside the site, and tables that scroll at 1280 px (in the operator's own pages at any width). Commit screenshots only when the owner asks for a review
- Styling (Phase 3c): one stylesheet `web/static/app.css` (tokens in `:root` from `brand/tokens.json`, tested by `TestCSS_*`); shared partials in `web/templates/_header.html`, `_footer.html`, `_badge.html`, `_chip.html`, `_notice.html`, `_card.html`, `_table.html`, `_field.html`, `_breadcrumb.html`; report styling in `internal/report/html.go` (`reportRules`) and `pdfbrand.go`
- Look at the pages with seeded results (public mode, no network): `D="$(mktemp -d)"; QUANTUMSSL_SEED_DIR="$D" go test ./internal/server -run TestSeedPortalData -count=1 -v | grep seeded; QUANTUMSSL_MODE=public QUANTUMSSL_PAGES_DIR=internal/server/testdata/pages QUANTUMSSL_PUBLIC_HOSTNAME=127.0.0.1,localhost QUANTUMSSL_ADMIN_CIDRS=127.0.0.0/8 QUANTUMSSL_ADMIN_TOKEN=local-admin-token-0123456789abcdefghij QUANTUMSSL_LISTEN=127.0.0.1:8080 QUANTUMSSL_DATA_DIR="$D" go run ./cmd/quantumssl serve` (D-098, D-101)
- The operator's own pages (about, privacy, terms, opt-out; D-143, D-144): `QUANTUMSSL_PAGES_DIR`, loaded at start by `internal/server/sitepages.go`, required in public mode. The texts of quantumssl.eu are never in this repository; `internal/server/testdata/pages` is a made-up operator for tests. The texts are in `docs/plans/phase-6-texts.md`; only the owner changes a word. `docs/site/build.py` builds the page files and compares a running site with the texts word for word
- Updating quantumssl.eu: `docs/DEPLOYMENT.md`, "Update" and "Back to the old version". Every tag and every change to the live site needs the owner's OK first. A code change that makes one of the published texts untrue needs the owner's decision before it is built
- Test servers: `make testenv-up` (PKI + CI servers), `make testenv-legacy` (adds the SSL 3.0 server, compiled locally, never in CI), `make testenv-down`; details in `testenv/README.md`.
- API spec (D-112): `internal/server/openapi/openapi.json` (hand-written OpenAPI 3.1); every `/api/v1` route is registered from the `apiRoutes` table in `internal/server/server.go`, and `TestOpenAPI_MatchesRoutes` checks the two against each other. Rendered for the admin only at `/admin/api` (F-005)
- Integration and e2e tests: `make integration` (`go test -race -tags 'integration e2e' ./...`, needs `make testenv-up`); the portal e2e only: `go test -tags e2e -run TestE2E ./internal/server` (D-100); re-record tlsprobe captures: `make record` (needs testenv-legacy), then review the diff
