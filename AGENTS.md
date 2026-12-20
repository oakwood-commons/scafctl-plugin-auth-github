# AGENTS.md

Agent guide for `oakwood-commons/scafctl-plugin-auth-github`, a scafctl auth-handler plugin exposing the `github` auth handler.

## Commands

Repository actions live in root `actions.yaml`. Run them with `scafctl run action <name>`:

~~~bash
scafctl run action build         # Build dist/scafctl-plugin-auth-github (CGO_ENABLED=0)
scafctl run action test          # Run unit tests with -race and -shuffle=on
scafctl run action test-cover    # Run tests with atomic coverage into cover/cover.out
scafctl run action format-check  # Fail if any Go file needs gofmt -s
scafctl run action lint          # Run golangci-lint run ./...
scafctl run action lint-fix      # Run golangci-lint run --fix ./...
scafctl run action bench         # Run benchmarks with memory allocation stats
scafctl run action clean         # Remove dist/, cover/, coverage.out
scafctl run action ci            # Full local gate: format-check, lint, test, build
~~~

Validate solution definitions after editing `actions.yaml` or `examples/solution.yaml`:

~~~bash
scafctl validate -f actions.yaml
scafctl validate -f examples/solution.yaml
~~~

To validate `examples/solution.yaml` against a locally built binary before publishing:

~~~bash
scafctl run action build
scafctl build plugin --force --name github --kind auth-handler --version 99.0.0 --platform "$(go env GOOS)/$(go env GOARCH)=dist/scafctl-plugin-auth-github"
scafctl validate -f examples/solution.yaml
~~~

## Package Layout

- `cmd/scafctl-plugin-auth-github/main.go`: Plugin entrypoint calling `sdkplugin.ServeAuthHandler(&github.Plugin{})`.
- `internal/github/`: `github.Plugin` implementation of `sdkplugin.AuthHandlerPlugin` and `sdkplugin.ServerMode` (`auth_handler.go`, `cli_mode.go`, `server_mode.go`, `mode.go`, `config.go`, `authcode_flow.go`, `device_flow.go`, `pat.go`, `app_flow.go`, `token.go`, `claims.go`, `cache.go`, `cachedflow.go`, `singlestore.go`, `http.go`, and unit/benchmark tests).
- `internal/clock/`: `clock.Clock` abstraction for deterministic time control in tests.
- `actions.yaml`: Root scafctl Solution defining local and CI actions.
- `examples/solution.yaml`: Minimal example solution exercising the `github` auth handler.
- `.github/workflows/ci.yaml`: Calls `oakwood-commons/.github/.github/workflows/go-ci.yml@v1` (`CI / DCO`, `CI / Lint`, `CI / Test`, `CI / Validate`).
- `.github/workflows/release.yaml`: Calls `oakwood-commons/.github/.github/workflows/plugin-release.yml@v1` (GoReleaser v2, Cosign signing, OCI catalog publish and index refresh via `GITHUB_TOKEN`).

## Key Invariants

- **Auth-handler contract coherence**: `GetAuthHandlers`, `ConfigureAuthHandler`, `ActivateServerMode`, `Login`, `Logout`, `GetStatus`, `GetToken`, `ListCachedTokens`, `PurgeExpiredTokens`, `StopAuthHandler`, and `DetectAvailableFlows` must agree on `HandlerName` (`"github"`), advertised flows (`interactive`, `device_code`, `pat`, `github_app`), capabilities (`scopes_on_login`, `hostname`, `callback_port`), and hostname/session pinning.
- **Stateless per-RPC profile and settings isolation**: Honor `auth.ProfileFromContext(ctx)` and `sdkplugin.RequestSettingsFromContext(ctx)` without racing on mutable plugin-global config; coordinate per-profile credential mutations via `profileLock(profile)` and OAuth refresh coalescing via `acquireRefreshSlot(ctx, profile)` without holding locks across external HTTP or browser I/O.
- **Token and secret hygiene**: Never log raw access tokens, refresh tokens, client secrets, or private keys; isolate cached credentials and HTTP clients by profile and effective configuration.
- **Formatting and lint**: Keep all Go code `gofmt -s` clean and pass `golangci-lint` (`.golangci.yml`) and `go mod tidy` with no diff.
- **Testing**: Write table-driven tests using `testify`, keep tests `-race`-clean, and maintain 70%+ coverage on new or changed code.

## Commits and PRs

- Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).
- Every commit must include both DCO sign-off (`-s`) and a cryptographic signature (`-S`): `git commit -s -S`.
- Keep all code, comments, docs, and examples strictly public open-source content.
- Follow `REVIEW.md` for code review criteria.
