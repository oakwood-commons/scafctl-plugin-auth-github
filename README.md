# scafctl-plugin-auth-github

GitHub authentication handler plugin for scafctl

## Names

This plugin uses the following names across different surfaces:

| Surface | Value |
|---------|-------|
| Repository | `scafctl-plugin-auth-github` |
| Go module | `github.com/oakwood-commons/scafctl-plugin-auth-github` |
| Binary | `scafctl-plugin-auth-github` |
| Auth handler name | `github` |
| Catalog artifact | `github` |

The **auth handler name** is what users reference in CLI commands and solutions (`authProvider: github`).
It comes from the RPC contract (`GetAuthHandlers`), not from the binary filename.

## Installation

~~~bash
# Build from source using scafctl actions.yaml
scafctl run action build

# Or download from releases
gh release download --repo oakwood-commons/scafctl-plugin-auth-github
~~~

## Usage

Register this plugin in your scafctl configuration, then use
the **github** auth handler:

~~~bash
# Interactive login (authorization code + PKCE when clientSecret is configured,
# or device code with automatic browser launch otherwise)
scafctl auth login github

# Headless device-code login without opening a browser
scafctl auth login github --flow device-code

# Validate and persist a personal access token for the active profile
GH_TOKEN="$TOKEN" scafctl auth login github --flow pat

# Open a specific browser (or set $BROWSER as a fallback)
scafctl auth login github --flow interactive --browser msedge

# Pin the localhost OAuth callback port for SSH or devcontainer port forwarding
scafctl auth login github --flow interactive --callback-port 8400

# Authenticate against a GitHub Enterprise Server (GHES) instance
scafctl auth login github --hostname github.example.com

# Sign in to isolated named profiles (e.g., github.com and GHES side-by-side)
scafctl auth login github --profile personal
scafctl auth login github --profile enterprise
scafctl auth status github --profile enterprise
~~~

### Configuration and Profiles

Keys under `auth.github` (or per-profile under `auth.github.profiles.<name>`):

| Key | Default | Notes |
| --- | --- | --- |
| `clientId` | Built-in scafctl OAuth App ID | GitHub OAuth App or GitHub App client ID |
| `clientSecret` | *(unset)* | Enables authorization code + PKCE interactive callback flow |
| `hostname` | `github.com` | GitHub hostname (`github.com` or GHES hostname such as `github.example.com`) |
| `defaultScopes` | *(unset)* | OAuth scopes requested at login when `--scope` is omitted |
| `appId` | *(unset)* | GitHub App numeric ID (or `GITHUB_APP_ID`) |
| `installationId` | *(unset)* | GitHub App installation ID (or `GITHUB_APP_INSTALLATION_ID`) |
| `privateKey` / `privateKeyPath` / `privateKeySecretName` | *(unset)* | GitHub App PEM private key source |
| `httpClient` | 30s timeout, 3 retries, cache off | Optional `httpc` client settings isolated per effective configuration |

Environment variables:

| Variable | Purpose |
| --- | --- |
| `GITHUB_TOKEN` / `GH_TOKEN` | Personal access token (`GITHUB_TOKEN` takes precedence) |
| `GITHUB_APP_ID` / `GITHUB_APP_INSTALLATION_ID` | GitHub App identifiers for `github_app` flow |
| `GITHUB_APP_PRIVATE_KEY` / `GITHUB_APP_PRIVATE_KEY_PATH` | GitHub App PEM private key or file path |
| `BROWSER` | Preferred browser executable or fallback list when `--browser` is not passed; falls back to the OS default browser with a warning if unavailable |

### Interactive Callback Pages

During the authorization code + PKCE interactive flow (`clientSecret` configured), the loopback callback server renders branded HTML pages supplied by the host via `ProviderConfig.AuthCallbackPages` (falling back to the built-in `oauth-helpers` pages when unset, and enforcing `MaxAuthCallbackPageBytes`). Callback completion is deferred until authorization code exchange and credential storage finish so post-callback failures render `503 Service Unavailable` with the failure page instead of a false-positive success page.

### Use in a Solution

Once authenticated, reference the handler in HTTP requests (see [examples/solution.yaml](examples/solution.yaml)):

~~~yaml
resolvers:
  user:
    resolve:
      with:
        - provider: http
          inputs:
            url: https://api.github.com/user
            authProvider: github
            autoParseJson: true
~~~

## Development

Actions are defined in [actions.yaml](actions.yaml) and executed with `scafctl`:

~~~bash
# Run tests (with race detector)
scafctl run action test

# Run tests with coverage
scafctl run action test-cover

# Check formatting (gofmt -s)
scafctl run action format-check

# Run benchmarks
scafctl run action bench

# Run linter
scafctl run action lint

# Build plugin binary
scafctl run action build

# Full local CI pipeline (format-check, lint, test, build)
scafctl run action ci
~~~

Validate solution definitions after editing `actions.yaml` or `examples/solution.yaml`:

~~~bash
scafctl validate -f actions.yaml
scafctl validate -f examples/solution.yaml
~~~

## Release

### Publishing to a catalog

A tagged release publishes both the multi-platform plugin OCI artifact and
refreshes the shared catalog index:

~~~bash
# Publish the plugin artifact
scafctl catalog push auth-handler github@1.0.0 --catalog oci://ghcr.io/<REGISTRY_OWNER>

# Refresh the catalog index so the plugin is discoverable
scafctl catalog index push --catalog oci://ghcr.io/<REGISTRY_OWNER>
~~~

Both steps are required. Publishing the artifact alone does not make the
plugin appear in catalog listings.

### CI release workflow

`.github/workflows/release.yaml` delegates to the shared
`oakwood-commons/.github/.github/workflows/plugin-release.yml@v1` workflow on
`v*` tags. It verifies tests, builds six platform archives with GoReleaser v2,
generates archive SBOMs, signs release checksums and OCI artifacts with keyless
Cosign, pushes the catalog artifact, and refreshes the shared catalog index.

### Required permissions

No static publishing token secret is required. The release workflow uses the
job-scoped `GITHUB_TOKEN` with `contents: write`, `packages: write`, and
`id-token: write` (relying on the repository's Actions write grant on the
shared catalog-index package).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

Apache-2.0 -- see [LICENSE](LICENSE) for details.
