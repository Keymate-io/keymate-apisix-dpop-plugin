# Contributing to Keymate APISIX DPoP Plugin

First off, thanks for taking the time to contribute! It's people like you that make
open source software such a great place to learn, inspire, and create.

## Getting Started

1. **Fork** the repository and clone it locally.
2. Make sure you have the following installed:
   - [TinyGo](https://tinygo.org/) 0.33+ (for WASM plugin)
   - [Docker](https://www.docker.com/) (for building the plugin image)
   - [k6](https://k6.io/) (for running E2E tests)
   - A running Keycloak + APISIX environment (for integration testing)

## Making Changes

1. Create a feature branch from `main`:
   ```bash
   git checkout -b feature/my-change
   ```
2. Follow the existing code conventions:
   - **Lua:** Follow OpenResty / APISIX plugin patterns
   - **Go WASM:** Follow proxy-wasm-go-sdk conventions
3. If your change affects plugin behavior, update both Lua and Go WASM implementations.
4. Run the E2E test suite:
   ```bash
   cp .env.example .env.k6
   # Fill in your environment values
   k6 run k6/dpop-e2e.js
   ```

## Commit Messages

Use [Conventional Commits](https://www.conventionalcommits.org/):

- `feat:` — new feature
- `fix:` — bug fix
- `docs:` — documentation only
- `chore:` — maintenance, cleanup
- `test:` — adding or updating tests

All commits must include a sign-off (`-s` flag) to certify the
[Developer Certificate of Origin](https://developercertificate.org/):

```bash
git commit -s -m "feat: add new validation check"
```

## Pull Requests

- Submit PRs against the `main` branch.
- Provide a clear description of what your change does and why.
- Reference any related issues.
- Ensure all E2E tests pass before submitting.

## Reporting Bugs

Open an issue with:
- Steps to reproduce
- Expected vs actual behavior
- APISIX version, plugin version, and environment details

## Security Issues

Please **DO NOT** open a public issue for security vulnerabilities.
See [SECURITY.md](SECURITY.md) for responsible disclosure instructions.
