# Keymate APISIX DPoP Plugin

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![APISIX](https://img.shields.io/badge/APISIX-3.11%2B-orange.svg)](https://apisix.apache.org/)
[![RFC 9449](https://img.shields.io/badge/RFC-9449-green.svg)](https://datatracker.ietf.org/doc/html/rfc9449)

RFC 9449 DPoP (Demonstrating Proof of Possession) validation plugin for Apache APISIX.
Validates sender-constrained access tokens at the API gateway level, preventing token theft and replay attacks.

Available as **Lua** (native APISIX) and **Go WASM** (proxy-wasm) implementations.

## Why This Plugin?

Apache APISIX has no built-in DPoP support. Standard Bearer tokens can be stolen and replayed by anyone — DPoP binds each token to a cryptographic key held by the client, making stolen tokens useless. This plugin brings full RFC 9449 compliance to APISIX with zero changes to your upstream services: DPoP validation happens at the gateway, and requests are forwarded as standard Bearer tokens.

## Compatibility

| Component | Version |
|-----------|---------|
| Apache APISIX | 3.11.0+ |
| TinyGo (WASM build) | 0.33.0 |
| Go | 1.21+ |
| proxy-wasm-go-sdk | v0.24.0 |
| Tested IdPs | Keycloak 26.0 (any RFC 9449-compliant provider) |

## Features

- Full RFC 9449 DPoP proof validation (`typ`, `alg`, `htm`, `htu`, `iat`, `ath`, `jti`)
- DPoP proof signature verification (ES256, RS256/384/512)
- Access token signature verification (JWKS fetched from IdP discovery endpoint)
- JWK Thumbprint binding (`cnf.jkt`) per RFC 7638
- Token introspection fallback (RFC 7662) when JWT `cnf.jkt` is absent
- Bearer downgrade detection (DPoP-bound token used with `Bearer` scheme → `DPOP_DOWNGRADE_DETECTED`)
- Distributed JTI replay protection (Infinispan REST v2 or Redis(only Lua), configurable fallback strategies, L1/L2 hybrid cache)
- `enforce_introspection` mode — skip token signature verification, go direct to introspection
- `Authorization: DPoP` → `Authorization: Bearer` rewrite for upstream compatibility
- `DPoP-Thumbprint` header injection for upstream services
- `DPoP` header stripping before forwarding to upstream
- `uri_allow` — selective DPoP enforcement per path (exact or wildcard `*`)
- `token_issuer` — token issuer claim validation
- Structured audit logging (`[DPoP-Audit]` JSON) with issuer, client_id, and OpenTelemetry trace_id
- IdP-agnostic (works with Keycloak, any RFC 9449-compliant provider)

## Project Structure

```
├── lua/
│   └── keymate-dpop.lua              # Main Lua plugin (APISIX native, priority 2600)
├── wasm/
│   └── go/                           # Go WASM plugin (proxy-wasm-go-sdk v0.24.0)
│       ├── main.go
│       ├── go.mod
│       └── go.sum
├── k6/
│   ├── dpop-e2e.js                   # k6 E2E test suite (59 checks)
│   └── helpers/
│       └── dpop.js                   # Crypto helpers (WebCrypto ES256)
├── postman/
│   ├── dpop-apisix.postman_collection.json    # 49 requests
│   └── dpop-apisix.postman_environment.json
├── example/
│   ├── apisix/
│   │   ├── config.yaml              # APISIX standalone config
│   │   └── apisix.yaml              # Routes and plugin configs (10 routes)
│   ├── echoserver/
│   │   └── server.js                # Echo server (mirrors request headers)
│   ├── keycloak/
│   │   └── realm-export.json        # Keycloak realm with test client and user
│   └── kubernetes/
│       ├── kustomization.yaml       # Kustomize entry point
│       ├── namespace.yaml
│       ├── apisix.yaml              # APISIX Deployment + Service
│       ├── keycloak.yaml            # Keycloak Deployment + Service
│       ├── echoserver.yaml          # Echo Server Deployment + Service
│       └── deploy.sh               # One-command K8s deployment
├── docs/
│   └── apisix-wasm-limitations.md   # APISIX WASM runtime ABI limitations
├── .env.example                     # Test configuration (docker-compose defaults)
├── docker-compose.yml               # Local dev environment
├── Dockerfile                       # Multi-stage build (TinyGo + Alpine)
├── CHANGELOG.md                      # Version history
├── CODE_OF_CONDUCT.md                # Contributor Covenant 2.1
├── CONTRIBUTING.md                   # Contribution guidelines
├── LICENSE                           # Apache License 2.0
├── NOTICE                            # Copyright and attribution
└── SECURITY.md                       # Vulnerability reporting policy
```

## Quick Start

Prerequisites: [Docker](https://www.docker.com/) and [k6](https://k6.io/).

### 1. Build the WASM plugin

```bash
docker build -t keymate-dpop-builder .
docker create --name dpop-extract keymate-dpop-builder
docker cp dpop-extract:/plugins ./plugins
docker rm dpop-extract
```

### 2. Start the environment

```bash
docker compose up -d
```

This starts Keycloak, APISIX, and an echo server with pre-configured routes and a test realm.

### 3. Run the tests

```bash
# Wait for Keycloak to be ready (~30s)
docker compose ps

# Run E2E tests (59 checks)
k6 run k6/dpop-e2e.js

# Run performance test (3 min, up to 100 VUs)
k6 run k6/perf-test.js
```

The default `.env.example` values match the docker-compose setup. For custom environments, copy and edit:

```bash
cp .env.example .env.k6
# Edit .env.k6 with your values, then:
k6 run -e KEYCLOAK_HOST=your-host k6/dpop-e2e.js
```

### Kubernetes

Prerequisites: [kubectl](https://kubernetes.io/docs/tasks/tools/), a running cluster (kind, minikube, k3s, etc.), and [k6](https://k6.io/).

```bash
# 1. Build the plugin image
docker build -t keymate-dpop-plugin:latest .

# 2. Load image into your cluster (kind example)
kind load docker-image keymate-dpop-plugin:latest
# OR: minikube image load keymate-dpop-plugin:latest

# 3. Deploy
./example/kubernetes/deploy.sh

# 4. Port-forward
kubectl -n dpop-example port-forward svc/apisix 9080:9080 &
kubectl -n dpop-example port-forward svc/keycloak 8080:8080 &

# 5. Run E2E tests
k6 run k6/dpop-e2e.js

# Cleanup
./example/kubernetes/deploy.sh --delete
```

The deploy script creates ConfigMaps from the shared `example/` config files and applies all manifests via kustomize.

## Manual Setup

If you're integrating the plugin into an existing APISIX deployment instead of using docker-compose:

### Plugin Configuration (APISIX)

```json
{
  "plugins": {
    "keymate-dpop": {
      "allowed_algs": ["ES256"],
      "proof_max_age": 120,
      "clock_skew_seconds": 5,
      "strict_htu": false,
      "send_thumbprint_header": true,
      "verify_access_token": true,
      "discovery": "https://your-idp.example.com/realms/your-realm/.well-known/openid-configuration",
      "replay_cache": {
        "type": "ispn",
        "fallback": "memory",
        "ispn": {
          "endpoint": "http://infinispan:11222",
          "cache_name": "dpop-jti",
          "username": "developer",
          "password": "secret"
        }
      }
    }
  }
}
```

### Lua Shared Dict Configuration

The Lua plugin uses `ngx.shared` dictionaries for cross-worker shared state. Add to APISIX deployment config:

```yaml
nginx_config:
  http:
    custom_lua_shared_dict:
      dpop_jti_cache: 10m
      dpop_intro_cache: 10m
```

### Build WASM Plugin

```bash
docker build -t keymate-dpop-plugin .
```

The Dockerfile produces:
- `/plugins/wasm/keymate-dpop.wasm` (Go WASM)
- `/plugins/lua/keymate-dpop.lua` (Lua)

## Plugin Behavior

| Request | Plugin Action |
|---------|---------------|
| No `Authorization` header | Reject (401) `invalid_dpop_proof` |
| `Authorization: DPoP <token>` + valid `DPoP` proof | Validate proof + token sig + binding, rewrite to `Bearer`, forward (200) |
| `Authorization: DPoP <token>` + invalid/missing proof | Reject (401) with error code |
| `Authorization: Bearer <token>` with `cnf.jkt` | Reject (401) `DPOP_DOWNGRADE_DETECTED` |
| `Authorization: Bearer <token>` without `cnf.jkt` | Reject (401) `invalid_dpop_proof` |

On successful validation the plugin:
1. Rewrites `Authorization: DPoP <token>` → `Authorization: Bearer <token>`
2. Adds `DPoP-Thumbprint: <thumbprint>` header
3. Strips the `DPoP` proof header before forwarding

## Configuration Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `allowed_algs` | `string[]` | `["ES256"]` | Allowed JWS algorithms (asymmetric only, `none`/`HS*` rejected) |
| `proof_max_age` | `integer` | `120` | Max proof age in seconds (10-300) |
| `clock_skew_seconds` | `integer` | `5` | Clock skew tolerance for `iat` validation (min 0) |
| `strict_htu` | `boolean` | `false` | Require exact `htu` URI match |
| `public_base_url` | `string` | `""` | Override base URL for `htu` comparison |
| `send_thumbprint_header` | `boolean` | `true` | Send `DPoP-Thumbprint` to upstream |
| `verify_access_token` | `boolean` | `true` | Verify access token signature via JWKS |
| `discovery` | `string` | `""` | OpenID Connect discovery URL (for JWKS resolution) |
| `jwks_uri` | `string` | `""` | Direct JWKS URI (alternative to discovery) |
| `enforce_introspection` | `boolean` | `false` | Skip token signature verification, go direct to introspection |
| `uri_allow` | `string[]` | `[]` | Only enforce DPoP on matching paths (empty = all). Exact: `/api/users`, Prefix: `/api/*` |
| `token_issuer` | `string` | `""` | Expected token `iss` claim (empty = skip). Validated from JWT payload; introspection `iss` overrides if called |
| `introspection_endpoint` | `string` | `""` | RFC 7662 introspection endpoint URL |
| `introspection_client_id` | `string` | `""` | Client ID for introspection auth |
| `introspection_client_secret` | `string` | `""` | Client secret for introspection auth |
| `introspection_cache_ttl` | `integer` | `0` | Introspection cache TTL in seconds (0=disabled) |
| `replay_cache.type` | `string` | `"memory"` | Cache backend: `"memory"`, `"redis"` (Lua only), `"ispn"` (Infinispan REST v2) |
| `replay_cache.fallback` | `string` | `"memory"` | Fallback when primary fails: `"memory"`, `"bypass"`, `"reject"` |
| `replay_cache.ttl` | `integer` | — | JTI replay cache TTL in seconds (10-600, falls back to `proof_max_age`) |
| `replay_cache.redis.host` | `string` | `"127.0.0.1"` | Redis host (Lua only — WASM lacks TCP sockets) |
| `replay_cache.redis.port` | `integer` | `6379` | Redis port |
| `replay_cache.redis.password` | `string` | `""` | Redis auth password |
| `replay_cache.redis.timeout` | `integer` | `1000` | Redis connect/read timeout in ms |
| `replay_cache.ispn.endpoint` | `string` | `""` | Infinispan REST v2 endpoint URL |
| `replay_cache.ispn.cache_name` | `string` | `"dpop-jti"` | Infinispan cache name |
| `replay_cache.ispn.username` | `string` | `""` | Infinispan auth username |
| `replay_cache.ispn.password` | `string` | `""` | Infinispan auth password |

### Schema Validation

The plugin validates configuration dependencies at save time (`check_schema`):

| Condition | Required Field | Error |
|-----------|---------------|-------|
| `enforce_introspection: true` | `introspection_endpoint` | `enforce_introspection=true requires introspection_endpoint` |
| `strict_htu: true` | `public_base_url` | `strict_htu=true requires public_base_url` |
| `replay_cache.type: redis` | `replay_cache.redis.host` | `replay_cache.type=redis requires replay_cache.redis.host` |
| `replay_cache.type: ispn` | `replay_cache.ispn.endpoint` | `replay_cache.type=ispn requires replay_cache.ispn.endpoint` |
| `replay_cache.ttl` set | `>= proof_max_age + clock_skew_seconds` | Security error (prevents replay window gaps) |

## Error Codes

| Error Code | Description |
|------------|-------------|
| `invalid_dpop_proof` | General DPoP proof validation failure |
| `DPOP_BINDING_MISMATCH` | Proof thumbprint does not match `cnf.jkt` |
| `DPOP_DOWNGRADE_DETECTED` | Bearer scheme used with DPoP-bound token |
| `invalid_token` | Access token signature or introspection failure |

All errors return HTTP 401 with `WWW-Authenticate: DPoP error="<code>" error_description="<desc>"`.

## Observability

Both plugins emit structured JSON audit logs for every DPoP decision:

```json
[DPoP-Audit] {"result":"deny","error":"DPOP_BINDING_MISMATCH","desc":"cnf.jkt binding mismatch","method":"GET","uri":"/dpop/lua/base","jti":"abc-123","issuer":"https://idp.example.com/realms/app","client_id":"my-client","trace_id":"e5bc545e65307dfebfc1e22bac8801ec"}
```

- `result`: `"allow"` or `"deny"`
- `trace_id`: OpenTelemetry trace ID (requires APISIX OpenTelemetry plugin on the route)
- External pipeline (OTEL Collector + Promtail/Fluentd) can parse these into Prometheus metrics

> **Note:** APISIX `wasm-nginx-module` does not support the proxy-wasm Metric ABI (no-op stubs).
> See [docs/apisix-wasm-limitations.md](docs/apisix-wasm-limitations.md) for details.

## Lua vs Go WASM — Feature Comparison

Both plugins implement the full RFC 9449 specification. The differences stem from runtime constraints:

| Feature | Lua | Go WASM | Notes |
|---------|:---:|:-------:|-------|
| DPoP proof validation (typ, alg, htm, htu, iat, ath, jti) | ✅ | ✅ | |
| Proof signature verification (ES256, RS256/384/512) | ✅ | ✅ | |
| Access token signature verification (JWKS) | ✅ | ✅ | |
| JWK Thumbprint binding (`cnf.jkt`) | ✅ | ✅ | |
| Token introspection fallback (RFC 7662) | ✅ | ✅ | |
| Bearer downgrade detection | ✅ | ✅ | |
| `enforce_introspection` mode | ✅ | ✅ | |
| `uri_allow` (selective enforcement) | ✅ | ✅ | |
| `token_issuer` (token issuer check) | ✅ | ✅ | |
| `strict_htu` / `public_base_url` | ✅ | ✅ | |
| Header management (DPoP strip, Bearer rewrite, thumbprint) | ✅ | ✅ | |
| Structured audit logs (`[DPoP-Audit]` JSON) | ✅ | ✅ | Same format, 10 fields |
| OTel trace_id correlation | ✅ | ✅ | Lua: `ngx.var`, WASM: `GetProperty` |
| **Replay cache: Memory** | ✅ | ✅ | |
| **Replay cache: Infinispan** (REST v2) | ✅ | ✅ | Distributed, cross-pod |
| **Replay cache: Redis** | ✅ | ❌ | WASM lacks TCP sockets; logs warning, triggers fallback |
| **L1/L2 hybrid JTI cache** (local + distributed) | ✅ | ❌ | Lua checks local memory before network call; WASM goes direct to distributed |
| **Cross-worker JTI cache** (`ngx.shared`) | ✅ | ❌ | WASM `SharedData` ABI unimplemented; per-worker local map |
| **PKey LRU cache** (`resty.lrucache`) | ✅ | ❌ | Lua caches OpenSSL pkey objects; WASM recreates per request |
| **Cross-worker introspection cache** | ✅ | ❌ | Same limitation as JTI |
| **Async model** | sync | async | Lua blocks; WASM uses Pause & Resume |

> **Key takeaway:** For single-pod deployments, Lua offers better cross-worker consistency via `ngx.shared` dicts. For multi-pod deployments, both plugins achieve distributed consistency via Infinispan.

### Recommended Shared Configuration

When running both plugins side-by-side (migration, A/B testing, or hybrid deployments), use the following configuration to ensure cross-plugin consistency:

| Setting | Recommended Value | Why |
|---------|-------------------|-----|
| `replay_cache.type` | `ispn` | Only backend both plugins share; Lua JTI is detected by WASM and vice versa |
| `replay_cache.fallback` | `memory` | Fail-closed — never bypass replay protection |
| `discovery` | Same OIDC URL for both | Both plugins fetch the same JWKS and validate against the same IdP |
| `introspection_endpoint` | Same endpoint for both | Consistent `cnf.jkt` extraction regardless of which plugin handles the request |
| `allowed_algs` | Same list for both | Prevents algorithm mismatch between routes |
| `proof_max_age` | Same value for both | Ensures identical JTI TTL in shared Infinispan cache |
| `clock_skew_seconds` | Same value for both | Consistent `iat` tolerance across plugins |
| `uri_allow` | Same paths for both | Same DPoP enforcement scope. Supports exact (`/path`) and wildcard (`/path/*`) |
| `token_issuer` | Same issuer for both | Consistent token issuer validation |

> **Why Infinispan?** It is the only replay cache backend that provides **cross-plugin replay detection**. A JTI stored by Lua on route `/dpop/lua/base` will be rejected by WASM on route `/dpop/wasm_go/base` — and vice versa. Redis only works with Lua (WASM lacks TCP sockets).

## APISIX WASM Limitations

The Go WASM plugin works within the constraints of APISIX's `wasm-nginx-module`. Key limitations and workarounds:

| Limitation | Workaround |
|------------|------------|
| `OnTick` / background tasks not supported | Pause & Resume pattern for async HTTP calls |
| `SharedData` ABI unimplemented | Infinispan (distributed) + local map fallback |
| Metric ABI is no-op stub | Structured audit logs (`[DPoP-Audit]` JSON) |
| `GetProperty` uses flat path | `[]string{"variable_name"}` not `[]string{"var", "variable_name"}` |

See [docs/apisix-wasm-limitations.md](docs/apisix-wasm-limitations.md) for the full reference.

## Performance (Lua)

The Lua plugin includes several optimizations for high-traffic environments:

- **Single-pass JWT parsing** — Access token is parsed once and reused for both signature verification and `cnf.jkt` extraction (eliminates redundant base64 decode + JSON parse)
- **PKey LRU cache** — OpenSSL public key objects are cached via `resty.lrucache` (128 entries, 1h TTL), avoiding expensive `openssl_pkey.new()` calls on every request
- **L1/L2 hybrid JTI replay cache** — When using distributed backends (Infinispan/Redis), a local memory check (L1) runs before the network call (L2). Replay attacks are caught locally without network round-trip; unique JTIs are recorded in both layers

## Standards Compliance

- [RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449) — OAuth 2.0 Demonstrating Proof of Possession (DPoP)
- [RFC 7638](https://datatracker.ietf.org/doc/html/rfc7638) — JSON Web Key (JWK) Thumbprint
- [RFC 7800](https://datatracker.ietf.org/doc/html/rfc7800) — Proof-of-Possession Key Semantics for JWTs (`cnf` claim)
- [RFC 7662](https://datatracker.ietf.org/doc/html/rfc7662) — OAuth 2.0 Token Introspection

## Contributing

- Found a bug? [Open an issue](../../issues)
- Want to contribute? Read the [Contributing Guidelines](CONTRIBUTING.md)
- Security vulnerability? See the [Security Policy](SECURITY.md)
- Code of Conduct: [Contributor Covenant 2.1](CODE_OF_CONDUCT.md)

## License

Apache-2.0 — See [LICENSE](LICENSE) for details.
