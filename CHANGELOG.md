# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-03-05

### Added
- Initial public release of Keymate APISIX DPoP Plugin.
- Full RFC 9449 DPoP proof validation (typ, alg, htm, htu, iat, ath, jti).
- DPoP proof and access token signature verification (ES256, RS256/384/512).
- JWK Thumbprint binding (cnf.jkt) per RFC 7638.
- Token introspection fallback (RFC 7662) with configurable cache TTL.
- Bearer downgrade detection (DPOP_DOWNGRADE_DETECTED).
- Distributed JTI replay protection (Infinispan REST v2, Redis for Lua, memory fallback).
- Configurable fallback strategies for replay cache (memory, bypass, reject).
- L1/L2 hybrid JTI cache for Lua (local memory + distributed).
- enforce_introspection mode for opaque token flows.
- uri_allow for selective DPoP enforcement per path (exact and wildcard).
- token_issuer validation for access token issuer claim.
- Authorization header rewrite (DPoP to Bearer) for upstream compatibility.
- DPoP-Thumbprint header injection for upstream services.
- Structured audit logging ([DPoP-Audit] JSON) with OpenTelemetry trace_id.
- Lua plugin (APISIX native, priority 2600).
- Go WASM plugin (proxy-wasm-go-sdk v0.24.0, TinyGo build).
- k6 E2E test suite (59 checks across 5 scenarios).
- Postman collection (49 requests).
