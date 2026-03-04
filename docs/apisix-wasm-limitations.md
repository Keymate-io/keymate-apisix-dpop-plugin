# APISIX WASM Runtime Limitations

> **Source:** [`api7/wasm-nginx-module`](https://github.com/api7/wasm-nginx-module) — `src/http/ngx_http_wasm_api.c`
>
> **Discovered during:** DPoP Validation Plugin development
>
> **APISIX version tested:** 3.11.0 (wasm-nginx-module bundled)

---

## Overview

APISIX uses [`api7/wasm-nginx-module`](https://github.com/api7/wasm-nginx-module) to run proxy-wasm plugins. This module implements a **subset** of the [proxy-wasm ABI v0.2.1](https://github.com/proxy-wasm/spec/blob/main/abi-versions/v0.2.1/README.md). Several critical ABI functions are either **unimplemented** (return error) or **no-op stubs** (silently succeed but do nothing).

---

## Limitation Categories

### 1. UNIMPLEMENTED — Returns `PROXY_RESULT_UNIMPLEMENTED` (error)

These functions return an error status. The Go SDK (`proxy-wasm-go-sdk`) surfaces this as a non-nil error, allowing graceful fallback.

| ABI Function | Go SDK Function | Impact |
|---|---|---|
| `proxy_get_shared_data` | `proxywasm.GetSharedData()` | Cannot share state across WASM VM instances (workers) |
| `proxy_set_shared_data` | `proxywasm.SetSharedData()` | Same — each worker has isolated state |
| `proxy_set_tick_period_milliseconds` | `proxywasm.SetTickPeriodMilliSeconds()` | `OnTick()` never fires — no background/periodic tasks |
| `proxy_get_current_time_nanoseconds` | `proxywasm.GetCurrentTimeNanoseconds()` | Must use `time.Now()` from Go stdlib instead |
| `proxy_register_shared_queue` | `proxywasm.RegisterSharedQueue()` | No inter-plugin message passing |
| `proxy_resolve_shared_queue` | `proxywasm.ResolveSharedQueue()` | Same |
| `proxy_enqueue_shared_queue` | `proxywasm.EnqueueSharedQueue()` | Same |
| `proxy_dequeue_shared_queue` | `proxywasm.DequeueSharedQueue()` | Same |
| `proxy_grpc_call` | `proxywasm.GrpcCall()` | No gRPC support — HTTP only |
| `proxy_grpc_stream` | `proxywasm.GrpcStream()` | No gRPC streaming |
| `proxy_grpc_cancel` | `proxywasm.GrpcCancel()` | No gRPC cancellation |
| `proxy_grpc_close` | `proxywasm.GrpcClose()` | No gRPC stream close |
| `proxy_set_buffer_bytes` | `proxywasm.SetBuffer()` | Cannot modify request/response body |
| `proxy_set_header_map_pairs` | N/A (bulk set) | Must use individual header operations |

### 2. NO-OP STUBS — Returns `PROXY_RESULT_OK` (silently does nothing)

These are **more dangerous** than unimplemented functions because they succeed silently. Your code thinks metrics are working, but nothing is recorded.

| ABI Function | Go SDK Function | Impact |
|---|---|---|
| `proxy_define_metric` | `proxywasm.DefineCounterMetric()` | Returns a fake metric ID but creates nothing |
| `proxy_increment_metric` | `metric.Increment()` | Succeeds silently — no counter incremented |
| `proxy_record_metric` | `metric.Record()` | Succeeds silently — no histogram recorded |
| `proxy_get_metric` | `metric.Value()` | Returns 0 + has [type signature bug](https://github.com/api7/wasm-nginx-module/issues/152) |

### 3. IMPLEMENTED — Works correctly

| ABI Function | Go SDK Function | Notes |
|---|---|---|
| `proxy_log` | `proxywasm.LogInfof()` etc. | All log levels work |
| `proxy_get_header_map_pairs` | `proxywasm.GetHttpRequestHeaders()` | Read request/response headers |
| `proxy_get_header_map_value` | `proxywasm.GetHttpRequestHeader()` | Read single header |
| `proxy_replace_header_map_value` | `proxywasm.ReplaceHttpRequestHeader()` | Modify headers |
| `proxy_add_header_map_value` | `proxywasm.AddHttpRequestHeader()` | Add headers |
| `proxy_remove_header_map_value` | `proxywasm.RemoveHttpRequestHeader()` | Remove headers |
| `proxy_dispatch_http_call` | `proxywasm.DispatchHttpCall()` | **Only in request context** (OnHttpRequestHeaders) |
| `proxy_send_http_response` | `proxywasm.SendHttpResponse()` | Send direct response to client |
| `proxy_get_property` | `proxywasm.GetProperty()` | Read APISIX/Nginx variables. **APISIX uses flat path** `[]string{"variable_name"}`, NOT Envoy-style `[]string{"var", "variable_name"}` |
| `proxy_set_property` | `proxywasm.SetProperty()` | Set properties |
| `proxy_get_buffer_bytes` | `proxywasm.GetHttpCallResponseBody()` | Read HTTP call response |
| `proxy_continue_stream` | `proxywasm.ResumeHttpRequest()` | Resume paused request |
| `proxy_set_effective_context` | `proxywasm.SetEffectiveContext()` | Switch context in callbacks |

### 4. OUT OF SCOPE — L4/TCP Stream

The module is HTTP/L7-only. L4 (TCP/stream) buffer operations and connection-level hooks (`OnNewConnection`, `OnDownstreamData`, `OnUpstreamData`) are not implemented. This also means no direct TCP socket access from WASM — Redis requires an HTTP bridge (Webdis/Upstash) or must fall back to another backend.

---

## Workarounds Used in This Plugin

### No Background Tasks (OnTick)

**Problem:** Cannot use `SetTickPeriodMilliSeconds` for background JWKS refresh or cache cleanup.

**Workaround:** Request-time fetch with `ActionPause` + `ResumeHttpRequest`. First request pays ~500ms latency for JWKS discovery + fetch. Subsequent requests use cached keys.

```
Request → OnHttpRequestHeaders → need JWKS? → DispatchHttpCall → ActionPause
                                                    ↓
                                    callback: parse JWKS, cache, resume
                                                    ↓
                                            ResumeHttpRequest → continue
```

### No Cross-Worker Shared State (SharedData)

**Problem:** `GetSharedData`/`SetSharedData` return `UNIMPLEMENTED`. Each Nginx worker runs its own WASM VM with isolated memory.

**Workaround:** Multi-tier cache with graceful fallback:

```
JTI Replay:       Infinispan (distributed) → SharedData (unavailable) → local map
Introspection:    SharedData (unavailable) → local map
```

Infinispan provides cross-pod distribution via HTTP REST API (`DispatchHttpCall`). The local map provides per-worker fallback.

### No Native Metrics

**Problem:** `DefineCounterMetric` and `Increment` are no-op stubs — calls succeed but no metrics are collected.

**Workaround:** Structured audit logging via `proxywasm.LogWarnf`:

```json
[DPoP-Audit] {"result":"deny","error":"DPOP_BINDING_MISMATCH","desc":"cnf.jkt binding mismatch","method":"GET","uri":"/dpop/lua/base","jti":"abc-123","issuer":"https://idp.example.com/realms/app","client_id":"my-client","trace_id":"e5bc545e65307dfebfc1e22bac8801ec"}
```

Each audit log includes `trace_id` from OpenTelemetry for distributed trace correlation. Lua reads `ngx.var.opentelemetry_trace_id`, Go WASM reads `proxywasm.GetProperty([]string{"opentelemetry_trace_id"})`.

External pipeline (OTEL Collector + Promtail/Fluentd) parses these logs into metrics. This approach provides **parity between Lua and Go WASM plugins** since both use the same `[DPoP-Audit]` JSON format.

### DispatchHttpCall Only in Request Context

**Problem:** `DispatchHttpCall` works in `OnHttpRequestHeaders` but NOT in `OnTick` (since OnTick itself doesn't work).

**Workaround:** All async HTTP calls (JWKS fetch, introspection, Infinispan) use the Pause & Resume pattern within request processing.

---

## Lua Plugin: Shared Dict Configuration

The Lua plugin uses `ngx.shared` dictionaries for cross-worker shared state. These must be declared in the APISIX deployment config:

```yaml
# APISIX config.yaml or Helm values
nginx_config:
  http:
    custom_lua_shared_dict:
      dpop_jti_cache: 10m      # JTI replay detection (cross-worker)
      dpop_intro_cache: 10m    # Introspection cache (cross-worker)
```

If not configured, the Lua plugin falls back to per-worker module-level tables (same behavior as Go WASM).

---

## References

- [wasm-nginx-module source — ngx_http_wasm_api.c](https://github.com/api7/wasm-nginx-module/blob/main/src/http/ngx_http_wasm_api.c)
- [wasm-nginx-module ABI doc](https://github.com/api7/wasm-nginx-module/blob/main/proxy_wasm_abi.md)
- [Progress tracker — Issue #25](https://github.com/api7/wasm-nginx-module/issues/25) — 16/19 features done
- [Shared dict request — Issue #139](https://github.com/api7/wasm-nginx-module/issues/139) — Open, no response
- [Metrics type bug — Issue #152](https://github.com/api7/wasm-nginx-module/issues/152) — `proxy_get_metric` signature mismatch
- [proxy-wasm ABI v0.2.1 spec](https://github.com/proxy-wasm/spec/blob/main/abi-versions/v0.2.1/README.md)
- [APISIX WASM docs](https://apisix.apache.org/docs/apisix/wasm/) — "Currently, only a few APIs are implemented"
