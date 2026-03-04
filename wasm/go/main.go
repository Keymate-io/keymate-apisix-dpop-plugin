package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/tetratelabs/proxy-wasm-go-sdk/proxywasm"
	"github.com/tetratelabs/proxy-wasm-go-sdk/proxywasm/types"
)

// TODO: Uncomment when APISIX wasm-nginx-module supports proxy-wasm Metric ABI.
// Currently proxy_define_metric is unimplemented, so DefineCounterMetric panics at runtime.
// Observability is provided via [DPoP-Audit] structured JSON logs instead.
/*
var (
	metricSuccess   proxywasm.MetricCounter // dpop_validation_success_total
	metricInvalid   proxywasm.MetricCounter // dpop_proof_invalid_total
	metricBinding   proxywasm.MetricCounter // dpop_binding_mismatch_total
	metricDowngrade proxywasm.MetricCounter // dpop_downgrade_detected_total
	metricReplay    proxywasm.MetricCounter // dpop_replay_detected_total
)
*/

func main() {
	proxywasm.SetVMContext(&vmContext{})
}

type vmContext struct {
	types.DefaultVMContext
}

func (*vmContext) NewPluginContext(contextID uint32) types.PluginContext {
	return &pluginContext{
		jtiCache: make(map[string]int64),
	}
}

// ===========================================================================
// Plugin Context
// ===========================================================================

type pluginContext struct {
	types.DefaultPluginContext
	config             PluginConfig
	jtiCache           map[string]int64                    // jti -> expiry unix timestamp
	jwksKeys           map[string]*JWKSKeyEntry            // kid -> key
	jwksFetchedAt      int64
	jwksURI            string                              // resolved from discovery or config
	introspectionCache map[string]*introspectionCacheEntry // sha256(token) -> entry
}

type introspectionCacheEntry struct {
	cnfJKT   string
	cachedAt int64
}

// ReplayCacheRedisConfig holds Redis connection settings.
// DOCUMENTATION: Proxy-WASM does not support native TCP sockets.
// Direct Redis connection is unsupported in the WASM build.
// To use Redis, an HTTP-to-Redis bridge (like Webdis/Upstash) is required.
// Currently, selecting "redis" will log a warning and immediately trigger
// the fallback strategy.
type ReplayCacheRedisConfig struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Password string `json:"password"`
	Timeout  int    `json:"timeout"`
}

type ReplayCacheIspnConfig struct {
	Endpoint  string `json:"endpoint"`
	CacheName string `json:"cache_name"`
	Username  string `json:"username"`
	Password  string `json:"password"`
}

type ReplayCacheConfig struct {
	Type     string                  `json:"type"`     // "memory", "redis", "ispn"
	Fallback string                  `json:"fallback"` // "memory", "bypass", "reject"
	TTL      int                     `json:"ttl"`
	Redis    *ReplayCacheRedisConfig `json:"redis"`
	Ispn     *ReplayCacheIspnConfig  `json:"ispn"`
}

type PluginConfig struct {
	AllowedAlgs           []string `json:"allowed_algs"`
	ProofMaxAge           int      `json:"proof_max_age"`
	ClockSkewSeconds      int      `json:"clock_skew_seconds"`
	StrictHTU             bool     `json:"strict_htu"`
	PublicBaseURL         string   `json:"public_base_url"`
	RequireNonce          bool     `json:"require_nonce"`
	SendThumbprintHeader  bool     `json:"send_thumbprint_header"`
	Discovery             string   `json:"discovery"`
	JWKSUri               string   `json:"jwks_uri"`
	TokenSigningAlgorithm string   `json:"token_signing_algorithm"`
	JWKSCacheTTL          int      `json:"jwks_cache_ttl"`
	VerifyAccessToken         *bool              `json:"verify_access_token"`
	IntrospectionEndpoint     string             `json:"introspection_endpoint"`
	IntrospectionClientID     string             `json:"introspection_client_id"`
	IntrospectionClientSecret string             `json:"introspection_client_secret"`
	IntrospectionCacheTTL     int                `json:"introspection_cache_ttl"`
	EnforceIntrospection        *bool              `json:"enforce_introspection"`
	URIAllow              []string           `json:"uri_allow"`
	TokenIssuer          string             `json:"token_issuer"`
	ReplayCache               *ReplayCacheConfig `json:"replay_cache"`
}

func (ctx *pluginContext) OnPluginStart(pluginConfigurationSize int) types.OnPluginStartStatus {
	data, err := proxywasm.GetPluginConfiguration()
	if err != nil {
		proxywasm.LogCriticalf("[DPoP] error reading plugin configuration: %v", err)
		return types.OnPluginStartStatusFailed
	}

	if err := json.Unmarshal(data, &ctx.config); err != nil {
		proxywasm.LogCriticalf("[DPoP] error parsing plugin configuration: %v", err)
		return types.OnPluginStartStatusFailed
	}

	if len(ctx.config.AllowedAlgs) == 0 {
		ctx.config.AllowedAlgs = []string{"ES256"}
	}
	if ctx.config.ProofMaxAge == 0 {
		ctx.config.ProofMaxAge = 120
	}
	if ctx.config.ClockSkewSeconds == 0 {
		ctx.config.ClockSkewSeconds = 5
	}
	if ctx.config.TokenSigningAlgorithm == "" {
		ctx.config.TokenSigningAlgorithm = "RS256"
	}
	if ctx.config.JWKSCacheTTL == 0 {
		ctx.config.JWKSCacheTTL = 86400
	}

	// Replay cache defaults
	if ctx.config.ReplayCache == nil {
		ctx.config.ReplayCache = &ReplayCacheConfig{}
	}
	if ctx.config.ReplayCache.Type == "" {
		ctx.config.ReplayCache.Type = "memory"
	}
	if ctx.config.ReplayCache.Fallback == "" {
		ctx.config.ReplayCache.Fallback = "memory"
	}
	if ctx.config.ReplayCache.Ispn != nil && ctx.config.ReplayCache.Ispn.CacheName == "" {
		ctx.config.ReplayCache.Ispn.CacheName = "dpop-jti"
	}
	if ctx.config.ReplayCache.Redis != nil && ctx.config.ReplayCache.Redis.Port == 0 {
		ctx.config.ReplayCache.Redis.Port = 6379
	}
	if ctx.config.ReplayCache.Redis != nil && ctx.config.ReplayCache.Redis.Timeout == 0 {
		ctx.config.ReplayCache.Redis.Timeout = 2000
	}

	// Security Guardrail: Prevent Replay Vulnerability
	// replay_cache.ttl must be >= proof_max_age + clock_skew_seconds
	requiredTTL := ctx.config.ProofMaxAge + ctx.config.ClockSkewSeconds
	if ctx.config.ReplayCache.TTL != 0 && ctx.config.ReplayCache.TTL < requiredTTL {
		proxywasm.LogCriticalf("[DPoP] SECURITY WARNING: replay_cache.ttl (%d) is less than proof_max_age + clock_skew (%d). Auto-correcting TTL to prevent replay attacks!", ctx.config.ReplayCache.TTL, requiredTTL)
		ctx.config.ReplayCache.TTL = requiredTTL
	}

	ctx.jwksKeys = make(map[string]*JWKSKeyEntry)
	ctx.introspectionCache = make(map[string]*introspectionCacheEntry)
	if ctx.config.JWKSUri != "" {
		ctx.jwksURI = ctx.config.JWKSUri
	}

	hasJWKS := ctx.config.Discovery != "" || ctx.config.JWKSUri != ""

	proxywasm.LogInfof("[DPoP] Plugin started. Allowed algorithms: %v, ProofMaxAge: %d, JWKS: %v",
		ctx.config.AllowedAlgs, ctx.config.ProofMaxAge, hasJWKS)

	return types.OnPluginStartStatusOK
}

func (ctx *pluginContext) NewHttpContext(contextID uint32) types.HttpContext {
	return &httpContext{
		config:    ctx.config,
		jtiCache:  ctx.jtiCache,
		jwksKeys:  ctx.jwksKeys,
		pluginCtx: ctx,
	}
}

// ===========================================================================
// JWKS Fetching (Request-time Pause & Resume)
// ===========================================================================

type JWKSResponse struct {
	Keys []JWKSKeyEntry `json:"keys"`
}

type JWKSKeyEntry struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
}

func extractHost(rawURL string) string {
	if idx := strings.Index(rawURL, "://"); idx != -1 {
		rawURL = rawURL[idx+3:]
	}
	if idx := strings.Index(rawURL, "/"); idx != -1 {
		rawURL = rawURL[:idx]
	}
	return rawURL
}

func extractURLPath(rawURL string) string {
	if idx := strings.Index(rawURL, "://"); idx != -1 {
		rest := rawURL[idx+3:]
		if slashIdx := strings.Index(rest, "/"); slashIdx != -1 {
			return rest[slashIdx:]
		}
		return "/"
	}
	return rawURL
}

// fetchJWKSAndResume fetches JWKS (with optional discovery resolution) and
// resumes the paused request. After JWKS is cached, it completes the remaining
// validation phases (token sig verify + binding + header conversion).
//
// Thundering herd: In proxy-wasm, requests within the same Nginx worker are
// sequential (single-threaded event loop). The window where multiple requests
// could dispatch concurrent JWKS fetches is very small (~50ms during cold start).
// Duplicate fetches are harmless as they write identical data to the same map.
func (ctx *httpContext) fetchJWKSAndResume() {
	// Re-check: another request's callback may have already populated the cache
	if len(ctx.jwksKeys) > 0 {
		proxywasm.LogInfof("[DPoP] JWKS cache populated by another request — skipping fetch")
		ctx.completePostJWKSValidation()
		return
	}

	jwksURI := ctx.pluginCtx.jwksURI

	if jwksURI == "" && ctx.config.Discovery != "" {
		// Phase 1: Resolve jwks_uri from discovery document
		host := extractHost(ctx.config.Discovery)
		path := extractURLPath(ctx.config.Discovery)
		proxywasm.LogInfof("[DPoP] JWKS cache empty. Fetching discovery from %s...", ctx.config.Discovery)

		_, err := proxywasm.DispatchHttpCall(host, [][2]string{
			{":method", "GET"},
			{":path", path},
			{":authority", host},
		}, nil, nil, 5000, func(numHeaders, bodySize, numTrailers int) {
			body, err := proxywasm.GetHttpCallResponseBody(0, bodySize)
			if err != nil {
				proxywasm.LogWarnf("[DPoP] Failed to get discovery response: %v", err)
				sendDPoPError("invalid_token", "JWKS discovery fetch failed")
				proxywasm.ResumeHttpRequest()
				return
			}
			var doc struct {
				JWKSURI string `json:"jwks_uri"`
			}
			if err := json.Unmarshal(body, &doc); err != nil || doc.JWKSURI == "" {
				proxywasm.LogWarnf("[DPoP] Failed to parse discovery or missing jwks_uri")
				sendDPoPError("invalid_token", "JWKS discovery resolution failed")
				proxywasm.ResumeHttpRequest()
				return
			}
			ctx.pluginCtx.jwksURI = doc.JWKSURI
			proxywasm.LogInfof("[DPoP] Resolved jwks_uri from discovery: %s", doc.JWKSURI)

			// Chain: now fetch the actual JWKS
			ctx.fetchJWKSFromURI(doc.JWKSURI)
		})
		if err != nil {
			proxywasm.LogWarnf("[DPoP] Failed to dispatch discovery fetch: %v", err)
			sendDPoPError("invalid_token", "failed to initiate JWKS discovery fetch")
			proxywasm.ResumeHttpRequest()
		}
		return
	}

	if jwksURI != "" {
		// Direct JWKS fetch (jwks_uri already known)
		ctx.fetchJWKSFromURI(jwksURI)
		return
	}

	// No discovery or jwks_uri configured — shouldn't happen, but fail-closed
	proxywasm.LogWarnf("[DPoP] No JWKS source configured")
	sendDPoPError("invalid_token", "no JWKS source configured")
	proxywasm.ResumeHttpRequest()
}

// fetchJWKSFromURI fetches JWKS from the given URI, caches keys, then completes validation.
func (ctx *httpContext) fetchJWKSFromURI(uri string) {
	// Re-check: cache may have been populated between discovery fetch and this call
	if len(ctx.jwksKeys) > 0 {
		proxywasm.LogInfof("[DPoP] JWKS cache already populated — skipping fetch")
		ctx.completePostJWKSValidation()
		return
	}

	host := extractHost(uri)
	path := extractURLPath(uri)
	proxywasm.LogInfof("[DPoP] Fetching JWKS from %s...", uri)

	_, err := proxywasm.DispatchHttpCall(host, [][2]string{
		{":method", "GET"},
		{":path", path},
		{":authority", host},
	}, nil, nil, 5000, func(numHeaders, bodySize, numTrailers int) {
		body, err := proxywasm.GetHttpCallResponseBody(0, bodySize)
		if err != nil {
			proxywasm.LogWarnf("[DPoP] Failed to get JWKS response: %v", err)
			sendDPoPError("invalid_token", "JWKS fetch failed")
			proxywasm.ResumeHttpRequest()
			return
		}
		var jwks JWKSResponse
		if err := json.Unmarshal(body, &jwks); err != nil {
			proxywasm.LogWarnf("[DPoP] Failed to parse JWKS: %v", err)
			sendDPoPError("invalid_token", "JWKS parse failed")
			proxywasm.ResumeHttpRequest()
			return
		}
		for i := range jwks.Keys {
			if jwks.Keys[i].Kid != "" {
				ctx.jwksKeys[jwks.Keys[i].Kid] = &jwks.Keys[i]
			}
		}
		ctx.pluginCtx.jwksFetchedAt = time.Now().Unix()
		proxywasm.LogInfof("[DPoP] Fetched JWKS — %d key(s) cached", len(jwks.Keys))

		// Complete remaining validation phases
		ctx.completePostJWKSValidation()
	})
	if err != nil {
		proxywasm.LogWarnf("[DPoP] Failed to dispatch JWKS fetch: %v", err)
		sendDPoPError("invalid_token", "failed to initiate JWKS fetch")
		proxywasm.ResumeHttpRequest()
	}
}

// completePostJWKSValidation runs token sig verify + binding + header conversion
// after JWKS has been fetched, then resumes the paused request.
func (ctx *httpContext) completePostJWKSValidation() {
	accessToken := ctx.pendingAccessToken

	// Token signature verification
	if err := ctx.verifyAccessTokenSignature(accessToken); err != nil {
		proxywasm.LogWarnf("[DPoP] Access token signature verification failed: %v", err)
		sendDPoPError("invalid_token", "access token signature verification failed")
		proxywasm.ResumeHttpRequest()
		return
	}
	proxywasm.LogInfof("[DPoP] Access token signature verification PASS")

	// Phase 4: Binding Validation — try JWT first, then introspection fallback
	var cnfJKT string

	atJWT, atErr := parseJWT(accessToken)
	if atErr == nil && atJWT.Payload.CNF != nil {
		var cnf CNFClaim
		if err := json.Unmarshal(atJWT.Payload.CNF, &cnf); err == nil && cnf.JKT != "" {
			cnfJKT = cnf.JKT
			proxywasm.LogInfof("[DPoP] cnf.jkt extracted from JWT access token")
		}
	}

	// Token claim extraction (audit log enrichment)
	if atErr == nil && atJWT != nil {
		ctx.pendingIssuer = atJWT.Payload.Iss
		ctx.pendingClientID = atJWT.Payload.Azp
		if ctx.pendingClientID == "" {
			ctx.pendingClientID = atJWT.Payload.ClientID
		}
	}

	// Issuer validation
	if ctx.config.TokenIssuer != "" && ctx.pendingIssuer != ctx.config.TokenIssuer {
		proxywasm.LogWarnf("[DPoP] Issuer mismatch: got=%s expected=%s", ctx.pendingIssuer, ctx.config.TokenIssuer)
		dpopAudit("deny", "invalid_token", "issuer mismatch", ctx.pendingMethod, ctx.pendingURI, ctx.pendingProof.Payload.JTI, ctx.pendingIssuer, ctx.pendingClientID)
		sendDPoPError("invalid_token", "issuer mismatch")
		proxywasm.ResumeHttpRequest()
		return
	}

	if cnfJKT == "" {
		hasIntrospection := ctx.config.IntrospectionEndpoint != ""
		if hasIntrospection {
			proxywasm.LogInfof("[DPoP] cnf.jkt not in JWT — calling introspection endpoint")
			ctx.fetchIntrospectionAndResume(accessToken)
			return // will resume after introspection callback
		}
		// No introspection configured — report original error
		if atErr != nil {
			sendDPoPError("invalid_dpop_proof", "failed to parse access token: "+atErr.Error())
		} else {
			sendDPoPError("invalid_dpop_proof", "access token missing cnf.jkt claim")
		}
		proxywasm.ResumeHttpRequest()
		return
	}

	ctx.completeBindingWithJKT(cnfJKT)
	return
}

// ===========================================================================
// Introspection (RFC 7662) — fallback for opaque tokens without cnf.jkt
// ===========================================================================

func introspectionCacheKey(accessToken string) string {
	h := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func (ctx *httpContext) fetchIntrospectionAndResume(accessToken string) {
	cacheTTL := ctx.config.IntrospectionCacheTTL

	// Cache check (SharedData cross-worker → local map fallback)
	if cacheTTL > 0 {
		cacheKey := introspectionCacheKey(accessToken)
		now := time.Now().Unix()

		// Priority 1: proxy-wasm SharedData (cross-worker)
		sharedKey := "dpop_intro_" + cacheKey
		val, _, err := proxywasm.GetSharedData(sharedKey)
		if err == nil && len(val) > 0 {
			parts := strings.SplitN(string(val), "|", 2)
			if len(parts) == 2 {
				expiry, _ := strconv.ParseInt(parts[1], 10, 64)
				if now < expiry {
					proxywasm.LogInfof("[DPoP] Introspection cache HIT (SharedData)")
					ctx.completeBindingWithJKT(parts[0])
					return
				}
			}
		}

		// Priority 2: local map (per-worker fallback)
		if entry, ok := ctx.pluginCtx.introspectionCache[cacheKey]; ok {
			if now-entry.cachedAt < int64(cacheTTL) {
				proxywasm.LogInfof("[DPoP] Introspection cache HIT (local)")
				ctx.completeBindingWithJKT(entry.cnfJKT)
				return
			}
			delete(ctx.pluginCtx.introspectionCache, cacheKey)
		}
	}

	// Cache miss — dispatch HTTP call
	endpoint := ctx.config.IntrospectionEndpoint
	host := extractHost(endpoint)
	path := extractURLPath(endpoint)

	authHeaders := [][2]string{
		{":method", "POST"},
		{":path", path},
		{":authority", host},
		{"content-type", "application/x-www-form-urlencoded"},
	}
	if ctx.config.IntrospectionClientID != "" && ctx.config.IntrospectionClientSecret != "" {
		creds := base64.StdEncoding.EncodeToString(
			[]byte(ctx.config.IntrospectionClientID + ":" + ctx.config.IntrospectionClientSecret))
		authHeaders = append(authHeaders, [2]string{"authorization", "Basic " + creds})
	}

	body := []byte("token=" + accessToken + "&token_type_hint=access_token")

	_, err := proxywasm.DispatchHttpCall(host, authHeaders, body, nil, 5000,
		func(numHeaders, bodySize, numTrailers int) {
			respBody, err := proxywasm.GetHttpCallResponseBody(0, bodySize)
			if err != nil {
				proxywasm.LogWarnf("[DPoP] Introspection response read failed: %v", err)
				sendDPoPError("invalid_token", "introspection response read failed")
				proxywasm.ResumeHttpRequest()
				return
			}

			var result struct {
				Active bool             `json:"active"`
				CNF    *json.RawMessage `json:"cnf"`
			}
			if err := json.Unmarshal(respBody, &result); err != nil {
				proxywasm.LogWarnf("[DPoP] Introspection response parse failed: %v", err)
				sendDPoPError("invalid_token", "introspection response parse failed")
				proxywasm.ResumeHttpRequest()
				return
			}
			if !result.Active {
				proxywasm.LogWarnf("[DPoP] Token is not active (introspection)")
				sendDPoPError("invalid_token", "token is not active (introspection)")
				proxywasm.ResumeHttpRequest()
				return
			}
			if result.CNF == nil {
				proxywasm.LogWarnf("[DPoP] Introspection response missing cnf claim")
				sendDPoPError("invalid_token", "introspection response missing cnf claim")
				proxywasm.ResumeHttpRequest()
				return
			}
			var cnf CNFClaim
			if err := json.Unmarshal(*result.CNF, &cnf); err != nil || cnf.JKT == "" {
				proxywasm.LogWarnf("[DPoP] Introspection response missing cnf.jkt")
				sendDPoPError("invalid_token", "introspection response missing cnf.jkt")
				proxywasm.ResumeHttpRequest()
				return
			}

			proxywasm.LogInfof("[DPoP] cnf.jkt extracted from introspection response")

			// Cache successful result (SharedData cross-worker → local map fallback)
			if cacheTTL > 0 {
				cacheKey := introspectionCacheKey(accessToken)
				nowUnix := time.Now().Unix()

				// Priority 1: proxy-wasm SharedData (cross-worker)
				sharedKey := "dpop_intro_" + cacheKey
				sharedVal := []byte(cnf.JKT + "|" + strconv.FormatInt(nowUnix+int64(cacheTTL), 10))
				if err := proxywasm.SetSharedData(sharedKey, sharedVal, 0); err != nil {
					// Priority 2: local map (per-worker fallback)
					ctx.pluginCtx.introspectionCache[cacheKey] = &introspectionCacheEntry{
						cnfJKT:   cnf.JKT,
						cachedAt: nowUnix,
					}
					if len(ctx.pluginCtx.introspectionCache) > 1000 {
						for k, v := range ctx.pluginCtx.introspectionCache {
							if nowUnix-v.cachedAt >= int64(cacheTTL) {
								delete(ctx.pluginCtx.introspectionCache, k)
							}
						}
					}
				}
				proxywasm.LogInfof("[DPoP] Introspection result cached (TTL=%ds)", cacheTTL)
			}

			ctx.completeBindingWithJKT(cnf.JKT)
		})

	if err != nil {
		proxywasm.LogWarnf("[DPoP] Introspection dispatch failed: %v", err)
		sendDPoPError("server_error", "introspection dispatch failed")
		proxywasm.ResumeHttpRequest()
	}
}

func (ctx *httpContext) completeBindingWithJKT(cnfJKT string) {
	proof := ctx.pendingProof
	accessToken := ctx.pendingAccessToken

	computedThumbprint, tpErr := computeJWKThumbprint(proof.Header.JWK)
	if tpErr != nil {
		proxywasm.LogWarnf("[DPoP] Failed to compute JWK thumbprint: %v", tpErr)
		sendDPoPError("invalid_dpop_proof", "failed to compute jwk thumbprint: "+tpErr.Error())
		proxywasm.ResumeHttpRequest()
		return
	}
	if computedThumbprint != cnfJKT {
		proxywasm.LogWarnf("[DPoP] Binding mismatch: computed=%s expected=%s", computedThumbprint, cnfJKT)
		dpopAudit("deny", "DPOP_BINDING_MISMATCH", "cnf.jkt binding mismatch", ctx.pendingMethod, ctx.pendingURI, proof.Payload.JTI, ctx.pendingIssuer, ctx.pendingClientID)
		sendDPoPError("DPOP_BINDING_MISMATCH", "cnf.jkt binding mismatch")
		proxywasm.ResumeHttpRequest()
		return
	}
	proxywasm.LogInfof("[DPoP] Phase 4 PASS: cnf.jkt binding match confirmed")

	// Distributed JTI check (if configured as ispn)
	if ctx.config.ReplayCache.Type == "ispn" && ctx.config.ReplayCache.Ispn != nil && ctx.config.ReplayCache.Ispn.Endpoint != "" {
		if err := ctx.checkJTIDistributed(proof.Payload.JTI, computedThumbprint); err == nil {
			return // will resume in callback
		} else {
			proxywasm.LogWarnf("[DPoP] Infinispan dispatch failed: %v — triggering fallback", err)
			// Apply fallback inside the async path
			rc := ctx.config.ReplayCache
			switch rc.Fallback {
			case "reject":
				proxywasm.LogWarnf("[DPoP] Replay cache fallback=reject — denying request")
				dpopAudit("deny", "server_error", "replay cache unavailable", ctx.pendingMethod, ctx.pendingURI, proof.Payload.JTI, ctx.pendingIssuer, ctx.pendingClientID)
				proxywasm.SendHttpResponse(503, [][2]string{{"Content-Type", "application/json"}},
					[]byte(`{"error":"server_error","error_description":"replay cache unavailable"}`), -1)
				proxywasm.ResumeHttpRequest()
				return
			case "bypass":
				proxywasm.LogWarnf("[DPoP] Replay cache fallback=bypass — allowing without distributed check")
			default: // "memory" — local check already passed in checkJTIReplay
				proxywasm.LogWarnf("[DPoP] Replay cache fallback=memory — local check already passed")
			}
		}
	}

	// Header conversion: DPoP → Bearer
	proxywasm.ReplaceHttpRequestHeader("authorization", "Bearer "+accessToken)
	proxywasm.RemoveHttpRequestHeader("dpop")
	if ctx.config.SendThumbprintHeader {
		proxywasm.AddHttpRequestHeader("DPoP-Thumbprint", computedThumbprint)
	}

	proxywasm.LogInfof("[DPoP] ALL PHASES PASSED - request proceeding with Bearer token")

	dpopAudit("allow", "", "", ctx.pendingMethod, ctx.pendingURI, proof.Payload.JTI, ctx.pendingIssuer, ctx.pendingClientID)
	proxywasm.ResumeHttpRequest()
}

// ===========================================================================
// Distributed JTI Check (Infinispan REST v2)
// ===========================================================================

// checkJTIDistributed POSTs to Infinispan REST v2 to atomically check+store JTI.
// Returns nil if dispatch succeeded (callback will resume request).
// Returns error if dispatch failed (caller should finalize inline with fallback).
func (ctx *httpContext) checkJTIDistributed(jti, computedThumbprint string) error {
	ispn := ctx.config.ReplayCache.Ispn
	endpoint := ispn.Endpoint
	cacheName := ispn.CacheName
	if cacheName == "" {
		cacheName = "dpop-jti"
	}

	host := extractHost(endpoint)
	basePath := extractURLPath(endpoint)
	if basePath == "/" {
		basePath = ""
	}
	cachePath := basePath + "/rest/v2/caches/" + cacheName + "/" + jti

	ttl := ctx.config.ReplayCache.TTL
	if ttl == 0 {
		ttl = ctx.config.ProofMaxAge
	}

	headers := [][2]string{
		{":method", "POST"},
		{":path", cachePath},
		{":authority", host},
		{"content-type", "text/plain"},
		{"timeToLiveSeconds", strconv.Itoa(ttl)},
	}
	if ispn.Username != "" && ispn.Password != "" {
		creds := base64.StdEncoding.EncodeToString(
			[]byte(ispn.Username + ":" + ispn.Password))
		headers = append(headers, [2]string{"authorization", "Basic " + creds})
	}

	fallback := ctx.config.ReplayCache.Fallback

	_, err := proxywasm.DispatchHttpCall(host, headers, []byte("1"), nil, 3000,
		func(numHeaders, bodySize, numTrailers int) {
			respHeaders, _ := proxywasm.GetHttpCallResponseHeaders()
			statusCode := ""
			for _, h := range respHeaders {
				if h[0] == ":status" {
					statusCode = h[1]
					break
				}
			}

			if statusCode == "409" {
				proxywasm.LogWarnf("[DPoP] JTI replay detected (distributed/Infinispan): %s", jti)
				dpopAudit("deny", "invalid_dpop_proof", "jti replay detected (distributed)",
					ctx.pendingMethod, ctx.pendingURI, jti, ctx.pendingIssuer, ctx.pendingClientID)
				sendDPoPError("invalid_dpop_proof", "jti replay detected")
				proxywasm.ResumeHttpRequest()
				return
			}

			if statusCode != "204" && statusCode != "200" {
				proxywasm.LogWarnf("[DPoP] Infinispan unexpected status %s — triggering fallback=%s", statusCode, fallback)
				switch fallback {
				case "reject":
					dpopAudit("deny", "server_error", "replay cache unavailable",
						ctx.pendingMethod, ctx.pendingURI, jti, ctx.pendingIssuer, ctx.pendingClientID)
					proxywasm.SendHttpResponse(503, [][2]string{{"Content-Type", "application/json"}},
						[]byte(`{"error":"server_error","error_description":"replay cache unavailable"}`), -1)
					proxywasm.ResumeHttpRequest()
					return
				case "bypass":
					proxywasm.LogWarnf("[DPoP] Replay cache fallback=bypass — allowing without distributed check")
				default: // "memory" — local check already passed
					proxywasm.LogWarnf("[DPoP] Replay cache fallback=memory — local check already passed")
				}
			} else {
				proxywasm.LogInfof("[DPoP] JTI stored in Infinispan (no replay)")
			}

			// Finalize: all validation passed + distributed check OK (or fallback allows)
			proxywasm.ReplaceHttpRequestHeader("authorization", "Bearer "+ctx.pendingAccessToken)
			proxywasm.RemoveHttpRequestHeader("dpop")
			if ctx.config.SendThumbprintHeader {
				proxywasm.AddHttpRequestHeader("DPoP-Thumbprint", computedThumbprint)
			}
			proxywasm.LogInfof("[DPoP] ALL PHASES PASSED - request proceeding with Bearer token")

			dpopAudit("allow", "", "", ctx.pendingMethod, ctx.pendingURI,
				ctx.pendingProof.Payload.JTI, ctx.pendingIssuer, ctx.pendingClientID)
			proxywasm.ResumeHttpRequest()
		})

	return err
}

// ===========================================================================
// JWT Types
// ===========================================================================

type JWTHeader struct {
	Typ string          `json:"typ"`
	Alg string          `json:"alg"`
	JWK json.RawMessage `json:"jwk"`
}

type JWTPayload struct {
	HTM      string          `json:"htm"`
	HTU      string          `json:"htu"`
	JTI      string          `json:"jti"`
	IAT      json.Number     `json:"iat"`
	ATH      string          `json:"ath"`
	CNF      json.RawMessage `json:"cnf"`
	Iss      string          `json:"iss"`
	Azp      string          `json:"azp"`
	ClientID string          `json:"client_id"`
}

type JWKKey struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	D   string `json:"d,omitempty"`
}

type CNFClaim struct {
	JKT string `json:"jkt"`
}

type ParsedJWT struct {
	Header     JWTHeader
	Payload    JWTPayload
	RawPayload []byte // for dynamic claim extraction
}

// ===========================================================================
// Helpers
// ===========================================================================

func base64URLDecode(input string) ([]byte, error) {
	switch len(input) % 4 {
	case 2:
		input += "=="
	case 3:
		input += "="
	}
	return base64.URLEncoding.DecodeString(input)
}

func base64URLEncode(input []byte) string {
	return strings.TrimRight(base64.URLEncoding.EncodeToString(input), "=")
}

func parseJWT(token string) (*ParsedJWT, error) {
	parts := strings.SplitN(token, ".", 3)
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid JWT: expected 3 parts, got %d", len(parts))
	}

	headerJSON, err := base64URLDecode(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT: failed to decode header: %v", err)
	}

	payloadJSON, err := base64URLDecode(parts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT: failed to decode payload: %v", err)
	}

	var header JWTHeader
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("invalid JWT: failed to parse header JSON: %v", err)
	}

	var payload JWTPayload
	if err := json.Unmarshal(payloadJSON, &payload); err != nil {
		return nil, fmt.Errorf("invalid JWT: failed to parse payload JSON: %v", err)
	}

	return &ParsedJWT{
		Header:     header,
		Payload:    payload,
		RawPayload: payloadJSON,
	}, nil
}

func extractPath(rawURL string) string {
	// Strip scheme + authority to get path, then strip query/fragment
	if idx := strings.Index(rawURL, "://"); idx != -1 {
		rest := rawURL[idx+3:]
		if slashIdx := strings.Index(rest, "/"); slashIdx != -1 {
			rawURL = rest[slashIdx:]
		} else {
			return "/"
		}
	}
	if idx := strings.IndexAny(rawURL, "?#"); idx != -1 {
		rawURL = rawURL[:idx]
	}
	return rawURL
}

// RFC 7638 JWK Thumbprint
func computeJWKThumbprint(jwkRaw json.RawMessage) (string, error) {
	var jwk JWKKey
	if err := json.Unmarshal(jwkRaw, &jwk); err != nil {
		return "", fmt.Errorf("failed to parse jwk: %v", err)
	}

	var canonical string
	switch jwk.Kty {
	case "EC":
		if jwk.Crv == "" || jwk.X == "" || jwk.Y == "" {
			return "", fmt.Errorf("EC key missing crv, x, or y")
		}
		canonical = fmt.Sprintf(`{"crv":"%s","kty":"%s","x":"%s","y":"%s"}`,
			jwk.Crv, jwk.Kty, jwk.X, jwk.Y)
	case "RSA":
		if jwk.E == "" || jwk.N == "" {
			return "", fmt.Errorf("RSA key missing e or n")
		}
		canonical = fmt.Sprintf(`{"e":"%s","kty":"%s","n":"%s"}`,
			jwk.E, jwk.Kty, jwk.N)
	case "OKP":
		if jwk.Crv == "" || jwk.X == "" {
			return "", fmt.Errorf("OKP key missing crv or x")
		}
		canonical = fmt.Sprintf(`{"crv":"%s","kty":"%s","x":"%s"}`,
			jwk.Crv, jwk.Kty, jwk.X)
	default:
		return "", fmt.Errorf("unsupported key type: %s", jwk.Kty)
	}

	hash := sha256.Sum256([]byte(canonical))
	return base64URLEncode(hash[:]), nil
}

// ===========================================================================
// HTTP Context
// ===========================================================================

type httpContext struct {
	types.DefaultHttpContext
	config    PluginConfig
	jtiCache  map[string]int64
	jwksKeys  map[string]*JWKSKeyEntry
	pluginCtx *pluginContext

	// Pause & Resume state for async JWKS fetch
	pendingAccessToken string
	pendingProof       *ParsedJWT
	pendingMethod      string
	pendingURI         string

	// Token claim extraction (for audit log enrichment)
	pendingIssuer   string
	pendingClientID string
}

// Phase 3: Validate proof fields
func (ctx *httpContext) validateProof(proof *ParsedJWT, method, path string) (bool, string) {
	h := proof.Header
	p := proof.Payload

	// 1. typ must be dpop+jwt
	if h.Typ != "dpop+jwt" {
		return false, fmt.Sprintf("typ must be dpop+jwt, got: %s", h.Typ)
	}
	// 2. Explicit forbidden algorithm rejection (RFC §4.3 ¶1.2, §11.6)
	if h.Alg == "none" {
		return false, "[§11.6] 'none' algorithm forbidden"
	}
	if strings.HasPrefix(h.Alg, "HS") {
		return false, "[§11.6] symmetric algorithms (HS*) forbidden"
	}

	// alg must be in allowed_algorithms
	algAllowed := false
	for _, allowed := range ctx.config.AllowedAlgs {
		if h.Alg == allowed {
			algAllowed = true
			break
		}
	}
	if !algAllowed {
		return false, fmt.Sprintf("alg not allowed: %s", h.Alg)
	}
	// 3. jwk must be present, must not contain private key (d)
	if h.JWK == nil {
		return false, "jwk missing from proof header"
	}
	var jwk JWKKey
	if err := json.Unmarshal(h.JWK, &jwk); err != nil {
		return false, fmt.Sprintf("failed to parse jwk: %v", err)
	}
	if jwk.D != "" {
		return false, "jwk contains private key material (d)"
	}
	// 4. htm must match request method
	if p.HTM == "" {
		return false, "htm claim missing"
	}
	if !strings.EqualFold(p.HTM, method) {
		return false, fmt.Sprintf("htm mismatch: proof=%s, request=%s", p.HTM, method)
	}
	// 5. htu path match
	if p.HTU == "" {
		return false, "htu claim missing"
	}
	reqPath := path
	if idx := strings.IndexAny(reqPath, "?#"); idx != -1 {
		reqPath = reqPath[:idx]
	}
	if ctx.config.StrictHTU {
		expectedHTU := ctx.config.PublicBaseURL + reqPath
		if p.HTU != expectedHTU {
			return false, fmt.Sprintf("htu mismatch (strict): proof=%s, expected=%s", p.HTU, expectedHTU)
		}
	} else {
		proofPath := extractPath(p.HTU)
		if proofPath != reqPath {
			return false, fmt.Sprintf("htu path mismatch: proof_path=%s, request_path=%s", proofPath, reqPath)
		}
	}

	// 6. iat freshness (proof_max_age + 5s clock skew tolerance)
	if p.IAT.String() == "" {
		return false, "iat claim missing"
	}
	iatVal, err := p.IAT.Int64()
	if err != nil {
		return false, fmt.Sprintf("invalid iat value: %v", err)
	}
	now := time.Now().Unix()
	age := now - iatVal
	skew := int64(ctx.config.ClockSkewSeconds)
	maxAge := int64(ctx.config.ProofMaxAge) + skew
	if age > maxAge {
		return false, fmt.Sprintf("proof too old: age=%ds, max=%ds", age, maxAge)
	}
	if age < -skew {
		return false, fmt.Sprintf("proof from the future: age=%ds", age)
	}
	// 7. jti must be present
	if p.JTI == "" {
		return false, "jti claim missing"
	}
	return true, ""
}

// jtiCheckMemory checks JTI replay using in-process memory:
// SharedData (cross-worker) → local map (per-worker) fallback.
func (ctx *httpContext) jtiCheckMemory(jti string, ttl int) (bool, string) {
	now := time.Now().Unix()

	// Priority 1: proxy-wasm SharedData (cross-worker, single pod)
	sharedKey := "dpop_jti_" + jti
	val, _, err := proxywasm.GetSharedData(sharedKey)
	if err == nil && len(val) > 0 {
		expiry, _ := strconv.ParseInt(string(val), 10, 64)
		if now < expiry {
			return false, "jti replay detected"
		}
	}
	expiryBytes := []byte(strconv.FormatInt(now+int64(ttl), 10))
	if err := proxywasm.SetSharedData(sharedKey, expiryBytes, 0); err == nil {
		proxywasm.LogInfof("[DPoP] Phase 5: jti=%s stored in SharedData with TTL=%ds", jti, ttl)
		return true, ""
	}
	proxywasm.LogInfof("[DPoP] Phase 5: SharedData unavailable, falling back to local map")

	// Priority 2: local map (per-worker fallback)
	if len(ctx.jtiCache) > 1000 {
		for k, expiry := range ctx.jtiCache {
			if expiry <= now {
				delete(ctx.jtiCache, k)
			}
		}
	}
	if expiry, exists := ctx.jtiCache[jti]; exists && expiry > now {
		return false, "jti replay detected"
	}
	ctx.jtiCache[jti] = now + int64(ttl)
	proxywasm.LogInfof("[DPoP] Phase 5: jti=%s stored in local map with TTL=%ds", jti, ttl)

	return true, ""
}

// jtiExecuteFallback applies the configured fallback strategy when a
// distributed cache (ispn or redis) is unavailable.
//   - "memory" → fall back to in-process memory check
//   - "bypass" → allow the request without replay check
//   - "reject" → deny the request with cache_unavailable
func (ctx *httpContext) jtiExecuteFallback(jti string, ttl int) (bool, string) {
	fb := ctx.config.ReplayCache.Fallback
	switch fb {
	case "reject":
		proxywasm.LogWarnf("[DPoP] Replay cache fallback=reject — denying request")
		return false, "cache_unavailable"
	case "bypass":
		proxywasm.LogWarnf("[DPoP] Replay cache fallback=bypass — allowing without replay check")
		return true, ""
	default: // "memory"
		proxywasm.LogWarnf("[DPoP] Replay cache fallback=memory — using local replay check")
		return ctx.jtiCheckMemory(jti, ttl)
	}
}

// Phase 5: Check JTI replay — dispatches to ispn, redis, or memory based on
// replay_cache.type. For "ispn", the distributed HTTP call happens later in
// checkJTIDistributed (async). This function handles the synchronous local check.
//
// DOCUMENTATION: Proxy-WASM does not support native TCP sockets. Direct Redis
// connection is unsupported in the WASM build. To use Redis, an HTTP-to-Redis
// bridge (like Webdis or Upstash) is required. Currently, selecting "redis"
// will log a warning and immediately trigger the fallback strategy.
func (ctx *httpContext) checkJTIReplay(jti string) (bool, string) {
	rc := ctx.config.ReplayCache
	ttl := rc.TTL
	if ttl == 0 {
		ttl = ctx.config.ProofMaxAge
	}

	switch rc.Type {
	case "redis":
		// Proxy-WASM cannot open TCP sockets — Redis is unsupported.
		proxywasm.LogWarnf("[DPoP] replay_cache.type=redis is not supported in WASM (no TCP socket). Triggering fallback=%s", rc.Fallback)
		return ctx.jtiExecuteFallback(jti, ttl)

	case "ispn":
		// Infinispan distributed check is async (DispatchHttpCall).
		// The local/memory check still runs here as a first-pass guard.
		// The distributed check happens after binding validation via
		// checkJTIDistributed() which pauses & resumes the request.
		return ctx.jtiCheckMemory(jti, ttl)

	default: // "memory"
		return ctx.jtiCheckMemory(jti, ttl)
	}
}

// ===========================================================================
// Access Token Signature Verification
// ===========================================================================

func verifyRS256(signingInput string, signature []byte, key *JWKSKeyEntry) error {
	nBytes, err := base64URLDecode(key.N)
	if err != nil {
		return fmt.Errorf("failed to decode RSA n: %v", err)
	}
	eBytes, err := base64URLDecode(key.E)
	if err != nil {
		return fmt.Errorf("failed to decode RSA e: %v", err)
	}
	pub := &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: int(new(big.Int).SetBytes(eBytes).Int64()),
	}
	hash := sha256.Sum256([]byte(signingInput))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, hash[:], signature)
}

// DPoP Proof signature verification — verifies the proof was signed by the embedded JWK
func verifyDPoPProofSignature(signingInput string, signature []byte, alg string, jwkRaw json.RawMessage) error {
	var jwk JWKKey
	if err := json.Unmarshal(jwkRaw, &jwk); err != nil {
		return fmt.Errorf("failed to parse jwk for signature verification: %v", err)
	}

	switch alg {
	case "ES256":
		if jwk.Kty != "EC" {
			return fmt.Errorf("alg ES256 requires kty EC, got %s", jwk.Kty)
		}
		return verifyES256(signingInput, signature, &jwk)
	case "RS256":
		if jwk.Kty != "RSA" {
			return fmt.Errorf("alg RS256 requires kty RSA, got %s", jwk.Kty)
		}
		return verifyDPoPRSA256(signingInput, signature, &jwk)
	default:
		return fmt.Errorf("unsupported signature algorithm for proof validation: %s", alg)
	}
}

func verifyES256(signingInput string, signature []byte, jwk *JWKKey) error {
	if jwk.Crv != "P-256" {
		return fmt.Errorf("ES256 requires crv P-256, got %s", jwk.Crv)
	}

	xBytes, err := base64URLDecode(jwk.X)
	if err != nil {
		return fmt.Errorf("failed to decode EC x: %v", err)
	}
	yBytes, err := base64URLDecode(jwk.Y)
	if err != nil {
		return fmt.Errorf("failed to decode EC y: %v", err)
	}

	pub := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}

	// ES256 signatures are 64 bytes (32 bytes R, 32 bytes S)
	if len(signature) != 64 {
		return fmt.Errorf("invalid ES256 signature length: expected 64, got %d", len(signature))
	}

	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])

	hash := sha256.Sum256([]byte(signingInput))
	if !ecdsa.Verify(pub, hash[:], r, s) {
		return fmt.Errorf("ES256 signature verification failed")
	}

	return nil
}

func verifyDPoPRSA256(signingInput string, signature []byte, jwk *JWKKey) error {
	nBytes, err := base64URLDecode(jwk.N)
	if err != nil {
		return fmt.Errorf("failed to decode RSA n: %v", err)
	}
	eBytes, err := base64URLDecode(jwk.E)
	if err != nil {
		return fmt.Errorf("failed to decode RSA e: %v", err)
	}

	pub := &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: int(new(big.Int).SetBytes(eBytes).Int64()),
	}

	hash := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, hash[:], signature); err != nil {
		return fmt.Errorf("RS256 signature verification failed: %v", err)
	}

	return nil
}

func (ctx *httpContext) verifyAccessTokenSignature(accessToken string) error {
	parts := strings.SplitN(accessToken, ".", 3)
	if len(parts) != 3 {
		return fmt.Errorf("access token not a valid JWT")
	}

	headerJSON, err := base64URLDecode(parts[0])
	if err != nil {
		return fmt.Errorf("failed to decode token header: %v", err)
	}
	var header struct {
		Kid string `json:"kid"`
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return fmt.Errorf("failed to parse token header: %v", err)
	}

	expectedAlg := ctx.config.TokenSigningAlgorithm
	if expectedAlg == "" {
		expectedAlg = "RS256"
	}
	if header.Alg != expectedAlg {
		return fmt.Errorf("token alg '%s' does not match expected '%s'", header.Alg, expectedAlg)
	}

	if header.Kid == "" {
		return fmt.Errorf("token header missing kid")
	}

	key, ok := ctx.jwksKeys[header.Kid]
	if !ok {
		return fmt.Errorf("kid '%s' not found in JWKS", header.Kid)
	}

	signingInput := parts[0] + "." + parts[1]
	signature, err := base64URLDecode(parts[2])
	if err != nil {
		return fmt.Errorf("failed to decode token signature: %v", err)
	}

	return verifyRS256(signingInput, signature, key)
}

func (ctx *httpContext) OnHttpRequestHeaders(numHeaders int, endOfStream bool) types.Action {
	method, _ := proxywasm.GetHttpRequestHeader(":method")
	path, _ := proxywasm.GetHttpRequestHeader(":path")
	auth, _ := proxywasm.GetHttpRequestHeader("authorization")
	dpopProof, _ := proxywasm.GetHttpRequestHeader("dpop")

	// Reject multiple DPoP headers (RFC §4.1 ¶2)
	allHeaders, _ := proxywasm.GetHttpRequestHeaders()
	dpopCount := 0
	for _, h := range allHeaders {
		if strings.EqualFold(h[0], "dpop") {
			dpopCount++
		}
	}
	if dpopCount > 1 {
		proxywasm.LogWarnf("[DPoP] Multiple DPoP headers detected: count=%d", dpopCount)
		sendDPoPError("invalid_dpop_proof", "multiple DPoP headers")
		return types.ActionPause
	}

	hasAuth := "no"
	if auth != "" {
		hasAuth = "yes"
	}
	hasDPoP := "no"
	if dpopProof != "" {
		hasDPoP = "yes"
	}

	proxywasm.LogInfof("[DPoP] Request: %s %s | Authorization present: %s | DPoP header present: %s",
		method, path, hasAuth, hasDPoP)

	// ===== uri_allow: skip DPoP for non-matching paths =====
	if len(ctx.config.URIAllow) > 0 {
		matchPath := path
		if idx := strings.IndexAny(matchPath, "?#"); idx != -1 {
			matchPath = matchPath[:idx]
		}
		matched := false
		for _, p := range ctx.config.URIAllow {
			if strings.HasSuffix(p, "*") {
				// Prefix match: /api/* matches /api/anything
				prefix := p[:len(p)-1]
				if strings.HasPrefix(matchPath, prefix) {
					matched = true
					break
				}
			} else {
				// Exact match: /api/users matches only /api/users
				if matchPath == p {
					matched = true
					break
				}
			}
		}
		if !matched {
			proxywasm.LogInfof("[DPoP] Path not in uri_allow, skipping: %s", path)
			return types.ActionContinue
		}
	}

	// Reject if no Authorization header (DPoP plugin is active → auth required)
	if auth == "" {
		proxywasm.LogWarnf("[DPoP] No Authorization header on DPoP-protected route")
		dpopAudit("deny", "invalid_dpop_proof", "missing authorization header", method, path, "", "", "")
		sendDPoPError("invalid_dpop_proof", "missing authorization header")
		return types.ActionPause
	}

	if len(auth) < 5 || !strings.EqualFold(auth[:4], "dpop") || auth[4] != ' ' {
		// ===== D1: Bearer Downgrade Detection (RFC 9449 §11.7) =====
		// If scheme is Bearer, check if the token contains cnf.jkt.
		// A DPoP-bound token sent as Bearer is a downgrade attack.
		if len(auth) > 7 && strings.EqualFold(auth[:6], "bearer") && auth[6] == ' ' {
			bearerToken := auth[7:]
			if bearerToken != "" {
				btJWT, btErr := parseJWT(bearerToken)
				if btErr == nil && btJWT.Payload.CNF != nil {
					var cnf CNFClaim
					if err := json.Unmarshal(btJWT.Payload.CNF, &cnf); err == nil && cnf.JKT != "" {
						proxywasm.LogWarnf("[DPoP] D1: Bearer downgrade detected — token has cnf.jkt=%s but sent as Bearer scheme", cnf.JKT)
						dpopAudit("deny", "DPOP_DOWNGRADE_DETECTED", "bearer downgrade detected", method, path, "", "", "")
						sendDPoPError("DPOP_DOWNGRADE_DETECTED", "DPoP-bound token used with Bearer scheme")
						return types.ActionPause
					}
				}
				// Bearer token without cnf.jkt → not DPoP-bound, reject
				proxywasm.LogWarnf("[DPoP] Bearer token without cnf.jkt on DPoP-protected route")
				dpopAudit("deny", "invalid_dpop_proof", "bearer token not DPoP-bound", method, path, "", "", "")
				sendDPoPError("invalid_dpop_proof", "DPoP scheme required")
				return types.ActionPause
			}
		}
		// Non-DPoP, non-Bearer scheme → reject
		proxywasm.LogWarnf("[DPoP] Unsupported authorization scheme on DPoP-protected route")
		dpopAudit("deny", "invalid_dpop_proof", "unsupported authorization scheme", method, path, "", "", "")
		sendDPoPError("invalid_dpop_proof", "DPoP scheme required")
		return types.ActionPause
	}

	// Extract access token from "DPoP <token>"
	accessToken := auth[5:]
	if accessToken == "" {
		proxywasm.LogWarnf("[DPoP] Authorization header has DPoP scheme but no token")
		sendDPoPError("invalid_dpop_proof", "missing access token")
		return types.ActionPause
	}
	// DPoP proof header required when using DPoP scheme
	if dpopProof == "" {
		proxywasm.LogWarnf("[DPoP] DPoP scheme used but no DPoP proof header")
		sendDPoPError("invalid_dpop_proof", "missing DPoP proof header")
		return types.ActionPause
	}

	// ===== Phase 2: Parse DPoP proof JWT =====
	proof, err := parseJWT(dpopProof)
	if err != nil {
		proxywasm.LogWarnf("[DPoP] Failed to parse DPoP proof: %v", err)
		sendDPoPError("invalid_dpop_proof", err.Error())
		return types.ActionPause
	}

	jwkKty := "nil"
	if proof.Header.JWK != nil {
		var jwk JWKKey
		if json.Unmarshal(proof.Header.JWK, &jwk) == nil {
			jwkKty = jwk.Kty
		}
	}

	proxywasm.LogInfof("[DPoP] Proof parsed - typ: %s | alg: %s | jwk.kty: %s | htm: %s | htu: %s | jti: %s | iat: %s",
		proof.Header.Typ, proof.Header.Alg, jwkKty,
		proof.Payload.HTM, proof.Payload.HTU, proof.Payload.JTI, proof.Payload.IAT.String())

	// ===== Phase 2.5: DPoP Proof Cryptographic Signature Verification (RFC §4.3 ¶1.4) =====
	proofParts := strings.SplitN(dpopProof, ".", 3)
	if len(proofParts) != 3 {
		proxywasm.LogWarnf("[DPoP] Proof JWT does not have 3 parts")
		sendDPoPError("invalid_dpop_proof", "malformed proof token")
		return types.ActionPause
	}

	proofSigningInput := proofParts[0] + "." + proofParts[1]
	proofSignature, err := base64URLDecode(proofParts[2])
	if err != nil {
		proxywasm.LogWarnf("[DPoP] Failed to decode proof signature: %v", err)
		sendDPoPError("invalid_dpop_proof", "invalid signature encoding")
		return types.ActionPause
	}

	sigErr := verifyDPoPProofSignature(proofSigningInput, proofSignature, proof.Header.Alg, proof.Header.JWK)
	if sigErr != nil {
		proxywasm.LogWarnf("[DPoP] Proof signature verification failed: %v", sigErr)
		dpopAudit("deny", "invalid_dpop_proof", "proof signature invalid", method, path, proof.Payload.JTI, "", "")
		sendDPoPError("invalid_dpop_proof", "proof signature invalid")
		return types.ActionPause
	}
	proxywasm.LogInfof("[DPoP] Phase 2.5 PASS: Proof cryptographic signature verified")

	// ===== Phase 3: Validate proof =====
	valid, valErr := ctx.validateProof(proof, method, path)
	if !valid {
		proxywasm.LogWarnf("[DPoP] Proof validation failed: %s", valErr)
		sendDPoPError("invalid_dpop_proof", valErr)
		return types.ActionPause
	}
	proxywasm.LogInfof("[DPoP] Phase 3 PASS: All proof field validations passed")

	// ===== Phase 5: JTI Replay Protection =====
	jtiOK, jtiErr := ctx.checkJTIReplay(proof.Payload.JTI)
	if !jtiOK {
		if jtiErr == "cache_unavailable" {
			proxywasm.LogWarnf("[DPoP] Replay cache unavailable, fallback=reject")
			dpopAudit("deny", "server_error", "replay cache unavailable", method, path, proof.Payload.JTI, "", "")
			proxywasm.SendHttpResponse(503, [][2]string{{"Content-Type", "application/json"}},
				[]byte(`{"error":"server_error","error_description":"replay cache unavailable"}`), -1)
			return types.ActionPause
		}
		proxywasm.LogWarnf("[DPoP] JTI replay detected: %s", proof.Payload.JTI)
		dpopAudit("deny", "invalid_dpop_proof", "jti replay detected", method, path, proof.Payload.JTI, "", "")
		sendDPoPError("invalid_dpop_proof", jtiErr)
		return types.ActionPause
	}
	proxywasm.LogInfof("[DPoP] Phase 5 PASS: JTI replay check passed")

	// ===== ath Claim Validation (RFC §4.3 ¶1 item 10) =====
	if proof.Payload.ATH == "" {
		proxywasm.LogWarnf("[DPoP] ath claim missing from proof")
		sendDPoPError("invalid_dpop_proof", "ath claim missing")
		return types.ActionPause
	}
	athHash := sha256.Sum256([]byte(accessToken))
	expectedATH := base64URLEncode(athHash[:])
	if proof.Payload.ATH != expectedATH {
		proxywasm.LogWarnf("[DPoP] ath mismatch: computed=%s proof=%s", expectedATH, proof.Payload.ATH)
		sendDPoPError("invalid_dpop_proof", "ath mismatch")
		return types.ActionPause
	}
	proxywasm.LogInfof("[DPoP] ath validation PASS")

	// ===== Access Token Signature Verification =====
	forceIntrospection := ctx.config.EnforceIntrospection != nil && *ctx.config.EnforceIntrospection

	if !forceIntrospection {
		verifyAT := ctx.config.VerifyAccessToken == nil || *ctx.config.VerifyAccessToken
		hasJWKS := ctx.config.Discovery != "" || ctx.config.JWKSUri != ""
		if hasJWKS && verifyAT {
			jwksStale := len(ctx.jwksKeys) == 0 ||
				(ctx.pluginCtx.jwksFetchedAt > 0 && time.Now().Unix()-ctx.pluginCtx.jwksFetchedAt >= int64(ctx.config.JWKSCacheTTL))
			if jwksStale {
				// JWKS not cached or stale — pause request, fetch JWKS, then resume
				proxywasm.LogInfof("[DPoP] JWKS cache empty or stale — pausing request to fetch JWKS...")
				ctx.pendingAccessToken = accessToken
				ctx.pendingProof = proof
				ctx.pendingMethod = method
				ctx.pendingURI = path
				ctx.fetchJWKSAndResume()
				return types.ActionPause
			}
			if err := ctx.verifyAccessTokenSignature(accessToken); err != nil {
				proxywasm.LogWarnf("[DPoP] Access token signature verification failed: %v", err)
				dpopAudit("deny", "invalid_token", "access token signature failed", method, path, proof.Payload.JTI, "", "")
				sendDPoPError("invalid_token", "access token signature verification failed")
				return types.ActionPause
			}
			proxywasm.LogInfof("[DPoP] Access token signature verification PASS")
		}
	}

	// ===== Phase 4: Binding Validation =====
	var cnfJKT string

	if forceIntrospection {
		// enforce_introspection=true: skip JWT parsing, go directly to introspection
		if ctx.config.IntrospectionEndpoint == "" {
			sendDPoPError("server_error", "enforce_introspection requires introspection_endpoint")
			return types.ActionPause
		}
		proxywasm.LogInfof("[DPoP] enforce_introspection=true — skipping token signature verification, calling introspection")
		ctx.pendingAccessToken = accessToken
		ctx.pendingProof = proof
		ctx.pendingMethod = method
		ctx.pendingURI = path
		ctx.fetchIntrospectionAndResume(accessToken)
		return types.ActionPause
	}

	// Default: try JWT first, then introspection fallback
	atJWT, atErr := parseJWT(accessToken)
	if atErr == nil && atJWT.Payload.CNF != nil {
		var cnf CNFClaim
		if err := json.Unmarshal(atJWT.Payload.CNF, &cnf); err == nil && cnf.JKT != "" {
			cnfJKT = cnf.JKT
			proxywasm.LogInfof("[DPoP] cnf.jkt extracted from JWT access token")
		}
	}

	// Token claim extraction (audit log enrichment)
	var issuer, clientID string
	if atErr == nil && atJWT != nil {
		issuer = atJWT.Payload.Iss
		clientID = atJWT.Payload.Azp
		if clientID == "" {
			clientID = atJWT.Payload.ClientID
		}
	}

	// ===== Issuer Validation =====
	if ctx.config.TokenIssuer != "" && issuer != ctx.config.TokenIssuer {
		proxywasm.LogWarnf("[DPoP] Issuer mismatch: got=%s expected=%s", issuer, ctx.config.TokenIssuer)
		dpopAudit("deny", "invalid_token", "issuer mismatch", method, path, proof.Payload.JTI, issuer, clientID)
		sendDPoPError("invalid_token", "issuer mismatch")
		return types.ActionPause
	}
	if ctx.config.TokenIssuer != "" {
		proxywasm.LogInfof("[DPoP] Issuer validation PASS: %s", issuer)
	}

	if cnfJKT == "" {
		hasIntrospection := ctx.config.IntrospectionEndpoint != ""
		if hasIntrospection {
			proxywasm.LogInfof("[DPoP] cnf.jkt not in JWT — calling introspection endpoint")
			ctx.pendingAccessToken = accessToken
			ctx.pendingProof = proof
			ctx.pendingMethod = method
			ctx.pendingURI = path
			ctx.pendingIssuer = issuer
			ctx.pendingClientID = clientID
	
			ctx.fetchIntrospectionAndResume(accessToken)
			return types.ActionPause
		}
		// No introspection configured — report original error
		if atErr != nil {
			sendDPoPError("invalid_dpop_proof", "failed to parse access token: "+atErr.Error())
		} else {
			sendDPoPError("invalid_dpop_proof", "access token missing cnf.jkt claim")
		}
		return types.ActionPause
	}

	// Direct binding validation (no async needed)
	computedThumbprint, tpErr := computeJWKThumbprint(proof.Header.JWK)
	if tpErr != nil {
		proxywasm.LogWarnf("[DPoP] Failed to compute JWK thumbprint: %v", tpErr)
		sendDPoPError("invalid_dpop_proof", "failed to compute jwk thumbprint: "+tpErr.Error())
		return types.ActionPause
	}
	if computedThumbprint != cnfJKT {
		proxywasm.LogWarnf("[DPoP] Binding mismatch: computed=%s expected=%s", computedThumbprint, cnfJKT)
		dpopAudit("deny", "DPOP_BINDING_MISMATCH", "cnf.jkt binding mismatch", method, path, proof.Payload.JTI, issuer, clientID)
		sendDPoPError("DPOP_BINDING_MISMATCH", "cnf.jkt binding mismatch")
		return types.ActionPause
	}
	proxywasm.LogInfof("[DPoP] Phase 4 PASS: cnf.jkt binding match confirmed")

	// Distributed JTI check (if configured as ispn)
	if ctx.config.ReplayCache.Type == "ispn" && ctx.config.ReplayCache.Ispn != nil && ctx.config.ReplayCache.Ispn.Endpoint != "" {
		ctx.pendingAccessToken = accessToken
		ctx.pendingProof = proof
		ctx.pendingMethod = method
		ctx.pendingURI = path
		ctx.pendingIssuer = issuer
		ctx.pendingClientID = clientID

		if dispatchErr := ctx.checkJTIDistributed(proof.Payload.JTI, computedThumbprint); dispatchErr == nil {
			return types.ActionPause
		} else {
			proxywasm.LogWarnf("[DPoP] Infinispan dispatch failed: %v — triggering fallback", dispatchErr)
			rc := ctx.config.ReplayCache
			switch rc.Fallback {
			case "reject":
				proxywasm.LogWarnf("[DPoP] Replay cache fallback=reject — denying request")
				dpopAudit("deny", "server_error", "replay cache unavailable", method, path, proof.Payload.JTI, issuer, clientID)
				proxywasm.SendHttpResponse(503, [][2]string{{"Content-Type", "application/json"}},
					[]byte(`{"error":"server_error","error_description":"replay cache unavailable"}`), -1)
				return types.ActionPause
			case "bypass":
				proxywasm.LogWarnf("[DPoP] Replay cache fallback=bypass — allowing without distributed check")
			default: // "memory" — local check already passed
				proxywasm.LogWarnf("[DPoP] Replay cache fallback=memory — local check already passed")
			}
		}
	}

	// ===== Header Conversion: DPoP → Bearer =====
	proxywasm.ReplaceHttpRequestHeader("authorization", "Bearer "+accessToken)
	proxywasm.RemoveHttpRequestHeader("dpop")
	if ctx.config.SendThumbprintHeader {
		proxywasm.AddHttpRequestHeader("DPoP-Thumbprint", computedThumbprint)
	}

	proxywasm.LogInfof("[DPoP] ALL PHASES PASSED - request proceeding with Bearer token")

	dpopAudit("allow", "", "", method, path, proof.Payload.JTI, issuer, clientID)
	return types.ActionContinue
}

func sendDeny(statusCode uint32, body string) {
	proxywasm.SendHttpResponse(statusCode, [][2]string{
		{"Content-Type", "application/json"},
	}, []byte(body), -1)
}

func sendDPoPError(errCode, desc string) {

	body := fmt.Sprintf(`{"error":"%s","error_description":"%s"}`, errCode, desc)
	proxywasm.SendHttpResponse(401, [][2]string{
		{"Content-Type", "application/json"},
		{"WWW-Authenticate", fmt.Sprintf(`DPoP error="%s", error_description="%s"`, errCode, desc)},
	}, []byte(body), -1)
}

// dpopAudit emits a single structured JSON log per DPoP decision (allow/deny).
func dpopAudit(result, errCode, desc, method, uri, jti, issuer, clientID string) {
	traceIDBytes, err := proxywasm.GetProperty([]string{"opentelemetry_trace_id"})
	traceID := ""
	if err == nil && len(traceIDBytes) > 0 {
		traceID = string(traceIDBytes)
	}

	proxywasm.LogWarnf("[DPoP-Audit] {\"result\":\"%s\",\"error\":\"%s\",\"desc\":\"%s\",\"method\":\"%s\",\"uri\":\"%s\",\"jti\":\"%s\",\"issuer\":\"%s\",\"client_id\":\"%s\",\"trace_id\":\"%s\"}",
		result, errCode, desc, method, uri, jti, issuer, clientID, traceID)
}
