import { createHash } from 'k6/crypto';
import encoding from 'k6/encoding';

// crypto.subtle is globally available in k6 ≥ 1.0 (WebCrypto API graduated)

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

function sha256Base64Url(str) {
  const hash = createHash('sha256');
  hash.update(str);
  const digest = hash.digest('binary');
  return encoding.b64encode(digest, 'rawurl');
}

function generateUuid() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
  bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant 10
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return (
    hex.slice(0, 8) + '-' + hex.slice(8, 12) + '-' +
    hex.slice(12, 16) + '-' + hex.slice(16, 20) + '-' + hex.slice(20)
  );
}

// ---------------------------------------------------------------------------
// Exported: generateEcKeyPair
// ---------------------------------------------------------------------------

export async function generateEcKeyPair() {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  );
  const privateKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey);
  const publicKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
  return { privateKeyJwk, publicKeyJwk };
}

// ---------------------------------------------------------------------------
// Exported: computeJwkThumbprint (sync) — RFC 7638
// ---------------------------------------------------------------------------

export function computeJwkThumbprint(pubJwk) {
  // Canonical JSON: members in lexicographic order, no whitespace
  // Must match lua/keymate-dpop.lua:139 and wasm/go/main.go:197
  const canonical = '{"crv":"' + pubJwk.crv + '","kty":"' + pubJwk.kty +
    '","x":"' + pubJwk.x + '","y":"' + pubJwk.y + '"}';
  return sha256Base64Url(canonical);
}

// ---------------------------------------------------------------------------
// Exported: createDpopProof (async) — RFC 9449
// ---------------------------------------------------------------------------

export async function createDpopProof(privateKeyJwk, publicKeyJwk, htm, htu, accessToken) {
  // Import private key for signing
  const privateKey = await crypto.subtle.importKey(
    'jwk',
    privateKeyJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );

  const header = {
    typ: 'dpop+jwt',
    alg: 'ES256',
    jwk: {
      kty: publicKeyJwk.kty,
      crv: publicKeyJwk.crv,
      x: publicKeyJwk.x,
      y: publicKeyJwk.y,
    },
  };

  const payload = {
    jti: generateUuid(),
    htm: htm,
    htu: htu,
    iat: Math.floor(Date.now() / 1000),
  };

  // Add ath claim for resource requests (when access token is provided)
  if (accessToken) {
    payload.ath = sha256Base64Url(accessToken);
  }

  const headerB64 = encoding.b64encode(JSON.stringify(header), 'rawurl');
  const payloadB64 = encoding.b64encode(JSON.stringify(payload), 'rawurl');
  const signingInput = headerB64 + '.' + payloadB64;

  // Convert signing input string to ArrayBuffer (k6 has no TextEncoder)
  const signingInputBytes = new Uint8Array(signingInput.length);
  for (let i = 0; i < signingInput.length; i++) {
    signingInputBytes[i] = signingInput.charCodeAt(i);
  }

  // Sign with ECDSA P-256 + SHA-256 (ES256)
  // WebCrypto returns IEEE P1363 format (64 bytes: 32r + 32s) — exactly what JWS ES256 expects
  const signatureBuffer = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    signingInputBytes.buffer,
  );

  const signatureB64 = encoding.b64encode(signatureBuffer, 'rawurl');
  return signingInput + '.' + signatureB64;
}

// ---------------------------------------------------------------------------
// Exported: createDpopProofWithJTI (async) — same as createDpopProof but
// accepts a custom JTI (for cross-plugin distributed replay tests)
// ---------------------------------------------------------------------------

export async function createDpopProofWithJTI(privateKeyJwk, publicKeyJwk, htm, htu, accessToken, customJti) {
  const privateKey = await crypto.subtle.importKey(
    'jwk',
    privateKeyJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );

  const header = {
    typ: 'dpop+jwt',
    alg: 'ES256',
    jwk: {
      kty: publicKeyJwk.kty,
      crv: publicKeyJwk.crv,
      x: publicKeyJwk.x,
      y: publicKeyJwk.y,
    },
  };

  const payload = {
    jti: customJti,
    htm: htm,
    htu: htu,
    iat: Math.floor(Date.now() / 1000),
  };

  if (accessToken) {
    payload.ath = sha256Base64Url(accessToken);
  }

  const headerB64 = encoding.b64encode(JSON.stringify(header), 'rawurl');
  const payloadB64 = encoding.b64encode(JSON.stringify(payload), 'rawurl');
  const signingInput = headerB64 + '.' + payloadB64;

  const signingInputBytes = new Uint8Array(signingInput.length);
  for (let i = 0; i < signingInput.length; i++) {
    signingInputBytes[i] = signingInput.charCodeAt(i);
  }

  const signatureBuffer = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    signingInputBytes.buffer,
  );

  const signatureB64 = encoding.b64encode(signatureBuffer, 'rawurl');
  return signingInput + '.' + signatureB64;
}

// ---------------------------------------------------------------------------
// Exported: generateUuid (sync) — for external JTI generation
// ---------------------------------------------------------------------------

export { generateUuid };

// ---------------------------------------------------------------------------
// Exported: createAlgNoneDpopProof (sync) — RFC §11.6 attack simulation
// ---------------------------------------------------------------------------

export function createAlgNoneDpopProof(publicKeyJwk, htm, htu, accessToken) {
  const header = {
    typ: 'dpop+jwt',
    alg: 'none',
    jwk: {
      kty: publicKeyJwk.kty,
      crv: publicKeyJwk.crv,
      x: publicKeyJwk.x,
      y: publicKeyJwk.y,
    },
  };

  const payload = {
    jti: generateUuid(),
    htm: htm,
    htu: htu,
    iat: Math.floor(Date.now() / 1000),
  };

  if (accessToken) {
    payload.ath = sha256Base64Url(accessToken);
  }

  const headerB64 = encoding.b64encode(JSON.stringify(header), 'rawurl');
  const payloadB64 = encoding.b64encode(JSON.stringify(payload), 'rawurl');

  // alg: none → empty signature segment
  return headerB64 + '.' + payloadB64 + '.';
}

// ---------------------------------------------------------------------------
// Exported: createDpopProofWithOptions (async) — flexible proof creation
// Supports: custom jti, iatOffset (seconds to subtract), custom alg header
// ---------------------------------------------------------------------------

export async function createDpopProofWithOptions(privateKeyJwk, publicKeyJwk, opts) {
  const { htm, htu, accessToken, jti, iatOffset = 0 } = opts;

  const privateKey = await crypto.subtle.importKey(
    'jwk',
    privateKeyJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );

  const header = {
    typ: 'dpop+jwt',
    alg: 'ES256',
    jwk: {
      kty: publicKeyJwk.kty,
      crv: publicKeyJwk.crv,
      x: publicKeyJwk.x,
      y: publicKeyJwk.y,
    },
  };

  const payload = {
    jti: jti || generateUuid(),
    htm: htm,
    htu: htu,
    iat: Math.floor(Date.now() / 1000) - iatOffset,
  };

  if (accessToken) {
    payload.ath = sha256Base64Url(accessToken);
  }

  const headerB64 = encoding.b64encode(JSON.stringify(header), 'rawurl');
  const payloadB64 = encoding.b64encode(JSON.stringify(payload), 'rawurl');
  const signingInput = headerB64 + '.' + payloadB64;

  const signingInputBytes = new Uint8Array(signingInput.length);
  for (let i = 0; i < signingInput.length; i++) {
    signingInputBytes[i] = signingInput.charCodeAt(i);
  }

  const signatureBuffer = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    signingInputBytes.buffer,
  );

  const signatureB64 = encoding.b64encode(signatureBuffer, 'rawurl');
  return signingInput + '.' + signatureB64;
}

// ---------------------------------------------------------------------------
// Exported: tamperSignature (sync) — flip last 2 chars of JWT/proof signature
// ---------------------------------------------------------------------------

export function tamperSignature(jwt) {
  const parts = jwt.split('.');
  const sig = parts[2];
  const flipped = sig.slice(0, -2) + (sig.slice(-2) === 'AA' ? 'BB' : 'AA');
  return parts[0] + '.' + parts[1] + '.' + flipped;
}

// ---------------------------------------------------------------------------
// Exported: decodeJwtPayload (sync) — no signature verification
// ---------------------------------------------------------------------------

export function decodeJwtPayload(token) {
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Invalid JWT: expected 3 parts, got ' + parts.length);
  }
  const payloadJson = encoding.b64decode(parts[1], 'rawurl', 's');
  return JSON.parse(payloadJson);
}
