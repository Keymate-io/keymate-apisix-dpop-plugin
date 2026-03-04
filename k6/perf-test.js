import http from 'k6/http';
import { check } from 'k6';
import {
  generateEcKeyPair,
  createDpopProof,
} from './helpers/dpop.js';

// ---------------------------------------------------------------------------
// 1. Load Test Configuration
// ---------------------------------------------------------------------------

const PROTOCOL        = __ENV.PROTOCOL        || 'https';
const KEYCLOAK_HOST   = __ENV.KEYCLOAK_HOST   || 'auth.example.com';
const API_HOST        = __ENV.API_HOST        || 'api.example.com';
const REALM           = __ENV.REALM           || 'example-realm';
const CLIENT_ID       = __ENV.CLIENT_ID       || 'example-client';
const CLIENT_SECRET   = __ENV.CLIENT_SECRET   || 'your-client-secret';
const USERNAME        = __ENV.USERNAME        || 'testuser';
const PASSWORD        = __ENV.PASSWORD        || 'your-password';

const TOKEN_ENDPOINT  = `${PROTOCOL}://${KEYCLOAK_HOST}/realms/${REALM}/protocol/openid-connect/token`;
const API_URL         = __ENV.TARGET_URL || `${PROTOCOL}://${API_HOST}/dpop/lua/base`;

export const options = {
  stages: [
    { duration: '30s', target: 20 },   // Ramp-up to 20 VUs
    { duration: '2m',  target: 100 },  // Sustain 100 VUs
    { duration: '30s', target: 0 },    // Ramp-down
  ],
  thresholds: {
    http_req_duration: ['p(98)<500'],   // 98th percentile < 500ms
    http_req_failed: ['rate<0.01'],    // Error rate < 1%
  },
};

// ---------------------------------------------------------------------------
// 2. Setup: Acquire token once
// ---------------------------------------------------------------------------
export async function setup() {
  const { privateKeyJwk, publicKeyJwk } = await generateEcKeyPair();

  const tokenProof = await createDpopProof(privateKeyJwk, publicKeyJwk, 'POST', TOKEN_ENDPOINT);

  const res = http.post(TOKEN_ENDPOINT, {
    grant_type: 'password',
    client_id: CLIENT_ID,
    client_secret: CLIENT_SECRET,
    username: USERNAME,
    password: PASSWORD,
  }, {
    headers: { 'DPoP': tokenProof },
  });

  const body = res.json();
  const accessToken = body.access_token;
  if (!accessToken) {
    console.error(`Token response (${res.status}): ${JSON.stringify(body)}`);
    throw new Error('Failed to acquire token. Check credentials and endpoint.');
  }

  return { privateKeyJwk, publicKeyJwk, accessToken };
}

// ---------------------------------------------------------------------------
// 3. Main loop: Send requests at max rate
// ---------------------------------------------------------------------------
export default async function (data) {
  // Sign a fresh DPoP proof per request (required to avoid JTI replay rejection)
  const proof = await createDpopProof(
    data.privateKeyJwk,
    data.publicKeyJwk,
    'GET',
    API_URL,
    data.accessToken
  );

  const res = http.get(API_URL, {
    headers: {
      'Authorization': `DPoP ${data.accessToken}`,
      'DPoP': proof,
    },
  });

  check(res, {
    'status is 200': (r) => r.status === 200,
  });
}