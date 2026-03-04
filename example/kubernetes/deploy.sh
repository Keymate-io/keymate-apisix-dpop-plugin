#!/usr/bin/env bash
# Deploy DPoP plugin example to Kubernetes
# Usage: ./example/kubernetes/deploy.sh [--delete]
set -euo pipefail

NAMESPACE="dpop-example"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

# ── Delete mode ──────────────────────────────────────────────────────────────
if [[ "${1:-}" == "--delete" ]]; then
  echo "Deleting namespace $NAMESPACE..."
  kubectl delete namespace "$NAMESPACE" --ignore-not-found
  echo "Done."
  exit 0
fi

# ── Detect container runtime ─────────────────────────────────────────────────
if command -v nerdctl &>/dev/null; then
  RUNTIME="nerdctl"
elif command -v docker &>/dev/null; then
  RUNTIME="docker"
else
  echo "ERROR: No container runtime found. Install docker or nerdctl."
  exit 1
fi

# ── Pre-flight checks ───────────────────────────────────────────────────────
echo "=== DPoP Plugin — Kubernetes Deployment ==="
echo "Container runtime: $RUNTIME"

if ! kubectl cluster-info &>/dev/null; then
  echo "ERROR: kubectl cannot reach a cluster. Check your kubeconfig."
  exit 1
fi

# Check that the plugin image exists
if ! $RUNTIME image inspect keymate-dpop-plugin:latest &>/dev/null; then
  echo "Plugin image not found. Building..."
  $RUNTIME build -t keymate-dpop-plugin:latest "$ROOT_DIR"
fi

# ── 1. Create namespace & apply manifests ────────────────────────────────────
echo ""
echo "1/4  Applying manifests..."
kubectl apply -k "$SCRIPT_DIR"

# ── 2. Create ConfigMaps from files ─────────────────────────────────────────
echo "2/4  Creating ConfigMaps..."

kubectl -n "$NAMESPACE" create configmap apisix-config \
  --from-file=config.yaml="$ROOT_DIR/example/apisix/config.yaml" \
  --from-file=apisix.yaml="$ROOT_DIR/example/apisix/apisix.yaml" \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl -n "$NAMESPACE" create configmap keycloak-realm \
  --from-file=realm-export.json="$ROOT_DIR/example/keycloak/realm-export.json" \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl -n "$NAMESPACE" create configmap echoserver-config \
  --from-file=server.js="$ROOT_DIR/example/echoserver/server.js" \
  --dry-run=client -o yaml | kubectl apply -f -

# ── 3. Restart deployments to pick up ConfigMap changes ─────────────────────
echo "3/4  Restarting deployments..."
kubectl -n "$NAMESPACE" rollout restart deployment apisix keycloak echoserver

# ── 4. Wait for pods ────────────────────────────────────────────────────────
echo "4/4  Waiting for pods to be ready..."
kubectl -n "$NAMESPACE" wait --for=condition=ready pod --all --timeout=180s

echo ""
echo "=== Deployment complete ==="
echo ""
echo "Services:"
kubectl -n "$NAMESPACE" get pods -o wide
echo ""
echo "Next steps:"
echo "  # Port-forward APISIX and Keycloak"
echo "  kubectl -n $NAMESPACE port-forward svc/apisix 9080:9080 &"
echo "  kubectl -n $NAMESPACE port-forward svc/keycloak 8080:8080 &"
echo ""
echo "  # Run E2E tests"
echo "  cp .env.example .env.k6"
echo "  k6 run k6/dpop-e2e.js"
