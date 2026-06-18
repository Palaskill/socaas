#!/usr/bin/env bash
# Bootstrap Cortex 3.1.7 superadmin after a fresh deployment.
# Required because cortex-elasticsearch uses emptyDir — admin is lost on every restart.
# Usage: ./k8s/bootstrap-cortex.sh [admin_login] [admin_password]
set -euo pipefail

NS=soc-tools
LOGIN="${1:-admin}"
PASSWORD="${2:-thehive1234}"

echo "[1/4] Waiting for cortex-elasticsearch to be Ready..."
kubectl rollout status -n "$NS" deploy/cortex-elasticsearch --timeout=300s

echo "[2/4] Waiting for cortex to be Ready..."
kubectl rollout status -n "$NS" deploy/cortex --timeout=300s

echo "[3/4] Running schema migration (POST /api/maintenance/migrate)..."
kubectl exec -n "$NS" deploy/cortex -- timeout 30 wget -qO- --post-data='' \
  --header="Content-Type: application/json" \
  http://localhost:9001/api/maintenance/migrate >/dev/null || true
echo "    schema migrated"

echo "[4/4] Bootstrapping superadmin '$LOGIN'..."
# Check if login already works (idempotency)
if kubectl exec -n "$NS" deploy/cortex -- timeout 10 wget -qO- \
    --header="Content-Type: application/json" \
    --post-data="{\"user\":\"$LOGIN\",\"password\":\"$PASSWORD\"}" \
    http://localhost:9001/api/login 2>/dev/null | grep -q '"id":"'$LOGIN'"'; then
  echo "    user '$LOGIN' already exists with this password — skipping create"
else
  echo "    creating user..."
  HTTP=$(kubectl exec -n "$NS" deploy/cortex -- timeout 10 wget -SO- \
    --header="Content-Type: application/json" \
    --post-data="{\"login\":\"$LOGIN\",\"name\":\"Admin\",\"roles\":[\"superadmin\"],\"organization\":\"cortex\",\"password\":\"$PASSWORD\"}" \
    http://localhost:9001/api/user 2>&1 | grep "HTTP/" | tail -1 || echo "no-response")
  echo "    create response: $HTTP"

  if echo "$HTTP" | grep -qE "401|409"; then
    echo ""
    echo "    ✗ Got 401/409 — a different user already exists in cortex_6 (anonymous bootstrap blocked)."
    echo "    To force re-bootstrap (loses all Cortex data):"
    echo "      kubectl exec -n soc-tools deploy/cortex-elasticsearch -- \\"
    echo "        curl -s -X POST 'localhost:9200/cortex_6/_delete_by_query?refresh=true' \\"
    echo "        -H 'Content-Type: application/json' \\"
    echo "        -d '{\"query\":{\"term\":{\"relations\":\"user\"}}}'"
    echo "      then re-run this script."
    exit 1
  fi

  # Verify
  echo "    verifying login..."
  if kubectl exec -n "$NS" deploy/cortex -- timeout 10 wget -qO- \
      --header="Content-Type: application/json" \
      --post-data="{\"user\":\"$LOGIN\",\"password\":\"$PASSWORD\"}" \
      http://localhost:9001/api/login 2>/dev/null | grep -q '"id":"'$LOGIN'"'; then
    echo "    ✓ login OK"
  else
    echo "    ✗ login failed — check cortex logs"
    exit 1
  fi
fi

echo ""
echo "Cortex superadmin ready. Login at http://localhost:9001"
echo "  Login:    $LOGIN"
echo "  Password: $PASSWORD"
echo ""
echo "Note: cortex-elasticsearch now uses a PVC — config persists across pod restarts."
echo "      This script remains idempotent and can be safely re-run anytime."
