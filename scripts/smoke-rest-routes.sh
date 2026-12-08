#!/usr/bin/env bash
set -Eeuo pipefail

BASE_URL="${1:-http://127.0.0.1:3000}"
BASE_URL="${BASE_URL%/}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

request() {
  local method="$1" path="$2" body="${3:-}"
  if [[ -n "$body" ]]; then
    curl -sS -m 15 -D "$TMP_DIR/headers" -o "$TMP_DIR/body" \
      -X "$method" -H 'Content-Type: application/json' \
      --data "$body" "$BASE_URL$path"
  else
    curl -sS -m 15 -D "$TMP_DIR/headers" -o "$TMP_DIR/body" \
      -X "$method" -H 'Accept: application/json' "$BASE_URL$path"
  fi
  awk 'NR==1 { print $2; exit }' "$TMP_DIR/headers"
}

assert_route() {
  local label="$1" method="$2" path="$3" body="${4:-}"
  local status
  status="$(request "$method" "$path" "$body")"
  echo "$label: HTTP $status"
  if [[ "$status" == "404" ]] && grep -q 'Cannot \(GET\|POST\|OPTIONS\)' "$TMP_DIR/body"; then
    echo "ERRO: rota ausente no processo publicado: $method $path" >&2
    cat "$TMP_DIR/body" >&2
    exit 1
  fi
  if [[ "$status" == "404" ]] && ! grep -q 'application/json' "$TMP_DIR/headers"; then
    echo "ERRO: resposta 404 não é do contrato JSON da API: $method $path" >&2
    cat "$TMP_DIR/body" >&2
    exit 1
  fi
}

health_status="$(request GET /api/health)"
echo "health: HTTP $health_status"
[[ "$health_status" == "200" ]] || { cat "$TMP_DIR/body" >&2; exit 1; }

assert_route "license validate" POST \
  /api/v1/apps/cyber-plague/licenses/validate \
  '{"key":"","hwid":"diagnostic-hwid"}'
assert_route "app settings" GET /api/v1/config/app-settings
assert_route "payment plans" GET /api/v1/apps/cyber-plague/payments/plans

echo "SMOKE REST: OK — processo responde às rotas /api/v1; erros de banco/auth são aceitáveis, rota ausente não."
