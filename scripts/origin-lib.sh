# Shared Origin API helpers for ADR-002.
# This file holds no token. Egress is https://api.cursor.com and https://origin.cursor.com.

origin_owner() {
  printf '%s\n' "${ORIGIN_OWNER:-chadwick-code}"
}

origin_repo_name() {
  printf '%s\n' "${ORIGIN_REPO_NAME:-enki-private}"
}

origin_git_remote() {
  printf 'https://origin.cursor.com/%s/%s.git\n' "$(origin_owner)" "$(origin_repo_name)"
}

origin_app_configured() {
  [[ -n "${ORIGIN_APP_PRIVATE_KEY:-}" && -n "${ORIGIN_APP_ID:-}" && -n "${ORIGIN_INSTALLATION_ID:-}" ]]
}

origin_b64url() {
  openssl base64 -A | tr '+/' '-_' | tr -d '='
}

origin_mint_token() {
  local now header claims signing_input signature app_jwt token
  now=$(date +%s)
  header=$(printf '{"alg":"EdDSA","kid":"%s","typ":"JWT"}' "$ORIGIN_APP_ID" | origin_b64url)
  claims=$(printf '{"iss":"%s","aud":"origin-apps","iat":%d,"exp":%d}' "$ORIGIN_APP_ID" "$now" "$((now + 900))" | origin_b64url)
  signing_input=$(mktemp)
  printf '%s.%s' "$header" "$claims" >"$signing_input"
  signature=$(openssl pkeyutl -sign -rawin -in "$signing_input" -inkey <(printf '%s\n' "$ORIGIN_APP_PRIVATE_KEY") | origin_b64url)
  rm -f "$signing_input"
  app_jwt="${header}.${claims}.${signature}"
  if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
    printf '::add-mask::%s\n' "$app_jwt" >&2
  fi
  token=$(curl -fsS -X POST -H "Authorization: Bearer ${app_jwt}" -H 'Content-Type: application/json' --data '{"scopes":["repository:checks:read","repository:contents:read","repository:contents:write","repository:pull_requests:read","repository:pull_requests:write"]}' "https://api.cursor.com/v1/origin/app/installations/${ORIGIN_INSTALLATION_ID}/access_tokens" | jq -er '.token')
  if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
    printf '::add-mask::%s\n' "$token" >&2
  fi
  printf '%s\n' "$token"
}
