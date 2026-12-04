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

# Origin App JWTs are Ed25519. The signing key is an Ed25519 PKCS#8 PEM.
# Header and claims match the App JWT reference:
#   {"alg":"EdDSA","kid":"<app id>","typ":"JWT"}
#   {"iss":"<app id>","aud":"origin-apps","iat":<unix>,"exp":<unix>}
# exp is about five minutes. The installation token never outlives this JWT.
origin_require_ed25519() {
  local info
  info=$(
    openssl pkey -in <(printf '%s\n' "$ORIGIN_APP_PRIVATE_KEY") -pubout 2>/dev/null \
      | openssl pkey -pubin -text -noout 2>/dev/null || true
  )
  case "$info" in
    *ED25519*) ;;
    *)
      printf 'ORIGIN_APP_PRIVATE_KEY must be an Ed25519 PKCS#8 PEM. The JWT algorithm is EdDSA.\n' >&2
      exit 1
      ;;
  esac
}

origin_mint_review_token() {
  origin_mint_scoped '["repository:pull_requests:read","repository:pull_requests:reviews:read"]'
}

origin_mint_token() {
  origin_mint_scoped '["repository:checks:read","repository:contents:read","repository:contents:write","repository:pull_requests:read","repository:pull_requests:write"]'
}

origin_mint_scoped() {
  local scopes="$1"
  local now header claims signing_input signature app_jwt token
  origin_require_ed25519
  now=$(date +%s)
  header=$(printf '{"alg":"EdDSA","kid":"%s","typ":"JWT"}' "$ORIGIN_APP_ID" | origin_b64url)
  claims=$(printf '{"iss":"%s","aud":"origin-apps","iat":%d,"exp":%d}' "$ORIGIN_APP_ID" "$now" "$((now + 300))" | origin_b64url)
  signing_input=$(mktemp)
  printf '%s.%s' "$header" "$claims" >"$signing_input"
  # Ed25519 signs the raw ASCII "header.payload" bytes. Do not hash them with SHA-256 first.
  signature=$(openssl pkeyutl -sign -rawin -in "$signing_input" -inkey <(printf '%s\n' "$ORIGIN_APP_PRIVATE_KEY") | origin_b64url)
  rm -f "$signing_input"
  app_jwt="${header}.${claims}.${signature}"
  if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
    printf '::add-mask::%s\n' "$app_jwt" >&2
  fi
  token=$(curl -fsS -X POST -H "Authorization: Bearer ${app_jwt}" -H 'Content-Type: application/json' --data "$(jq -cn --argjson scopes "$scopes" '{scopes:$scopes}')" "https://api.cursor.com/v1/origin/app/installations/${ORIGIN_INSTALLATION_ID}/access_tokens" | jq -er '.token')
  if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
    printf '::add-mask::%s\n' "$token" >&2
  fi
  printf '%s\n' "$token"
}
