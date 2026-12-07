#!/usr/bin/env bash
# Read the air-gap bundle and confirm it cannot route off-host.
# This script does not start Docker, pull an image, or open a socket.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compose="${root}/deploy/docker-compose.airgap.yml"
brand="${root}/proto/src/brand.rs"
server_dockerfile="${root}/deploy/Dockerfile.server"
relay_dockerfile="${root}/deploy/Dockerfile.relay"

die() {
  printf '%s\n' "$1" >&2
  exit 1
}

require_file() {
  if [[ ! -f "$1" ]]; then
    die "missing $1"
  fi
}

require_file "$compose"
require_file "$brand"
require_file "$server_dockerfile"
require_file "$relay_dockerfile"

prefix="$(sed -n 's/^pub const CLI_PREFIX: &str = "\([A-Za-z0-9-]*\)";$/\1/p' "$brand")"
if [[ -z "$prefix" || "$prefix" == "root" ]]; then
  die "CLI_PREFIX in proto/src/brand.rs is missing or unusable"
fi
# Public CLI_PREFIX is the brand token. The Unix account and the database
# role stay enki so an air-gap bundle does not rename its service account.
service_account="enki"

compose_text="$(<"$compose")"
if [[ "$compose_text" != *"internal: true"* ]]; then
  die "airgap network must set internal: true"
fi
if [[ "$compose_text" == *"internal: false"* ]]; then
  die "airgap network must not set internal: false"
fi
if [[ "$compose_text" == *"network_mode:"* ]]; then
  die "compose must not set network_mode"
fi
if [[ "$compose_text" == *"tmpfs:"* ]]; then
  die "postgres data must not use tmpfs"
fi
if [[ "$compose_text" != *"postgres-data:/var/lib/postgresql/data"* ]]; then
  die "postgres data must live on the named volume postgres-data"
fi
if ! grep -E -q '^[[:space:]]*postgres-data:[[:space:]]*$' "$compose"; then
  die "postgres-data volume must be declared"
fi

user_default="POSTGRES_USER: \${ENKI_POSTGRES_USER:-${service_account}}"
db_default="POSTGRES_DB: \${ENKI_POSTGRES_DB:-${service_account}}"
if [[ "$compose_text" != *"$user_default"* ]]; then
  die "postgres user default must stay the ${service_account} service account"
fi
if [[ "$compose_text" != *"$db_default"* ]]; then
  die "postgres database default must stay the ${service_account} service account"
fi

published="$(grep -E -n -- '- "[^"]*:[0-9]+:[0-9]+"' "$compose" || true)"
if [[ -z "$published" ]]; then
  die "postgres must publish a loopback port"
fi
unbound="$(printf '%s\n' "$published" | grep -v -F '127.0.0.1:' || true)"
if [[ -n "$unbound" ]]; then
  die "published port is not loopback-only: ${unbound}"
fi

check_user() {
  local file="$1"
  local last=""
  local line
  while IFS= read -r line; do
    case "$line" in
      "USER "*)
        last="$line"
        ;;
    esac
  done <"$file"
  if [[ "$last" != "USER ${service_account}" ]]; then
    die "$file must set USER ${service_account} and must not run as root"
  fi
}

check_user "$server_dockerfile"
check_user "$relay_dockerfile"

printf 'airgap smoke: ok\n'
printf 'network: internal\n'
printf 'cli_prefix: %s\n' "$prefix"
printf 'user: %s\n' "$service_account"
printf 'bind: 127.0.0.1\n'
printf 'postgres_volume: postgres-data\n'
