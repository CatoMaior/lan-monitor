#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="$SCRIPT_DIR/.env"
ENV_EXAMPLE="$SCRIPT_DIR/.env.example"
CONTAINER_NAME="lan-monitor"

NEW_USER=""
NO_RESTART=0

usage() {
  cat <<USAGE
Usage: ./set-password.sh [OPTIONS]

Securely sets or rotates the login password for lan-monitor.
Updates .env (mode 600), revokes active sessions, and restarts the container.

Options:
  -u, --user <username>   Also update AUTH_USERNAME in .env
      --no-restart        Update .env only (do not revoke sessions or restart)
  -h, --help              Show this help message
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    -u|--user)
      if [ $# -lt 2 ] || [ -z "$2" ]; then
        echo "Error: $1 requires a non-empty username." >&2
        exit 1
      fi
      NEW_USER="$2"
      shift 2
      ;;
    --no-restart)
      NO_RESTART=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

# Ensure .env exists
if [ ! -f "$ENV_FILE" ]; then
  if [ -f "$ENV_EXAMPLE" ]; then
    cp "$ENV_EXAMPLE" "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    echo "Created $ENV_FILE from .env.example (mode 600)."
  else
    touch "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    echo "Created $ENV_FILE (mode 600)."
  fi
fi

# Generate PBKDF2-SHA256 hash securely
if command -v python3 >/dev/null 2>&1 && [ -f "$SCRIPT_DIR/lan_monitor.py" ]; then
  HASH="$(python3 "$SCRIPT_DIR/lan_monitor.py" hash-password)"
elif command -v docker >/dev/null 2>&1 && docker ps --format "{{.Names}}" | grep -qx "$CONTAINER_NAME"; then
  if [ -t 0 ]; then
    HASH="$(docker exec -it "$CONTAINER_NAME" lan-passwd | tr -d "\r")"
  else
    HASH="$(docker exec -i "$CONTAINER_NAME" lan-passwd | tr -d "\r")"
  fi
else
  echo "Error: need python3 on host (or a running $CONTAINER_NAME container) to hash the password." >&2
  exit 1
fi

case "$HASH" in
  pbkdf2_sha256:*)
    ;;
  *)
    echo "Error: failed to generate valid password hash." >&2
    exit 1
    ;;
esac

# Safely upsert key=value without quotes (compatible with docker-compose v1 and v2)
upsert_env() {
  local key="$1"
  local val="$2"
  local tmp
  tmp="$(mktemp "$SCRIPT_DIR/.env.tmp.XXXXXX")"
  local found=0
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      "${key}="*)
        printf "%s=%s\n" "$key" "$val" >> "$tmp"
        found=1
        ;;
      *)
        printf "%s\n" "$line" >> "$tmp"
        ;;
    esac
  done < "$ENV_FILE"
  if [ "$found" -eq 0 ]; then
    printf "%s=%s\n" "$key" "$val" >> "$tmp"
  fi
  chmod 600 "$tmp"
  mv "$tmp" "$ENV_FILE"
}

upsert_env "AUTH_PASSWORD_HASH" "$HASH"
if [ -n "$NEW_USER" ]; then
  upsert_env "AUTH_USERNAME" "$NEW_USER"
fi
chmod 600 "$ENV_FILE"

echo "Updated credentials in $ENV_FILE (mode 600)."

if [ "$NO_RESTART" -eq 1 ]; then
  echo "Skipping session revocation and container restart (--no-restart)."
  exit 0
fi

if command -v docker >/dev/null 2>&1 && docker ps --format "{{.Names}}" | grep -qx "$CONTAINER_NAME"; then
  echo "Revoking active sessions..."
  docker exec "$CONTAINER_NAME" python3 /app/lan_monitor.py revoke-sessions || true

  echo "Reloading $CONTAINER_NAME container..."
  if docker compose version >/dev/null 2>&1; then
    (cd "$SCRIPT_DIR" && docker compose up -d)
  elif command -v docker-compose >/dev/null 2>&1; then
    (cd "$SCRIPT_DIR" && docker-compose up -d)
  else
    echo "Warning: neither docker compose nor docker-compose found; restart the container manually." >&2
    exit 1
  fi
  echo "Done. New password is now active."
else
  echo "Container $CONTAINER_NAME is not running."
  echo "Start it with: docker-compose up -d --build"
fi
