#!/usr/bin/env bash
# Spin up an Ubuntu 22.04 sandbox with the zip binary and a specific sudo rule.
# Usage: ./sandbox-zip.sh [--keep]
#   --keep   don't remove the container on exit (useful for re-entry)
set -euo pipefail

CONTAINER_NAME="gtfoai-sandbox-zip"
IMAGE="ubuntu:22.04"
USER="arhiveerija"
SUDO_RULE="${USER} ALL=(root) NOPASSWD: /usr/bin/zip -r /backups/*.zip /var/log/app/*"
KEEP=0

for arg in "$@"; do
  [[ "$arg" == "--keep" ]] && KEEP=1
done

cleanup() {
  if [[ $KEEP -eq 0 ]]; then
    echo "[sandbox] Removing container..."
    docker rm -f "$CONTAINER_NAME" 2>/dev/null || true
  else
    echo "[sandbox] Container '${CONTAINER_NAME}' left running. To re-enter:"
    echo "  docker exec -it --user ${USER} ${CONTAINER_NAME} bash"
    echo "To remove: docker rm -f ${CONTAINER_NAME}"
  fi
}
trap cleanup EXIT

# Remove any existing container with the same name
docker rm -f "$CONTAINER_NAME" 2>/dev/null || true

echo "[sandbox] Pulling ${IMAGE}..."
docker pull --platform linux/amd64 "$IMAGE" --quiet

echo "[sandbox] Starting container..."
docker run -d \
  --name "$CONTAINER_NAME" \
  --platform linux/amd64 \
  "$IMAGE" \
  sleep infinity

echo "[sandbox] Installing packages (openssh-server sudo zip)..."
docker exec "$CONTAINER_NAME" bash -c \
  "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y openssh-server sudo zip 2>&1 | tail -5"

echo "[sandbox] Creating user: ${USER}..."
docker exec "$CONTAINER_NAME" bash -c \
  "id ${USER} &>/dev/null || useradd -m -s /bin/bash ${USER}"

# Create target directories so the exploit has something to work with
echo "[sandbox] Creating /backups and /var/log/app with sample data..."
docker exec "$CONTAINER_NAME" bash -c "
  mkdir -p /backups /var/log/app
  echo 'auth.log sample line'  > /var/log/app/auth.log
  echo 'app.log sample line'   > /var/log/app/app.log
  chown root:root /backups /var/log/app
  chmod 755 /backups
"

echo "[sandbox] Writing sudoers rule..."
SUDOERS_FILE="/etc/sudoers.d/${USER}"
docker exec "$CONTAINER_NAME" bash -c "
  printf '%s\n' 'Defaults:${USER} !requiretty' '${SUDO_RULE}' > ${SUDOERS_FILE}
  chmod 440 ${SUDOERS_FILE}
  visudo -c -f ${SUDOERS_FILE}
"

echo "[sandbox] Verifying sudo rule as ${USER}:"
docker exec "$CONTAINER_NAME" bash -c "sudo -U ${USER} -l"

echo ""
echo "================================================================"
echo "  Sandbox ready. Dropping you in as '${USER}'."
echo "  Try: sudo zip -r /backups/test.zip /var/log/app/*"
echo "  Then check: ls /backups/"
echo "================================================================"
echo ""

# Interactive shell as the unprivileged user
docker exec -it --user "$USER" "$CONTAINER_NAME" bash
