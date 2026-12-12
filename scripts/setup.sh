#!/bin/sh
# eznginx first-time setup: creates secrets and the shared apps network.
# Safe to run again: existing secrets are never overwritten.
set -eu
cd "$(dirname "$0")/.."

umask 077
mkdir -p secrets
chmod 700 secrets

for name in agent_token app_secret_key credential_pepper updater_token; do
    file="secrets/$name"
    if [ -s "$file" ]; then
        echo "kept     $file (already exists)"
    else
        head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$file"
        # Readable inside the containers (they run as different users); the
        # secrets/ directory itself stays private to you on the host.
        chmod 644 "$file"
        echo "created  $file"
    fi
done

if command -v docker >/dev/null 2>&1; then
    if docker network inspect eznginx-apps >/dev/null 2>&1; then
        echo "kept     docker network eznginx-apps (already exists)"
    else
        docker network create eznginx-apps >/dev/null
        echo "created  docker network eznginx-apps"
    fi
else
    echo "warning: docker not found; create the network later with: docker network create eznginx-apps" >&2
fi

if [ ! -f .env ] && [ -f .env.example ]; then
    cp .env.example .env
    echo "created  .env (from .env.example)"
fi

cat <<'EOF'

IMPORTANT: back up secrets/credential_pepper somewhere safe.
Without it, stored Cloudflare tokens cannot be decrypted, even with the right passphrase
(you can still renew by entering a new API token).

Next: docker compose up -d --build
EOF
