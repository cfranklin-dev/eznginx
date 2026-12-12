<img src="admin/eznginx/static/logo.svg" alt="eznginx logo" width="120">

# eznginx

Set up secure NGINX reverse proxies from a web UI instead of hand-writing config,
with an optional login page in front of each app.

> **Public alpha: use at your own risk.** I make no guarantees about the security of this
> software. Read the [disclaimer](DISCLAIMER.md) before you put it in front of anything that matters.

## Getting started

**You need:**

- a Linux server (tested on Ubuntu 24.04) with `git` and `python3`
- [Docker Engine](https://docs.docker.com/engine/install/) with the Compose plugin, and a user in the `docker` group
- ports 80 and 443 free
- an authenticator app on your phone (two-factor sign-in is required)
- for HTTPS: a domain on Cloudflare

**On the server:**

```sh
git clone https://github.com/cfranklin-dev/eznginx.git
cd eznginx
./scripts/setup.sh                  # creates secrets/, .env and a Docker network
docker compose up -d --build
./scripts/updater.py --install      # optional: updates from the Settings page
docker compose logs admin | grep -A2 "setup token"
```

**On your computer:**

1. Open a tunnel: `ssh -L 8000:127.0.0.1:8000 you@your-server`
2. Go to <http://127.0.0.1:8000/setup>, enter the setup token and create your admin account.
3. Add a host under **Hosts** and press **Apply**. Your app is now proxied over HTTP.

Back up `secrets/credential_pepper`. Without it, stored Cloudflare tokens can't be decrypted.

## Using eznginx

### HTTPS certificates

Certificates come from Let's Encrypt through Cloudflare DNS.

1. **Settings:** set the ACME contact email. Start on **staging**.
2. **Certificates:** request one for the host's names, using a Cloudflare API token limited to
   that one zone (Zone → DNS → Edit, Zone → Zone → Read). You can store it encrypted under a
   passphrase.
3. **Hosts:** edit the host, choose "HTTPS, redirect HTTP to HTTPS", and apply.
4. Once that works, switch Settings to **production** and renew.

Renewal is never automatic. From 30 days before expiry, the next admin to log in is asked for each
zone's passphrase (or a one-time API token), so make sure someone logs in regularly.

### A login page in front of an app

1. **Settings → Login portal:** set the portal domain (for example `auth.example.com`) and the
   shared cookie domain (`example.com`).
2. **Certificates:** request one that covers the portal domain (`*.example.com` covers the
   portal and your apps).
3. **Users:** add portal users, and groups if you like.
4. **Hosts:** set the host's HTTPS to redirect, tick "Require sign-in", and apply.

### Connecting apps

- **Docker apps:** attach them to the external network `eznginx-apps`:
  ```yaml
  networks:
    default:
      name: eznginx-apps
      external: true
  ```
- **Services on the host:** nginx reaches them through the Docker bridge address (usually
  `172.17.0.1`, see `ip -br addr show docker0`), **not** the host's `127.0.0.1`. Make the service
  listen on that address. Avoid `0.0.0.0`: it would expose the app directly and bypass the login
  portal. If UFW is on, allow the Docker subnets:
  `sudo ufw allow from 172.16.0.0/12 to any port <port> proto tcp`.
- **Firewall:** ports published by Docker (80 and 443) bypass UFW. That's why the admin UI is
  published on `127.0.0.1` only.

### Updates

**Settings → Updates** checks the public repository, shows what's new, and installs it after you
confirm. It needs the updater service (`./scripts/updater.py --install`), because the containers have
no access to Docker.

Each update first saves the database, certificates, nginx releases, `secrets/` and `.env` to
`backups/`. If the new version doesn't build, start or become healthy, the previous version and its
data are restored automatically.

To undo an update that did succeed (this also undoes every change made in eznginx since):

```sh
systemctl --user stop eznginx-updater      # without --user if you installed eznginx as root
./scripts/updater.py --restore
systemctl --user start eznginx-updater
```

To update by hand: `git pull && ./scripts/setup.sh && docker compose up -d --build`.

### Backups

**Settings → Backup and restore** downloads the database and certificates (password required). Keep
`secrets/credential_pepper` separately: it isn't in that download.

## How it works

- **Two containers:** `nginx`, supervised by a small control agent, and `admin` (Flask + HTMX UI,
  login portal, scheduler). No container gets the Docker socket.
- **Safe changes:** every change is rendered into a new release, tested with `nginx -t`, applied, and
  rolled back if nginx doesn't come up healthy.
- **Upstreams:** Docker services, services on the host, or IP addresses.
- **Operations:** audit log, access-log viewer, backups, several admin accounts.

## Development

Use Python 3.12, the same as the container.

```sh
python3.12 -m venv --clear .venv
.venv/bin/pip install --require-hashes --no-deps -r requirements-dev.txt
.venv/bin/python -m pytest -q -m "not integration"    # fast suite
.venv/bin/python -m pytest -q -m integration          # real nginx -t, needs Docker
./scripts/get-pebble.sh                               # optional: enables the real ACME test
```

Dependencies are hash-locked: edit `admin/requirements.in` or `requirements-dev.in`, then run
`.venv/bin/python scripts/lock-requirements.py`.
