#!/bin/sh
# Download Pebble (Let's Encrypt's test ACME server) and its DNS test server into .pebble/
# so admin/tests/test_acme_pebble.py can run the real ACME client end to end.
set -eu
cd "$(dirname "$0")/.."

VERSION="${PEBBLE_VERSION:-v2.10.3}"
case "$(uname -s)" in Darwin) os=darwin ;; Linux) os=linux ;; *) echo "unsupported OS" >&2; exit 1 ;; esac
case "$(uname -m)" in arm64|aarch64) arch=arm64 ;; x86_64|amd64) arch=amd64 ;; *) echo "unsupported CPU" >&2; exit 1 ;; esac

dest=.pebble
mkdir -p "$dest"
base="https://github.com/letsencrypt/pebble/releases/download/$VERSION"
raw="https://raw.githubusercontent.com/letsencrypt/pebble/$VERSION/test/certs"

for tool in pebble pebble-challtestsrv; do
    tmp=$(mktemp -d)
    curl -fsSL "$base/$tool-$os-$arch.tar.gz" -o "$tmp/$tool.tar.gz"
    tar -xzf "$tmp/$tool.tar.gz" -C "$tmp"
    find "$tmp" -type f -name "$tool" -exec mv {} "$dest/$tool" \;
    chmod +x "$dest/$tool"
    rm -rf "$tmp"
done
curl -fsSL "$raw/localhost/cert.pem" -o "$dest/cert.pem"
curl -fsSL "$raw/localhost/key.pem" -o "$dest/key.pem"
curl -fsSL "$raw/pebble.minica.pem" -o "$dest/pebble.minica.pem"
echo "Pebble $VERSION installed in $dest/"
