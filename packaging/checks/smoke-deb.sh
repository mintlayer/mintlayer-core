#!/usr/bin/env bash
# Install-smoke test for a built .deb. Runs INSIDE a debian:12 container with
# the repository (or at least packaging/) mounted at /work.
# Usage: smoke-deb.sh <path/to/pkg.deb> <package-name> node
set -euo pipefail

# Shared binary list (NODE_BINARIES)
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../common" && pwd)/lib.sh"

DEB_FILE="$(readlink -f "$1")"  # apt requires an unambiguous path
PKG_NAME="$2"
KIND="$3"
[ "$KIND" = node ] || { echo "invalid kind: $KIND (expected node)" >&2; exit 2; }

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq

apt-get install -y -qq systemd >/dev/null 2>&1 || true
apt-get install -y -qq "$DEB_FILE" >/dev/null

echo "== dpkg status =="
dpkg -s "$PKG_NAME" | grep -E "^(Status|Version|Depends):"

echo "== system user =="
id mintlayer

echo "== binaries =="
for bin in "${NODE_BINARIES[@]}"; do
    test -x "/usr/bin/mintlayer-$bin"
    "/usr/bin/mintlayer-$bin" --help >/dev/null 2>&1
    echo "  ok: mintlayer-$bin --help"
done

echo "== systemd units =="
shopt -s nullglob
units=(/usr/lib/systemd/system/mintlayer-*.service)
shopt -u nullglob
[ ${#units[@]} -gt 0 ] || { echo "ERROR: no mintlayer units installed" >&2; exit 1; }
for unit in "${units[@]}"; do
    systemd-analyze verify "$unit"
    echo "  ok: $(basename "$unit")"
done
test -f /usr/lib/systemd/system-preset/90-mintlayer.preset
grep -q "enable mintlayer-node@mainnet.service" \
    /usr/lib/systemd/system-preset/90-mintlayer.preset
test -f /usr/lib/sysusers.d/mintlayer.conf
test -f /usr/lib/udev/rules.d/51-mintlayer.rules
test -f /etc/mintlayer/mainnet/node.env
test -f /etc/mintlayer/testnet/node.env
echo "  ok: preset/sysusers/udev/conffiles present"

echo "== man pages =="
ls /usr/share/man/man1/mintlayer-*.1.gz >/dev/null
echo "  ok"

echo "SMOKE OK: $PKG_NAME ($KIND)"
