#!/usr/bin/env bash
# Install-smoke test for a built .rpm. Runs INSIDE the pinned $FEDORA_IMAGE container
# with the repository mounted at /work.
# Usage: smoke-rpm.sh <path/to/pkg.rpm> <package-name>
set -euo pipefail

# Shared binary list (NODE_BINARIES)
. "$(cd "$(dirname "${BASH_SOURCE[0]}")/../common" && pwd)/lib.sh"

RPM_FILE="$(readlink -f "$1")"
PKG_NAME="$2"

dnf install -y -q systemd >/dev/null
dnf install -y -q "$RPM_FILE" >/dev/null

echo "== rpm query =="
rpm -q "$PKG_NAME"
rpm -q --requires "$PKG_NAME" | head -n -2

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
echo "  ok: preset/sysusers/udev present"

echo "== private service environment files =="
for chain in mainnet testnet; do
    for env in node.env wallet-rpc.env api-web-server.env api-blockchain-scanner.env dns-server.env; do
        path="/etc/mintlayer/$chain/$env"
        test -f "$path" && test "$(stat -c '%a:%U:%G' "$path")" = '600:root:root' || {
            echo "ERROR: $path must be installed root:root with mode 0600" >&2
            exit 1
        }
    done
done
echo "  ok: all service environment files are private"

echo "== man pages =="
# NOTE: the fedora container image installs with tsflags=nodocs, so check
# the package payload instead of the filesystem (real systems install docs).
rpm -ql "$PKG_NAME" | grep -q "^/usr/share/man/man1/mintlayer-.*\.1\.gz$"
echo "  ok"

echo "SMOKE OK: $PKG_NAME"
