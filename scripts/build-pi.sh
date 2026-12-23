#!/usr/bin/env bash
# Builds the Orange Pi and OpenWrt bundles on your Mac, plus the hub.
# These are unsigned: releases are built and signed by
# GitHub CI (.github/workflows/release.yml), which runs this same script.
# Needs: Rust targets armv7-unknown-linux-musleabihf and x86_64-unknown-linux-musl,
# zig, cargo-zigbuild.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
# macOS tar would otherwise add ._ resource-fork files to the bundles.
export COPYFILE_DISABLE=1

TARGET=armv7-unknown-linux-musleabihf
# CI skips them: they run on the Mac before a release is tagged.
[[ "${SKIP_TESTS:-}" == 1 ]] || cargo test --quiet
# --locked: build exactly the dependencies in Cargo.lock.
cargo zigbuild --locked --release --target "$TARGET"

OUT=dist/pisowifi
rm -rf dist && mkdir -p "$OUT"
cp "target/$TARGET/release/pisowifi" "$OUT/"
cp deploy/preflight.sh deploy/install.sh deploy/uninstall.sh deploy/pisowifi.service deploy/pisowifi-update.service \
  deploy/pisowifi-update.path deploy/dnsmasq-pisowifi.conf deploy/config.example.toml README.md "$OUT/"
chmod +x "$OUT"/*.sh "$OUT/pisowifi"
(cd dist && tar czf pisowifi-armv7.tar.gz pisowifi && shasum -a 256 pisowifi-armv7.tar.gz > pisowifi-armv7.tar.gz.sha256)

# Hub for a regular cloud server (x86_64 Linux).
HUB_TARGET=x86_64-unknown-linux-musl
cargo zigbuild --locked --release --target "$HUB_TARGET"
HUB=dist/pisowifi-hub
mkdir -p "$HUB"
cp "target/$HUB_TARGET/release/pisowifi" "$HUB/"
cp deploy/install-hub.sh deploy/hub.example.toml deploy/pisowifi-hub.service deploy/pisowifi-hub-update.service \
  deploy/pisowifi-hub-autoupdate.service deploy/pisowifi-hub-autoupdate.timer deploy/Caddyfile README.md "$HUB/"
chmod +x "$HUB/install-hub.sh" "$HUB/pisowifi"
(cd dist && tar czf pisowifi-hub-x86_64.tar.gz pisowifi-hub && shasum -a 256 pisowifi-hub-x86_64.tar.gz > pisowifi-hub-x86_64.tar.gz.sha256)

package_openwrt() {
  local target="$1" arch="$2" out="dist/pisowifi-openwrt-$2"
  mkdir -p "$out"
  cp "target/$target/release/pisowifi" "$out/"
  cp deploy/openwrt/install.sh deploy/openwrt/restore.sh deploy/openwrt/pisowifi.init \
    deploy/openwrt/config.example.toml "$out/"
  cp release-key.pub docs/OPENWRT.md "$out/"
  chmod 0755 "$out/pisowifi" "$out/install.sh" "$out/restore.sh" "$out/pisowifi.init"
  (cd dist && tar czf "pisowifi-openwrt-$arch.tar.gz" "pisowifi-openwrt-$arch" \
    && shasum -a 256 "pisowifi-openwrt-$arch.tar.gz" > "pisowifi-openwrt-$arch.tar.gz.sha256")
}
package_openwrt "$TARGET" armv7
package_openwrt "$HUB_TARGET" x86_64

echo "Built dist/pisowifi-hub-x86_64.tar.gz ($(du -h dist/pisowifi-hub-x86_64.tar.gz | cut -f1))"
echo "Built dist/pisowifi-armv7.tar.gz ($(du -h dist/pisowifi-armv7.tar.gz | cut -f1))"
echo "Built dist/pisowifi-openwrt-armv7.tar.gz ($(du -h dist/pisowifi-openwrt-armv7.tar.gz | cut -f1))"
echo "Built dist/pisowifi-openwrt-x86_64.tar.gz ($(du -h dist/pisowifi-openwrt-x86_64.tar.gz | cut -f1))"
cat dist/pisowifi-armv7.tar.gz.sha256
