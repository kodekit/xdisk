#!/bin/bash
# Builds dist/xdisk.app and dist/xdisk-VERSION.dmg, universal (Intel + Apple Silicon).
# Needs Xcode (or its command line tools) and Rust. Set SIGN_ID to a Developer ID
# to sign for distribution; the default is an ad-hoc signature.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' engine/Cargo.toml | head -1)
export MACOSX_DEPLOYMENT_TARGET=14.0
rustup target add x86_64-apple-darwin aarch64-apple-darwin
# Build both architectures of both programs side by side, then join them.
pids=()
cargo build --release --locked --manifest-path engine/Cargo.toml --target x86_64-apple-darwin --target aarch64-apple-darwin & pids+=($!)
for a in x86_64 arm64; do swift build -c release --package-path app --triple $a-apple-macosx14.0 --scratch-path app/.build/$a & pids+=($!); done
for p in "${pids[@]}"; do wait "$p"; done
APP=dist/xdisk.app
rm -rf "$APP" dist/*.dmg
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
lipo -create engine/target/{x86_64,aarch64}-apple-darwin/release/xdisk-engine -output "$APP/Contents/MacOS/xdisk-engine"
lipo -create app/.build/{x86_64,arm64}/release/xdisk -output "$APP/Contents/MacOS/xdisk"
sed "s/@VERSION@/$VERSION/g" app/Info.plist > "$APP/Contents/Info.plist"
plutil -lint "$APP/Contents/Info.plist"
for f in xdisk-engine xdisk; do codesign --force --options runtime --sign "${SIGN_ID:--}" "$APP/Contents/MacOS/$f"; done
codesign --force --options runtime --sign "${SIGN_ID:--}" "$APP"
codesign --verify --deep --strict "$APP"
for f in "$APP"/Contents/MacOS/*; do lipo "$f" -verify_arch x86_64 arm64; done
STAGE=$(mktemp -d); cp -R "$APP" "$STAGE/"; ln -s /Applications "$STAGE/Applications"
hdiutil create -quiet -volname "xdisk $VERSION" -srcfolder "$STAGE" -format UDZO "dist/xdisk-$VERSION.dmg"
rm -rf "$STAGE"
ls -lh dist
