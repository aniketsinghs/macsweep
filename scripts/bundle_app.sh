#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_NAME="MacSweep.app"
OUT_DIR="$ROOT/dist"
APP_BUNDLE="$OUT_DIR/$APP_NAME"

echo "Building macsweep Rust CLI (release)..."
if [ -x "$HOME/.cargo/bin/cargo" ]; then
    CARGO="$HOME/.cargo/bin/cargo"
elif command -v cargo >/dev/null 2>&1; then
    CARGO="cargo"
else
    echo "cargo not found" >&2
    exit 1
fi
"$CARGO" build --release --offline --manifest-path "$ROOT/Cargo.toml"

echo "Building MacSweepApp SwiftUI app (release)..."
swift build -c release --package-path "$ROOT/apps/MacSweepApp"

SWIFT_BIN="$ROOT/apps/MacSweepApp/.build/release/MacSweepApp"
RUST_BIN="$ROOT/target/release/macsweep"

rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

cp "$SWIFT_BIN" "$APP_BUNDLE/Contents/MacOS/MacSweepApp"
cp "$RUST_BIN" "$APP_BUNDLE/Contents/MacOS/macsweep"
chmod +x "$APP_BUNDLE/Contents/MacOS/MacSweepApp" "$APP_BUNDLE/Contents/MacOS/macsweep"

ICON_SRC="$ROOT/apps/MacSweepApp/Resources/AppIcon.icns"
if [ -f "$ICON_SRC" ]; then
    cp "$ICON_SRC" "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
fi

cat > "$APP_BUNDLE/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>MacSweepApp</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>dev.macsweep.app</string>
    <key>CFBundleName</key>
    <string>MacSweep</string>
    <key>CFBundleDisplayName</key>
    <string>MacSweep</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.utilities</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
    <key>NSSupportsAutomaticTermination</key>
    <false/>
</dict>
</plist>
PLIST

SIGN_ID="${CODESIGN_IDENTITY:-}"
if [ -z "$SIGN_ID" ]; then
    SIGN_ID="$(security find-identity -v -p codesigning 2>/dev/null | awk -F'"' '/Apple Development:/ {print $2; exit}' || true)"
fi
if [ -n "$SIGN_ID" ]; then
    echo "Signing with: $SIGN_ID"
    codesign --force --options runtime --sign "$SIGN_ID" "$APP_BUNDLE/Contents/MacOS/macsweep"
    codesign --force --options runtime --sign "$SIGN_ID" "$APP_BUNDLE"
else
    echo "No Apple Development certificate found; falling back to ad-hoc signature."
    codesign --force --deep --sign - "$APP_BUNDLE" >/dev/null 2>&1 || true
fi

echo "Bundled successfully at: $APP_BUNDLE"
echo "Launch with: open \"$APP_BUNDLE\""
