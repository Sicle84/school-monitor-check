#!/bin/bash
# Builds "School Monitor Check.app" (universal: Apple silicon + Intel) into ./build
# Requires the Xcode Command Line Tools:  xcode-select --install
set -euo pipefail
cd "$(dirname "$0")"

APP_NAME="School Monitor Check"
EXEC="SchoolMonitorCheck"
BUNDLE_ID="io.github.schoolmonitorcheck"
VERSION="1.0.0"
MIN_MACOS="13.0"
OUT="build"
APP="$OUT/$APP_NAME.app"

SDK="$(xcrun --sdk macosx --show-sdk-path)"
rm -rf "$OUT"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$OUT/obj"

for ARCH in arm64 x86_64; do
  echo "Compiling for $ARCH…"
  xcrun swiftc -O -parse-as-library -swift-version 5 \
    -sdk "$SDK" -target "$ARCH-apple-macos$MIN_MACOS" \
    Sources/*.swift -o "$OUT/obj/$EXEC-$ARCH"
done
lipo -create "$OUT/obj/$EXEC-arm64" "$OUT/obj/$EXEC-x86_64" -output "$APP/Contents/MacOS/$EXEC"
rm -rf "$OUT/obj"
cp Resources/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>$APP_NAME</string>
  <key>CFBundleDisplayName</key><string>$APP_NAME</string>
  <key>CFBundleExecutable</key><string>$EXEC</string>
  <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>$MIN_MACOS</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSPrincipalClass</key><string>NSApplication</string>
</dict>
</plist>
PLIST

# Ad-hoc signature so macOS will run it locally.
codesign --force --deep --sign - "$APP"

# Zip for a GitHub release.
(cd "$OUT" && ditto -c -k --keepParent "$APP_NAME.app" "SchoolMonitorCheck-$VERSION.zip")

echo
echo "Built: $APP"
echo "Zip:   $OUT/SchoolMonitorCheck-$VERSION.zip"
echo "Run:   open \"$APP\""
echo "Text:  \"$APP/Contents/MacOS/$EXEC\" --text"
