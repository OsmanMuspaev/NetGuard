#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
APP_BUILD_DIR="${BUILD_DIR:-build/Release}"
DMG_OUT="${DMG_OUT:-build/NetGuard.dmg}"

echo "Building NetGuardApp (Release)..."
xcodegen generate
xcodebuild -project NetGuard.xcodeproj -scheme NetGuardApp -configuration Release \
  SYMROOT="$(pwd)/build" \
  CODE_SIGNING_ALLOWED="${CODE_SIGNING_ALLOWED:-NO}" \
  CODE_SIGNING_REQUIRED="${CODE_SIGNING_REQUIRED:-NO}" \
  build

APP_PATH="build/Release/NetGuardApp.app"
if [ ! -d "$APP_PATH" ]; then
  echo "Error: $APP_PATH not found." >&2
  exit 1
fi

rm -f "$DMG_OUT"
hdiutil create -volname "NetGuard" -srcfolder "$APP_PATH" -ov -format UDZO "$DMG_OUT"
echo "Created DMG package at $DMG_OUT"
