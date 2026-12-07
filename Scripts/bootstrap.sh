#!/usr/bin/env bash
set -euo pipefail

echo "Checking NetGuard build prerequisites..."
command -v xcodebuild >/dev/null || { echo "Error: Xcode is required." >&2; exit 1; }
command -v swift >/dev/null || { echo "Error: Swift toolchain is required." >&2; exit 1; }
if ! command -v xcodegen >/dev/null; then
  echo "xcodegen not found. Install via: brew install xcodegen" >&2
  exit 1
fi

cd "$(dirname "$0")/.."
xcodegen generate
echo "Bootstrap complete. Run ./Scripts/test.sh and ./Scripts/build.sh to verify."
