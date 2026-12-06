#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v xcodegen >/dev/null || { echo "xcodegen is required (brew install xcodegen)" >&2; exit 1; }
xcodegen generate
xcodebuild -project NetGuard.xcodeproj -scheme NetGuardApp -configuration "${CONFIGURATION:-Debug}" \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build
