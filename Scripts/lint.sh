#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v swiftlint >/dev/null || { echo "swiftlint not installed; skipping is NOT a pass" >&2; exit 1; }
swiftlint lint --strict
