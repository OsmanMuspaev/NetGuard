#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../Packages/NetGuardKit"
swift test
