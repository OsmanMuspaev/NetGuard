#!/usr/bin/env bash
# Read-only environment report. Changes nothing.
set -euo pipefail
sw_vers; uname -m; xcodebuild -version
systemextensionsctl list || true
scutil --nc list || true
ifconfig -l
