#!/usr/bin/env bash
# Removes only NetGuard's own components. Prompts before every destructive step.
set -euo pipefail
confirm() { read -r -p "$1 [y/N] " a; [[ "$a" == "y" ]]; }
if confirm "Deactivate the NetGuard system extension? Protected apps may then reach the internet directly."; then
  echo "Use NetGuard > Settings > Deactivate Extension, or: systemextensionsctl uninstall <TeamID> com.netguard.macos.extension"
fi
if confirm "Delete NetGuard user data (~/Library/Application Support/NetGuard)?"; then
  rm -rf "$HOME/Library/Application Support/NetGuard"
fi
