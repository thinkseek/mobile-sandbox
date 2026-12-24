#!/usr/bin/env bash
set -euo pipefail

# Safe wrapper around MobAI-App/simslim (MIT) on macOS Apple Silicon.
# Preserves push, pasteboard, Keychain, NSURLSession, and WebView cookies so real test accounts keep working.
# Usage: scripts/ios-simslim.sh <SIMULATOR_UDID> [--dry-run]

UDID="${1:?usage: ios-simslim.sh <SIMULATOR_UDID> [--dry-run]}"
shift || true

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ios-simslim: requires macOS with Xcode Simulator and simslim installed." >&2
  exit 1
fi
command -v simslim >/dev/null || { echo "ios-simslim: install MobAI-App/simslim first (MIT)." >&2; exit 1; }

KEEP_ARGS=(
  --keep com.apple.securityd
  --keep com.apple.security.keychainsharingmessagingd
  --keep com.apple.apsd
  --keep com.apple.pasteboard.pasted
  --keep com.apple.UIKit.pasteboardd
  --keep com.apple.nsurlsessiond
  --keep com.apple.cookied
)

exec simslim --udid "$UDID" "${KEEP_ARGS[@]}" "$@"
