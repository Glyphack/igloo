#!/usr/bin/env bash
set -euo pipefail

dx bundle -p igloo --desktop --profile release-small \
  --package-types macos \
  --package-types dmg

APP="target/dx/igloo/bundle/macos/macos/Igloo.app"
codesign --force --deep --sign - "$APP"
