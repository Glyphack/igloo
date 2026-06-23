#!/usr/bin/env bash
set -euo pipefail

# Install
# sudo apt-get update
# sudo apt-get install -y \
#   libwebkit2gtk-4.1-dev \
#   build-essential \
#   curl \
#   wget \
#   file \
#   libxdo-dev \
#   libssl-dev \
#   libayatana-appindicator3-dev \
#   librsvg2-dev \
#   lld \
#   rpm

dx bundle -p igloo --desktop --profile release-small \
  --package-types deb \
  --package-types appimage \
  --package-types rpm
