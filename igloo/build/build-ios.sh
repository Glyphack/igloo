#!/usr/bin/env bash
set -euo pipefail

dx bundle -p igloo --platform ios --package-types ios --profile release-small
