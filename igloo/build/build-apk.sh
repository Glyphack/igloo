#!/usr/bin/env bash
# Guide: Install android sdk and set the path to correct version for local build.
# set JAVA_HOME ANDROID_HOME NDK_HOME and add to PATH
#
# Sign the APK
# To generate a new keystore (requires JDK keytool):
#   keytool -genkey -v \
#     -keystore release.keystore \
#     -alias igloo-release \
#     -keyalg RSA -keysize 2048 -validity 10000 \
#     -storepass YOUR_PASSWORD -keypass YOUR_PASSWORD \
#     -dname "CN=Igloo, OU=, O=, L=, S=, C=US"
# Then update GitHub secrets:
#   ANDROID_KEYSTORE
#   ANDROID_KEYSTORE_PASSWORD
#   ANDROID_KEY_ALIAS
#   ANDROID_KEY_PASSWORD
set -euo pipefail

rustup target add aarch64-linux-android
rustup target add armv7-linux-androideabi
rustup target add x86_64-linux-android
rustup target add i686-linux-android

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

ANDROID_APP="$REPO_ROOT/target/dx/igloo/release/android/app"
APK_OUT="$ANDROID_APP/app/build/outputs/apk/release"
DIST_OUT="$REPO_ROOT/target/dx/igloo/release/android/dist"
APKSIGNER=$(find "$ANDROID_HOME/build-tools" -name "apksigner" | sort -rV | head -1)

mkdir -p "$DIST_OUT"

sign_apk() {
  local unsigned="$APK_OUT/app-release-unsigned.apk"
  local signed="$DIST_OUT/igloo-$1.apk"
  if [[ ! -f "${KEYSTORE:-}" ]]; then
    echo "Warning: keystore not found, skipping signing for $1 — copying unsigned APK"
    cp "$unsigned" "$signed"
    ls -lh "$signed"
    return
  fi
  "$APKSIGNER" sign \
    --ks "$KEYSTORE" \
    --ks-pass "pass:$KEYSTORE_PASSWORD" \
    --ks-key-alias "$KEY_ALIAS" \
    --key-pass "pass:$KEY_PASSWORD" \
    --out "$signed" \
    "$unsigned"
  echo "Signed APK ($1): $signed"
  ls -lh "$signed"
}

dx bundle -p igloo --platform android --profile release-small --target aarch64-linux-android
(cd "$ANDROID_APP" && ./gradlew assembleRelease)
sign_apk "arm64"

dx bundle -p igloo --platform android --profile release-small --target x86_64-linux-android
(cd "$ANDROID_APP" && ./gradlew assembleRelease)
sign_apk "x86_64"
