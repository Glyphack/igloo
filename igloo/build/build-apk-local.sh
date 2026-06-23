#!/usr/bin/env bash
# Guide: Install android sdk and set the path to correct version for local build
export JAVA_HOME="${JAVA_HOME:-/Applications/Android Studio.app/Contents/jbr/Contents/Home}"
export ANDROID_HOME="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
export NDK_HOME="${NDK_HOME:-$ANDROID_HOME/ndk/30.0.14904198}"
export PATH="$PATH:$ANDROID_HOME/emulator:$ANDROID_HOME/platform-tools"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export KEYSTORE="$REPO_ROOT/igloo/android/release.keystore"
export KEYSTORE_PASSWORD="${ANDROID_KEYSTORE_PASSWORD:-igloo-android}"
export KEY_ALIAS="${ANDROID_KEY_ALIAS:-igloo-release}"
export KEY_PASSWORD="${ANDROID_KEY_PASSWORD:-$KEYSTORE_PASSWORD}"

bash "$(dirname "${BASH_SOURCE[0]}")/build-apk.sh"
