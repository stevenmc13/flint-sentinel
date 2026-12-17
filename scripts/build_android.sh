#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ANDROID_DIR="$ROOT_DIR/android"

if [[ -z "${JAVA_HOME:-}" ]]; then
  LOCAL_JDK="$(ls -d "$HOME"/.local/jdks/jdk-17* 2>/dev/null | head -n 1 || true)"
  if [[ -n "$LOCAL_JDK" ]]; then
    export JAVA_HOME="$LOCAL_JDK"
  fi
fi

export ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}"
export PATH="${JAVA_HOME:+$JAVA_HOME/bin:}$ANDROID_HOME/platform-tools:$HOME/.local/bin:$PATH"

cd "$ANDROID_DIR"
./gradlew testDebugUnitTest assembleDebug

APK_PATH="$ANDROID_DIR/app/build/outputs/apk/debug/app-debug.apk"
echo ""
echo "APK built: $APK_PATH"

if [[ "${1:-}" == "--install" ]]; then
  echo "Installing onto connected Android device..."
  adb install -r "$APK_PATH"
fi
