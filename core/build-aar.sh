#!/usr/bin/env bash
# Сборка tayra-core.aar — одного AAR со всеми ядрами (docs/02-engines.md, docs/04-build-and-release.md).
#
#   ANDROID_NDK_HOME=<путь к NDK> ./build-aar.sh <файл.aar>
#
# gomobile и gobind ставятся той версии golang.org/x/mobile, что в go.mod (tools.go). Теги сборки — те же, что у тестов
# (singbox.BuildTags; совпадение проверяет TestBuildScriptTags). ABI — те же, что у APK Flutter: arm64-v8a,
# armeabi-v7a, x86_64 (эмуляторы). Минимальный API — 29, как minSdk приложения.
set -euo pipefail

out="${1:?usage: build-aar.sh <output.aar>}"
: "${ANDROID_NDK_HOME:?ANDROID_NDK_HOME is not set: path to the Android NDK (docs/04-build-and-release.md)}"

TAGS="with_gvisor,with_quic,with_utls,badlinkname,tfogo_checklinkname0"
TARGETS="android/arm64,android/arm,android/amd64"

cd "$(dirname "$0")"
mkdir -p "$(dirname "$out")"
go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
PATH="$(go env GOPATH)/bin:$PATH"
echo "gomobile bind: go $(go env GOVERSION), tags $TAGS, targets $TARGETS, NDK $ANDROID_NDK_HOME"
# -checklinkname=0 — для go:linkname в sing-box и tfo-go (как сборка libbox); -s -w — без таблиц отладки (размер).
gomobile bind -v -target="$TARGETS" -androidapi 29 -javapkg com.tayravpn.core -tags "$TAGS" -trimpath \
  -ldflags "-checklinkname=0 -s -w -buildid=" -o "$out" ./mobile
ls -l "$out"
