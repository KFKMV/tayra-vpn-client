#!/usr/bin/env bash
# Тексты лицензий компонентов, которых Flutter сам не знает (docs/04-build-and-release.md, «Лицензии в приложении»):
# модули Go ядра tayra-core и службы Windows, сам Go, библиотеки Android из app/android/app/build.gradle.kts. Лицензии
# пакетов Dart и движка Flutter страница «Лицензии» показывает сама.
#
#   tool/component-licenses.sh            # пишет app/assets/licenses/
#   tool/component-licenses.sh --check    # сверяет app/assets/licenses/ с go.mod и build.gradle.kts (CI, задача core)
#
# Модули — те, что входят в сборку: go list -deps для AAR (./mobile и golang.org/x/mobile/bind/seq, android/arm64)
# и для tayra-service.exe (./cmd/tayra-service, windows/amd64), с тегами сборки ядра; тексты — файлы LICENSE*, LICENCE*,
# COPYING*, NOTICE*, PATENTS* корня модуля в GOMODCACHE, то есть ровно закреплённых версий (модули должны быть скачаны:
# go mod download). У модуля нет ни одного такого файла — ошибка, а не пропуск. Одинаковые тексты хранятся один раз.
#
# Результат: index.json (записи «пакеты → файл текста» для LicenseRegistry, app/lib/src/licenses.dart), go/*.txt,
# android/apache-2.0.txt и GPL-3.0.txt — LICENSE репозитория (лицензия самого приложения).
set -euo pipefail

mode="${1:-write}"
case "$mode" in write | --check) ;; *) echo "usage: tool/component-licenses.sh [--check]" >&2; exit 2 ;; esac
# Корень — по пути скрипта, без git: генератор работает и в архиве исходников (BUILD.md).
root="$(cd "$(dirname "$0")/.." && pwd)"
dest="$root/app/assets/licenses"
# Теги — те же, что у build-aar.sh и тестов ядра (singbox.BuildTags): от них зависит состав модулей.
tags="with_gvisor,with_quic,with_utls,badlinkname,tfogo_checklinkname0"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
out="$work/licenses"
mkdir -p "$out/go" "$out/android"

cd "$root/core"
format='{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}'
{
  GOOS=android GOARCH=arm64 CGO_ENABLED=1 go list -deps -tags "$tags" -f "$format" ./mobile golang.org/x/mobile/bind/seq
  GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go list -deps -tags "$tags" -f "$format" ./cmd/tayra-service
} | sort -u > "$work/modules.txt"
go_version="$(go env GOVERSION)"
goroot="$(go env GOROOT)"

# Текст модуля: файлы лицензии корня по имени; несколько — каждый под строкой с именем файла.
module_text() {
  local dir="$1" files f
  files="$(find "$dir" -maxdepth 1 -type f \( -iname 'licen[cs]e*' -o -iname 'copying*' -o -iname 'notice*' \
    -o -iname 'patents*' \) -printf '%f\n' | LC_ALL=C sort)"
  [ -n "$files" ] || return 1
  if [ "$(printf '%s\n' "$files" | wc -l)" = 1 ]; then
    cat "$dir/$files"
  else
    for f in $files; do
      printf '=== %s ===\n\n' "$f"
      cat "$dir/$f"
      printf '\n'
    done
  fi
}

# Записи: пакет<TAB>файл; файл — по первому модулю с этим текстом (sha256 текста — ключ).
declare -A by_hash=()
entries="$work/entries.tsv"
: > "$entries"
add_text() { # <имя пакета> <файл с текстом> <имя файла в go/>
  local hash
  hash="$(sha256sum "$2" | cut -d' ' -f1)"
  if [ -z "${by_hash[$hash]:-}" ]; then
    by_hash[$hash]="go/$3.txt"
    cp "$2" "$out/go/$3.txt"
  fi
  printf '%s\t%s\n' "$1" "${by_hash[$hash]}" >> "$entries"
}

module_text "$goroot" > "$work/text" || { echo "component licenses: no LICENSE in GOROOT $goroot" >&2; exit 1; }
add_text "Go $go_version (standard library and runtime)" "$work/text" go
missing=""
while read -r path version dir; do
  if ! module_text "$dir" > "$work/text"; then
    missing="$missing $path@$version"
    continue
  fi
  add_text "$path $version" "$work/text" "$(printf '%s' "$path" | tr '/' '-')"
done < "$work/modules.txt"
if [ -n "$missing" ]; then
  echo "component licenses: no LICENSE/COPYING/NOTICE file in the module root:$missing (add the text by hand and describe why)" >&2
  exit 1
fi
# Код, скопированный в репозиторий, а не модуль Go: текст лицензии лежит рядом с кодом (docs/08, «Зависимости и
# лицензии»). Kill switch службы Windows — на основе wireguard-windows tunnel/firewall (MIT).
add_text "golang.zx2c4.com/wireguard/windows v1.1.1 (tunnel/firewall, adapted in core/winsvc/firewall)" \
  "$root/core/winsvc/firewall/COPYING" golang.zx2c4.com-wireguard-windows

# Библиотеки Android — прямые зависимости implementation(...) приложения; лицензия известна для групп ниже, другая
# группа — ошибка: её лицензию нужно проверить и добавить сюда. Транзитивные AndroidX и Kotlin плагинов Flutter — те же
# Apache-2.0 (одна запись). Текст Apache-2.0 — LICENSE модуля google.golang.org/grpc (канонический текст лицензии).
gradle="$root/app/android/app/build.gradle.kts"
android=()
while read -r coord; do
  case "$coord" in
    androidx.* | org.jetbrains.kotlinx:* | org.jetbrains.kotlin:*) android+=("$coord") ;;
    *) echo "component licenses: $coord in build.gradle.kts has no known license here (tool/component-licenses.sh)" >&2; exit 1 ;;
  esac
done < <(sed -n 's/^ *implementation("\([^"]*\)").*/\1/p' "$gradle")
grpc_dir="$(awk '$1 == "google.golang.org/grpc" { print $3 }' "$work/modules.txt")"
[ -n "$grpc_dir" ] || { echo "component licenses: google.golang.org/grpc (source of the Apache-2.0 text) is not a dependency any more" >&2; exit 1; }
cp "$grpc_dir/LICENSE" "$out/android/apache-2.0.txt"
for coord in "${android[@]}"; do
  printf '%s\t%s\n' "$coord" android/apache-2.0.txt >> "$entries"
done
printf '%s\t%s\n' "AndroidX and Kotlin libraries of the Flutter plugins (Android)" android/apache-2.0.txt >> "$entries"

cp "$root/LICENSE" "$out/GPL-3.0.txt"

# index.json: файл → пакеты (порядок файлов — первое появление; пакеты — как в списке).
python3 - "$entries" "$out/index.json" <<'PY'
import json, sys
groups = {}
for line in open(sys.argv[1], encoding="utf-8"):
    name, path = line.rstrip("\n").split("\t")
    groups.setdefault(path, []).append(name)
entries = [{"packages": ["Tayra VPN"], "file": "GPL-3.0.txt"}]
entries += [{"packages": names, "file": path} for path, names in groups.items()]
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump({"entries": entries}, f, ensure_ascii=False, indent=1)
    f.write("\n")
PY

modules="$(wc -l < "$work/modules.txt")"
texts="$(find "$out" -name '*.txt' | wc -l)"
if [ "$mode" = --check ]; then
  if ! diff -r "$dest" "$out" > "$work/diff.txt"; then
    echo "component licenses: app/assets/licenses/ does not match go.mod and build.gradle.kts: run tool/component-licenses.sh" >&2
    head -n 40 "$work/diff.txt" >&2
    exit 1
  fi
  echo "component licenses: app/assets/licenses/ is up to date ($modules Go modules, $go_version, ${#android[@]} Android libraries, $texts texts)"
else
  rm -rf "$dest"
  mkdir -p "$(dirname "$dest")"
  cp -r "$out" "$dest"
  echo "component licenses: app/assets/licenses/ written ($modules Go modules, $go_version, ${#android[@]} Android libraries, $texts texts, $(du -sh "$dest" | cut -f1))"
fi
