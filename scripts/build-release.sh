#!/usr/bin/env bash
# Builds the downloads for every platform into dist/, with their checksums.
set -euo pipefail
cd "$(dirname "$0")/.."

rm -rf dist
mkdir dist
export CGO_ENABLED=0

for platform in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  export GOOS="${platform%/*}" GOARCH="${platform#*/}"
  name="cargo-unblock-$GOOS-$GOARCH"
  mkdir "dist/$name"
  program=cargo-unblock
  if [[ "$GOOS" == windows ]]; then program+=.exe; fi
  go build -trimpath -ldflags "-s -w" -o "dist/$name/$program" .
  cp README.md LICENSE-APACHE LICENSE-MIT "dist/$name/"

  # The licences of the code built into the program ask for their text to come with it.
  notices="dist/$name/THIRD-PARTY-LICENSES.txt"
  { echo "== Go standard library"; cat "$(go env GOROOT)/LICENSE"; } > "$notices"
  modules="$(go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}|{{.Version}}|{{.Dir}}{{end}}{{end}}' . | sort -u)"
  while IFS='|' read -r module version dir; do
    files="$(find "$dir" -maxdepth 1 -type f \( -name 'LICENSE*' -o -name 'COPYING*' -o -name 'NOTICE*' -o -name 'PATENTS*' \) | sort)"
    if [[ -z "$files" ]]; then
      echo "no licence file in $module $version" >&2
      exit 1
    fi
    while read -r file; do
      printf '\n== %s %s: %s\n' "$module" "$version" "$(basename "$file")"
      cat "$file"
    done <<< "$files" >> "$notices"
  done <<< "$modules"

  tar -C dist -czf "dist/$name.tar.gz" "$name"
  rm -r "dist/${name:?}"
done

cd dist
sha256sum -- *.tar.gz > SHA256SUMS
