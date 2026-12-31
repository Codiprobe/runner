#!/usr/bin/env bash
# Builds what a release publishes into dist/: a binary per platform, the SBOM (CycloneDX) and SHA256SUMS.
# The same commit, version and Go version give the same bytes, so anyone can check a release: VERSION=vX.Y.Z release/build.sh
set -euo pipefail
cd "$(dirname "$0")/.."
: "${VERSION:?VERSION must be set, such as v0.1.0}"
rm -rf dist
mkdir dist
for target in linux/amd64 linux/arm64 linux/arm/7 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  IFS=/ read -r os arch arm <<<"$target"
  name="codiprobe_${os}_${arch}${arm:+v$arm}"
  [ "$os" = windows ] && name="$name.exe"
  # No -buildvcs: it would make the bytes depend on the state of the checkout.
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch GOARM=${arm:-} \
    go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$VERSION" -o "dist/$name" ./cmd/codiprobe
done

# The SBOM comes from what the compiler links, not from go.mod: every module in the binary, and Go's standard library.
main=$(go list -m)
modules=$(
  printf 'std %s\n' "$(go env GOVERSION | sed 's/^go//')"
  go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}' ./cmd/codiprobe | sort -u
)
# GitHub attests an SBOM only with a serial number. Ours is a UUID made from the content, so that a rebuild gives the same one.
serial=$(printf '%s %s\n%s\n' "$main" "$VERSION" "$modules" | sha256sum | sed -E 's/^(.{8})(.{4}).(.{3}).(.{3})(.{12}).*/urn:uuid:\1-\2-8\3-a\4-\5/')
printf '%s\n' "$modules" | awk -v main="$main" -v version="${VERSION#v}" -v serial="$serial" '
  function purl(p, v) { return "pkg:golang/" p "@" v }
  NF == 2 {
    n++
    comps = comps (n > 1 ? "," : "") sprintf("\n    {\"type\": \"library\", \"bom-ref\": \"%s\", \"name\": \"%s\", \"version\": \"%s\", \"purl\": \"%s\"}", purl($1, $2), $1, $2, purl($1, $2))
    deps = deps (n > 1 ? ", " : "") "\"" purl($1, $2) "\""
  }
  END {
    ref = purl(main, "v" version)
    printf "{\n  \"$schema\": \"http://cyclonedx.org/schema/bom-1.7.schema.json\",\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.7\",\n  \"serialNumber\": \"%s\",\n  \"version\": 1,\n", serial
    printf "  \"metadata\": {\n    \"component\": {\"type\": \"application\", \"bom-ref\": \"%s\", \"name\": \"codiprobe\", \"version\": \"%s\", \"purl\": \"%s\", \"licenses\": [{\"license\": {\"id\": \"Apache-2.0\"}}]},\n", ref, version, ref
    printf "    \"manufacturer\": {\"name\": \"Codicon VOF\", \"url\": [\"https://codicon.nl\"]}\n  },\n"
    printf "  \"components\": [%s\n  ],\n  \"dependencies\": [{\"ref\": \"%s\", \"dependsOn\": [%s]}]\n}\n", comps, ref, deps
  }' > dist/codiprobe.cdx.json

(cd dist && sha256sum -- * > SHA256SUMS && cat SHA256SUMS)
