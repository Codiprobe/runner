#!/usr/bin/env bash
# Runs the probe against real servers with known settings, on a Docker network without internet.
# Every group and key exchange is also tried with OpenSSL's and OpenSSH's own clients (the oracle).
#   runner/testmatrix/run.sh            needs only Docker
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; runner="$(dirname "$here")"
net="codiprobe-matrix-$$"; out="$(mktemp -d)"; chmod 755 "$out"
cleanup() { docker ps -aq --filter "label=$net" | xargs -r docker rm -f >/dev/null; docker network rm "$net" >/dev/null 2>&1 || true; rm -rf "$out"; }
trap cleanup EXIT
go_image="golang:$(sed -n 's/^go //p' "$runner/go.mod")"

for v in 12:bookworm 13:trixie; do
  docker build -q --build-arg "BASE=debian:${v#*:}-slim" -t "codiprobe-matrix:debian${v%:*}" "$here" >/dev/null
done
docker network create --internal "$net" >/dev/null

start() { docker run -d --label "$net" --network "$net" --hostname "$1" --network-alias "$1.test" "${@:2}" >/dev/null; }
# One name, two servers: with and without ML-KEM.
start two-a --network-alias two.test codiprobe-matrix:debian13 nginx-ecdsa
start two-b --network-alias two.test codiprobe-matrix:debian12 nginx-ecdsa
while read -r name deb case; do
  start "$name" "codiprobe-matrix:debian$deb" "$case"
done < <(sed -nE 's/.*\{"([a-z0-9-]+)", (1[23]), "([a-z0-9-]+)".*/\1 \2 \3/p' "$here/matrix_test.go")
start postgres18 --entrypoint bash postgres:18 -c 'openssl req -x509 -nodes -days 90 -subj /CN=postgres18.test \
  -addext subjectAltName=DNS:postgres18.test -newkey rsa:2048 -keyout /tmp/k -out /tmp/c 2>/dev/null; chown postgres /tmp/k /tmp/c
  export POSTGRES_PASSWORD=test; exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/c -c ssl_key_file=/tmp/k -c ssl_groups=X25519MLKEM768:X25519:prime256v1'
start mysql -e MYSQL_ALLOW_EMPTY_PASSWORD=1 mysql:8.4
start mysql-plain -e MYSQL_ALLOW_EMPTY_PASSWORD=1 mysql:8.4 --tls-version=''

docker run --rm --label "$net" --network "$net" -v "$here:/m:ro" -v "$out:/out" --entrypoint bash codiprobe-matrix:debian13 /m/oracle.sh
docker run --rm --label "$net" --network "$net" -v "$runner:/src:ro" -v "$out:/out:ro" \
  -v "${GOMODCACHE_DIR:-$runner/../.cache/mod}:/go/pkg/mod" -w /src -e CGO_ENABLED=0 -e GOFLAGS=-mod=mod -e MATRIX_ORACLE=/out/oracle.txt \
  "$go_image" go test -tags matrix -count=1 "$@" ./testmatrix/
