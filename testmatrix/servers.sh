#!/bin/bash
# Starts one test server: servers.sh <case>. The cases and their expected results are in matrix_test.go.
set -euo pipefail
mkdir -p /c /run/sshd && cd /c

cert() { # cert <name> <days> <newkey args...>
  local name=$1 days=$2; shift 2
  openssl req -x509 -nodes -days "$days" -subj "/CN=$(hostname).test" -addext "subjectAltName=DNS:$(hostname).test" \
    -keyout "$name.key" -out "$name.crt" "$@" 2>/dev/null
}

nginx_with() { # nginx_with <cert> <directives>
  cat > /etc/nginx/nginx.conf <<CONF
events {}
http { access_log off; server {
  listen 443 ssl; ssl_certificate /c/$1.crt; ssl_certificate_key /c/$1.key;
  $2
  location / { return 204; }
} }
CONF
  exec nginx -g 'daemon off;'
}

sshd_with() { ssh-keygen -A >/dev/null; exec /usr/sbin/sshd -D -e "$@"; }

ec=(-newkey ec -pkeyopt ec_paramgen_curve:P-256)
case "$1" in
  nginx-default)    cert host 90 -newkey rsa:2048; nginx_with host "ssl_protocols TLSv1.2 TLSv1.3;" ;;
  nginx-ecdsa)      cert host 90 "${ec[@]}"; nginx_with host "ssl_protocols TLSv1.2 TLSv1.3;" ;;
  nginx-classical)  cert host 90 -newkey rsa:2048; nginx_with host "ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve X25519:prime256v1;" ;;
  nginx-all-hybrid) cert host 90 "${ec[@]}"; nginx_with host "ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519;" ;;
  nginx-pq-only)    cert host 90 "${ec[@]}"; nginx_with host "ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768;" ;;
  nginx-prefers-classical)
    cert host 90 "${ec[@]}"
    nginx_with host "ssl_protocols TLSv1.3; ssl_prefer_server_ciphers on; ssl_ecdh_curve X25519/X25519MLKEM768;" ;;
  nginx-tls12)      cert host 90 -newkey rsa:2048; nginx_with host "ssl_protocols TLSv1.2; ssl_ciphers ECDHE+AESGCM; ssl_prefer_server_ciphers on;" ;;
  nginx-mtls)       cert host 90 "${ec[@]}"; nginx_with host "ssl_protocols TLSv1.3; ssl_verify_client on; ssl_client_certificate /c/host.crt;" ;;
  openssl-legacy) # everything a hygiene check should flag
    cert host 5 -newkey rsa:1024 -sha1
    openssl dhparam -dsaparam -out dh.pem 1024 2>/dev/null
    exec openssl s_server -accept 443 -quiet -www -cert host.crt -key host.key -dhparam dh.pem \
      -cipher 'ALL:COMPLEMENTOFALL:@SECLEVEL=0' -no_tls1_3 -min_protocol TLSv1 ;;
  http)             echo 'events {} http { server { listen 443; location / { return 204; } } }' > /etc/nginx/nginx.conf; exec nginx -g 'daemon off;' ;;
  sshd-default)     sshd_with ;;
  sshd-classical)   sshd_with -o KexAlgorithms=curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256 ;;
  sshd-legacy)      sshd_with -o KexAlgorithms=diffie-hellman-group14-sha1 -o HostKeyAlgorithms=ssh-rsa -o Ciphers=aes128-cbc ;;
  postfix|postfix-hybrid|postfix-plain)
    cert host 90 -newkey rsa:2048
    level=may; [ "$1" != postfix-plain ] || level=none
    [ "$1" != postfix-hybrid ] || postconf -e 'tls_eecdh_auto_curves=X25519MLKEM768, X25519, prime256v1'
    postconf -e "smtpd_tls_security_level=$level" smtpd_tls_cert_file=/c/host.crt smtpd_tls_key_file=/c/host.key \
      maillog_file=/dev/stdout inet_interfaces=all
    exec postfix start-fg ;;
  postgres|postgres-plain)
    cert host 90 "${ec[@]}"; chown postgres host.*
    bin=$(echo /usr/lib/postgresql/*/bin); data=/var/lib/postgresql/test
    su postgres -c "$bin/initdb -D $data" >/dev/null
    ssl=on; [ "$1" = postgres ] || ssl=off
    exec su postgres -c "$bin/postgres -D $data -c listen_addresses='*' -c ssl=$ssl -c ssl_cert_file=/c/host.crt -c ssl_key_file=/c/host.key" ;;
  *) echo "unknown case $1" >&2; exit 2 ;;
esac
