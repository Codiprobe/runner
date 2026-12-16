#!/bin/bash
# Asks OpenSSL 3.5 and OpenSSH 10 the same questions as the probe: "<host> <group or kex> accepted|rejected" per line.
set -u
wait_for() { for _ in $(seq 120); do (exec 3<>"/dev/tcp/$1/$2") 2>/dev/null && return; sleep 1; done; echo "$1:$2 did not start" >&2; exit 1; }
tls() { # tls <host> <port> [s_client args]
  local host=$1 port=$2; shift 2; wait_for "$host.test" "$port"
  for g in X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 X25519 P-256 P-384; do
    if timeout 10 openssl s_client -connect "$host.test:$port" -servername "$host.test" -tls1_3 -groups "$g" "$@" </dev/null 2>&1 |
      grep -q '^New, TLSv1.3, Cipher is TLS'; then r=accepted; else r=rejected; fi
    echo "$host $g $r"
  done
}
sshd() {
  wait_for "$1.test" 22
  for k in mlkem768x25519-sha256 sntrup761x25519-sha512@openssh.com curve25519-sha256 diffie-hellman-group14-sha1; do
    if timeout 10 ssh -v -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o "KexAlgorithms=$k" \
      -o HostKeyAlgorithms=+ssh-rsa -o Ciphers=+aes128-cbc "x@$1.test" true 2>&1 | grep -q 'SSH2_MSG_NEWKEYS received'; then r=accepted; else r=rejected; fi
    echo "$1 $k $r"
  done
}
{
  while read -r name case; do
    case "$case" in
      nginx-*|openssl-*) tls "$name" 443 ;;
      sshd-*)            sshd "$name" ;;
      postfix|postfix-hybrid)           tls "$name" 25 -starttls smtp ;;
      postgres)          tls "$name" 5432 -starttls postgres ;;
      http)              wait_for "$name.test" 443 ;;
      postfix-plain)     wait_for "$name.test" 25 ;;
      postgres-plain)    wait_for "$name.test" 5432 ;;
    esac
  done < <(sed -nE 's/.*\{"([a-z0-9-]+)", 1[23], "([a-z0-9-]+)".*/\1 \2/p' /m/matrix_test.go)
  tls postgres18 5432 -starttls postgres
  tls mysql 3306 -starttls mysql
  wait_for mysql-plain.test 3306
} > /out/oracle.txt
wc -l < /out/oracle.txt | sed 's/$/ oracle answers/'
