# One image per OpenSSL/OpenSSH generation. Debian 12: OpenSSL 3.0 and OpenSSH 9.2, both without ML-KEM.
# Debian 13: OpenSSL 3.5 and OpenSSH 10.0, both with ML-KEM.
ARG BASE
FROM ${BASE}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nginx openssl openssh-server postfix postgresql ca-certificates && rm -rf /var/lib/apt/lists/*
COPY servers.sh /servers.sh
ENTRYPOINT ["/bin/bash", "/servers.sh"]
