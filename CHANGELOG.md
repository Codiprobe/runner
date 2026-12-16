# Changelog

Every release in [github.com/codiprobe/runner](https://github.com/codiprobe/runner/releases) is one commit with the section below as its
message. Binaries for Linux, macOS and Windows, an SBOM and a `SHA256SUMS` file are attached to the release; the Docker image is
`ghcr.io/codiprobe/runner:vX.Y.Z` (`:latest` for stable releases).

## 0.1.0-rc.2

- `codiprobe daemon` keeps running: it scans the scopes of the workspace at an interval, uploads the results and checks in every
  hour.
- The Docker image keeps the key of a linked runner in `/config`. `docker stop` ends it at once.

## 0.1.0-rc.1

First release, as a test version.

- `codiprobe scan quantum --offline` measures which key exchanges your servers accept, for TLS (also after STARTTLS for SMTP,
  IMAP, PostgreSQL and MySQL) and SSH, on the endpoints of a scope file. It writes JSON, Markdown and HTML and uploads nothing.
- One result for each address of a name, with levels from the NCSC TLS guidelines 2025-05 and the VPNs you declare.
- `codiprobe login` links the runner to a Codiprobe workspace. `codiprobe scan quantum` then scans a signed scope and uploads
  the result; `codiprobe upload` sends an earlier offline result.
- `internal: true` on a target, `--public-only` and `--deny` decide which addresses the runner may connect to.
- The binaries can be rebuilt to the same bytes, and releases have signed build attestations and an SBOM
  ([SECURITY.md](https://github.com/codiprobe/runner/blob/main/SECURITY.md)).
