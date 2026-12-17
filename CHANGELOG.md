# Changelog

Every release in [github.com/codiprobe/runner](https://github.com/codiprobe/runner/releases) is one commit with the section below as its
message. Binaries for Linux, macOS and Windows, an SBOM and a `SHA256SUMS` file are attached to the release; the Docker image is
`ghcr.io/codiprobe/runner:vX.Y.Z` (`:latest` for stable releases).

## 0.1.0-rc.5

- `codiprobe daemon` no longer logs a line per host. It logs one line per scan with totals, such as
  `Scanned office, quantum: 24 endpoints: 22 protected, 2 unknown; 3 issues`. A daemon's log often ends up in a shared log store;
  the details are in the dashboard. `scan quantum` and `scan surface` still show every host.

## 0.1.0-rc.4

- A scope with `check_ports: common` lets `codiprobe scan surface` try a TCP connect to about 40 common ports of every host in it, such
  as databases, remote desktop and admin panels. A port that is open but not listed is an issue: high for databases, remote access
  and container APIs; one level lower on a private address or an internal host. Nothing is sent over those connections, the rate
  limit and `--public-only`/`--deny` still apply, and at most 3 seconds are spent waiting per port.
- The surface result is schema version 1.1: a `ports` list per host. The Markdown report has a Ports section.

## 0.1.0-rc.3

- `codiprobe scan surface` visits the front page of every HTTPS endpoint in the scope once and reports missing security headers,
  cookie flags, redirects to HTTP and CORS that lets every website in. The result holds no page content and no cookie values.
- It also asks for about 20 files and pages that should not be public, such as `/.env`, `/.git/config` and database dumps. For a file that
  is there, the result has its place, size and settings. Secrets are removed on your machine first: only what is recognised as
  harmless stays. `--skip-files` leaves this out.
- `codiprobe daemon` runs both scans. `--modules quantum` keeps it to the key exchange.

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
