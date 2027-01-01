# codiprobe

The Codiprobe runner measures which of your TLS and SSH endpoints use post-quantum key exchange, inside and outside
your network. Traffic that is recorded today over a classical key exchange can be decrypted later, once large quantum
computers exist ("harvest now, decrypt later").

Licence: Apache-2.0 ([LICENSE](./LICENSE)). It is open source so you can read exactly what runs on your network.

## Install

- **Binary:** from the [latest release](https://github.com/codiprobe/runner/releases/latest), for Linux, macOS and Windows.
- **Docker:** `ghcr.io/codiprobe/runner`.
- **From source**, with the Go version in `go.mod`: `go build ./cmd/codiprobe`.

How to check a download, and how to report a vulnerability: [SECURITY.md](./SECURITY.md).

## Run

Linked to a Codiprobe workspace:

```sh
codiprobe login --url https://YOUR-DASHBOARD  # once; a person approves it in the dashboard
codiprobe scan quantum                        # scans a scope of the workspace and uploads the result
```

`codiprobe scan surface` takes the same options. It visits the front page of every HTTPS endpoint in the scope, like a browser, and
reports security headers, cookie flags, redirects and CORS. It stores no page content and no cookie values.

It also asks for about 40 files and pages that should not be public, and for `/.well-known/security.txt` ([the list](./web/exposed.go)). When one is there, the result says
where, and shows its settings **without the secrets**: they are removed on this machine, before anything is written or sent. Only
names and values that are recognised as harmless stay ([how](./web/redact.go)). A firewall may see these requests as an attack: the
runner stops after a few refusals, and `--skip-files` leaves them out.

- `login` makes a key for this machine, stored in `codiprobe/runner.json` in your config directory (or
  `$CODIPROBE_CONFIG`), readable only by you. It signs every request with it. Compare the key that `login` shows with the
  one in the dashboard.
- The runner scans only a scope that the control plane signed for it, less than an hour ago.
- A host marked internal is refused when it turns out to have a public address, and a name that is not marked so when it only has private ones.
- **It uploads `result.json` and nothing else:** the endpoints, what was measured on them and the issues found. Add `--out DIR` to keep a copy.

To scan at an interval, keep the runner going on a server:

```sh
codiprobe daemon --every 24h
```

It runs both scans on all scopes of the workspace (or the one after `--scope`; `--modules quantum` leaves the web checks out), and checks in every hour so the dashboard can warn you when
it goes silent. If the workspace can't be reached, it keeps the last result in memory and tries again every hour. With Docker:

```sh
docker run --rm -v codiprobe:/config ghcr.io/codiprobe/runner login --url https://YOUR-DASHBOARD --name office
docker run -d --name codiprobe --restart unless-stopped -v codiprobe:/config ghcr.io/codiprobe/runner daemon
```

The volume holds the key of this runner.

To check who can see what in an application **on this machine**, without a workspace:

```sh
codiprobe access --engine IMAGE --accounts accounts.json --input input.json
```

`accounts.json` holds at least two test accounts, `{"alice": {"headers": {"Cookie": "..."}, "hosts": ["localhost:3000"]}, ...}`, and `input.json` the requests with
their owner, `{"requests": [{"url": "http://localhost:3000/orders/1", "owner": "alice"}]}`. Every request goes out as its owner, as every other account and without a login.
`codiprobe import openapi --file openapi.yaml --base http://localhost:3000` makes a draft of `input.json` from an OpenAPI 3 description; you fill in the owners and ids.
For a Laravel application: `php artisan route:list --json > routes.json`, then `codiprobe import laravel --file routes.json --base http://localhost:8000`. It names what it leaves out, such as
pages without a login or an id. With `--ids ids.json`, `{"alice": {"order": "1"}, "bob": {"order": "2"}}`, every address is written for each account that has its ids. `--personal` marks the
addresses without an id as personal, and `--only /api` keeps one part: use a file of its own, with its own accounts, for a website and for its API.
Three marks say what is correct for an address, so that it is not reported: `"public": true` (everybody may have it, also without a login), `"allowed": ["carol"]` (these
accounts may have it too) and `"personal": true` (every account gets its own answer, such as a list of its orders; getting the owner's list is still reported). For a personal
list, give every account at least one record: two empty lists look the same, and prove nothing.
**In a pipeline:** exit code 0 means that every request was tested and nothing was found, 3 that something was found, 4 that not every request could be tested (such as an expired login) or that an answer needs a look by hand
and 1 that it did not run. Give every account, for every application, at least one request of its own that needs a login, such as its profile: without one, nothing shows that its login still works, and the exit code is 4. `--json` prints the result, without answers, logins or values from the query of an address.

**With an AI agent:** `codiprobe mcp --engine IMAGE --accounts accounts.json --input input.json` is an MCP server on standard input and output, with one tool, `run_access_check`. Through it the
agent gets no logins and can't choose an engine, an account or a request: the files are read once, at the start. Reports go to your cache folder (`~/.cache/codiprobe/access` on Linux), or `--out`. An agent that can read your files can still open `accounts.json`: keep
that file outside the folder it works in.

Only GET and HEAD, only `localhost`, `.localhost`, `.test` and loopback addresses, and nothing is uploaded. A GET can still change something in a badly built application, so use test data. No engine is published yet.

Without a workspace:

```sh
codiprobe scan quantum --offline --scope scope.yaml --out report/
codiprobe upload report/result.json           # optional, later, from a linked machine
```

Writes `result.json`, `report.md` and `report.html`. The report is local and unsigned, and says so. `--public-only` refuses
private addresses and `--deny` an address or CIDR range.

The [scope file](./scope.example.yaml) lists the only hosts and ports the runner connects to. No ranges, no wildcards,
no discovery. An unknown key is an error. The one exception you choose yourself: `check_ports: common` lets `scan surface` try a
TCP connect to about 40 common ports of the listed hosts, to find ports that are open but not listed. It sends nothing over them.

## What it measures

| Protocol | Measured |
|---|---|
| TLS, and STARTTLS for SMTP, IMAP, PostgreSQL, MySQL | Every key exchange group offered alone, the server's preference, what a current client gets, versions, ciphers, the certificate chain |
| SSH | Offered key exchange, host key types, ciphers and MACs |

## The verdict

| Verdict | Meaning at the time of the measurement |
|---|---|
| `protected` | A client with post-quantum support gets a post-quantum hybrid key exchange (ML-KEM; for SSH also sntrup761) |
| `not_protected` | It gets a classical one, or the port has no encryption |
| `unknown` | No clear answer. The runner never turns a timeout into a verdict |

The verdict covers the key exchange only. Clients without post-quantum support still get a classical key exchange where
the server allows it; the report mentions that. Signatures and certificates are a separate, later migration.

Issues next to the verdict carry the level from the Dutch NCSC's TLS guidelines, version 2025-05, where those rate the
setting: `insufficient` or `to_be_phased_out`.

A name with several addresses gives one result per address, because the servers behind it can differ.

The runner can't see a VPN around a port. If a target is reachable only through one, say so with `vpn: classical` or
`vpn: post_quantum`. That lowers the severity of "no encryption" and is shown as declared; it never changes the verdict.

## What it does to a server

- It never logs in and sends no credentials. Most connections stop after the server's first answer.
- About 15 to 80 connections per address of a TLS endpoint, at 5 per second by default, and one per SSH endpoint.
- The server's log shows unfinished handshakes. MySQL counts interrupted connections (`max_connect_errors`); six scans in
  a row did not block the client on MySQL 8.4 *(tested 2026-12-16)*. MariaDB is not tested.

## Limits

- IPv6 addresses show as unreachable when the machine has no IPv6.
- Cipher order and the hashes of TLS 1.2 signatures are not measured.
- One certificate per endpoint; a server with both an RSA and an ECDSA certificate shows one.
- SSH algorithms are read from the server's offer; no SSH key exchange is completed. Host key sizes are not measured.
- Ciphers are listed for TLS 1.3 and for the newest older version.
- `cert_trusted` depends on the CA store of the machine the runner is on.

The JSON format is described in [schema/result-v1.schema.json](./schema/result-v1.schema.json).

## How we check it

[testmatrix/](./testmatrix/) runs nginx, OpenSSL, OpenSSH, Postfix, PostgreSQL and MySQL with and without ML-KEM, and
compares every answer with OpenSSL's and OpenSSH's own clients: `testmatrix/run.sh` (needs only Docker).
