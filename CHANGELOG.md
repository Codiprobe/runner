# Changelog

Every release in [github.com/codiprobe/runner](https://github.com/codiprobe/runner/releases) is one commit with the section below as its
message. Binaries for Linux, macOS and Windows, an SBOM and a `SHA256SUMS` file are attached to the release; the Docker image is
`ghcr.io/codiprobe/runner:vX.Y.Z` (`:latest` for stable releases).

## 0.1.0-rc.13

- New: `codiprobe import laravel` makes a draft of the requests for an access check from `php artisan route:list --json`. It names what it leaves out.
- `codiprobe import`: `--ids` fills in the records of each test account, `--personal` marks the addresses without an id, and `--only /path` keeps one part of the application.
- `codiprobe access`: the conclusion also names the requests that need a look by hand, next to a finding and in a run that is not complete.
- `codiprobe mcp`: the description of the tool explains every verdict, the order of the accounts and the shortened addresses.

## 0.1.0-rc.12

- New command `codiprobe access`: checks who can see what in an application on this machine, over `http://` or `https://`, without a workspace. It
  sends every request of your file as its owner, as every other test account and without a login, and writes a report. It refuses every
  address that is not this machine, also when a name points somewhere else, and uploads nothing. No engine is published yet.
  It takes `localhost`, names under `.localhost` and `.test`, and loopback addresses.
- `codiprobe access` has exit codes for a pipeline (0 all tested and nothing found, 1 it did not run, 3 something found, 4 not everything was tested, or answers need a look by hand) and `--json`.
- New command `codiprobe mcp`: the same check for an AI agent on this machine. The agent can start it and read the result, but gets no logins and can't choose an address.
- `codiprobe live` hands the engine the permit of the control plane: a licensed engine needs it for any host but your own machine.
- New command `codiprobe import openapi`: a draft of those requests from an OpenAPI 3 description. It never guesses whose record an address is, copies
  no example values, ignores the servers in the file and fetches nothing. `access` and `live` refuse a draft with blanks.
- Requests can say what is correct: `public`, `allowed` and `personal`. Such an answer is shown in the grid and not reported.
- One server can no longer spoil or hold up the scan of the others. At most 16 addresses of a name are used (the result says how many were
  left out, and is not complete then), a server that answers slowly ends its own measurement, and what a server can put into the result has a size: certificates,
  SSH algorithm names, cookie names, error texts and lines of files.
- A crash on 32-bit ARM with a malformed SSH answer, and a scan that could not be written because of a certificate date in the year 10000, are fixed.
- A name that points to this machine or to a link-local address (such as the metadata service of a cloud) is refused: list the address itself.
  Private addresses of a name that also has public ones are left out. **A name with only private addresses is refused too, unless the scope marks it:**
  "Private address" in the dashboard, `internal: true` in a scope file. A target marked internal no longer reaches a public address through
  NAT64 or a tunnel.
- The daemon says at its check-in which modules it runs, so the dashboard can tell you when one of them never gives a result.
- `--deny` understands `::ffff:10.0.0.0/104`. A token in the path of a Git remote is removed.
- `codiprobe import openapi` stops after 20 seconds, and with Ctrl-C.
- Live tests: the scope proxy also judges what can make a server see another request than the proxy did. It removes headers such as
  `X-HTTP-Method-Override`, `X-Original-URL` and `X-Host`, and refuses a `_method` field, parameters (`;`) and double encoding in a path where only some methods
  are allowed. It drops headers after a body. No request goes out after a stop, also not one that waited. A target that no longer answers stops the run.
- Live tests: an answer to a test account loses every header that can hold a new login. The engine's output on the screen starts with `engine:`, and
  a run stops when the engine writes more than 200 MB or keeps asking for what is not allowed. The counts sent to the dashboard come from the results the runner checked.
- `codiprobe live` says for which test accounts nothing shows that the login works. A request counts as tested only when its owner got an answer.

## 0.1.0-rc.11

- The same runner as 0.1.0-rc.10, of which only the image was published: GitHub refused to sign its SBOM. The SBOM now has a serial number, made
  from its content, so a rebuild still gives the same bytes.
- From this version on, GitHub attests the binaries, the SBOM and the image. SECURITY.md says how to check that.

## 0.1.0-rc.10

- `codiprobe live` sends the results of a live test to your dashboard, not only the counts: the addresses it asked for, the status each
  test account got and what it means, and what was proven. Never the answers of your application, logins, values in the query of an address, or
  the request log; a part of a path that looks like a token is cut short. Names and short codes in a path are sent.
- `--counts-only` keeps the results on this machine. So does the setting of your workspace, and a server that doesn't ask for results.
- The runner does not trust the engine with this: requests and accounts come from your own files, and statuses from the scope proxy.
- A test account can carry a Codigate service token (`Codigate-Client-Id` and `Codigate-Client-Secret`), for an application behind Codigate.
- No engine is published yet.

## 0.1.0-rc.9

- `codiprobe daemon` asks every minute for scans that someone started in the dashboard or with the API, and runs them at once. It
  still scans only what a signed scope lists, and reports how the scan ended.

## 0.1.0-rc.8

- Test accounts must list their `hosts` (`host` or `host:port`); the proxy logs in as them only there. Answers to logged-in requests lose `Set-Cookie`.
- `codiprobe live --accounts FILE`: test accounts with their login headers. They stay on this machine; the engine sends
  `Codiprobe-Account: NAME` and the proxy adds the headers. `--input FILE` hands the engine a file; what the engine writes is
  kept in `OUT/engine/`. `Proxy.TrustRoots` for a staging server with its own CA.

## 0.1.0-rc.7

- Surface: about 20 more paths that should not be public: Subversion, `.DS_Store`, Docker Compose files, `.npmrc` with a token,
  editor upload settings (`sftp.json`), Laravel and Symfony debug tools (Ignition with code execution on, Telescope, the
  profiler), phpMyAdmin, Adminer, Horizon, and OpenAPI descriptions (info). `.git/HEAD` is checked next to `.git/config`.
- Surface: `/.well-known/security.txt` (RFC 9116): missing, without `Expires`, or expired.
## 0.1.0-rc.6

- Port checks: an open port 80 that answers `GET /` with a redirect to an `https://` address is no issue any more. Port 80 is
  still reported when it serves a page, redirects to plain HTTP or doesn't answer.
- New package `live`: the scope proxy for the live pentest (phase 3). It also reads tunnels (CONNECT) to the endpoints of the scope, with
  a certificate authority made per run and limited to the scope's hosts. Not used by a command yet.
- The runner can read the signed live part of a scope (`/api/scopes/{id}/live`) and turn it into the proxy's rules; `live.Watch` stops the
  proxy when someone presses stop in the dashboard, or after 3 checks without an answer.
- New command `codiprobe live --scope ID --engine IMAGE`: runs a live test as confirmed in the dashboard. The engine runs in a container
  with `--network none`, a read-only root and no capabilities; the scope proxy on a Unix socket is its only way out. The run stops when
  the engine ends, the window ends, the budget is used up, the target fails, on Ctrl-C, on Stop in the dashboard, after 3 checks
  without an answer, or when a new version of the live part is confirmed. Every request is in `requests.jsonl` (no bodies, headers or
  query values); the dashboard gets only the counts. No engine is published yet.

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
