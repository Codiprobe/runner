// Command codiprobe is the Codiprobe runner.

// Measure certificates with small RSA keys too; Go would refuse the handshake.
//
//go:debug rsa1024min=0
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/codiprobe/runner/link"
	"github.com/codiprobe/runner/ports"
	"github.com/codiprobe/runner/probe"
	"github.com/codiprobe/runner/report"
	"github.com/codiprobe/runner/result"
	"github.com/codiprobe/runner/scope"
	"github.com/codiprobe/runner/web"
)

var version = "dev"

const usage = `Usage:
  codiprobe login --url https://CONTROL-PLANE [--name NAME]
      Links this machine to a workspace. A person approves it in the dashboard.
  codiprobe scan quantum [--scope SCOPE-ID] [--out DIR] [--timeout 10s]
      Scans a scope of the workspace and uploads the result. --scope may be left out when there is only one.
  codiprobe scan quantum --offline --scope scope.yaml [--out DIR] [--timeout 10s]
      Scans a scope file and writes result.json, report.md and report.html to DIR. Connects to nothing else.
  codiprobe daemon [--every 24h] [--modules quantum,surface] [--scope SCOPE-ID] [--timeout 10s]
      Keeps running: scans the scopes of the workspace at that interval (1h to 720h) and uploads the results. --scope limits
      it to one scope. Checks in with the workspace every hour, so that it can warn you when this machine goes silent.
  codiprobe live --scope SCOPE-ID --engine IMAGE [--accounts FILE] [--input FILE] [--out DIR] [--counts-only]
      Runs a live test, only as confirmed in the live part of the scope: in its time window, within its budget and rules. The
      engine runs in a container with no network; the scope proxy on this machine is its only way out. Every request is in
      DIR/requests.jsonl (no bodies, headers or query values). The dashboard gets the results: addresses without
      query values, what each account got (a status, never the answer) and what was proven. With --counts-only, or when the
      workspace is set to it, only the counts. Stop with Ctrl-C or in the dashboard. Needs docker.
      --accounts names the test accounts and their login headers (they stay on this machine: the
      proxy adds them, the engine only sees the names). --input is a file for the engine, such as requests to replay.
  codiprobe access --engine IMAGE --accounts FILE --input FILE [--ca FILE] [--out DIR] [--json]
      Checks who can see what in an application on this machine (localhost), without a workspace: every request of --input as its
      owner, as every other test account and without a login. Only GET and HEAD. Refuses every address that is not this
      machine; for another host, use codiprobe live. Uploads nothing: the report is in DIR/engine; DIR must be new. --ca names the certificate
      authority of a local https:// server. Use test data and test accounts. Needs docker. --json prints the result as JSON.
      Exit codes: 0 all requests tested and nothing found, 1 it did not run, 3 something found, 4 not everything was tested,
      or answers need a look by hand.
  codiprobe mcp --engine IMAGE --accounts FILE --input FILE [--ca FILE] [--out DIR]
      The same check for an AI agent on this machine, as an MCP server on standard input and output. The agent can start it and
      read the result, but sees no logins and can't choose another address, account or engine. Reports go to your cache folder.
  codiprobe import openapi --file FILE --base URL [--only /PATH] [--ids FILE] [--personal] [--out input.json]
      Makes a draft of the requests for access or live from an OpenAPI 3 description (JSON or YAML): its GET operations at the
      address of --base. Reads only that file. Fill in the owners and ids it marks as FILL-IN: it never guesses them.
      --ids names the records of each test account, {"alice": {"order": "1"}, "bob": {"order": "2"}}: every address is then written for each
      account that has its ids, and left out by name when none has. --personal marks the addresses without an id as personal: each account gets its own answer there.
      --only keeps the addresses that start with /PATH and may be repeated: make one file for a website and one for its API, with their own accounts.
  codiprobe import laravel --file FILE --base URL [--only /PATH] [--ids FILE] [--personal] [--out input.json]
      The same from the routes of a Laravel application: php artisan route:list --json > routes.json. It leaves out, and names, the
      pages without a login or an id, signed links and routes on another host name.
  codiprobe upload result.json
      Uploads a result that was written earlier.
  codiprobe --version

For scan, daemon and live: --public-only refuses private addresses; --deny refuses an address or CIDR range and may be repeated.

scan quantum measures the TLS and SSH key exchange, versions, ciphers and certificates of the endpoints in the scope.
scan surface visits the front page of every HTTPS endpoint: security headers, cookies, redirects. It also asks for about 40
files that should not be public, such as /.env. Secrets in them are removed on this machine. --skip-files leaves them out.
Scan only what you have authority over.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "codiprobe:", err)
		var result *exitError
		if errors.As(err, &result) {
			os.Exit(result.code)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	switch {
	case len(args) == 1 && (args[0] == "--version" || args[0] == "version"):
		fmt.Fprintln(out, "codiprobe", version)
		return nil
	case len(args) >= 1 && args[0] == "login":
		return login(ctx, args[1:], out)
	case len(args) >= 2 && args[0] == "scan" && modules[args[1]] != nil:
		return scan(ctx, args[1], args[2:], out)
	case len(args) >= 1 && args[0] == "daemon":
		return daemon(ctx, args[1:], out)
	case len(args) >= 1 && args[0] == "live":
		return liveTest(ctx, args[1:], out)
	case len(args) >= 1 && args[0] == "access":
		return access(ctx, args[1:], out)
	case len(args) >= 1 && args[0] == "mcp":
		return mcp(ctx, args[1:], os.Stdin, out)
	case len(args) >= 2 && args[0] == "import" && (args[1] == "openapi" || args[1] == "laravel"):
		return importRequests(ctx, args[1], args[2:], out)
	case len(args) == 2 && args[0] == "upload":
		return upload(ctx, args[1], out)
	}
	fmt.Fprint(out, usage)
	return errors.New("unknown command")
}

func parse(name string, args []string, out io.Writer, define func(*flag.FlagSet)) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Usage = func() { fmt.Fprint(out, usage) }
	define(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return nil
}

func login(ctx context.Context, args []string, out io.Writer) error {
	host, _ := os.Hostname()
	var url, name string
	err := parse("login", args, out, func(fs *flag.FlagSet) {
		fs.StringVar(&url, "url", "", "")
		fs.StringVar(&name, "name", host, "")
	})
	switch {
	case err != nil:
		return err
	case url == "":
		return errors.New("--url is required: the address of the control plane")
	case name == "":
		return errors.New("--name is required: this machine has no hostname")
	}
	path, err := link.Path()
	if err != nil {
		return err
	}
	c, err := link.Login(ctx, url, name, version, func(uri, code, fingerprint string) {
		fmt.Fprintf(out, "Open %s and enter the code %s\nCheck that the page shows this key: %s\nWaiting for approval...\n", uri, code, fingerprint)
	})
	if err != nil {
		return err
	}
	if err := c.Save(path); err != nil {
		return err
	}
	fmt.Fprintf(out, "Linked to the workspace %q. The key of this runner is in %s\n", c.Workspace, path)
	return nil
}

func linked() (*link.Config, error) {
	path, err := link.Path()
	if err != nil {
		return nil, err
	}
	return link.Load(path)
}

func scan(ctx context.Context, module string, args []string, out io.Writer) error {
	var offline bool
	var scopeArg, dir string
	var o options
	err := parse("scan "+module, args, out, func(fs *flag.FlagSet) {
		fs.BoolVar(&offline, "offline", false, "")
		o.define(fs)
		fs.StringVar(&scopeArg, "scope", "", "")
		fs.StringVar(&dir, "out", "", "")
	})
	if err != nil {
		return err
	}

	var c *link.Config
	var s *scope.Scope
	var doc result.Scan // only the head; the module fills in the rest
	if offline {
		if scopeArg == "" {
			return errors.New("--scope is required")
		}
		if s, err = scope.Load(scopeArg); err != nil {
			return err
		}
		doc.Mode, doc.Trust = "offline", "unverified"
		if dir == "" {
			dir = defaultDir()
		}
	} else {
		if c, err = linked(); err != nil {
			return err
		}
		signed, err := chooseScope(ctx, c, scopeArg)
		if err != nil {
			return err
		}
		s, doc = signed.Scope, linkedDoc(signed)
	}
	if dir != "" {
		// Before the scan: a result that can't be written would mean scanning twice. Private: it describes a network.
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}

	data, files, err := modules[module](ctx, s, doc, o, out)
	if err != nil {
		return err
	}
	if dir != "" {
		if err := write(dir, files, out); err != nil {
			return err
		}
	}
	if offline {
		return nil
	}
	url, err := c.Upload(ctx, data)
	if err != nil {
		if dir == "" { // don't lose the scan
			dir = defaultDir()
			if werr := errors.Join(os.MkdirAll(dir, 0o700), write(dir, files, out)); werr != nil {
				return errors.Join(err, werr)
			}
		}
		return fmt.Errorf("the upload failed: %w\nTry again with: codiprobe upload %s", err, filepath.Join(dir, "result.json"))
	}
	fmt.Fprintln(out, "Uploaded:", url)
	return nil
}

// options are the settings of a scan that the command line sets.
type options struct {
	publicOnly bool
	skipFiles  bool
	deny       []netip.Prefix
	timeout    time.Duration
}

func (o *options) define(fs *flag.FlagSet) {
	fs.BoolVar(&o.publicOnly, "public-only", false, "")
	fs.BoolVar(&o.skipFiles, "skip-files", false, "")
	fs.DurationVar(&o.timeout, "timeout", 10*time.Second, "")
	fs.Func("deny", "", func(v string) error {
		p, err := parseRange(v)
		o.deny = append(o.deny, p)
		return err
	})
}

func linkedDoc(s *link.SignedScope) (doc result.Scan) {
	doc.Mode, doc.Trust, doc.Scope.ID, doc.Scope.Version = "linked", "reported", s.ID, s.Version
	return doc
}

// module scans every endpoint of s that it applies to. doc holds the head of the document. It returns the document, and the files
// to write for people: the document itself too.
type module func(ctx context.Context, s *scope.Scope, doc result.Scan, o options, out io.Writer) ([]byte, map[string][]byte, error)

var modules = map[string]module{"quantum": quantum, "surface": surface}

func (o *options) guard(s *scope.Scope) *scope.Guard {
	g := scope.NewGuard(s)
	g.PublicOnly, g.Deny = o.publicOnly, o.deny
	return g
}

func begin(doc *result.Scan, name, schema string, s *scope.Scope) {
	doc.SchemaVersion, doc.Module, doc.RunnerVersion = schema, name, version
	doc.Scope.Name, doc.Scope.SHA256, doc.Scope.AuthorizedBy, doc.Scope.AuthorizedAt = s.Name, s.SHA256, s.AuthorizedBy, s.AuthorizedAt
	doc.StartedAt = time.Now().UTC().Truncate(time.Second)
}

var errInterrupted = errors.New("interrupted, nothing written")

func quantum(ctx context.Context, s *scope.Scope, doc result.Scan, o options, out io.Writer) ([]byte, map[string][]byte, error) {
	begin(&doc, "quantum", result.SchemaVersion, s)
	doc.Endpoints = []result.Endpoint{}
	p := &probe.Prober{Guard: o.guard(s), Timeout: o.timeout}
	endpoints := s.Endpoints()
	for i, ep := range endpoints {
		for _, r := range p.Probe(ctx, ep) {
			doc.Endpoints = append(doc.Endpoints, r)
			fmt.Fprintf(out, "[%d/%d] %s (%s) %s: %s\n", i+1, len(endpoints), ep, ep.Protocol, r.Address, r.Verdict)
		}
		if ctx.Err() != nil {
			return nil, nil, errInterrupted
		}
	}
	doc.FinishedAt = time.Now().UTC().Truncate(time.Second)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	md, html, err := report.Render(&doc)
	return data, map[string][]byte{"result.json": data, "report.md": md, "report.html": html}, err
}

func surface(ctx context.Context, s *scope.Scope, head result.Scan, o options, out io.Writer) ([]byte, map[string][]byte, error) {
	begin(&head, "surface", result.WebSchemaVersion, s)
	doc := result.WebScan{Scan: head, Endpoints: []result.Web{}}
	guard := o.guard(s)
	c := &web.Checker{Guard: guard, Timeout: o.timeout, Version: version, SkipFiles: o.skipFiles}
	endpoints := slices.DeleteFunc(s.Endpoints(), func(ep scope.Endpoint) bool { return !web.Applies(ep) })
	for i, ep := range endpoints {
		for _, r := range c.Check(ctx, ep) {
			doc.Endpoints = append(doc.Endpoints, r)
			fmt.Fprintf(out, "[%d/%d] %s %s: %s, %d issues\n", i+1, len(endpoints), ep, r.Address, r.Status, len(r.Issues))
		}
		if ctx.Err() != nil {
			return nil, nil, errInterrupted
		}
	}
	if s.CheckPorts != "" {
		fmt.Fprintf(out, "Checking %d common ports that the scope does not list\n", len(s.PortChecks()))
		doc.Ports = (&ports.Checker{Guard: guard, Timeout: o.timeout}).Check(ctx, s)
		if ctx.Err() != nil {
			return nil, nil, errInterrupted
		}
		for _, p := range doc.Ports {
			fmt.Fprintf(out, "%s %s: %s, %d open\n", p.Host, p.Address, p.Status, len(p.Open))
		}
	}
	doc.FinishedAt = time.Now().UTC().Truncate(time.Second)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	md, err := report.RenderWeb(&doc)
	return data, map[string][]byte{"result.json": data, "report.md": md}, err
}

func defaultDir() string { return "codiprobe-" + time.Now().Format("20060102-150405") }

func chooseScope(ctx context.Context, c *link.Config, id string) (*link.SignedScope, error) {
	if id == "" {
		list, err := c.Scopes(ctx)
		if err != nil {
			return nil, err
		}
		if len(list) == 0 {
			return nil, errors.New("the workspace has no scope yet: create one in the dashboard")
		}
		if len(list) > 1 {
			msg := "the workspace has several scopes, choose one with --scope:"
			for _, s := range list {
				msg += fmt.Sprintf("\n  %s  %s", s.ID, s.Name)
			}
			return nil, errors.New(msg)
		}
		id = list[0].ID
	}
	return c.Scope(ctx, id)
}

func write(dir string, files map[string][]byte, out io.Writer) error {
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "Wrote %s to %s\n", strings.Join(slices.Sorted(maps.Keys(files)), ", "), dir)
	return nil
}

func upload(ctx context.Context, path string, out io.Writer) error {
	c, err := linked()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	url, err := c.Upload(ctx, data)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "Uploaded:", url)
	return nil
}

// parseRange reads a CIDR range, or one address as the range of only that address.
func parseRange(v string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(v)
	if err == nil && p.Addr().Is4In6() { // ::ffff:10.0.0.0/104 is 10.0.0.0/8; as written it would match nothing
		if p.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("%s: write the IPv4 and the IPv6 range apart", v)
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p, err
}
