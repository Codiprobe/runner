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
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/codiprobe/runner/link"
	"github.com/codiprobe/runner/probe"
	"github.com/codiprobe/runner/report"
	"github.com/codiprobe/runner/result"
	"github.com/codiprobe/runner/scope"
)

var version = "dev"

const usage = `Usage:
  codiprobe login --url https://CONTROL-PLANE [--name NAME]
      Links this machine to a workspace. A person approves it in the dashboard.
  codiprobe scan quantum [--scope SCOPE-ID] [--out DIR] [--timeout 10s]
      Scans a scope of the workspace and uploads the result. --scope may be left out when there is only one.
  codiprobe scan quantum --offline --scope scope.yaml [--out DIR] [--timeout 10s]
      Scans a scope file and writes result.json, report.md and report.html to DIR. Connects to nothing else.
  codiprobe daemon [--every 24h] [--scope SCOPE-ID] [--timeout 10s]
      Keeps running: scans the scopes of the workspace at that interval (1h to 720h) and uploads the results. --scope limits
      it to one scope. Checks in with the workspace every hour, so that it can warn you when this machine goes silent.
  codiprobe upload result.json
      Uploads a result that was written earlier.
  codiprobe --version

For scan and daemon: --public-only refuses private addresses; --deny refuses an address or CIDR range and may be repeated.

It measures the TLS and SSH key exchange, versions, ciphers and certificates of the endpoints in the scope.
Scan only what you have authority over.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "codiprobe:", err)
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
	case len(args) >= 2 && args[0] == "scan" && args[1] == "quantum":
		return scan(ctx, args[2:], out)
	case len(args) >= 1 && args[0] == "daemon":
		return daemon(ctx, args[1:], out)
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

func scan(ctx context.Context, args []string, out io.Writer) error {
	var offline bool
	var scopeArg, dir string
	var o options
	err := parse("scan quantum", args, out, func(fs *flag.FlagSet) {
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
	var doc result.Scan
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

	data, err := measure(ctx, s, &doc, o, out)
	if err != nil {
		return err
	}
	if dir != "" {
		if err := write(dir, &doc, data, out); err != nil {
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
			if werr := errors.Join(os.MkdirAll(dir, 0o700), write(dir, &doc, data, out)); werr != nil {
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
	deny       []netip.Prefix
	timeout    time.Duration
}

func (o *options) define(fs *flag.FlagSet) {
	fs.BoolVar(&o.publicOnly, "public-only", false, "")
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

// measure scans every endpoint of s, completes doc and returns it as JSON.
func measure(ctx context.Context, s *scope.Scope, doc *result.Scan, o options, out io.Writer) ([]byte, error) {
	doc.SchemaVersion, doc.Module, doc.RunnerVersion, doc.Endpoints = result.SchemaVersion, "quantum", version, []result.Endpoint{}
	doc.Scope.Name, doc.Scope.SHA256, doc.Scope.AuthorizedBy, doc.Scope.AuthorizedAt = s.Name, s.SHA256, s.AuthorizedBy, s.AuthorizedAt
	guard := scope.NewGuard(s)
	guard.PublicOnly, guard.Deny = o.publicOnly, o.deny
	p := &probe.Prober{Guard: guard, Timeout: o.timeout}
	doc.StartedAt = time.Now().UTC().Truncate(time.Second)
	endpoints := s.Endpoints()
	for i, ep := range endpoints {
		for _, r := range p.Probe(ctx, ep) {
			doc.Endpoints = append(doc.Endpoints, r)
			fmt.Fprintf(out, "[%d/%d] %s (%s) %s: %s\n", i+1, len(endpoints), ep, ep.Protocol, r.Address, r.Verdict)
		}
		if ctx.Err() != nil {
			return nil, errors.New("interrupted, nothing written")
		}
	}
	doc.FinishedAt = time.Now().UTC().Truncate(time.Second)
	return json.MarshalIndent(doc, "", "  ")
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

func write(dir string, doc *result.Scan, data []byte, out io.Writer) error {
	md, html, err := report.Render(doc)
	if err != nil {
		return err
	}
	for name, content := range map[string][]byte{"result.json": data, "report.md": md, "report.html": html} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			return err
		}
	}
	fmt.Fprintln(out, "Wrote result.json, report.md and report.html to", dir)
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
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	return netip.ParsePrefix(v)
}
