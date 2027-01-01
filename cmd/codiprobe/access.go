package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/codiprobe/runner/live"
)

// The exit codes of codiprobe access, besides 0 (all requests tested, nothing found) and 1 (it did not run). A pipeline must
// not turn green on a test that asked nothing, such as one with an expired login.
const (
	exitFound      = 3
	exitIncomplete = 4
)

// exitError is a result that a pipeline must see. What it means is already printed.
type exitError struct {
	code    int
	message string
}

func (e *exitError) Error() string { return e.message }

// accessCheck checks who can see what in an application on this machine: no workspace, no scope, nothing is sent anywhere. The
// same proxy and the same container without a network as a live test, but the guard lets through loopback addresses only.
type accessCheck struct {
	engine                          live.Engine
	accountsFile, inputFile, caFile string

	// What load read from those files. Later changes to them don't count.
	accounts map[string]live.Account
	input    []byte
	roots    *x509.CertPool
}

// accessResult is what --json and the MCP server give: like what a live test sends to the dashboard, so without answers, sizes,
// hashes, logins, or values from the query of an address.
type accessResult struct {
	Outcome    string        `json:"outcome"` // "found", "incomplete" or "nothing_found"
	Conclusion string        `json:"conclusion"`
	Tested     int           `json:"tested"` // requests that every account was tried on
	Requests   int           `json:"requests"`
	StopReason string        `json:"stop_reason"`
	Report     string        `json:"report"` // file on this machine, with more details
	Results    *live.Results `json:"results"`
}

func (r *accessResult) exit() error {
	switch r.Outcome {
	case "found":
		return &exitError{exitFound, r.Conclusion}
	case "incomplete":
		return &exitError{exitIncomplete, r.Conclusion}
	}
	return nil
}

func (a *accessCheck) define(fs *flag.FlagSet, engine *string) {
	fs.StringVar(engine, "engine", "", "")
	fs.StringVar(&a.accountsFile, "accounts", "", "")
	fs.StringVar(&a.inputFile, "input", "", "")
	fs.StringVar(&a.caFile, "ca", "", "")
}

func (a *accessCheck) ready(engine string) error {
	switch {
	case engine == "":
		return errors.New("--engine is required: the container image of the test engine")
	case a.accountsFile == "" || a.inputFile == "":
		return errors.New("--accounts and --input are required: at least two test accounts, and the requests with their owner")
	}
	a.engine = live.Docker{Image: engine}
	return nil
}

func access(ctx context.Context, args []string, out io.Writer) error {
	var a accessCheck
	var engine, dir string
	var asJSON bool
	err := parse("access", args, out, func(fs *flag.FlagSet) {
		a.define(fs, &engine)
		fs.StringVar(&dir, "out", "", "")
		fs.BoolVar(&asJSON, "json", false, "")
	})
	if err == nil {
		err = a.ready(engine)
	}
	if err != nil {
		return err
	}
	if dir == "" {
		dir = defaultDir()
	}
	return a.report(ctx, dir, asJSON, out)
}

func (a *accessCheck) report(ctx context.Context, dir string, asJSON bool, out io.Writer) error {
	if !asJSON {
		fmt.Fprintln(out, "Checking who can see what, on this machine only. Nothing is uploaded. Stop it with Ctrl-C.")
	}
	if err := a.load(ctx); err != nil {
		return err
	}
	res, err := a.run(ctx, dir)
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(out, "Stopped: %s. %d requests sent.\nThe report, with what each account got: %s\n", res.StopReason, res.Requests, res.Report)
		if res.Outcome == "nothing_found" {
			fmt.Fprintln(out, res.Conclusion)
		}
	}
	return res.exit()
}

// load reads the files, once: an agent that can write to them can't choose what is asked, or with which logins.
func (a *accessCheck) load(ctx context.Context) (err error) {
	if a.accounts, err = live.ReadAccounts(a.accountsFile); err != nil {
		return err
	}
	if len(a.accounts) < 2 {
		return errors.New("needs at least two test accounts")
	}
	if a.input, err = os.ReadFile(a.inputFile); err != nil {
		return err
	}
	if err := filledIn(a.input); err != nil {
		return err
	}
	if a.caFile != "" {
		pem, err := os.ReadFile(a.caFile)
		if err != nil {
			return err
		}
		if a.roots = x509.NewCertPool(); !a.roots.AppendCertsFromPEM(pem) {
			return fmt.Errorf("%s holds no certificate", a.caFile)
		}
	}
	_, _, _, err = live.Local(ctx, a.input, len(a.accounts))
	return err
}

// run does one check, with what load read. dir must not exist yet: a folder that somebody prepared can hold links to other files.
func (a *accessCheck) run(ctx context.Context, dir string) (*accessResult, error) {
	s, spec, guard, err := live.Local(ctx, a.input, len(a.accounts))
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, fmt.Errorf("the folder for the report must be new: %w", err)
	}
	logFile, err := os.OpenFile(filepath.Join(dir, "requests.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	defer logFile.Close()

	sum, err := live.Run(ctx, live.RunConfig{
		Scope: s, Spec: spec, Version: 1, Guard: guard, Log: logFile, Engine: a.engine,
		Accounts: a.accounts, Input: a.input, Keep: filepath.Join(dir, "engine"),
		Prepare: func(px *live.Proxy) {
			if a.roots != nil {
				px.TrustRoots(a.roots)
			}
		},
	})
	if sum == nil {
		return nil, err
	}
	data, _ := json.MarshalIndent(sum, "", "  ")
	if err := errors.Join(err, writeNew(filepath.Join(dir, "summary.json"), data)); err != nil {
		return nil, err
	}
	switch {
	case sum.EngineExit != 0:
		return nil, fmt.Errorf("the engine ended with exit code %d: this run says nothing (%s)", sum.EngineExit, sum.StopReason)
	case sum.Results == nil:
		return nil, errors.New("the engine left no results: this run says nothing")
	}
	return judgeAccess(sum, filepath.Join(dir, "engine", "report.html")), nil
}

// writeNew never follows a link or replaces a file.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

// judgeAccess is the conclusion of a run. Counts and results both come from the engine: one of them is enough to say "found".
func judgeAccess(sum *live.Summary, report string) *accessResult {
	r := &accessResult{Requests: sum.Requests, StopReason: sum.StopReason, Report: report, Results: sum.Results, Tested: sum.Results.Tested()}
	var found []string
	for _, s := range live.Severities {
		if n := sum.Findings[s]; n > 0 {
			found = append(found, fmt.Sprintf("%d %s", n, s))
		}
	}
	noLogin, look := sum.Results.LoginsNotShown(), sum.Results.ToLookAt()
	switch asked := sum.Results.Asked; {
	case len(found) > 0 || len(sum.Results.Findings) > 0:
		r.Outcome, r.Conclusion = "found", "found: "+strings.Join(found, ", ")
		if look > 0 {
			r.Conclusion += fmt.Sprintf(". In all, %d of %d requests need a look by hand", look, asked)
		}
	case r.Tested < asked || asked == 0 || sum.Results.LeftOut > 0:
		r.Outcome, r.Conclusion = "incomplete", fmt.Sprintf("nothing found, but only %d of %d requests were tested completely: see the report", r.Tested, asked)
		if look > 0 {
			r.Conclusion = fmt.Sprintf("nothing proven, but %d of %d requests need a look by hand, and only %d were tested completely: see the report", look, asked, r.Tested)
		}
	case look > 0:
		r.Outcome, r.Conclusion = "incomplete", fmt.Sprintf("nothing proven, but %d of %d requests need a look by hand: another account, or nobody, got an answer that is not the owner's, or an empty one. If that is correct, mark the request in the input", look, asked)
	case len(noLogin) > 0: // refused because the login expired looks the same as refused because the application is right
		r.Outcome, r.Conclusion = "incomplete", fmt.Sprintf("nothing found, but nothing shows that the login works of: %s. Give each account a request of its own that needs a login, such as its profile", strings.Join(noLogin, ", "))
	default:
		r.Outcome, r.Conclusion = "nothing_found", fmt.Sprintf("Nothing found. Requests tested: %d. That says nothing about others.", asked)
	}
	return r
}
