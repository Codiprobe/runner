package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/codiprobe/runner/link"
	"github.com/codiprobe/runner/live"
)

// liveTest runs a live test of a scope: only with a live part that a person confirmed in the dashboard, only in its window,
// and only through the scope proxy. The engine runs in a container with no network. The requests stay in a local log; the
// control plane gets the counts.
func liveTest(ctx context.Context, args []string, out io.Writer) error {
	var scopeID, engine, dir, accountsFile, inputFile string
	var o options
	err := parse("live", args, out, func(fs *flag.FlagSet) {
		fs.StringVar(&scopeID, "scope", "", "")
		fs.StringVar(&engine, "engine", "", "")
		fs.StringVar(&dir, "out", "", "")
		fs.StringVar(&accountsFile, "accounts", "", "")
		fs.StringVar(&inputFile, "input", "", "")
		o.define(fs)
	})
	switch {
	case err != nil:
		return err
	case scopeID == "":
		return errors.New("--scope is required: a live test is always for one scope")
	case engine == "":
		return errors.New("--engine is required: the container image of the test engine")
	}
	var accounts map[string]live.Account
	if accountsFile != "" {
		if accounts, err = live.ReadAccounts(accountsFile); err != nil {
			return err
		}
	}
	var input []byte
	if inputFile != "" {
		if input, err = os.ReadFile(inputFile); err != nil {
			return err
		}
	}
	c, err := linked()
	if err != nil {
		return err
	}
	signed, err := c.Scope(ctx, scopeID)
	if err != nil {
		return err
	}
	lv, err := c.Live(ctx, scopeID)
	if err != nil {
		return err
	}
	if lv.StoppedAt != nil {
		return errors.New("the live test of this scope was stopped in the dashboard: only a new confirmed version allows a new run")
	}
	if dir == "" {
		dir = defaultDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	logPath := filepath.Join(dir, "requests.jsonl")
	logFile, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer logFile.Close()

	fmt.Fprintf(out, "Live test of %q, version %d, %s, confirmed by %s. Until %s, at most %d requests. Contact: %s.\n",
		signed.Scope.Name, lv.Version, lv.Environment, lv.ConfirmedBy, lv.Until.Local().Format(time.DateTime), lv.Budget, lv.Contact.Name)
	fmt.Fprintln(out, "Stop it with Ctrl-C here, or with Stop live test in the dashboard.")
	sum, runErr := live.Run(ctx, live.RunConfig{
		Scope: signed.Scope, Spec: lv.Spec, Version: lv.Version, Guard: o.guard(signed.Scope), Log: logFile,
		Engine: live.Docker{Image: engine}, Accounts: accounts, Input: input, Keep: filepath.Join(dir, "engine"),
		Check: func(ctx context.Context) (string, error) { return stillAllowed(ctx, c, scopeID, lv.Version) },
	})
	if sum == nil {
		return runErr
	}
	data, _ := json.MarshalIndent(sum, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "summary.json"), data, 0o600); err != nil {
		return errors.Join(runErr, err)
	}
	fmt.Fprintf(out, "Stopped: %s. %d requests, %d refused by the proxy, %d server errors. Log: %s\n",
		sum.StopReason, sum.Requests, sum.Refused, sum.ServerErrors, logPath)
	fmt.Fprintf(out, "The engine's own output (its findings, which stay on this machine): %s\n", filepath.Join(dir, "engine"))
	// Report even after an interrupt: the dashboard should know a run happened.
	uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := c.LiveRun(uctx, scopeID, sum); err != nil {
		return errors.Join(runErr, fmt.Errorf("the summary was not reported: %w (it is in %s)", err, dir))
	}
	fmt.Fprintln(out, "Reported the summary to the dashboard.")
	return runErr
}

// stillAllowed asks the control plane whether the run may go on.
func stillAllowed(ctx context.Context, c *link.Config, id string, version int) (string, error) {
	lv, err := c.Live(ctx, id)
	switch {
	case err != nil:
		return "", err
	case lv.StoppedAt != nil:
		return "someone pressed stop in the dashboard", nil
	case lv.Version != version:
		return fmt.Sprintf("version %d of the live part was confirmed: start a new run for it", lv.Version), nil
	}
	return "", nil
}
