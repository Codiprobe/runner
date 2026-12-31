package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codiprobe/runner/link"
	"github.com/codiprobe/runner/live"
)

// liveTest runs a live test of a scope: only with a live part that a person confirmed in the dashboard, only in its window,
// and only through the scope proxy. The engine runs in a container with no network. The requests stay in a local log; the
// dashboard gets the results (live.Results), or only the counts when the workspace or --counts-only says so.
func liveTest(ctx context.Context, args []string, out io.Writer) error {
	var scopeID, engine, dir, accountsFile, inputFile string
	var countsOnly bool
	var o options
	err := parse("live", args, out, func(fs *flag.FlagSet) {
		fs.StringVar(&scopeID, "scope", "", "")
		fs.StringVar(&engine, "engine", "", "")
		fs.StringVar(&dir, "out", "", "")
		fs.StringVar(&accountsFile, "accounts", "", "")
		fs.StringVar(&inputFile, "input", "", "")
		fs.BoolVar(&countsOnly, "counts-only", false, "")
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
		if err := filledIn(input); err != nil {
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
	if lv.Version != signed.Version { // the hosts of one version with the rules of another
		return errors.New("the scope was changed a moment ago: start the live test again")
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
		Engine: live.Docker{Image: engine}, Accounts: accounts, Input: input, Permit: lv.Permit, Keep: filepath.Join(dir, "engine"), RefKey: c.LiveRefKey(),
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
	fmt.Fprintf(out, "The full report on this machine: %s\n", filepath.Join(dir, "engine"))
	if sum.Results != nil {
		if no := sum.Results.LoginsNotShown(); len(no) > 0 {
			fmt.Fprintf(out, "Nothing shows that the login works of: %s. A refusal of these accounts proves nothing. Give each account a request of its own that needs a login.\n", strings.Join(no, ", "))
		}
	}
	// Report even after an interrupt: the dashboard should know a run happened.
	uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	details, why := sendDetails(uctx, c, scopeID, sum, countsOnly)
	where, err := c.LiveRun(uctx, scopeID, sum, details)
	var refused *link.APIError
	if details && errors.As(err, &refused) && refused.Status == http.StatusUnprocessableEntity { // the run itself must always be known
		details, why = false, "it refused the results ("+refused.Message+")"
		where, err = c.LiveRun(uctx, scopeID, sum, false)
	}
	if err != nil {
		return errors.Join(runErr, fmt.Errorf("the run was not reported: %w (everything is in %s)", err, dir))
	}
	if details {
		fmt.Fprintf(out, "Sent the results to the dashboard, without answers, logins or values in addresses: %s\n", where)
	} else {
		fmt.Fprintf(out, "Sent only the counts to the dashboard, because %s: %s\n", why, where)
	}
	return runErr
}

// sendDetails says whether the results may go to the dashboard, and why not. It asks again after the run: an admin can have
// switched to counts only while it ran.
func sendDetails(ctx context.Context, c *link.Config, id string, sum *live.Summary, countsOnly bool) (bool, string) {
	if countsOnly {
		return false, "of --counts-only"
	}
	if sum.Results == nil {
		return false, "the engine left no results"
	}
	switch lv, err := c.Live(ctx, id); {
	case err != nil:
		return false, "the setting of the workspace could not be read (" + err.Error() + ")"
	case !lv.Details:
		return false, "the workspace is set to counts only"
	}
	return true, ""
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
