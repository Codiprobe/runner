package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/codiprobe/runner/link"
)

const (
	checkIn  = time.Hour
	askEvery = time.Minute // for scans that someone asked for
	minEvery = time.Hour
	maxEvery = 30 * 24 * time.Hour
)

// job is what the daemon remembers of one module of one scope. Only in memory: after a restart it scans again.
type job struct {
	next    time.Time
	pending []byte // a result that could not be uploaded yet
}

type daemonRun struct {
	config  *link.Config
	every   time.Duration
	scope   string // only this one, when set
	modules []string
	opts    options
	jobs    map[string]*job
	askFail bool // the last question for scan requests failed: log it once
	out     io.Writer
}

func daemon(ctx context.Context, args []string, out io.Writer) error {
	d := &daemonRun{jobs: map[string]*job{}, out: out}
	var list string
	err := parse("daemon", args, out, func(fs *flag.FlagSet) {
		fs.DurationVar(&d.every, "every", 24*time.Hour, "")
		fs.StringVar(&d.scope, "scope", "", "")
		fs.StringVar(&list, "modules", "quantum,surface", "")
		d.opts.define(fs)
	})
	if err != nil {
		return err
	}
	if d.every < minEvery || d.every > maxEvery {
		return errors.New("--every must be between 1h and 720h")
	}
	d.modules = strings.Split(list, ",")
	for _, m := range d.modules {
		if modules[m] == nil {
			return fmt.Errorf("--modules: there is no module %q, only quantum and surface", m)
		}
	}
	if d.config, err = linked(); err != nil {
		return err
	}
	d.log("Scanning for the workspace %q every %s", d.config.Workspace, d.every)
	var next time.Time
	for {
		start := time.Now()
		if !start.Before(next) {
			d.round(ctx, start)
			next = start.Add(checkIn)
		}
		d.requested(ctx)
		select {
		case <-ctx.Done():
			d.log("Stopped")
			return nil
		case <-time.After(askEvery):
		}
	}
}

// requested runs the scans that someone asked for. The control plane only says which scope: what may be touched is in the
// signed scope, as for every scan.
func (d *daemonRun) requested(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	requests, err := d.config.ScanRequests(ctx)
	if err != nil {
		if !d.askFail && ctx.Err() == nil {
			d.log("Could not ask for requested scans: %v", err)
		}
		d.askFail = true
		return
	}
	d.askFail = false
	for _, r := range requests {
		if ctx.Err() != nil {
			return
		}
		if d.scope != "" && r.ScopeID != d.scope {
			continue // for another runner
		}
		if err := d.config.TakeScan(ctx, r.ID); err != nil {
			var api *link.APIError
			if !errors.As(err, &api) || api.Status != http.StatusConflict {
				d.log("Could not take a requested scan: %v", err)
			}
			continue
		}
		var problems []string
		for _, m := range d.modules {
			key := m + " " + r.ScopeID
			j := d.jobs[key]
			if j == nil {
				j = &job{}
				d.jobs[key] = j
			}
			j.next = time.Time{} // due now; the next one by itself is a full interval later
			if err := d.handle(ctx, m, r.ScopeID, j, time.Now()); err != nil {
				d.log("Requested scan, %s: %v", m, err)
				problems = append(problems, m+": "+err.Error())
			}
		}
		if ctx.Err() != nil {
			problems = append(problems, "the runner was stopped")
		}
		// Also when the daemon is being stopped: otherwise the request looks busy for hours.
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		if err := d.config.FinishScan(end, r.ID, strings.Join(problems, "; ")); err != nil {
			d.log("Could not report a requested scan: %v", err)
		}
		cancel()
	}
}

// round checks in, scans what is due and uploads what is waiting. An error is logged and never ends the daemon: the next
// round tries again, also when the runner was revoked or a proxy in between refused the request.
func (d *daemonRun) round(ctx context.Context, now time.Time) {
	if err := d.config.Heartbeat(ctx, version, d.every, d.modules); err != nil {
		d.log("Could not check in: %v", err)
	}
	scopes := []link.ScopeInfo{{ID: d.scope, Name: d.scope}}
	if d.scope == "" {
		var err error
		if scopes, err = d.config.Scopes(ctx); err != nil {
			d.log("Could not read the scopes: %v", err)
			return
		}
	}
	current := map[string]*job{}
	for _, s := range scopes {
		for _, m := range d.modules {
			if ctx.Err() != nil {
				return
			}
			key := m + " " + s.ID
			j := d.jobs[key]
			if j == nil {
				j = &job{}
			}
			current[key] = j
			if err := d.handle(ctx, m, s.ID, j, now); err != nil && ctx.Err() == nil {
				d.log("Scope %s, %s: %v", s.Name, m, err)
			}
		}
	}
	d.jobs = current // forgets scopes that are gone
}

func (d *daemonRun) handle(ctx context.Context, module, id string, j *job, now time.Time) error {
	if !now.Before(j.next) {
		signed, err := d.config.Scope(ctx, id)
		if err != nil {
			return err
		}
		// No line per host: a daemon's log often goes to a shared log store, and the results are in the dashboard.
		data, _, err := modules[module](ctx, signed.Scope, linkedDoc(signed), d.opts, io.Discard)
		if err != nil {
			return err
		}
		d.log("Scanned %s, %s: %s", signed.Scope.Name, module, summary(data))
		j.next, j.pending = now.Add(d.every), data
	}
	if j.pending == nil {
		return nil
	}
	url, err := d.config.Upload(ctx, j.pending)
	var api *link.APIError
	if errors.As(err, &api) && (api.Status == http.StatusUnprocessableEntity || api.Status == http.StatusRequestEntityTooLarge) {
		j.pending = nil // the same document would be refused again
	}
	if err != nil {
		return fmt.Errorf("the upload failed: %w", err)
	}
	j.pending = nil
	d.log("Uploaded: %s", url)
	return nil
}

// summary counts what a result holds, without naming a host: "24 endpoints: 22 protected, 2 unknown; 3 issues".
func summary(data []byte) string {
	var doc struct {
		Endpoints []struct {
			Verdict string `json:"verdict"`
			Status  string `json:"status"`
			Issues  []any  `json:"issues"`
		} `json:"endpoints"`
		Ports []struct {
			Open []int `json:"open"`
		} `json:"ports"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return "no summary"
	}
	counts, issues := map[string]int{}, 0
	for _, e := range doc.Endpoints {
		counts[cmp.Or(e.Verdict, e.Status)]++
		issues += len(e.Issues)
	}
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(counts)) {
		parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
	}
	out := fmt.Sprintf("%d endpoints", len(doc.Endpoints))
	if len(parts) > 0 {
		out += ": " + strings.Join(parts, ", ")
	}
	out += fmt.Sprintf("; %d issues", issues)
	if doc.Ports != nil {
		open := 0
		for _, p := range doc.Ports {
			open += len(p.Open)
		}
		out += fmt.Sprintf("; %d hosts port-checked, %d unlisted ports open", len(doc.Ports), open)
	}
	return out
}

func (d *daemonRun) log(format string, args ...any) {
	fmt.Fprintf(d.out, time.Now().UTC().Format(time.RFC3339)+" "+format+"\n", args...)
}
