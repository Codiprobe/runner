package live

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codiprobe/runner/scope"
)

// The folder an engine sees at /codiprobe. It holds no secret: the key of the run's certificate authority stays in the runner.
const (
	SocketFile  = "proxy.sock"   // the scope proxy, the engine's only way out
	CAFile      = "ca.pem"       // the certificate authority of the run, to trust for tunnels (CONNECT)
	TaskFile    = "task.json"    // what to test: Task
	OutDir      = "out"          // the only folder the engine may write
	SummaryFile = "summary.json" // in OutDir: what the engine found, as counts (EngineSummary)
	InputFile   = "input.json"   // optional: what the customer gives the engine, such as requests to replay (no secrets)
	PermitFile  = "permit.json"  // optional: signed by the control plane, what a licensed engine wants to see for another host than this machine
	maxInput    = 1 << 20
)

// Task tells the engine what it may test. The proxy enforces it; the engine uses it to plan.
type Task struct {
	Scope       string    `json:"scope"`
	Environment string    `json:"environment"`
	Endpoints   []string  `json:"endpoints"` // https://host:port, or http://host:port on this machine (Local)
	Classes     []string  `json:"classes"`
	Until       time.Time `json:"until"`
	Budget      int       `json:"budget"`
	PerSecond   int       `json:"per_second"`
	Writes      []Write   `json:"writes"`
	Accounts    []string  `json:"accounts"` // names of the test accounts: send a request as one with the header Codiprobe-Account
}

// Severities are the levels an engine may count findings in.
var Severities = []string{"critical", "high", "medium", "low", "info"}

// EngineSummary is what an engine writes to out/summary.json: counts only, never the findings themselves.
type EngineSummary struct {
	Findings map[string]int `json:"findings"`
}

// Engine runs a test engine with dir mounted at /codiprobe, until it ends or ctx is cancelled.
type Engine interface {
	Run(ctx context.Context, dir string) (exitCode int, err error)
	Name() string
}

// Summary is what a run always reports to the control plane: counts and times, no request, answer or finding.
type Summary struct {
	Version    int            `json:"version"` // of the live part
	StartedAt  time.Time      `json:"started_at"`
	FinishedAt time.Time      `json:"finished_at"`
	StopReason string         `json:"stop_reason"`
	Engine     string         `json:"engine"`
	EngineExit int            `json:"engine_exit"`
	Findings   map[string]int `json:"findings"`
	Totals

	// Results are the details, nil when the engine left none. Whether they go to the dashboard is a choice, so they are not
	// part of the summary itself (link.LiveRun).
	Results *Results `json:"-"`
}

// RunConfig is one live run.
type RunConfig struct {
	Scope   *scope.Scope
	Spec    Spec
	Version int
	Guard   *scope.Guard
	Engine  Engine
	Log     io.Writer     // the proxy's log, one JSON line per request
	Every   time.Duration // how often to ask whether the run may go on; 0 means 10s
	// Check asks the control plane whether the run may go on: a reason to stop, "" to go on, or an error when it did not answer.
	// Only a run on this machine (Guard.LoopbackOnly) can do without.
	Check func(context.Context) (string, error)
	// Prepare, if set, can change the proxy before the engine starts (tests use it to trust a local server).
	Prepare func(*Proxy)
	// Accounts are the test accounts the proxy logs in as; their headers never reach the engine.
	Accounts map[string]Account
	// Input is handed to the engine as input.json, when set. It must hold no secrets: the engine can read it.
	Input []byte
	// Permit, when set, is handed to the engine as permit.json, as the control plane signed it. The runner itself doesn't use it.
	Permit []byte
	// Keep, when set, is a folder on this machine that gets a copy of what the engine wrote (its findings stay here).
	Keep string
	// RefKey is a secret of this runner that stays the same between runs, for the references in Results.
	RefKey []byte
}

// Run starts the scope proxy on a socket in a new folder, the engine with only that folder, and stops both when the engine
// ends, the window ends, the budget is used up, the target fails, someone presses stop or the control plane goes silent.
func Run(ctx context.Context, rc RunConfig) (*Summary, error) {
	pol, err := rc.Spec.Policy()
	if err != nil {
		return nil, err
	}
	if rc.Check == nil && !rc.Guard.LoopbackOnly {
		return nil, errors.New("a live run needs a way to be stopped from the dashboard")
	}
	now := time.Now()
	switch {
	case now.Before(pol.From):
		return nil, fmt.Errorf("the time window starts at %s", pol.From.Local().Format(time.DateTime))
	case !now.Before(pol.Until):
		return nil, errors.New("the time window has ended: confirm a new one in the dashboard")
	}
	px, err := New(rc.Scope, pol, rc.Guard, rc.Log)
	if err != nil {
		return nil, err
	}
	if rc.Prepare != nil {
		rc.Prepare(px)
	}
	if len(rc.Input) > maxInput {
		return nil, fmt.Errorf("the input for the engine is %d bytes; at most %d", len(rc.Input), maxInput)
	}
	if err := px.SetAccounts(rc.Accounts); err != nil {
		return nil, err
	}

	dir, err := os.MkdirTemp("", "codiprobe-live-")
	if err != nil {
		return nil, err
	}
	defer removeOutput(dir)
	if err := prepareDir(dir, rc, px); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", filepath.Join(dir, SocketFile))
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: px, ReadHeaderTimeout: 30 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	ctx, cancel := context.WithDeadline(ctx, pol.Until)
	defer cancel()
	every := rc.Every
	if every == 0 {
		every = 10 * time.Second
	}
	if rc.Check != nil {
		go Watch(ctx, px, every, 3, rc.Check)
	}
	go func() { // whatever stops the proxy stops the engine
		select {
		case <-px.Done():
			cancel()
		case <-ctx.Done():
		}
	}()

	go watchOutput(ctx, filepath.Join(dir, OutDir), px)

	sum := &Summary{Version: rc.Version, StartedAt: now.UTC().Truncate(time.Second), Engine: rc.Engine.Name()}
	exit, runErr := rc.Engine.Run(ctx, dir)
	switch {
	case ctx.Err() != nil && px.Stopped() == "" && time.Now().Before(pol.Until):
		px.Stop("interrupted on this machine")
	case ctx.Err() != nil && px.Stopped() == "":
		px.Stop("the time window ended")
	case runErr != nil:
		px.Stop("the engine could not run: " + runErr.Error())
	default:
		px.Stop("the engine finished")
	}
	sum.FinishedAt, sum.StopReason, sum.EngineExit, sum.Totals = time.Now().UTC().Truncate(time.Second), px.Stopped(), exit, px.Totals()
	sum.Results = readResults(filepath.Join(dir, OutDir, FindingsFile), px.AccountNames(), rc.Input, rc.RefKey, px.Status)
	sum.Findings = readFindings(filepath.Join(dir, OutDir, SummaryFile))
	if !rc.Guard.LoopbackOnly { // these go to the dashboard; the counts of a run on this machine go nowhere
		sum.Findings = countFindings(sum.Results, sum.Findings, px.Used())
	}
	if rc.Keep != "" {
		if err := keepOutput(filepath.Join(dir, OutDir), rc.Keep); err != nil {
			runErr = errors.Join(runErr, fmt.Errorf("copying the engine's output: %w", err))
		}
	}
	if runErr != nil && ctx.Err() == nil {
		return sum, runErr
	}
	return sum, nil
}

func prepareDir(dir string, rc RunConfig, px *Proxy) error {
	t := Task{Scope: rc.Scope.Name, Environment: rc.Spec.Environment, Classes: rc.Spec.Classes, Until: rc.Spec.Until,
		Budget: rc.Spec.Budget, PerSecond: rc.Spec.PerSecond, Writes: rc.Spec.Writes, Endpoints: []string{}, Accounts: px.AccountNames()}
	for k, e := range px.endpoints {
		t.Endpoints = append(t.Endpoints, scheme(e)+"://"+k)
	}
	slices.Sort(t.Endpoints)
	task, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	var input error
	if rc.Input != nil {
		input = os.WriteFile(filepath.Join(dir, InputFile), rc.Input, 0o644)
	}
	var permit error
	if rc.Permit != nil {
		permit = os.WriteFile(filepath.Join(dir, PermitFile), rc.Permit, 0o644)
	}
	return errors.Join(input, permit,
		os.WriteFile(filepath.Join(dir, TaskFile), task, 0o644),
		os.WriteFile(filepath.Join(dir, CAFile), px.CACertificate(), 0o644),
		os.Mkdir(filepath.Join(dir, OutDir), 0o700),
	)
}

// readFindings reads the engine's counts, keeping only known severities and sane numbers: the engine is not trusted.
func readFindings(path string) map[string]int {
	out := map[string]int{}
	data := readRegular(path, 64<<10)
	var s EngineSummary
	if json.Unmarshal(data, &s) != nil {
		return out
	}
	for k, v := range s.Findings {
		if slices.Contains(Severities, k) && v > 0 && v < 1_000_000 {
			out[k] = v
		}
	}
	return out
}

// countFindings takes the counts from the results that the runner checked. Without results of requests there are only the engine's own counts:
// together no more than the requests that went out, since a large number can hold a part of an answer.
func countFindings(r *Results, claimed map[string]int, requests int) map[string]int {
	out := map[string]int{}
	if r != nil && r.Asked > 0 {
		for _, f := range r.Findings {
			out[f.Severity]++
		}
		return out
	}
	for _, s := range Severities {
		if n := min(claimed[s], requests); n > 0 {
			out[s] = n
			requests -= n
		}
	}
	return out
}

// readRegular reads a file the engine wrote: nil when it is a link (it could point at a file of this machine) or too large.
func readRegular(path string, most int64) []byte {
	if st, err := os.Lstat(path); err != nil || !st.Mode().IsRegular() || st.Size() > most {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return data
}

// Docker runs the engine as a container with no network: the socket of the scope proxy is its only way out.
type Docker struct {
	Image   string
	Command []string // arguments for the engine, after the image
	Binary  string   // "docker" when empty
}

func (d Docker) Name() string { return d.Image }

// Args are the arguments of `docker run`, kept apart so a test can check them.
func (d Docker) Args(dir, name string) []string {
	return append([]string{"run", "--rm", "--name", name, "--label", "codiprobe.live=1",
		"--log-driver", "none", // else Docker keeps all that the engine prints on this disk
		"--network", "none", // no route but the socket
		"--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--pids-limit", "512", "--memory", "2g", "--cpus", "2",
		"--user", strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid()),
		"-v", dir + ":/codiprobe:ro", "-v", filepath.Join(dir, OutDir) + ":/codiprobe/out",
		"-e", "CODIPROBE_PROXY=unix:///codiprobe/" + SocketFile,
		"-e", "CODIPROBE_CA=/codiprobe/" + CAFile,
		"-e", "CODIPROBE_TASK=/codiprobe/" + TaskFile,
		"-e", "CODIPROBE_OUT=/codiprobe/" + OutDir,
		"-e", "CODIPROBE_INPUT=/codiprobe/" + InputFile, // may not exist
		"-e", "CODIPROBE_PERMIT=/codiprobe/" + PermitFile, // may not exist
		d.Image}, d.Command...)
}

func (d Docker) Run(ctx context.Context, dir string) (int, error) {
	if d.Image == "" || strings.HasPrefix(d.Image, "-") || strings.ContainsAny(d.Image, " \t\n") {
		return 0, fmt.Errorf("%q is not a container image", d.Image)
	}
	bin := d.Binary
	if bin == "" {
		bin = "docker"
	}
	name := "codiprobe-live-" + filepath.Base(dir)
	cmd := exec.CommandContext(ctx, bin, d.Args(dir, name)...)
	said := &engineOutput{to: os.Stderr}
	cmd.Stdout, cmd.Stderr = said, said // the same one, so that exec writes one at a time
	cmd.Cancel = func() error {         // stopping the docker client would leave the container running
		_ = exec.Command(bin, "kill", name).Run()
		return cmd.Process.Kill()
	}
	cmd.WaitDelay = 30 * time.Second
	err := cmd.Run()
	said.flush()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	return 0, err
}
