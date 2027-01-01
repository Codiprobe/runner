package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codiprobe/runner/live"
)

type fakeEngine func(ctx context.Context, dir string) (int, error)

func (f fakeEngine) Run(ctx context.Context, dir string) (int, error) { return f(ctx, dir) }
func (f fakeEngine) Name() string                                     { return "fake" }

// writes is an engine that leaves these files, without asking anything.
func writes(findings, summary string, code int) fakeEngine {
	return func(_ context.Context, dir string) (int, error) {
		out := filepath.Join(dir, live.OutDir)
		return code, errors.Join(os.WriteFile(filepath.Join(out, live.FindingsFile), []byte(findings), 0o600), os.WriteFile(filepath.Join(out, live.SummaryFile), []byte(summary), 0o600))
	}
}

func checkFiles(t *testing.T, engine live.Engine) accessCheck {
	dir := t.TempDir()
	a := accessCheck{engine: engine, accountsFile: filepath.Join(dir, "accounts.json"), inputFile: filepath.Join(dir, "input.json")}
	if err := errors.Join(os.WriteFile(a.accountsFile, []byte(`{"a":{"headers":{"Cookie":"s=topsecret"},"hosts":["127.0.0.1:1"]},"b":{"headers":{"Cookie":"s=b"},"hosts":["127.0.0.1:1"]}}`), 0o600),
		os.WriteFile(a.inputFile, []byte(`{"requests":[{"url":"http://127.0.0.1:1/orders/1?key=private","owner":"a"}]}`), 0o600)); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestExitCodes(t *testing.T) {
	for name, c := range map[string]struct {
		engine fakeEngine
		code   int
	}{
		"found":           {writes(`{"grid":[]}`, `{"findings":{"high":1}}`, 0), exitFound},
		"nothing tested":  {writes(`{"grid":[]}`, `{"findings":{}}`, 0), exitIncomplete},
		"no results":      {writes(`x`, `{}`, 0), 1},
		"engine refused":  {writes(`{"grid":[]}`, `{}`, 3), 1},
		"could not start": {func(context.Context, string) (int, error) { return 0, errors.New("no docker") }, 1},
	} {
		a := checkFiles(t, c.engine)
		var out bytes.Buffer
		err := a.report(t.Context(), filepath.Join(t.TempDir(), "out"), true, &out)
		var e *exitError
		switch {
		case err == nil:
			t.Errorf("%s: exit 0", name)
		case errors.As(err, &e) != (c.code != 1) || e != nil && e.code != c.code:
			t.Errorf("%s: %v", name, err)
		case e != nil && !json.Valid(out.Bytes()), e == nil && out.Len() > 0:
			t.Errorf("%s: printed %q", name, out.String())
		}
	}
}

// A folder that is there already can hold links to files elsewhere.
func TestReportFolderMustBeNew(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(t.TempDir(), "precious")
	if err := errors.Join(os.WriteFile(other, []byte("x"), 0o600), os.Symlink(other, filepath.Join(dir, "summary.json"))); err != nil {
		t.Fatal(err)
	}
	a := checkFiles(t, writes(`{"grid":[]}`, `{"findings":{"high":1}}`, 0))
	var e *exitError
	if err := a.report(t.Context(), dir, true, io.Discard); err == nil || errors.As(err, &e) {
		t.Errorf("%v", err)
	}
	if data, _ := os.ReadFile(other); string(data) != "x" {
		t.Error("it wrote through a link")
	}
}

func TestJudgeAccess(t *testing.T) {
	// The cells are of a, b and no login.
	row := func(url, owner string, verdicts ...string) live.ResultRow {
		r := live.ResultRow{URL: url, Owner: owner}
		for _, v := range verdicts {
			r.Cells = append(r.Cells, live.ResultCell{Verdict: v, Status: map[string]int{"refused": 403, "redirected": 302}[v]})
			if c := &r.Cells[len(r.Cells)-1]; c.Status == 0 {
				c.Status = 200
			}
		}
		return r
	}
	const app, other = "http://localhost:1/x", "http://localhost:2/x"
	a, b := row(app, "a", "owner", "refused", "refused"), row(app, "b", "refused", "owner", "redirected")
	lost := row(app, "a", "owner", "refused", "refused")
	lost.Cells[0].Status = 401
	for name, c := range map[string]struct {
		grid []live.ResultRow
		want string
	}{
		"all tested":                 {[]live.ResultRow{a, b}, "nothing_found"},
		"a marked list":              {[]live.ResultRow{a, b, row(app, "a", "owner", "personal", "refused")}, "nothing_found"},
		"a marked page":              {[]live.ResultRow{a, b, row(app, "a", "owner", "allowed", "allowed")}, "nothing_found"},
		"only a marked page":         {[]live.ResultRow{row(app, "a", "owner", "allowed", "allowed")}, "nothing_found"},
		"another answer":             {[]live.ResultRow{a, b, row(app, "a", "owner", "different", "refused")}, "incomplete"},
		"empty answers":              {[]live.ResultRow{a, b, row(app, "a", "owner", "empty", "refused")}, "incomplete"},
		"same, but no finding":       {[]live.ResultRow{a, b, row(app, "a", "owner", "same", "refused")}, "incomplete"},
		"public, but no finding":     {[]live.ResultRow{a, b, row(app, "a", "owner", "public", "public")}, "incomplete"},
		"two owners":                 {[]live.ResultRow{a, b, row(app, "a", "owner", "owner", "refused")}, "incomplete"},
		"a server error":             {[]live.ResultRow{a, b, row(app, "a", "owner", "unclear", "refused")}, "incomplete"},
		"the owner lost it":          {[]live.ResultRow{a, b, lost}, "incomplete"},
		"the login of b may be dead": {[]live.ResultRow{a}, "incomplete"},
		"b only got a public page":   {[]live.ResultRow{a, row(app, "b", "allowed", "owner", "allowed")}, "incomplete"},
		"b only works elsewhere":     {[]live.ResultRow{a, row(other, "b", "allowed", "owner", "refused")}, "incomplete"},
		"nothing asked":              {nil, "incomplete"},
	} {
		if got := judgeAccess(&live.Summary{Results: &live.Results{Accounts: []string{"a", "b"}, Asked: len(c.grid), Grid: c.grid}}, ""); got.Outcome != c.want {
			t.Errorf("%s: %s", name, got.Conclusion)
		}
	}
	for name, r := range map[string]live.Results{"one not tested": {Asked: 3}, "left out": {Asked: 2, LeftOut: 1}} {
		r.Accounts, r.Grid = []string{"a", "b"}, []live.ResultRow{a, b}
		if got := judgeAccess(&live.Summary{Results: &r}, "").Outcome; got != "incomplete" {
			t.Errorf("%s: %s", name, got)
		}
	}
	lead := row(a.URL, "a", "owner", "different", "refused")
	if got := judgeAccess(&live.Summary{Results: &live.Results{Accounts: []string{"a", "b"}, Asked: 2, Grid: []live.ResultRow{lead}}}, ""); got.Outcome != "incomplete" || !strings.Contains(got.Conclusion, "1 of 2 requests need a look by hand") {
		t.Errorf("a lead in a run that is not complete: %s", got.Conclusion)
	}
	if got := judgeAccess(&live.Summary{Findings: map[string]int{"high": 1}, Results: &live.Results{Accounts: []string{"a", "b"}, Asked: 2, Grid: []live.ResultRow{lead, b}}}, "").Conclusion; got != "found: 1 high. In all, 1 of 2 requests need a look by hand" {
		t.Errorf("leads next to a finding: %s", got)
	}
	if got := judgeAccess(&live.Summary{Results: &live.Results{Findings: []live.ResultFinding{{}}}}, "").Outcome; got != "found" {
		t.Errorf("a finding without a count: %s", got)
	}
}

func TestMCP(t *testing.T) {
	started, stopped := make(chan bool, 5), make(chan bool, 5)
	inputs := make(chan string, 1)
	wait, broken := false, false
	a := checkFiles(t, fakeEngine(func(ctx context.Context, dir string) (int, error) {
		if wait {
			started <- true
			<-ctx.Done()
			stopped <- true
			return 0, ctx.Err()
		}
		if broken {
			return 0, errors.New("secret-answer")
		}
		data, _ := os.ReadFile(filepath.Join(dir, live.InputFile))
		for len(inputs) > 0 {
			<-inputs
		}
		inputs <- string(data)
		return writes(`{"grid":[],"skipped":[]}`, `{"findings":{"high":2}}`, 0)(ctx, dir)
	}))
	s := &mcpServer{check: a, dir: t.TempDir()}
	inR, in := io.Pipe()
	outR, out := io.Pipe()
	ended := make(chan error, 1)
	go func() { ended <- s.serve(t.Context(), inR, out) }()
	answers := bufio.NewScanner(outR)
	send := func(line string) { _, _ = io.WriteString(in, line+"\n") }
	ask := func(line string) string {
		send(line)
		if !answers.Scan() {
			t.Fatal("no answer")
		}
		return answers.Text()
	}
	for _, c := range [][2]string{
		{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`, `"protocolVersion":"2025-03-26"`},
		{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999"}}`, `"protocolVersion":"2025-06-18"`},
		{`{"jsonrpc":"2.0","id":"x","method":"ping"}`, `"id":"x"`},
		{`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, accessTool},
		{`{"jsonrpc":"2.0","id":3,"method":"resources/list"}`, `-32601`},
		{`nonsense`, `-32700`},
		{`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"` + accessTool + `","arguments":{"input":"/etc/passwd"}}}`, `-32602`},
		{`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"` + accessTool + `","arguments":{}}}`, `\"outcome\":\"found\"`},
	} {
		send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`) // has no answer
		if got := ask(c[0]); !strings.Contains(got, c[1]) || strings.Contains(got, "topsecret") || strings.Contains(got, "private") {
			t.Errorf("%s: %s", c[0], got)
		}
	}

	// An agent that edits the input changes nothing: not the address, and not the path either.
	os.WriteFile(a.accountsFile, []byte(`{}`), 0o600)
	os.WriteFile(a.inputFile, []byte(`{"requests":[{"url":"http://127.0.0.1:1/delete-everything","owner":"a"}]}`), 0o600)
	call := `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"` + accessTool + `"}}`
	s.dir = t.TempDir()
	ask(call)
	if asked := <-inputs; len(inputs) != 0 || strings.Contains(asked, "delete-everything") || !strings.Contains(asked, "/orders/1") {
		t.Errorf("asked %s", asked)
	}

	// What went wrong is for the user: it can hold words of the engine.
	broken = true
	s.dir = t.TempDir()
	if got := ask(call); !strings.Contains(got, `"isError":true`) || strings.Contains(got, "secret-answer") {
		t.Errorf("an error: %s", got)
	}
	broken = false

	// One run at a time; it can be cancelled, and it ends when the agent goes away.
	wait = true
	s.dir = t.TempDir()
	send(call)
	<-started
	if got := ask(strings.Replace(call, "6", "7", 1)); !strings.Contains(got, "running already") {
		t.Errorf("second run: %s", got)
	}
	if got := ask(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":6}}`); !strings.Contains(got, `"id":6`) {
		t.Errorf("cancelled: %s", got)
	}
	<-stopped
	s.dir = t.TempDir()
	send(call)
	<-started
	in.Close()
	go io.Copy(io.Discard, outR)
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("the run went on without the agent")
	}
	if err := <-ended; err != nil {
		t.Error(err)
	}

	// The number of runs has a limit.
	var out2 bytes.Buffer
	s = &mcpServer{check: checkFiles(t, writes(`{"grid":[]}`, `{}`, 0)), dir: t.TempDir(), runs: maxRuns}
	if err := s.serve(t.Context(), strings.NewReader(call+"\n"), &out2); err != nil || !strings.Contains(out2.String(), "most runs") {
		t.Errorf("%v, %s", err, out2.String())
	}
}
