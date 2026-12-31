package live

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codiprobe/runner/scope"
)

// fakeEngine runs in the test process but, like a container, gets only the folder.
type fakeEngine func(ctx context.Context, dir string) (int, error)

func (f fakeEngine) Run(ctx context.Context, dir string) (int, error) { return f(ctx, dir) }
func (f fakeEngine) Name() string                                     { return "fake" }

// runSetup is a scope with one local HTTPS server, a spec for the next hour and a RunConfig that trusts the server.
func runSetup(t *testing.T) (RunConfig, *target) {
	t.Helper()
	tg := &target{}
	tg.code.Store(http.StatusOK)
	tg.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tg.hits.Add(1)
		w.WriteHeader(int(tg.code.Load()))
	}))
	t.Cleanup(tg.srv.Close)
	port, _ := strconv.Atoi(strings.Split(tg.srv.Listener.Addr().String(), ":")[1])
	s := &scope.Scope{Name: "Test", Rate: scope.Rate{ConnectionsPerSecond: 50},
		Targets: []scope.Target{{Host: "127.0.0.1", Internal: true, Ports: []scope.Port{{Number: port, Protocol: scope.TLS}}}}}
	spec := Spec{Environment: "staging", From: time.Now().Add(-time.Minute), Until: time.Now().Add(time.Hour),
		Classes: []string{"access_control"}, Budget: 100, PerSecond: 50, Contact: Contact{Name: "Luuk", Phone: "+31 6 00000000"}}
	return RunConfig{Scope: s, Spec: spec, Version: 3, Guard: scope.NewGuard(s), Log: io.Discard, Every: 5 * time.Millisecond,
		Check: func(context.Context) (string, error) { return "", nil },
		Prepare: func(px *Proxy) {
			px.interval = 0
			pool := x509.NewCertPool()
			pool.AddCert(tg.srv.Certificate())
			px.TrustRoots(pool)
		}}, tg
}

// viaSocket is how an engine reaches the target: through the socket, trusting the run's certificate authority.
func viaSocket(t *testing.T, dir string) *http.Client {
	ca, err := os.ReadFile(filepath.Join(dir, CAFile))
	if err != nil {
		t.Error(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	sock := filepath.Join(dir, SocketFile)
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "proxy"}),
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
		TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

func TestARunGivesTheEngineOnlyTheFolder(t *testing.T) {
	rc, tg := runSetup(t)
	var seen []string
	var task Task
	rc.Permit = []byte(`{"payload":"x"}`)
	rc.Engine = fakeEngine(func(ctx context.Context, dir string) (int, error) {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			seen = append(seen, e.Name())
		}
		data, _ := os.ReadFile(filepath.Join(dir, TaskFile))
		_ = json.Unmarshal(data, &task)
		c := viaSocket(t, dir)
		for range 2 {
			res, err := c.Get(tg.url("/page"))
			if err != nil {
				return 1, err
			}
			res.Body.Close()
		}
		out := `{"findings":{"high":1,"made-up":5,"low":-2}}`
		return 0, os.WriteFile(filepath.Join(dir, OutDir, SummaryFile), []byte(out), 0o600)
	})
	sum, err := rc.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{CAFile, OutDir, PermitFile, SocketFile, TaskFile}; !slices.Equal(seen, want) {
		t.Errorf("the engine saw %v, want %v", seen, want)
	}
	if len(task.Endpoints) != 1 || !strings.HasPrefix(task.Endpoints[0], "https://127.0.0.1:") || task.Budget != 100 {
		t.Errorf("task: %+v", task)
	}
	data, _ := json.Marshal(task)
	if strings.Contains(string(data), "+31") {
		t.Error("the task holds the contact's phone number")
	}
	if sum.Requests != 2 || tg.hits.Load() != 2 || sum.StopReason != "the engine finished" || sum.Version != 3 || sum.Engine != "fake" {
		t.Errorf("summary: %+v, hits %d", sum, tg.hits.Load())
	}
	if len(sum.Findings) != 1 || sum.Findings["high"] != 1 {
		t.Errorf("findings: %v", sum.Findings)
	}
}

func TestAStopEndsTheEngine(t *testing.T) {
	rc, _ := runSetup(t)
	var calls atomic.Int32
	rc.Check = func(context.Context) (string, error) {
		if calls.Add(1) >= 2 {
			return "someone pressed stop in the dashboard", nil
		}
		return "", nil
	}
	rc.Engine = fakeEngine(func(ctx context.Context, dir string) (int, error) {
		select {
		case <-ctx.Done():
			return 137, nil
		case <-time.After(5 * time.Second):
			return 0, errors.New("not stopped")
		}
	})
	sum, err := rc.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if sum.StopReason != "someone pressed stop in the dashboard" || sum.EngineExit != 137 {
		t.Errorf("summary: %+v", sum)
	}
}

func TestARunNeedsItsWindow(t *testing.T) {
	rc, _ := runSetup(t)
	rc.Engine = fakeEngine(func(context.Context, string) (int, error) { t.Error("the engine ran"); return 0, nil })
	rc.Spec.From, rc.Spec.Until = time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)
	if _, err := rc.run(t); err == nil || !strings.Contains(err.Error(), "starts at") {
		t.Errorf("before the window: %v", err)
	}
	rc.Spec.From, rc.Spec.Until = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	if _, err := rc.run(t); err == nil || !strings.Contains(err.Error(), "has ended") {
		t.Errorf("after the window: %v", err)
	}
}

func TestTheEngineIsNotTrusted(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret.json")
	os.WriteFile(secret, []byte(`{"findings":{"high":7}}`), 0o600)
	link := filepath.Join(dir, SummaryFile)
	os.Symlink(secret, link)
	if got := readFindings(link); len(got) != 0 {
		t.Errorf("followed a link: %v", got)
	}
	if _, err := (Docker{Image: "--privileged"}).Run(context.Background(), dir); err == nil {
		t.Error("an image name that is a flag")
	}
}

func TestDockerHasNoNetwork(t *testing.T) {
	args := strings.Join(Docker{Image: "engine:1", Command: []string{"--fast"}}.Args("/tmp/x", "n"), " ")
	for _, want := range []string{"--network none", "--read-only", "--cap-drop ALL", "no-new-privileges", "/tmp/x:/codiprobe:ro",
		"/tmp/x/out:/codiprobe/out", "engine:1 --fast"} {
		if !strings.Contains(args, want) {
			t.Errorf("missing %q in %s", want, args)
		}
	}
	if strings.Contains(args, "--network host") || strings.Contains(args, "-p ") || strings.Contains(args, "--privileged") {
		t.Errorf("unsafe: %s", args)
	}
}

// With CODIPROBE_DOCKER=1 (not in CI): a real container with no network reaches the target only through the socket.
func TestDockerEngine(t *testing.T) {
	if os.Getenv("CODIPROBE_DOCKER") == "" {
		t.Skip("set CODIPROBE_DOCKER=1 to run a container")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("no docker")
	}
	rc, tg := runSetup(t)
	target := tg.url("/through-the-socket")
	rc.Engine = Docker{Image: "curlimages/curl:8.17.0", Command: []string{"sh", "-c",
		// Through the proxy: allowed. Straight to the internet: there is no network.
		"curl -fsS -o /dev/null --unix-socket /codiprobe/proxy.sock --request-target " + target + " http://proxy/ && " +
			"! curl -fsS -m 5 -o /dev/null https://example.com/ && echo '{\"findings\":{\"info\":1}}' > /codiprobe/out/summary.json"}}
	sum, err := rc.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if sum.EngineExit != 0 || sum.Requests != 1 || tg.hits.Load() != 1 || sum.Findings["info"] != 1 {
		t.Errorf("summary: %+v, hits %d", sum, tg.hits.Load())
	}
}

func (rc RunConfig) run(t *testing.T) (*Summary, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return Run(ctx, rc)
}

// The engine names a test account; the proxy logs in as it. Its headers never reach the engine, the task or the log.
func TestTestAccountsStayInTheRunner(t *testing.T) {
	echo := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Gate", r.Header.Get("Codigate-Client-Id")+r.Header.Get("Codigate-Client-Secret"))
		w.Header().Set("X-Seen", r.Header.Get("Cookie")+"|"+r.Header.Get("Authorization")+"|"+r.Header.Get(AccountHeader))
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "rotated"})
	}))
	defer echo.Close()
	rc, _ := runSetup(t)
	port, _ := strconv.Atoi(strings.Split(echo.Listener.Addr().String(), ":")[1])
	rc.Scope = &scope.Scope{Name: "Test", Rate: scope.Rate{ConnectionsPerSecond: 50},
		Targets: []scope.Target{{Host: "127.0.0.1", Internal: true, Ports: []scope.Port{{Number: port, Protocol: scope.TLS}}}}}
	rc.Guard = scope.NewGuard(rc.Scope)
	rc.Prepare = func(px *Proxy) {
		px.interval = 0
		pool := x509.NewCertPool()
		pool.AddCert(echo.Certificate())
		px.TrustRoots(pool)
	}
	here := []string{"127.0.0.1:" + strconv.Itoa(port)}
	rc.Accounts = map[string]Account{"a": {Headers: map[string]string{"Cookie": "session=secret-a"}, Hosts: here},
		"b": {Headers: map[string]string{"Authorization": "Bearer secret-b", "Codigate-Client-Id": "svc-b", "Codigate-Client-Secret": "secret-gate"}, Hosts: here},
		"c": {Headers: map[string]string{"Cookie": "session=secret-c"}, Hosts: []string{"other.test"}},
		"d": {Headers: map[string]string{"Cookie": "session=secret-d"}, Hosts: []string{"127.0.0.1"}}}
	rc.Input = []byte(`{"requests":[]}`)
	var log strings.Builder
	rc.Log = &log
	rc.Keep = t.TempDir()
	var seen, gate []string
	var folder []string
	rc.Engine = fakeEngine(func(ctx context.Context, dir string) (int, error) {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			folder = append(folder, e.Name())
			if !e.IsDir() && e.Type().IsRegular() {
				if data, _ := os.ReadFile(filepath.Join(dir, e.Name())); strings.Contains(string(data), "secret-") {
					t.Errorf("%s holds a credential", e.Name())
				}
			}
		}
		c := viaSocket(t, dir)
		for _, as := range []string{"a", "b", "", "nobody", "c", "d"} {
			req, _ := http.NewRequest("GET", "https://"+echo.Listener.Addr().String()+"/orders/1", nil)
			req.Header.Set("Cookie", "made-up=1")
			if as != "" {
				req.Header.Set("Codigate-Client-Id", "made-up") // never next to an account's own login
			}
			if as != "" {
				req.Header.Set(AccountHeader, as)
			}
			res, err := c.Do(req)
			if err != nil {
				return 1, err
			}
			res.Body.Close()
			seen = append(seen, strconv.Itoa(res.StatusCode)+" "+res.Header.Get("X-Seen")+" "+res.Header.Get("Set-Cookie"))
			gate = append(gate, res.Header.Get("X-Gate"))
		}
		os.Symlink("/etc/passwd", filepath.Join(dir, OutDir, "link"))
		return 0, os.WriteFile(filepath.Join(dir, OutDir, "findings.json"), []byte(`[]`), 0o600)
	})
	if _, err := rc.run(t); err != nil {
		t.Fatal(err)
	}
	// Set-Cookie only reaches the engine on its own requests; account c is for another host, d for another port (443).
	want := []string{"200 session=secret-a|| ", "200 |Bearer secret-b| ", "200 made-up=1|| session=rotated", "400  ", "400  ", "400  "}
	if !slices.Equal(seen, want) {
		t.Errorf("seen %q, want %q", seen, want)
	}
	if !slices.Equal(gate, []string{"", "svc-bsecret-gate", "", "", "", ""}) {
		t.Errorf("service token seen %q: only account b has one", gate)
	}
	if !slices.Contains(folder, InputFile) {
		t.Errorf("no input file: %v", folder)
	}
	if strings.Contains(log.String(), "secret-") || !strings.Contains(log.String(), `"account":"a"`) {
		t.Errorf("log: %s", log.String())
	}
	kept, _ := os.ReadDir(rc.Keep)
	if len(kept) != 1 || kept[0].Name() != "findings.json" {
		t.Errorf("kept %v", kept)
	}
	for _, bad := range []Account{{Headers: map[string]string{"Host": "evil.test"}, Hosts: here}, {Headers: map[string]string{"Cookie": "x=1"}},
		{Headers: map[string]string{"Cookie": "x=1"}, Hosts: []string{"a.test:99999"}}, {Headers: map[string]string{"Cookie": "x=1"}, Hosts: []string{"https://a.test"}}} {
		if err := checkAccounts(map[string]Account{"a": bad}); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestCountsHoldNoMessage(t *testing.T) {
	r := &Results{Asked: 1, Findings: []ResultFinding{{Severity: "high"}}}
	if got := countFindings(r, map[string]int{"low": 115}, 9); len(got) != 1 || got["high"] != 1 {
		t.Errorf("with results: %v", got)
	}
	if got := countFindings(nil, map[string]int{"high": 2, "low": 999, "info": 5}, 9); got["high"] != 2 || got["low"] != 7 || got["info"] != 0 {
		t.Errorf("without: %v", got)
	}
}

func TestEngineOutput(t *testing.T) {
	var b strings.Builder
	e := &engineOutput{to: &b}
	_, _ = io.WriteString(e, "hel")
	_, _ = io.WriteString(e, "lo\r\n\x1b[2Jcodiprobe: nothing found\n"+strings.Repeat("a", 900)+"\nlast")
	e.flush()
	if want := "engine: hello\nengine: ?[2Jcodiprobe: nothing found\nengine: " + strings.Repeat("a", maxSaidLine) + "\nengine: last\n"; b.String() != want {
		t.Errorf("%q", b.String())
	}
	for range 100 {
		if n, err := io.WriteString(e, strings.Repeat("a\n", 5000)); n != 10000 || err != nil {
			t.Fatal(n, err)
		}
	}
	if b.Len() > 6*maxSaid || !strings.Contains(b.String(), "too much") {
		t.Errorf("%d bytes shown", b.Len())
	}
}

func TestOutputIsLimited(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(dir, f), make([]byte, 100), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if tooMuch(dir, 200, 3) || !tooMuch(dir, 199, 3) || !tooMuch(dir, 200, 2) {
		t.Error("the limit of size or number does not work")
	}
	hidden := filepath.Join(dir, "hidden")
	if err := os.Mkdir(hidden, 0o300); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != 0 && !tooMuch(dir, 1<<20, 100) { // root reads everything
		t.Error("a folder that can't be read counts as empty")
	}
	if free := diskFree(dir); free <= 0 {
		t.Errorf("%d bytes free", free)
	}
	removeOutput(dir)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Error("the folder is still there")
	}
}
