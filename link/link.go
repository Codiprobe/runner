// Package link connects the runner to a Codiprobe workspace: it logs in, downloads signed scopes and uploads results.
// The runner proves who it is with its own Ed25519 key; there is no password or token to steal from the server.
package link

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/codiprobe/runner/live"
	"github.com/codiprobe/runner/scope"
)

const (
	requestContext = "codiprobe-request-v1\n"
	scopeContext   = "codiprobe-scope-v1\n"
	liveContext    = "codiprobe-live-v1\n"
	maxResponse    = 4 << 20
)

// Config is what login stores: which workspace, and this runner's key.
type Config struct {
	URL       string `json:"url"`
	RunnerID  string `json:"runner_id"`
	Workspace string `json:"workspace"`
	ServerKey []byte `json:"server_key"` // verifies scopes; trusted at login, over TLS
	Seed      []byte `json:"seed"`       // private key of this runner
}

// ErrNotLinked means login has not been done on this machine.
var ErrNotLinked = errors.New("this runner is not linked to a workspace: run codiprobe login first, or use --offline")

// Path is the config file: $CODIPROBE_CONFIG, or runner.json in the user's config directory.
func Path() (string, error) {
	if p := os.Getenv("CODIPROBE_CONFIG"); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "codiprobe", "runner.json"), nil
}

// Load reads the config of a linked runner.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotLinked
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(c.Seed) != ed25519.SeedSize || len(c.ServerKey) != ed25519.PublicKeySize || c.RunnerID == "" {
		return nil, fmt.Errorf("%s is damaged: run codiprobe login again", path)
	}
	if err := checkURL(c.URL); err != nil {
		return nil, err
	}
	return &c, nil
}

// Save writes the config so that only this user can read it, and never leaves half a file.
func (c *Config) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".runner-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(data, '\n'))
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// checkURL wants https, except on this machine.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.TrimSuffix(u.Path, "/") != "" {
		return fmt.Errorf("%q is not the address of a control plane, such as https://app.example.com", raw)
	}
	local := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return fmt.Errorf("%s: only https is accepted", raw)
	}
	return nil
}

var client = &http.Client{
	Timeout: 60 * time.Second,
	// A signed request is for one server.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// APIError is an answer other than 2xx.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("the control plane answered %d: %s", e.Status, e.Message)
}

// call sends one request, signed when key is set, and decodes the JSON answer into out.
func call(ctx context.Context, base, method, path, runner string, key ed25519.PrivateKey, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(base, "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != nil {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		req.Header.Set("Codiprobe-Runner", runner)
		req.Header.Set("Codiprobe-Timestamp", ts)
		req.Header.Set("Codiprobe-Signature", base64.StdEncoding.EncodeToString(ed25519.Sign(key, signed(method, path, ts, body))))
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return err
	}
	if len(data) > maxResponse {
		return errors.New("the answer of the control plane is too large")
	}
	if res.StatusCode/100 != 2 {
		var e struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(data, &e) != nil || e.Message == "" {
			e.Message = http.StatusText(res.StatusCode)
		}
		return &APIError{res.StatusCode, printable(e.Message)}
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("the control plane sent something unexpected: %w", err)
	}
	return nil
}

func signed(method, path, ts string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(requestContext + method + "\n" + path + "\n" + ts + "\n" + hex.EncodeToString(sum[:]))
}

// printable keeps text from the server from controlling the terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r < 0xa0 {
			return ' '
		}
		return r
	}, s)
}

// Fingerprint is the short form of a runner's public key, shown on both sides at login.
func Fingerprint(public ed25519.PublicKey) string {
	sum := sha256.Sum256(public)
	return hex.EncodeToString(sum[:8])
}

// Login links this machine: a person approves the code in the dashboard. prompt tells them where and what.
func Login(ctx context.Context, base, name, version string, prompt func(uri, code, fingerprint string)) (*Config, error) {
	if err := checkURL(base); err != nil {
		return nil, err
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]any{"public_key": []byte(public), "name": name, "version": version})
	if err != nil {
		return nil, err
	}
	var code struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
	}
	if err := call(ctx, base, http.MethodPost, "/api/device/code", "", nil, body, &code); err != nil {
		return nil, err
	}
	if code.DeviceCode == "" || code.UserCode == "" {
		return nil, errors.New("the control plane sent no code")
	}
	prompt(printable(code.VerificationURI), printable(code.UserCode), Fingerprint(public))

	body, err = json.Marshal(map[string]string{"device_code": code.DeviceCode})
	if err != nil {
		return nil, err
	}
	interval := time.Duration(min(max(code.Interval, 1), 60)) * time.Second
	deadline := time.Now().Add(time.Duration(min(max(code.ExpiresIn, 1), 3600)) * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
		var t struct {
			Status    string `json:"status"` // pending, approved or denied
			RunnerID  string `json:"runner_id"`
			Workspace string `json:"workspace"`
			ServerKey []byte `json:"server_key"`
		}
		if err := call(ctx, base, http.MethodPost, "/api/device/token", "", nil, body, &t); err != nil {
			var api *APIError
			if errors.As(err, &api) && api.Status == http.StatusTooManyRequests {
				interval += 5 * time.Second
				continue
			}
			return nil, err
		}
		switch t.Status {
		case "pending":
		case "denied":
			return nil, errors.New("the request was denied in the dashboard")
		case "approved":
			if t.RunnerID == "" || len(t.ServerKey) != ed25519.PublicKeySize {
				return nil, errors.New("the control plane sent an incomplete approval")
			}
			return &Config{URL: strings.TrimSuffix(base, "/"), RunnerID: t.RunnerID, Workspace: printable(t.Workspace), ServerKey: t.ServerKey, Seed: private.Seed()}, nil
		default:
			return nil, fmt.Errorf("the control plane sent an unknown status %q", printable(t.Status))
		}
	}
	return nil, errors.New("the code expired: run codiprobe login again")
}

func (c *Config) call(ctx context.Context, method, path string, body []byte, out any) error {
	return call(ctx, c.URL, method, path, c.RunnerID, ed25519.NewKeyFromSeed(c.Seed), body, out)
}

// ScopeInfo is one scope of the workspace.
type ScopeInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version int    `json:"version"`
}

// Scopes lists the scopes this runner may scan.
func (c *Config) Scopes(ctx context.Context) ([]ScopeInfo, error) {
	var out struct {
		Scopes []ScopeInfo `json:"scopes"`
	}
	err := c.call(ctx, http.MethodGet, "/api/scopes", nil, &out)
	for i := range out.Scopes {
		out.Scopes[i].Name, out.Scopes[i].ID = printable(out.Scopes[i].Name), printable(out.Scopes[i].ID)
	}
	return out.Scopes, err
}

// Heartbeat says that this runner is alive and how often it scans what by itself.
func (c *Config) Heartbeat(ctx context.Context, version string, every time.Duration, modules []string) error {
	body, err := json.Marshal(map[string]any{"version": version, "every_seconds": int(every.Seconds()), "modules": modules})
	if err != nil {
		return err
	}
	var out struct{}
	return c.call(ctx, http.MethodPost, "/api/heartbeat", body, &out)
}

// ScanRequest is a scan that someone asked for in the dashboard or with the API.
type ScanRequest struct {
	ID      string `json:"id"`
	ScopeID string `json:"scope_id"`
}

// ScanRequests lists the scans that wait for a runner. It says what to scan, never where: that is in the signed scope.
func (c *Config) ScanRequests(ctx context.Context) ([]ScanRequest, error) {
	var out struct {
		Requests []ScanRequest `json:"requests"`
	}
	err := c.call(ctx, http.MethodGet, "/api/scan-requests", nil, &out)
	return out.Requests, err
}

// TakeScan reserves a request for this runner. A 409 means that another runner has it.
func (c *Config) TakeScan(ctx context.Context, id string) error {
	var out struct{}
	return c.call(ctx, http.MethodPost, "/api/scan-requests/"+url.PathEscape(id)+"/take", nil, &out)
}

// FinishScan says how it ended; an empty problem means that the results are uploaded.
func (c *Config) FinishScan(ctx context.Context, id, problem string) error {
	body, err := json.Marshal(map[string]string{"error": problem})
	if err != nil {
		return err
	}
	var out struct{}
	return c.call(ctx, http.MethodPost, "/api/scan-requests/"+url.PathEscape(id)+"/finish", body, &out)
}

// SignedScope is a scope the control plane signed for this runner.
type SignedScope struct {
	ID      string
	Version int
	*scope.Scope
}

// Scope downloads one scope and checks that the control plane signed it, for this runner, recently.
func (c *Config) Scope(ctx context.Context, id string) (*SignedScope, error) {
	var env struct {
		Payload   []byte `json:"payload"`
		Signature []byte `json:"signature"`
	}
	if err := c.call(ctx, http.MethodGet, "/api/scopes/"+url.PathEscape(id), nil, &env); err != nil {
		return nil, err
	}
	return c.open(env.Payload, env.Signature, id, time.Now())
}

func (c *Config) open(payload, signature []byte, id string, now time.Time) (*SignedScope, error) {
	if !ed25519.Verify(c.ServerKey, append([]byte(scopeContext), payload...), signature) {
		return nil, errors.New("the scope is not signed by the control plane this runner is linked to")
	}
	var p struct {
		ScopeID   string          `json:"scope_id"`
		Version   int             `json:"version"`
		RunnerID  string          `json:"runner_id"`
		ExpiresAt time.Time       `json:"expires_at"`
		Scope     json.RawMessage `json:"scope"`
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields() // a rule this version doesn't know must not be ignored
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("scope: %w (a newer runner may be needed)", err)
	}
	switch {
	case p.RunnerID != c.RunnerID:
		return nil, errors.New("the scope was signed for another runner")
	case p.ScopeID != id:
		return nil, errors.New("the control plane sent another scope than the one asked for")
	case !now.Before(p.ExpiresAt):
		return nil, errors.New("the signature on the scope has expired: check this machine's clock")
	}
	s, err := scope.Parse(p.Scope)
	if err != nil {
		return nil, err
	}
	return &SignedScope{ID: p.ScopeID, Version: p.Version, Scope: s}, nil
}

// SignedLive is the live part of a scope, signed by the control plane for this runner.
type SignedLive struct {
	ScopeID     string
	Version     int
	ConfirmedBy string
	StoppedAt   *time.Time // someone pressed stop in the dashboard
	// Details is the setting of the workspace: whether results may be sent, or only counts. False when the server says nothing.
	Details bool
	// Permit is for a licensed engine: signed by the control plane, passed on as it is. Empty when the server gave none.
	Permit []byte
	live.Spec
}

// Live downloads the live part of a scope. A runner asks for it before a live run and keeps asking during it.
func (c *Config) Live(ctx context.Context, id string) (*SignedLive, error) {
	var env struct {
		Payload   []byte          `json:"payload"`
		Signature []byte          `json:"signature"`
		Details   bool            `json:"details"`
		Permit    json.RawMessage `json:"permit"`
	}
	if err := c.call(ctx, http.MethodGet, "/api/scopes/"+url.PathEscape(id)+"/live", nil, &env); err != nil {
		return nil, err
	}
	lv, err := c.openLive(env.Payload, env.Signature, id, time.Now())
	if err == nil {
		lv.Details, lv.Permit = env.Details, env.Permit
	}
	return lv, err
}

func (c *Config) openLive(payload, signature []byte, id string, now time.Time) (*SignedLive, error) {
	if !ed25519.Verify(c.ServerKey, append([]byte(liveContext), payload...), signature) {
		return nil, errors.New("the live part is not signed by the control plane this runner is linked to")
	}
	var p struct {
		ScopeID     string     `json:"scope_id"`
		Version     int        `json:"version"`
		RunnerID    string     `json:"runner_id"`
		ExpiresAt   time.Time  `json:"expires_at"`
		StoppedAt   *time.Time `json:"stopped_at"`
		ConfirmedBy string     `json:"confirmed_by"`
		Live        live.Spec  `json:"live"`
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields() // a rule this version doesn't know must not be ignored
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("live part: %w (a newer runner may be needed)", err)
	}
	switch {
	case p.RunnerID != c.RunnerID:
		return nil, errors.New("the live part was signed for another runner")
	case p.ScopeID != id:
		return nil, errors.New("the control plane sent the live part of another scope")
	case !now.Before(p.ExpiresAt):
		return nil, errors.New("the signature on the live part has expired: check this machine's clock")
	}
	if _, err := p.Live.Policy(); err != nil {
		return nil, err
	}
	return &SignedLive{ScopeID: p.ScopeID, Version: p.Version, ConfirmedBy: printable(p.ConfirmedBy), StoppedAt: p.StoppedAt, Spec: p.Live}, nil
}

// LiveRefKey is a key made from this runner's own secret, for live.RunConfig.
func (c *Config) LiveRefKey() []byte {
	mac := hmac.New(sha256.New, c.Seed)
	mac.Write([]byte("codiprobe-live-ref-v1"))
	return mac.Sum(nil)
}

// LiveRun reports a live run and returns where to see it: the counts and times, and with details also the results.
func (c *Config) LiveRun(ctx context.Context, id string, s *live.Summary, details bool) (string, error) {
	doc := struct {
		*live.Summary
		Results *live.Results `json:"results,omitempty"`
	}{Summary: s}
	if details {
		doc.Results = s.Results
	}
	body, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	var out struct {
		URL string `json:"url"`
	}
	err = c.call(ctx, http.MethodPost, "/api/scopes/"+url.PathEscape(id)+"/live/runs", body, &out)
	return printable(out.URL), err
}

// Upload sends a result document and returns where to see it.
func (c *Config) Upload(ctx context.Context, document []byte) (string, error) {
	var out struct {
		URL string `json:"url"`
	}
	err := c.call(ctx, http.MethodPost, "/api/scans", document, &out)
	return printable(out.URL), err
}
