package live

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// AccountHeader names the test account a request is sent as. The engine sets it; the proxy removes it and adds that account's
// own headers (a session cookie, a bearer token). The engine never sees the credentials: they stay on this machine.
const AccountHeader = "Codiprobe-Account"

// Account is how one test account logs in: the headers to add to its requests.
type Account struct {
	Headers map[string]string `json:"headers"`
	// Hosts are the only endpoints the proxy logs in as this account on: "host" (port 443) or "host:port". Required, so that
	// a login for one application never goes to another host or port of the scope.
	Hosts []string `json:"hosts"`
}

var accountName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Only headers that carry a login, so a file can't make the proxy send something else. The Codigate pair is a service token:
// it gets a test past the login that Codigate puts in front of an app.
var accountHeaders = []string{"Authorization", "Cookie", "X-Api-Key", "X-Auth-Token", "Codigate-Client-Id", "Codigate-Client-Secret"}

// ReadAccounts reads a local accounts file: {"a": {"headers": {"Cookie": "session=..."}}, "b": {...}}.
func ReadAccounts(path string) (map[string]Account, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var a map[string]Account
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return a, checkAccounts(a)
}

func checkAccounts(a map[string]Account) error {
	for name, acc := range a {
		if !accountName.MatchString(name) {
			return fmt.Errorf("%q is not an account name: lowercase letters, digits, - and _, at most 32", name)
		}
		if len(acc.Hosts) == 0 {
			return fmt.Errorf("account %q has no hosts: list the host (or host:port) it logs in on", name)
		}
		for _, h := range acc.Hosts {
			if endpoint(h) == "" {
				return fmt.Errorf("account %q: %q is not a host or host:port", name, h)
			}
		}
		if len(acc.Headers) == 0 {
			return fmt.Errorf("account %q has no headers", name)
		}
		for h, v := range acc.Headers {
			if !slices.ContainsFunc(accountHeaders, func(k string) bool { return strings.EqualFold(k, h) }) {
				return fmt.Errorf("account %q: header %q is not one of %s", name, h, strings.Join(accountHeaders, ", "))
			}
			if v == "" || strings.ContainsAny(v, "\r\n") {
				return fmt.Errorf("account %q: header %q has no value or more than one line", name, h)
			}
		}
	}
	return nil
}

// TrustRoots makes the proxy trust these certificate authorities for the target, instead of the system's: for a staging
// server with its own CA.
func (px *Proxy) TrustRoots(pool *x509.CertPool) {
	px.transport.TLSClientConfig.RootCAs = pool
}

// SetAccounts gives the proxy the test accounts it may log in as.
func (px *Proxy) SetAccounts(a map[string]Account) error {
	if err := checkAccounts(a); err != nil {
		return err
	}
	px.mu.Lock()
	defer px.mu.Unlock()
	px.accounts = a
	return nil
}

// AccountNames are the names of the test accounts, for the task: never their headers.
func (px *Proxy) AccountNames() []string {
	px.mu.Lock()
	defer px.mu.Unlock()
	names := []string{}
	for n := range px.accounts {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// login takes the account header off a request and puts that account's headers on. Without the header, the request goes as
// the engine made it, but never with the headers of an account (so a guess can't pass as a login). An answer to a logged-in
// request loses the headers that can hold a new login (see the proxy's ModifyResponse); a page that shows the request's own
// headers still can. Headers that can change what the proxy judges are removed from every request.
func (px *Proxy) login(r *http.Request) (string, error) {
	name := r.Header.Get(AccountHeader)
	r.Header.Del(AccountHeader)
	r.Header.Del("Connection") // it can name headers to remove, such as the login added below
	r.Header.Del("Upgrade")    // after it, nothing is a request any more
	for h := range r.Header {
		if misleading(h) {
			delete(r.Header, h)
		}
	}
	if name == "" {
		return "", nil
	}
	px.mu.Lock()
	acc, ok := px.accounts[name]
	px.mu.Unlock()
	if !ok {
		return name, errors.New("unknown test account " + name)
	}
	if to := hostPort(r.URL); !slices.ContainsFunc(acc.Hosts, func(h string) bool { return endpoint(h) == to }) {
		return name, errors.New("test account " + name + " is not for " + to)
	}
	for _, h := range accountHeaders {
		r.Header.Del(h)
	}
	for h, v := range acc.Headers {
		r.Header.Set(h, v)
	}
	return name, nil
}

// keepOutput copies what the engine wrote in out/ to dir on this machine: regular files only (not links the engine made),
// at most 100 files and 50 MB. The engine's findings stay here; only the counts are reported.
func keepOutput(from, to string) error {
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(to, 0o700); err != nil {
		return err
	}
	var total int64
	var errs []error
	for i, e := range entries {
		if i == 100 {
			break
		}
		info, err := os.Lstat(filepath.Join(from, e.Name()))
		if err != nil || !info.Mode().IsRegular() || total+info.Size() > 50<<20 {
			continue
		}
		total += info.Size()
		src, err := os.Open(filepath.Join(from, e.Name()))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		dst, err := os.OpenFile(filepath.Join(to, filepath.Base(e.Name())), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			_, err = io.Copy(dst, io.LimitReader(src, 50<<20))
			err = errors.Join(err, dst.Close())
		}
		src.Close()
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// endpoint is host:port in lower case, with port 443 when none is given; "" when it is not a host or host:port.
func endpoint(s string) string {
	if s == "" || strings.ContainsAny(s, " /@\t\r\n") {
		return ""
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = strings.Trim(s, "[]"), "443"
	}
	if n, err := strconv.Atoi(port); host == "" || err != nil || n < 1 || n > 65535 || strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return ""
	}
	return net.JoinHostPort(strings.ToLower(host), port)
}
