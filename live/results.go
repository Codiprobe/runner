package live

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// FindingsFile, in OutDir, is what an engine found, in full. The runner takes only the fields below out of it.
const FindingsFile = "findings.json"

// Results are the details of a run that may go to the dashboard: which addresses were asked as which test account, what kind
// of answer each got, and what was proven. Never an answer, its size or hash, a login, or a value from the query of an address.
type Results struct {
	Accounts []string        `json:"accounts"` // names only
	Grid     []ResultRow     `json:"grid"`
	Findings []ResultFinding `json:"findings"`
	Skipped  []ResultSkip    `json:"skipped"`
	Asked    int             `json:"asked"`    // requests in the engine's input
	LeftOut  int             `json:"left_out"` // rows, findings and skipped requests that did not fit
}

// Tested counts the requests that the owner got an answer to and every other account was tried on.
func (r *Results) Tested() int {
	n := 0
	for _, row := range r.Grid {
		own := slices.Index(r.Accounts, row.Owner)
		if own < 0 || own >= len(row.Cells) || row.Cells[own].Verdict != "owner" || row.Cells[own].Status < 200 || row.Cells[own].Status > 299 {
			continue // the owner got no answer, so there was nothing to compare with
		}
		if !slices.ContainsFunc(row.Cells, func(c ResultCell) bool { return c.Verdict == "not_tested" || c.Verdict == "unclear" }) {
			n++
		}
	}
	return n
}

// ToLookAt counts the requests where an account that is not the owner, or nobody, got something that is no refusal and that the
// customer did not mark as correct.
func (r *Results) ToLookAt() int {
	n := 0
	for _, row := range r.Grid {
		for i, c := range row.Cells {
			if i < len(r.Accounts) && r.Accounts[i] == row.Owner {
				continue
			}
			if !slices.Contains([]string{"refused", "redirected", "allowed", "personal", "not_tested", "unclear"}, c.Verdict) { // the last two: see Tested
				n++
				break
			}
		}
	}
	return n
}

// LoginsNotShown are the accounts, with the application, whose refusals prove nothing: their login can have expired. It is shown
// by an answer, on the same application, to a request of their own that is refused without a login.
func (r *Results) LoginsNotShown() (out []string) {
	refusal := func(c ResultCell) bool { return c.Verdict == "refused" || c.Verdict == "redirected" }
	for i, as := range r.Accounts {
		var asked []string
		shown := map[string]bool{}
		for _, row := range r.Grid {
			if i >= len(row.Cells) {
				continue
			}
			app := origin(row.URL)
			switch c := row.Cells[i]; {
			case refusal(c) && !slices.Contains(asked, app):
				asked = append(asked, app)
			case row.Owner == as && c.Verdict == "owner" && c.Status >= 200 && c.Status <= 299 && refusal(row.Cells[len(row.Cells)-1]):
				shown[app] = true
			}
		}
		for _, app := range asked {
			if !shown[app] {
				out = append(out, as+" on "+app)
			}
		}
	}
	return out
}

// origin is the scheme, host and port of an address.
func origin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Scheme + "://" + u.Host
}

// ResultRow is one request, with a cell for every account in the order of Accounts, then one for no login.
type ResultRow struct {
	Method string       `json:"method"`
	URL    string       `json:"url"`
	Ref    string       `json:"ref"` // tells addresses apart that look the same without their values, see reference
	Owner  string       `json:"owner"`
	Cells  []ResultCell `json:"cells"`
}

// ResultCell is what one account got.
type ResultCell struct {
	Verdict string `json:"verdict"`
	Status  int    `json:"status"`
}

// ResultFinding is something the engine proved. As is empty for a request without a login.
type ResultFinding struct {
	Severity string `json:"severity"`
	Kind     string `json:"kind"`
	Method   string `json:"method"`
	URL      string `json:"url"`
	Ref      string `json:"ref"`
	Owner    string `json:"owner"`
	As       string `json:"as"`
	Status   int    `json:"status"`
}

// ResultSkip is a request that was not tested, or not completely. The code says why; the engine's own words stay here.
type ResultSkip struct {
	URL  string `json:"url"`
	Code string `json:"code"`
}

// The dashboard takes no more than this, and at most 8 MB in all: a report always arrives.
const (
	maxFindingsFile = 64 << 20
	maxRows         = 2000
	maxAccounts     = 20
	maxURL          = 500
)

// Kinds are the findings the dashboard can explain, SkipCodes the reasons for a request that was not tested. Another word of an
// engine becomes "other": it could hold anything.
var (
	Kinds     = []string{"other_account", "no_login"}
	SkipCodes = []string{"not_https", "not_read_only", "unknown_owner", "not_in_scope", "run_stopped", "owner_refused", "proxy_refused", "unmarked_refusal", "request_failed"}
)

// Verdicts are the kinds of answers in a grid.
var Verdicts = []string{"not_tested", "owner", "same", "public", "different", "empty", "refused", "redirected", "allowed", "personal", "unclear"}

var (
	resultMethod = regexp.MustCompile(`^[A-Z]{1,10}$`)
	uuid         = regexp.MustCompile(`^(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	queryName    = regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]]{1,40}$`)
)

type request struct {
	Method string `json:"method"`
	URL    string `json:"url"`
	Owner  string `json:"owner"`
}

// marked is a request with what the customer said is correct for it. The engine knows the marks too (engine/idor), but it can't
// make one up: see believable.
type marked struct {
	request
	Public   bool     `json:"public"`
	Allowed  []string `json:"allowed"`
	Personal bool     `json:"personal"`
}

// may says whether the customer's input lets this account have the engine's word: "allowed", or "personal".
func (m marked) may(as, verdict string) bool {
	switch {
	case as == m.Owner:
		return false
	case verdict == "personal":
		return as != "" && m.Personal
	}
	return m.Public || as != "" && slices.Contains(m.Allowed, as)
}

// asked are the requests in the input of a run. Another kind of input has none: then no address is reported.
func asked(input []byte) []marked {
	var in struct {
		Requests []marked `json:"requests"`
	}
	_ = json.Unmarshal(input, &in)
	for i, r := range in.Requests {
		if r.Method == "" {
			in.Requests[i].Method = "GET"
		}
	}
	return in.Requests
}

// readResults picks the results out of the engine's file. The engine is not trusted, and it has seen the answers: it could hide
// them in what it reports. So the requests, their order and the accounts come from what the customer gave for this run, a status
// from what the proxy saw, and every other word from a fixed list. What is left to the engine is which verdict it gives.
// What is not as expected is left out and counted; nil means there is nothing to report.
func readResults(path string, accounts []string, input, key []byte, seen func(method, url, account string) int) *Results {
	data := readRegular(path, maxFindingsFile)
	var in struct {
		Grid []struct {
			request
			Cells []struct {
				As      string `json:"as"`
				Verdict string `json:"verdict"`
			} `json:"cells"`
		} `json:"grid"`
		Findings []struct {
			request
			Severity string `json:"severity"`
			Kind     string `json:"kind"`
			As       string `json:"as"`
		} `json:"findings"`
		Skipped []ResultSkip `json:"skipped"`
	}
	if data == nil || len(accounts) == 0 || len(accounts) > maxAccounts || json.Unmarshal(data, &in) != nil {
		return nil
	}
	if len(key) == 0 { // without a key of this runner, no reference matches one of another run
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	requests := asked(input)
	out := &Results{Accounts: slices.Clone(accounts), Grid: []ResultRow{}, Findings: []ResultFinding{}, Skipped: []ResultSkip{}, Asked: len(requests)}
	leave := func(n int) { out.LeftOut = min(out.LeftOut+n, 1_000_000) }
	columns := append(slices.Clone(accounts), "")

	// The first report of each request counts, and of each account in it.
	rows := map[request]map[string]string{}
	for _, r := range in.Grid {
		if rows[r.request] != nil {
			leave(1)
			continue
		}
		cells := map[string]string{}
		for _, c := range r.Cells {
			if slices.Contains(Verdicts, c.Verdict) && cells[c.As] == "" {
				cells[c.As] = c.Verdict
			}
		}
		rows[r.request] = cells
	}
	type finding struct {
		request
		as string
	}
	found := map[finding]ResultFinding{}
	for _, f := range in.Findings {
		id := finding{f.request, f.As}
		if _, twice := found[id]; twice || !slices.Contains(Severities, f.Severity) || !slices.Contains(columns, f.As) {
			leave(1)
			continue
		}
		if !slices.Contains(Kinds, f.Kind) {
			f.Kind = "other"
		}
		found[id] = ResultFinding{Severity: f.Severity, Kind: f.Kind}
	}
	skipped := map[string]string{}
	for _, s := range in.Skipped {
		if skipped[s.URL] != "" {
			continue // the same address with another method or owner
		}
		if !slices.Contains(SkipCodes, s.Code) {
			s.Code = "other"
		}
		skipped[s.URL] = s.Code
	}

	done := map[request]bool{}
	for _, m := range requests {
		r := m.request
		clean := CleanURL(r.URL)
		if code := skipped[r.URL]; code != "" {
			delete(skipped, r.URL)
			if len(out.Skipped) < maxRows {
				out.Skipped = append(out.Skipped, ResultSkip{URL: clean, Code: code})
			} else {
				leave(1)
			}
		}
		if done[r] || !resultMethod.MatchString(r.Method) || !slices.Contains(accounts, r.Owner) {
			continue
		}
		done[r] = true
		ref := reference(r.URL, clean, key)
		if cells := rows[r]; cells != nil {
			delete(rows, r)
			if len(out.Grid) < maxRows {
				row := ResultRow{Method: r.Method, URL: clean, Ref: ref, Owner: r.Owner}
				for _, as := range columns {
					cell := ResultCell{Verdict: "not_tested"}
					if v := cells[as]; v != "" && v != "not_tested" {
						cell.Status = status(seen(r.Method, r.URL, as))
						cell.Verdict = believable(v, cell.Status, m.may(as, v))
						if (v == "owner") != (as == r.Owner) && cell.Verdict != "not_tested" {
							cell.Verdict = "unclear"
						}
					}
					row.Cells = append(row.Cells, cell)
				}
				out.Grid = append(out.Grid, row)
			} else {
				leave(1)
			}
		}
		for _, as := range columns {
			f, ok := found[finding{r, as}]
			if !ok {
				continue
			}
			delete(found, finding{r, as})
			code := status(seen(r.Method, r.URL, as))
			if len(out.Findings) == maxRows || code < 200 || code > 299 { // proven means that this account got an answer
				leave(1)
				continue
			}
			f.Method, f.URL, f.Ref, f.Owner, f.As, f.Status = r.Method, clean, ref, r.Owner, as, code
			out.Findings = append(out.Findings, f)
		}
	}
	leave(len(rows) + len(found) + len(skipped)) // not one of the customer's requests
	return out
}

// reference is a fingerprint of an address that lost a value in CleanURL, so that the next test of the same address can close a
// problem and another one can't. Its key is a secret of this runner: the dashboard can't try values until one matches.
func reference(raw, clean string, key []byte) string {
	if raw == clean {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(raw))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

// believable is the verdict of the engine if it can go with the status that the proxy saw. A problem must not close because an
// engine says "refused" about a request that was never sent, or was answered, or "allowed" where the customer's input has no mark.
func believable(verdict string, status int, may bool) string {
	switch {
	case status == 0:
		return "not_tested"
	case verdict == "owner":
		return verdict
	case verdict == "refused" && (status < 400 || status > 499 || status == 429), verdict == "redirected" && (status < 300 || status > 399),
		(verdict == "allowed" || verdict == "personal") && !may, slices.Contains([]string{"allowed", "personal", "same", "public", "different", "empty"}, verdict) && (status < 200 || status > 299):
		return "unclear"
	}
	return verdict
}

func status(n int) int {
	if n < 100 || n > 999 {
		return 0
	}
	return n
}

// looksSecret tells a part of a path that can be a token from a short id or a readable name: long, and a mix of letters and
// digits, or of small letters and capitals, inside one word. "summer-sale-2026-shoes" is readable.
func looksSecret(part string) bool {
	if len(part) > 64 {
		return true
	}
	if len(part) < 20 {
		return false
	}
	if uuid.MatchString(part) { // mostly an id, but a share link can be one too
		return true
	}
	return slices.ContainsFunc(strings.FieldsFunc(part, func(r rune) bool { return strings.ContainsRune("-_.~", r) }), func(word string) bool {
		return len(word) >= 20 || strings.ContainsAny(word, "0123456789") && strings.Trim(word, "0123456789") != "" ||
			len(word) >= 16 && strings.ToLower(word[1:]) != word[1:] && strings.ToUpper(word) != word
	})
}

// CleanURL is an address without what could be a secret: no login, no fragment, no value in the query, no parameter after a ";"
// and a part of the path that looks like a token cut short.
func CleanURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return "(not a web address)"
	}
	path := strings.Split(u.EscapedPath(), "/")
	for i, part := range path {
		part, param, _ := strings.Cut(part, ";")
		if looksSecret(part) {
			if uuid.MatchString(part) {
				part = part[:8] + "..." // enough to recognise the record, far too little to use
			} else {
				part = part[:4] + "..."
			}
		}
		if param != "" {
			part += ";..."
		}
		path[i] = part
	}
	clean := u.Scheme + "://" + strings.ToLower(url.PathEscape(u.Hostname()))
	if strings.Contains(u.Hostname(), ":") {
		clean = u.Scheme + "://[" + url.PathEscape(u.Hostname()) + "]"
	}
	if p := u.Port(); p != "" {
		clean += ":" + p
	}
	clean += strings.Join(path, "/")
	if u.RawQuery != "" {
		var names []string
		for _, pair := range strings.Split(u.RawQuery, "&") {
			name, value, _ := strings.Cut(pair, "=")
			if strings.Trim(value, "=") == "" || !queryName.MatchString(name) { // without a value, the name can be the secret itself
				name = ""
			}
			names = append(names, name+"=...")
		}
		clean += "?" + strings.Join(names, "&")
	}
	if len(clean) > maxURL {
		clean = clean[:maxURL-3] + "..."
	}
	return clean
}
