package openapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// A part of a Laravel address that is filled in later: {order}, {order:number} or, at the end, {page?}.
var routeParam = regexp.MustCompile(`\{([^{}/:?]*)(?::[^{}/?]*)?(\?)?\}`)

// Laravel reads the routes of a Laravel application: the output of php artisan route:list --json. Like Import it is not trusted,
// and it never guesses the owner. An address that needs no login and has no id in it is left out by name: a page for everybody.
func Laravel(data []byte, base string) (*Draft, error) {
	b, err := application(base)
	if err != nil {
		return nil, err
	}
	if len(data) > maxFile {
		return nil, fmt.Errorf("the list of routes is larger than %d MB", maxFile>>20)
	}
	var routes []struct {
		Domain     *string         `json:"domain"`
		Method     string          `json:"method"`
		URI        *string         `json:"uri"`
		Middleware json.RawMessage `json:"middleware"`
	}
	if err := json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &routes); err != nil {
		return nil, errors.New("this is not the output of php artisan route:list --json")
	}
	d := &Draft{}
	others, tooMany, size := 0, 0, 0
	seen := map[string]bool{}
	for _, r := range routes {
		if r.URI == nil {
			return nil, errors.New("this is not the output of php artisan route:list --json: a route has no uri")
		}
		if methods := strings.Split(r.Method, "|"); !slices.Contains(methods, "GET") && !slices.Contains(methods, "ANY") {
			others++
			continue
		}
		path := "/" + strings.TrimPrefix(*r.URI, "/")
		leave := func(why string) { d.LeftOut = append(d.LeftOut, clean(path)+": "+why) }
		var chain []string // one text in old versions of Laravel
		if json.Unmarshal(r.Middleware, &chain) != nil {
			var one string
			_ = json.Unmarshal(r.Middleware, &one)
			chain = strings.FieldsFunc(one, func(c rune) bool { return c == '\n' || c == ',' })
		}
		login, signed, guest := kind(chain)
		parts, names := []string{}, []string{}
		last := 0
		for _, m := range routeParam.FindAllStringSubmatchIndex(path, -1) {
			parts = append(parts, escape(path[last:m[0]]))
			if m[4] >= 0 { // may be left out, so leave it out
				last = m[1]
				continue
			}
			parts, names = append(parts, Fill), append(names, path[m[2]:m[3]])
			last = m[1]
		}
		address := strings.TrimSuffix(strings.Join(append(parts, escape(path[last:])), ""), "/")
		words := strings.FieldsFunc(strings.ToLower(path), func(c rune) bool { return c < 'a' || c > 'z' })
		switch {
		case r.Domain != nil && *r.Domain != "":
			leave("it is on another host name (" + clean(*r.Domain) + "): add it by hand")
		case strings.HasPrefix(path, "/_"):
			leave("a page of a developer tool, such as a debug bar. Check that it is not on your servers")
		case slices.Contains(words, "logout") || slices.Contains(words, "signout"):
			leave("it can end the login of a test account")
		case signed:
			leave("it needs a signed link")
		case guest:
			leave("it is for people who are not logged in")
		case !login && len(names) == 0:
			leave("no login that this import knows, and no id. Add it by hand if it should need a login")
		case seen[address]:
		case len(d.Requests) == maxRequests:
			tooMany++
		default:
			if size += len(b) + len(address); size > maxOutput {
				return nil, errors.New("the addresses are too long together: split the list")
			}
			seen[address] = true
			d.Requests = append(d.Requests, Request{Method: "GET", URL: b + address, Owner: Fill, path: path, blanks: names})
			d.Missing = append(d.Missing, missing(path, names))
		}
	}
	if others > 0 {
		d.LeftOut = append(d.LeftOut, fmt.Sprintf("%d routes that are not GET: the check only reads", others))
	}
	if tooMany > 0 {
		d.LeftOut = append(d.LeftOut, fmt.Sprintf("%d more routes: at most %d are imported", tooMany, maxRequests))
	}
	if len(d.Requests) == 0 {
		return nil, errors.New("the list has no GET routes that need a login or have an id")
	}
	return d, nil
}

// kind says what the middleware of a route tells about who may use it, by alias (auth:web) or by class.
func kind(chain []string) (login, signed, guest bool) {
	for _, m := range chain {
		name, _, _ := strings.Cut(strings.TrimSpace(m), ":")
		name = name[strings.LastIndex(name, `\`)+1:]
		switch {
		case name == "signed" || name == "ValidateSignature":
			signed = true
		case name == "guest" || name == "RedirectIfAuthenticated":
			guest = true
		case name == "auth" || strings.HasPrefix(name, "auth.") || name == "password.confirm" || name == "RequirePassword" || name == "verified" || name == "EnsureEmailIsVerified" ||
			name == "can" || name == "Authorize" || strings.HasPrefix(name, "Authenticate") && name != "AuthenticateSession":
			login = true
		}
	}
	return login, signed, guest
}

func missing(path string, names []string) string {
	line := "GET " + clean(path) + ": owner"
	for _, n := range names {
		line += ", " + clean(n)
	}
	return line
}

// Only keeps the addresses that start with one of the prefixes, as they are in the file, such as /api.
func (d *Draft) Only(prefixes []string) error {
	kept := &Draft{LeftOut: d.LeftOut}
	for i, r := range d.Requests {
		if slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(r.path, p) }) {
			kept.Requests, kept.Missing = append(kept.Requests, r), append(kept.Missing, d.Missing[i])
		}
	}
	if len(kept.Requests) == 0 {
		return fmt.Errorf("no address starts with %s", strings.Join(prefixes, " or "))
	}
	if n := len(d.Requests) - len(kept.Requests); n > 0 {
		kept.LeftOut = append(kept.LeftOut, fmt.Sprintf("%d addresses that don't start with %s", n, strings.Join(prefixes, " or ")))
	}
	*d = *kept
	return nil
}

// FillIn makes a request of every address for every account that has its ids: ids["alice"]["order"] is the id of an order of
// alice. An address that no account has all the ids for is left out by name; without any ids, everything stays to fill in by hand. With personal, an address without an
// id gets that mark: every account then may get its own answer there, which the person who runs this says, not the import.
func (d *Draft) FillIn(ids map[string]map[string]string, personal bool) error {
	accounts := make([]string, 0, len(ids))
	for a := range ids {
		accounts = append(accounts, a)
	}
	slices.Sort(accounts)
	var requests []Request
	var open []string
	size := 0
	for i, r := range d.Requests {
		r.Personal = personal && len(r.blanks) == 0
		done := false
		for _, a := range accounts {
			filled, ok := r, true
			parts := strings.SplitN(r.URL, Fill, len(r.blanks)+1)
			for i, name := range r.blanks {
				id := ids[a][name]
				if ok = ok && id != "" && i+1 < len(parts); !ok {
					break
				}
				parts[i] += strings.ReplaceAll(url.QueryEscape(id), "+", "%20")
			}
			filled.URL = strings.Join(parts, "")
			if !ok {
				continue
			}
			filled.Owner, done = a, true
			requests = append(requests, filled)
			if size += len(filled.URL); len(requests) > maxRequests || size > maxOutput {
				return fmt.Errorf("more than %d requests, or too long together: use fewer accounts or split the file", maxRequests)
			}
		}
		switch {
		case done:
		case len(ids) > 0:
			d.LeftOut = append(d.LeftOut, strings.Replace(d.Missing[i], ": owner, ", ": no account has all of its ids: ", 1))
		default:
			requests, open = append(requests, r), append(open, d.Missing[i])
		}
	}
	if len(requests) > maxRequests {
		return fmt.Errorf("more than %d requests: use fewer accounts or split the file", maxRequests)
	}
	if len(requests) == 0 {
		return errors.New("no account has the ids of any address")
	}
	d.Requests, d.Missing = requests, open
	return nil
}
