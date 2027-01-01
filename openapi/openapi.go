// Package openapi makes a draft of the requests for an access check (input.json) from an OpenAPI 3 description, in JSON or
// YAML, or from the list of routes of a Laravel application. The file is not trusted: nothing in it is fetched or run, references to other files are left out, and its size and
// depth are limited. It never guesses whose record an address is: what a person must fill in stays visible as FILL-IN.
package openapi

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// Fill is what a person must replace: an owner, or an id in an address.
	Fill = "FILL-IN"

	maxFile     = 5 << 20
	maxDepth    = 100
	maxNodes    = 500_000
	maxRequests = 2000
	maxName     = 200        // of a parameter, which a reference can repeat in every request
	maxRef      = 500        // of a reference
	maxParams   = 100        // of one operation
	maxWork     = 20_000_000 // keys looked at
	maxOutput   = 1 << 20    // all addresses together; the runner takes no larger input
)

// Request is one line of input.json.
type Request struct {
	Method string `json:"method"`
	URL    string `json:"url"`
	Owner  string `json:"owner"`
	// Personal is the mark for an address where every account gets its own answer. An import sets it only when asked to.
	Personal bool `json:"personal,omitempty"`

	path   string   // as the file has it
	blanks []string // the names of what is still Fill in URL, in order
}

// Draft is what an import gives: the requests, and what a person should know about them.
type Draft struct {
	Requests []Request
	// Missing says per request what must be filled in, as "GET /orders/{id}: owner, id".
	Missing []string
	// LeftOut says what was not imported, and why.
	LeftOut []string
}

var (
	placeholder = regexp.MustCompile(`\{([^{}/]*)\}`)
	plain       = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,64}$`)
)

// Import reads a description. base is where the application runs, such as http://localhost:3000: the servers in the file are
// never used, because they often name production.
func Import(data []byte, base string) (*Draft, error) {
	b, err := application(base)
	if err != nil {
		return nil, err
	}
	if len(data) > maxFile {
		return nil, fmt.Errorf("the description is larger than %d MB", maxFile>>20)
	}
	var doc yaml.Node // JSON is YAML too
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("the description can't be read: %w", err)
	}
	nodes := 0
	if err := limit(&doc, 0, &nodes); err != nil {
		return nil, err
	}
	if len(doc.Content) != 1 {
		return nil, errors.New("the description is empty")
	}
	root := doc.Content[0]
	f := &file{root: root}
	if v := text(f.get(root, "openapi")); !strings.HasPrefix(v, "3.") {
		if f.get(root, "swagger") != nil {
			return nil, errors.New("this is OpenAPI 2 (Swagger): convert it to version 3 first")
		}
		return nil, errors.New("this is not an OpenAPI 3 description: it has no openapi: 3.x")
	}
	paths := f.get(root, "paths")
	if paths == nil || paths.Kind != yaml.MappingNode || len(paths.Content) == 0 {
		return nil, errors.New("the description has no paths")
	}

	d := &Draft{}
	others, tooMany, size := 0, 0, 0
	for i := 0; i+1 < len(paths.Content); i += 2 {
		path, item := paths.Content[i].Value, paths.Content[i+1]
		if !strings.HasPrefix(path, "/") {
			continue // an extension, such as x-internal
		}
		if ref := f.get(item, "$ref"); ref != nil {
			d.LeftOut = append(d.LeftOut, clean(path)+": it is described elsewhere ("+clean(text(ref))+")")
			continue
		}
		for j := 0; j+1 < len(item.Content) && item.Kind == yaml.MappingNode; j += 2 {
			switch m := strings.ToLower(item.Content[j].Value); m {
			case "post", "put", "patch", "delete", "query", "options", "trace":
				others++
			case "get":
				if len(d.Requests) == maxRequests {
					tooMany++
					continue
				}
				r, missing, err := request(f, b, path, item, item.Content[j+1])
				if err != nil {
					return nil, fmt.Errorf("GET %s: %w", clean(path), err)
				}
				if size += len(r.URL); size > maxOutput {
					return nil, errors.New("the addresses are too long together: split the description")
				}
				d.Requests = append(d.Requests, r)
				d.Missing = append(d.Missing, "GET "+clean(path)+": "+strings.Join(missing, ", "))
			}
		}
	}
	if f.work > maxWork {
		return nil, errors.New("the description takes too much work to read")
	}
	if others > 0 {
		d.LeftOut = append(d.LeftOut, fmt.Sprintf("%d operations that are not GET: the check only reads", others))
	}
	if tooMany > 0 {
		d.LeftOut = append(d.LeftOut, fmt.Sprintf("%d more GET operations: at most %d are imported", tooMany, maxRequests))
	}
	if len(d.Requests) == 0 {
		return nil, errors.New("the description has no GET operations")
	}
	return d, nil
}

// application is the address where the application runs, as the start of every request.
func application(base string) (string, error) {
	b, err := url.Parse(base)
	if err != nil || b.Scheme != "http" && b.Scheme != "https" || b.Host == "" || b.User != nil || b.RawQuery != "" || b.Fragment != "" {
		return "", errors.New("the address of the application must look like http://localhost:3000 or http://localhost:3000/api")
	}
	return strings.TrimSuffix(b.Scheme+"://"+b.Host+b.EscapedPath(), "/"), nil
}

// file is the description, and how many keys were looked at: a small file can ask for a lot.
type file struct {
	root *yaml.Node
	work int
}

type parameter struct {
	name, in, value string
	required        bool
}

// request makes the address of one GET operation. A path parameter always stays open, also when the file has an example: an
// example is not a record of a test account. A required query parameter gets its default or first value, never an example: that
// can be somebody's real key.
func request(f *file, base, path string, item, op *yaml.Node) (Request, []string, error) {
	missing := []string{"owner"}
	var blanks []string
	var params []parameter
	for _, list := range []*yaml.Node{f.get(item, "parameters"), f.get(op, "parameters")} {
		if list == nil || list.Kind != yaml.SequenceNode {
			continue
		}
		if len(list.Content) > maxParams {
			return Request{}, nil, fmt.Errorf("more than %d parameters", maxParams)
		}
		for _, n := range list.Content {
			p := read(f, n)
			if len(p.name) > maxName {
				return Request{}, nil, fmt.Errorf("a parameter name is longer than %d", maxName)
			}
			if i := slices.IndexFunc(params, func(o parameter) bool { return o.name == p.name && o.in == p.in }); i >= 0 {
				params[i] = p // the operation decides over the path
			} else if p.name != "" {
				params = append(params, p)
			}
		}
	}
	var parts []string
	last := 0
	for _, m := range placeholder.FindAllStringSubmatchIndex(path, -1) {
		name := path[m[2]:m[3]]
		missing, blanks = append(missing, clean(name)), append(blanks, name)
		parts = append(parts, escape(path[last:m[0]]), Fill)
		last = m[1]
	}
	address := base + strings.Join(append(parts, escape(path[last:])), "")
	var query []string
	for _, p := range params {
		if p.in != "query" || !p.required {
			continue
		}
		if p.value == "" {
			missing, blanks = append(missing, clean(p.name)), append(blanks, p.name)
			p.value = Fill
		}
		query = append(query, url.QueryEscape(p.name)+"="+url.QueryEscape(p.value))
	}
	if len(query) > 0 {
		address += "?" + strings.Join(query, "&")
	}
	return Request{Method: "GET", URL: address, Owner: Fill, path: path, blanks: blanks}, missing, nil
}

func read(f *file, n *yaml.Node) parameter {
	n = f.resolve(n)
	p := parameter{name: text(f.get(n, "name")), in: text(f.get(n, "in")), required: text(f.get(n, "required")) == "true"}
	schema := f.resolve(f.get(n, "schema"))
	var first *yaml.Node
	if e := f.get(schema, "enum"); e != nil && e.Kind == yaml.SequenceNode && len(e.Content) > 0 {
		first = e.Content[0]
	}
	for _, v := range []*yaml.Node{f.get(schema, "default"), first} {
		// Only a short, plain value, and not of a parameter that looks like a login.
		if s := text(v); p.value == "" && plain.MatchString(s) && !secret(p.name, s) {
			p.value = s
		}
	}
	return p
}

// secret says whether a parameter looks like a login: such a value is never copied.
func secret(name, value string) bool {
	name = strings.ToLower(name)
	return len(value) > 24 || slices.ContainsFunc([]string{"key", "token", "secret", "auth", "pass", "pwd", "session", "sid", "sig", "jwt", "otp", "pin", "bearer", "cred", "code"}, func(s string) bool { return strings.Contains(name, s) })
}

// resolve follows a reference inside the file, a few steps at most; one to another file or address gives nothing.
func (f *file) resolve(n *yaml.Node) *yaml.Node {
	for range 5 {
		ref := f.get(n, "$ref")
		if ref == nil {
			return n
		}
		rest, ok := strings.CutPrefix(text(ref), "#/")
		if !ok || len(rest) > maxRef {
			return nil
		}
		n = f.root
		for part := range strings.SplitSeq(rest, "/") {
			if part, _ = url.PathUnescape(part); n == nil {
				return nil
			}
			n = f.get(n, strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~"))
		}
	}
	return nil
}

// limit walks the file once: a YAML alias can make a small file huge or endless, so there may be none.
func limit(n *yaml.Node, depth int, nodes *int) error {
	*nodes++
	switch {
	case depth > maxDepth || *nodes > maxNodes:
		return errors.New("the description is too deep or too large")
	case n.Kind == yaml.AliasNode:
		return errors.New("the description uses YAML aliases (line " + strconv.Itoa(n.Line) + "): write it out, or export it as JSON")
	}
	if n.Kind == yaml.MappingNode { // the same key twice is not valid, and would repeat the work of one path
		seen := make(map[string]bool, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			if seen[n.Content[i].Value] {
				return fmt.Errorf("the description has the same key twice (line %d): %s", n.Content[i].Line, clean(n.Content[i].Value))
			}
			seen[n.Content[i].Value] = true
		}
	}
	for _, c := range n.Content {
		if err := limit(c, depth+1, nodes); err != nil {
			return err
		}
	}
	return nil
}

// get finds a key. Every lookup counts, wherever it is; past the limit nothing is found any more, and Import gives an error.
func (f *file) get(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode || f.work > maxWork {
		return nil
	}
	f.work += len(n.Content)
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func text(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

// escape keeps a fixed piece of a path a path: it can't start a query, a fragment or another host.
func escape(s string) string {
	return (&url.URL{Path: "/" + s}).EscapedPath()[1:]
}

// clean makes a word from the file safe to print in a terminal.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if !strconv.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "..."
	}
	return s
}
