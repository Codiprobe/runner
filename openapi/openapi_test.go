package openapi

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const shop = `
openapi: 3.0.3
servers: [{url: https://production.example.com/v1}]
paths:
  x-notes: {get: {}}
  /orders:
    get:
      parameters:
        - {name: status, in: query, required: true, schema: {type: string, enum: [open, paid]}}
        - {name: page, in: query, schema: {type: integer}}
        - {name: api_key, in: query, required: true, example: s3cret}
        - {name: since, in: query, required: true, example: s3cret, schema: {example: s3cret}}
        - {name: pwd, in: query, required: true, schema: {default: s3cret}}
        - {name: X-Token, in: header, required: true, example: s3cret}
    post: {}
  /orders/{orderId}/lines/{line}:
    parameters: [{$ref: '#/components/parameters/Lang'}, {name: orderId, in: path, required: true, example: 7}]
    get: {parameters: [{$ref: 'https://evil.test/p.yaml'}]}
    delete: {}
  /shared: {$ref: './other.yaml'}
components:
  parameters:
    Lang: {name: lang, in: query, required: true, schema: {$ref: '#/components/schemas/Lang'}}
  schemas:
    Lang: {type: string, default: nl}
`

func TestImport(t *testing.T) {
	d, err := Import([]byte(shop), "http://localhost:3000/api/")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"FILL-IN http://localhost:3000/api/orders?status=open&api_key=FILL-IN&since=FILL-IN&pwd=FILL-IN",
		"FILL-IN http://localhost:3000/api/orders/FILL-IN/lines/FILL-IN?lang=nl",
	}
	if !slices.Equal(urls(d), want) || d.Requests[0].Method != "GET" {
		t.Errorf("requests %+v", d.Requests)
	}
	if want := []string{"GET /orders: owner, api_key, since, pwd", "GET /orders/{orderId}/lines/{line}: owner, orderId, line"}; !slices.Equal(d.Missing, want) {
		t.Errorf("missing %q", d.Missing)
	}
	if len(d.LeftOut) != 2 || !strings.Contains(d.LeftOut[0], "/shared") || !strings.HasPrefix(d.LeftOut[1], "2 operations") {
		t.Errorf("left out %q", d.LeftOut)
	}
}

func TestImportJSON(t *testing.T) {
	d, err := Import([]byte(`{"openapi":"3.1.0","paths":{"/a b?x=1#y":{"get":{}},"//evil.test/x":{"get":{}},"/{id}@evil.test":{"get":null}}}`), "http://localhost")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range d.Requests { // no path from the file can lead to another host
		if !strings.HasPrefix(r.URL, "http://localhost/") {
			t.Errorf("%s", r.URL)
		}
	}
	if d.Requests[0].URL != "http://localhost/a%20b%3Fx=1%23y" {
		t.Errorf("%s", d.Requests[0].URL)
	}
}

func TestImportRefuses(t *testing.T) {
	deep := `{"openapi":"3.0.0","paths":` + strings.Repeat(`{"/a":`, 200) + `1` + strings.Repeat(`}`, 200) + `}`
	loop := "openapi: 3.0.0\npaths:\n  /a:\n    get: {parameters: [{$ref: '#/components/parameters/A'}]}\ncomponents: {parameters: {A: {$ref: '#/components/parameters/A'}}}"
	ref := func(name string, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, `"/%d":{"get":{"parameters":[{"$ref":"#/p"}]}},`, i)
		}
		return `{"openapi":"3.0.0","p":{"name":"` + name + `","in":"query","required":true},"paths":{` + b.String() + `"/x":{}}}`
	}
	var many strings.Builder
	for i := range maxParams + 1 {
		fmt.Fprintf(&many, `{"name":"p%d","in":"query"},`, i)
	}
	for name, doc := range map[string]string{
		"a long name": ref(strings.Repeat("n", maxName+1), 1), "long together": ref(strings.Repeat("é", maxName/2), maxRequests),
		"a key twice":     `{"openapi":"3.0.0","paths":{"/a":{"get":{},"get":{}}}}`,
		"many parameters": `{"openapi":"3.0.0","paths":{"/a":{"get":{"parameters":[` + many.String() + `{}]}}}}`,
		"empty":           "", "not a description": "hello", "version 2": `{"swagger":"2.0","paths":{"/a":{"get":{}}}}`, "no paths": `{"openapi":"3.0.0"}`,
		"only a post": `{"openapi":"3.0.0","paths":{"/a":{"post":{}}}}`, "too deep": deep, "broken": "openapi: [", "aliases": "openapi: 3.0.0\na: &a [1]\nb: [*a, *a]\npaths: {/a: {get: {}}}",
		"too large": strings.Repeat(" ", maxFile+1),
	} {
		if _, err := Import([]byte(doc), "http://localhost"); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if d, err := Import([]byte(loop), "http://localhost"); err != nil || len(d.Requests) != 1 {
		t.Errorf("a reference to itself: %v", err)
	}
	for _, base := range []string{"", "localhost:3000", "ftp://localhost", "http://a:b@localhost", "http://localhost?x=1"} {
		if _, err := Import([]byte(shop), base); err == nil {
			t.Errorf("base %q was accepted", base)
		}
	}
	if got := clean("a\x1b[2J\nb"); strings.ContainsAny(got, "\x1b\n") {
		t.Errorf("%q", got)
	}
}

// Every lookup walks past all the keys before the one it wants: on the way to a reference, and in what it leads to.
func TestImportStopsAtTooMuchWork(t *testing.T) {
	var keys, paths strings.Builder
	for i := range 60_000 {
		fmt.Fprintf(&keys, `"k%d":1,`, i)
	}
	refs := strings.TrimSuffix(strings.Repeat(`{"$ref":"#/c/last"},`, maxParams), ",")
	for i := range 500 {
		fmt.Fprintf(&paths, `"/%d":{"get":{"parameters":[%s]}},`, i, refs)
	}
	for name, c := range map[string]string{
		"on the way":    keys.String() + `"last":{"name":"a","in":"query"}`,
		"in the target": `"last":{` + keys.String() + `"name":"a","in":"query"}`,
		"in the schema": `"last":{"name":"a","in":"query","schema":{` + keys.String() + `"default":1}}`,
	} {
		start := time.Now()
		_, err := Import([]byte(`{"openapi":"3.0.0","c":{`+c+`},"paths":{`+paths.String()+`"/x":{}}}`), "http://localhost")
		if err == nil || !strings.Contains(err.Error(), "too much work") || time.Since(start) > 20*time.Second {
			t.Errorf("%s: %v after %s", name, err, time.Since(start))
		}
	}
}

// A long reference is not followed, however often it is there.
func TestImportLongReference(t *testing.T) {
	var paths strings.Builder
	refs := strings.TrimSuffix(strings.Repeat(`{"$ref":"#/p"},`, maxParams), ",")
	for i := range 500 {
		fmt.Fprintf(&paths, `"/%d":{"get":{"parameters":[%s]}},`, i, refs)
	}
	start := time.Now()
	_, err := Import([]byte(`{"openapi":"3.0.0","p":{"name":"a","in":"query","schema":{"$ref":"#/`+strings.Repeat("a/", 1<<20)+`"}},"paths":{`+paths.String()+`"/x":{}}}`), "http://localhost")
	if err != nil || time.Since(start) > 20*time.Second {
		t.Errorf("%v after %s", err, time.Since(start))
	}
}

func FuzzImport(f *testing.F) {
	f.Add([]byte(shop))
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := Import(data, "http://localhost:3000")
		if err != nil {
			return
		}
		for _, r := range d.Requests {
			if !strings.HasPrefix(r.URL, "http://localhost:3000/") {
				t.Errorf("%q", r.URL)
			}
		}
	})
}
