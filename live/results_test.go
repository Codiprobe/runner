package live

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCleanURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://Shop.test/orders/12":                                      "https://shop.test/orders/12",
		"https://shop.test:8443/a%20b?token=s3cret&page=2#s3cret":          "https://shop.test:8443/a%20b?token=...&page=...",
		"https://shop.test/x?s3cret":                                       "https://shop.test/x?=...",
		"https://shop.test/x?s3cret%20s3cret=1":                            "https://shop.test/x?=...",
		"https://shop.test/x?czNjcmV0==&s3cret=":                           "https://shop.test/x?=...&=...",
		"https://bob:s3cret@shop.test/":                                    "https://shop.test/",
		"https://[fd00::1]/x":                                              "https://[fd00::1]/x",
		"https://shop.test/reset/" + strings.Repeat("s3cret", 20):          "https://shop.test/reset/s3cr...",
		"https://shop.test/o/3f0c2a9e-0c6e-4a55-9c39-0a6d6c1f2b11":         "https://shop.test/o/3f0c2a9e...",
		"https://shop.test/share/qWeRtYuIoPaSdFgHjKlZx":                    "https://shop.test/share/qWeR...",
		"https://shop.test/share/83920174650192837465":                     "https://shop.test/share/8392...",
		"https://shop.test/reset/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b": "https://shop.test/reset/9f86...",
		"https://shop.test/share/dQw4w9-WgXcQ_x7Zk2Lm9":                    "https://shop.test/share/dQw4...",
		"https://shop.test/a;jsessionid=s3cret/b":                          "https://shop.test/a;.../b",
		"https://shop.test/blog/summer-sale-2026-new-shoes":                "https://shop.test/blog/summer-sale-2026-new-shoes",
		"s3cret":              "(not a web address)",
		"javascript:alert(1)": "(not a web address)",
	} {
		if got := CleanURL(in); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
	if got := CleanURL("https://shop.test/" + strings.Repeat("a/", 2000)); len(got) > maxURL {
		t.Errorf("%d bytes", len(got))
	}
}

func TestReadResults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FindingsFile)
	input := []byte(`{"requests":[{"url":"https://shop.test/o/1?key=s3cret","owner":"alice"},{"method":"GET","url":"https://shop.test/o/2","owner":"bob"},
		{"url":"https://shop.test/o/3","owner":"alice"},{"url":"https://shop.test/o/4","owner":"alice"},{"url":"https://shop.test/x","owner":"alice"},{"url":"https://shop.test/y","owner":"alice"}]}`)
	seen := func(method, url, as string) int { // what the proxy saw: not what the engine says
		return map[string]int{"GET https://shop.test/o/1?key=s3cret alice": 200, "GET https://shop.test/o/1?key=s3cret bob": 200, "GET https://shop.test/o/1?key=s3cret ": 401,
			"GET https://shop.test/o/2 ": 204, "GET https://shop.test/o/2 bob": 200}[method+" "+url+" "+as]
	}
	read := func(text string) *Results {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return readResults(path, []string{"alice", "bob"}, input, []byte("key"), seen)
	}
	res := read(`{"accounts":["alice","bob"],"answer":"s3cret","grid":[
		{"method":"GET","url":"https://shop.test/o/1?key=s3cret","owner":"alice","body":"s3cret","cells":[
			{"as":"","verdict":"refused","status":401,"size":7,"sha256":"s3cret"},{"as":"bob","verdict":"same","status":873},{"as":"bob","verdict":"unclear"},{"as":"alice","verdict":"owner","status":200}]},
		{"method":"GET","url":"https://shop.test/o/1?key=s3cret","owner":"alice","cells":[{"as":"bob","verdict":"unclear","status":115}]},
		{"method":"GET","url":"https://shop.test/o/2","owner":"bob","cells":[{"as":"bob","verdict":"s3cret","status":200},{"as":"alice","verdict":"refused","status":403},{"as":"","verdict":"refused","status":403}]},
		{"method":"GET s3cret","url":"https://shop.test/o/3","owner":"alice"},
		{"method":"GET","url":"https://shop.test/o/4","owner":"s3cret"},
		{"method":"GET","url":"https://shop.test/s3cret","owner":"alice"},{"method":"HEAD","url":"https://shop.test/o/2","owner":"alice"}],
	  "findings":[
		{"severity":"high","kind":"other_account","method":"GET","url":"https://shop.test/o/1?key=s3cret","owner":"alice","as":"bob","status":200,"proof":"s3cret"},
		{"severity":"low","kind":"s_cret","method":"GET","url":"https://shop.test/o/2","owner":"bob","as":"","status":200},
		{"severity":"high","kind":"no_login","method":"GET","url":"https://shop.test/s3cret","owner":"alice","as":""},
		{"severity":"high","kind":"no_login","method":"GET","url":"https://shop.test/o/3","owner":"alice","as":""},
		{"severity":"s3cret","kind":"other_account","method":"GET","url":"https://shop.test/","owner":"alice"}],
	  "skipped":[{"url":"https://shop.test/x","code":"proxy_refused","reason":"s3cret"},{"url":"https://shop.test/y","code":"s_cret"},{"url":"https://shop.test/s3cret","code":"run_stopped"}]}`)
	if res == nil {
		t.Fatal("no results")
	}
	ref := res.Grid[0].Ref
	if len(ref) != 16 || ref != res.Findings[0].Ref || res.Grid[1].Ref != "" || ref == reference("https://shop.test/o/1?key=other", "", []byte("key")) ||
		ref == reference("https://shop.test/o/1?key=s3cret", "", []byte("another runner")) {
		t.Errorf("references: %+v", res)
	}
	data, _ := json.Marshal(res)
	want := `{"accounts":["alice","bob"],"grid":[` +
		`{"method":"GET","url":"https://shop.test/o/1?key=...","ref":"` + ref + `","owner":"alice","cells":[{"verdict":"owner","status":200},{"verdict":"same","status":200},{"verdict":"refused","status":401}]},` +
		`{"method":"GET","url":"https://shop.test/o/2","ref":"","owner":"bob","cells":[{"verdict":"not_tested","status":0},{"verdict":"not_tested","status":0},{"verdict":"unclear","status":204}]}],` +
		`"findings":[{"severity":"high","kind":"other_account","method":"GET","url":"https://shop.test/o/1?key=...","ref":"` + ref + `","owner":"alice","as":"bob","status":200},` +
		`{"severity":"low","kind":"other","method":"GET","url":"https://shop.test/o/2","ref":"","owner":"bob","as":"","status":204}],` +
		`"skipped":[{"url":"https://shop.test/x","code":"proxy_refused"},{"url":"https://shop.test/y","code":"other"}],"asked":6,"left_out":9}`
	if string(data) != want {
		t.Errorf("got  %s\nwant %s", data, want)
	}

	if r := read(`{"accounts":["s3cret","s3cret"]}`); r == nil || len(r.Accounts) != 2 || r.Accounts[0] != "alice" {
		t.Errorf("took the names of the engine: %+v", r)
	}
	if read(`not json`) != nil {
		t.Error("took a file it can't trust")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", path); err != nil {
		t.Fatal(err)
	}
	if readResults(path, []string{"alice", "bob"}, input, []byte("key"), seen) != nil {
		t.Error("followed a link")
	}
}

// An engine can't hide a problem as "allowed": only the customer's input can, for the accounts it names.
func TestAllowedNeedsTheCustomersMark(t *testing.T) {
	personal := readResultsOf(t, "personal", `,"personal":true`)
	if want := []string{"unclear", "personal", "personal", "unclear"}; !slices.Equal(personal, want) {
		t.Errorf("personal: %v", personal)
	}
	if got := readResultsOf(t, "personal", `,"public":true,"allowed":["b"]`); slices.Contains(got, "personal") {
		t.Errorf("personal without the mark: %v", got)
	}
	if got := readResultsOf(t, "owner", ""); !slices.Equal(got, []string{"owner", "unclear", "unclear", "unclear"}) {
		t.Errorf("more than one owner: %v", got)
	}
	const cells = `"cells":[{"as":"a","verdict":"allowed"},{"as":"b","verdict":"allowed"},{"as":"c","verdict":"allowed"},{"as":"","verdict":"allowed"}]`
	for mark, want := range map[string][]string{
		``:                                 {"unclear", "unclear", "unclear", "unclear"},
		`,"public":true`:                   {"unclear", "allowed", "allowed", "allowed"},
		`,"allowed":["b",""]`:              {"unclear", "allowed", "unclear", "unclear"},
		`,"personal":true`:                 {"unclear", "unclear", "unclear", "unclear"}, // that is another word
		`,"personal":false,"allowed":null`: {"unclear", "unclear", "unclear", "unclear"},
	} {
		path := filepath.Join(t.TempDir(), FindingsFile)
		if err := os.WriteFile(path, []byte(`{"grid":[{"method":"GET","url":"https://a.test/x","owner":"a","public":true,`+cells+`}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		for status, ok := range map[int]bool{200: true, 403: false, 302: false} {
			res := readResults(path, []string{"a", "b", "c"}, []byte(`{"requests":[{"url":"https://a.test/x","owner":"a"`+mark+`}]}`), nil, func(string, string, string) int { return status })
			var got []string
			for _, c := range res.Grid[0].Cells {
				got = append(got, c.Verdict)
			}
			if ok && !slices.Equal(got, want) || !ok && slices.Contains(got, "allowed") {
				t.Errorf("%q, status %d: %v", mark, status, got)
			}
		}
	}
}

// readResultsOf gives the verdicts that are left when an engine says one word for every account.
func readResultsOf(t *testing.T, verdict, mark string) (got []string) {
	path := filepath.Join(t.TempDir(), FindingsFile)
	var cells []string
	for _, as := range []string{"a", "b", "c", ""} {
		cells = append(cells, `{"as":"`+as+`","verdict":"`+verdict+`"}`)
	}
	if err := os.WriteFile(path, []byte(`{"grid":[{"method":"GET","url":"https://a.test/x","owner":"a","cells":[`+strings.Join(cells, ",")+`]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	res := readResults(path, []string{"a", "b", "c"}, []byte(`{"requests":[{"url":"https://a.test/x","owner":"a"`+mark+`}]}`), nil, func(string, string, string) int { return 200 })
	for _, c := range res.Grid[0].Cells {
		got = append(got, c.Verdict)
	}
	return got
}

// Only the owner's own answer makes a request tested, whatever the engine calls it.
func TestTestedNeedsTheOwnersAnswer(t *testing.T) {
	for verdict, status := range map[string]int{"refused": 403, "owner": 403, "same": 200, "not_tested": 0} {
		r := Results{Accounts: []string{"a", "b"}, Grid: []ResultRow{{Owner: "a", Cells: []ResultCell{{verdict, status}, {"refused", 403}, {"refused", 401}}}}}
		if r.Tested() != 0 {
			t.Errorf("%s with %d counts as tested", verdict, status)
		}
	}
}
