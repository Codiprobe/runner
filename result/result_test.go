package result

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestVerdict(t *testing.T) {
	pq := func(out string) []Group {
		return []Group{{"X25519MLKEM768", true, out, ""}, {"X25519", false, Accepted, ""}}
	}
	tls13 := []string{"TLS 1.3"}
	no := false
	for _, c := range []struct {
		name string
		e    Endpoint
		want string
	}{
		{"hybrid negotiated", Endpoint{Status: Measured, NegotiatedGroup: "X25519MLKEM768", TLSGroups: pq(Accepted), TLSVersions: tls13}, Protected},
		{"hybrid accepted but not chosen", Endpoint{Status: Measured, NegotiatedGroup: "X25519", TLSGroups: pq(Accepted), TLSVersions: tls13}, NotProtected},
		{"hybrid rejected", Endpoint{Status: Measured, NegotiatedGroup: "X25519", TLSGroups: pq(Rejected), TLSVersions: tls13}, NotProtected},
		{"hybrid undecided", Endpoint{Status: Measured, NegotiatedGroup: "X25519", TLSGroups: pq(Undecided), TLSVersions: tls13}, Unknown},
		{"refuses everything", Endpoint{Status: Measured, TLSGroups: []Group{{"X25519MLKEM768", true, Rejected, ""}, {"X25519", false, Rejected, ""}}, TLSVersions: tls13}, Unknown},
		{"classical accepted, not negotiated", Endpoint{Status: Measured, TLSGroups: pq(Rejected), TLSVersions: tls13}, NotProtected},
		{"stopped halfway", Endpoint{Status: Failed, NegotiatedGroup: "X25519", TLSVersions: tls13}, Unknown},
		{"tls 1.2 only", Endpoint{Status: Measured, NegotiatedGroup: "X25519", TLSVersions: []string{"TLS 1.2"}}, NotProtected},
		{"unreachable", Endpoint{Status: Unreachable}, Unknown},
		{"plaintext", Endpoint{Status: Measured, Encrypted: &no}, NotProtected},
		{"ssh hybrid", Endpoint{Status: Measured, Protocol: "ssh", SSHKex: []string{"curve25519-sha256", "sntrup761x25519-sha512"}}, Protected},
		{"ssh classical", Endpoint{Status: Measured, Protocol: "ssh", SSHKex: []string{"curve25519-sha256"}}, NotProtected},
		{"ssh unread", Endpoint{Status: Failed, Protocol: "ssh"}, Unknown},
	} {
		if Judge(&c.e, time.Now()); c.e.Verdict != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, c.e.Verdict, c.e.VerdictReason, c.want)
		}
	}
}

func TestWeakness(t *testing.T) {
	for suite, want := range map[string]string{
		"TLS_AES_128_GCM_SHA256": "", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": "", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256": "low",
		"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA": "medium", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256": "low", "TLS_RSA_WITH_AES_128_GCM_SHA256": "medium",
		"TLS_RSA_WITH_NULL_SHA": "high", "TLS_DH_anon_WITH_AES_128_CBC_SHA": "high", "TLS_ECDHE_RSA_WITH_RC4_128_SHA": "high",
		"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA": "medium", "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA": "high",
	} {
		if _, got, _ := weakness(suite); got != want {
			t.Errorf("%s: %q, want %q", suite, got, want)
		}
	}
}

// A declared VPN lowers the issue, never the verdict.
func TestVPN(t *testing.T) {
	for vpn, want := range map[string]string{"": "high", VPNClassical: "medium", VPNPostQuantum: "low"} {
		no := false
		e := Endpoint{Status: Measured, Encrypted: &no, VPN: vpn}
		if Judge(&e, time.Now()); e.Verdict != NotProtected || e.Issues[0].Severity != want {
			t.Errorf("vpn %q: %s, %s", vpn, e.Verdict, e.Issues[0].Severity)
		}
	}
}

// The published schema must list exactly the fields the code writes.
func TestSchemaMatchesCode(t *testing.T) {
	check := schemaCheck(t, "result-v1")
	check("", reflect.TypeFor[Scan]())
	check("scope", reflect.TypeFor[Scope]())
	check("endpoint", reflect.TypeFor[Endpoint]())
	check("group", reflect.TypeFor[Group]())
	check("certificate", reflect.TypeFor[Certificate]())
	check("issue", reflect.TypeFor[Issue]())
}

func TestSurfaceSchemaMatchesCode(t *testing.T) {
	check := schemaCheck(t, "surface-v1")
	check("", reflect.TypeFor[Scan](), reflect.TypeFor[WebScan]())
	check("ports", reflect.TypeFor[Ports]())
	check("scope", reflect.TypeFor[Scope]())
	check("web", reflect.TypeFor[Web]())
	check("cookie", reflect.TypeFor[Cookie]())
	check("exposed", reflect.TypeFor[Exposed]())
	check("line", reflect.TypeFor[Line]())
	check("secret", reflect.TypeFor[Secret]())
	check("issue", reflect.TypeFor[Issue]())
}

func schemaCheck(t *testing.T, name string) func(string, ...reflect.Type) {
	t.Helper()
	data, err := os.ReadFile("../schema/" + name + ".schema.json")
	if err != nil {
		t.Fatal(err)
	}
	type object struct {
		Properties map[string]any `json:"properties"`
		Required   []string       `json:"required"`
	}
	var schema struct {
		object
		Defs map[string]object `json:"$defs"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	// Several types for one object: their fields together (an embedded struct is listed on its own).
	return func(name string, types ...reflect.Type) {
		o := schema.object
		if name != "" {
			o = schema.Defs[name]
		}
		var all, required []string
		for f := range func(yield func(reflect.StructField) bool) {
			for _, typ := range types {
				for f := range typ.Fields() {
					if !f.Anonymous && !yield(f) {
						return
					}
				}
			}
		} {
			field, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
			all = append(all, field)
			if opts != "omitempty" {
				required = append(required, field)
			}
			if _, ok := o.Properties[field]; !ok {
				t.Errorf("%s.%s is not in the schema", name, field)
			}
		}
		for p := range o.Properties {
			if !slices.Contains(all, p) {
				t.Errorf("%s.%s is in the schema only", name, p)
			}
		}
		slices.Sort(required)
		required = slices.Compact(required)
		slices.Sort(o.Required)
		if !slices.Equal(required, o.Required) {
			t.Errorf("%s required: code %v, schema %v", name, required, o.Required)
		}
	}
}
