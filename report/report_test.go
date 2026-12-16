package report

import (
	"strings"
	"testing"

	"github.com/codiprobe/runner/result"
)

func TestRenderEscapesServerText(t *testing.T) {
	s := &result.Scan{Endpoints: []result.Endpoint{{
		Address: "192.0.2.1", Issues: []result.Issue{{Severity: "low", Message: "m", NCSCLevel: result.PhaseOut}},
		Host: "a.test", Port: 22, Protocol: "ssh", Verdict: result.Protected, SSHKex: []string{"x"},
		SSHSoftware: "SSH-2.0-<script>alert(1)</script>|[x](http://evil)\x1b",
	}}}
	md, html, err := Render(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(html), "<script>") || strings.Contains(string(md), "\x1b") || !strings.Contains(string(md), `\|\[x\](http://evil)`) {
		t.Errorf("server text is not escaped:\n%s", md)
	}
	for _, out := range []string{string(md), string(html)} {
		if !strings.Contains(out, "Unverified local report") || !strings.Contains(out, "Protected") || !strings.Contains(out, "a.test:22 at 192.0.2.1") || !strings.Contains(out, "NCSC: to be phased out.") {
			t.Error("the label or the verdict is missing")
		}
		for _, claim := range []string{"secure", "compliant", "quantum-safe"} {
			if strings.Contains(strings.ToLower(out), claim) {
				t.Errorf("the report claims %q", claim)
			}
		}
	}
}
