package report

import (
	"strings"
	"testing"

	"github.com/codiprobe/runner/result"
)

func TestRenderWebWithPorts(t *testing.T) {
	doc := &result.WebScan{Scan: result.Scan{Mode: "offline"}, Endpoints: []result.Web{{Host: "www.example.com", Port: 443, Status: "measured", HTTPStatus: 200}},
		Ports: []result.Ports{
			{Host: "www.example.com", Address: "93.184.215.14", Status: "measured", Checked: []int{22, 6379}, Open: []int{6379},
				Issues: []result.Issue{{Code: "port:6379", Severity: "high", Message: "Port 6379 (Redis) is open"}}},
			{Host: "db.example.com", Status: "error", Error: "not a public address", Checked: []int{22, 6379}},
		}}
	md, err := RenderWeb(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"## Ports", "### www.example.com (93.184.215.14)", "Open but not in the scope: 6379.", "**high:** Port 6379 (Redis) is open",
		"Not every port was tried: not a public address"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("missing %q in\n%s", want, md)
		}
	}
	doc.Ports = nil
	if md, _ := RenderWeb(doc); strings.Contains(string(md), "## Ports") {
		t.Error("a ports section without port checks")
	}
}
