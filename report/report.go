// Package report renders a scan as Markdown and HTML for people.
package report

import (
	"bytes"
	_ "embed"
	htmltemplate "html/template"
	"net"
	"strconv"
	"strings"
	texttemplate "text/template"
	"time"
	"unicode"

	"github.com/codiprobe/runner/result"
)

//go:embed report.md.tmpl
var mdSource string

//go:embed report.html.tmpl
var htmlSource string

var funcs = map[string]any{
	"addr": func(e result.Endpoint) string {
		hostPort := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
		if e.Address == "" || e.Address == e.Host {
			return hostPort
		}
		return hostPort + " at " + e.Address
	},
	"level": func(l string) string {
		return map[string]string{result.Insufficient: "insufficient", result.PhaseOut: "to be phased out"}[l]
	},
	"join": func(s []string) string { return strings.Join(s, ", ") },
	"date": func(t time.Time) string { return t.Format("2006-01-02 15:04 UTC") },
	"day":  func(t *time.Time) string { return t.Format(time.DateOnly) },
	"verdict": func(v string) string {
		return map[string]string{result.Protected: "Protected", result.NotProtected: "Not protected", result.Unknown: "Unknown"}[v]
	},
	"md": escapeMarkdown,
}

var (
	mdTemplate   = texttemplate.Must(texttemplate.New("md").Funcs(funcs).Parse(mdSource))
	htmlTemplate = htmltemplate.Must(htmltemplate.New("html").Funcs(funcs).Parse(htmlSource))
)

type view struct {
	*result.Scan
	Protected, NotProtected, Unknown int
}

// Render returns the Markdown and the HTML report.
func Render(s *result.Scan) (md, html []byte, err error) {
	v := view{Scan: s}
	for _, e := range s.Endpoints {
		switch e.Verdict {
		case result.Protected:
			v.Protected++
		case result.NotProtected:
			v.NotProtected++
		default:
			v.Unknown++
		}
	}
	var m, h bytes.Buffer
	if err := mdTemplate.Execute(&m, v); err != nil {
		return nil, nil, err
	}
	if err := htmlTemplate.Execute(&h, v); err != nil {
		return nil, nil, err
	}
	return m.Bytes(), h.Bytes(), nil
}

// escapeMarkdown makes text from a server (names, banners, errors) harmless in a table cell or a list.
func escapeMarkdown(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsControl(r):
			b.WriteByte(' ')
		case strings.ContainsRune("\\`*[]<>|#!", r):
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
