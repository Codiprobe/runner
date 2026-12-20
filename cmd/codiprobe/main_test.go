package main

import (
	"context"
	"io"
	"strings"
	"testing"
)

func TestParseRange(t *testing.T) {
	for in, want := range map[string]string{"192.0.2.1": "192.0.2.1/32", "192.0.2.0/24": "192.0.2.0/24", "2001:db8::1": "2001:db8::1/128", "fe80::1%eth0": "", "x": "", "": ""} {
		p, err := parseRange(in)
		if got := p.String(); (err == nil) != (want != "") || err == nil && got != want {
			t.Errorf("%q: %s, %v", in, got, err)
		}
	}
}

func TestLiveNeedsAScopeAndAnEngine(t *testing.T) {
	for args, want := range map[string]string{"": "--scope is required", "--scope scp_1": "--engine is required"} {
		a := []string{"live"}
		if args != "" {
			a = append(a, strings.Fields(args)...)
		}
		if err := run(context.Background(), a, io.Discard); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", args, err)
		}
	}
}
