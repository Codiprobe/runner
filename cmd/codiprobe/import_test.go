package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImportThenFillIn(t *testing.T) {
	dir := t.TempDir()
	api, to, accounts := filepath.Join(dir, "api.json"), filepath.Join(dir, "input.json"), filepath.Join(dir, "accounts.json")
	os.WriteFile(api, []byte(`{"openapi":"3.0.0","paths":{"/orders/{id}":{"get":{}}}}`), 0o600)
	os.WriteFile(accounts, []byte(`{"a":{"headers":{"Cookie":"s=a"},"hosts":["localhost:1"]},"b":{"headers":{"Cookie":"s=b"},"hosts":["localhost:1"]}}`), 0o600)
	var out bytes.Buffer
	args := []string{"import", "openapi", "--file", api, "--base", "http://127.0.0.1:1", "--out", to}
	if err := run(t.Context(), args, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "GET /orders/{id}: owner, id") {
		t.Errorf("%s", out.String())
	}
	if err := run(t.Context(), args, &out); err == nil {
		t.Error("it wrote over an existing file")
	}
	err := run(t.Context(), []string{"access", "--engine", "none:none", "--accounts", accounts, "--input", to, "--out", filepath.Join(dir, "out")}, &out)
	if err == nil || !strings.Contains(err.Error(), "1 of 1 requests") {
		t.Errorf("a draft with blanks: %v", err)
	}
	data, _ := os.ReadFile(to)
	if err := filledIn([]byte(strings.ReplaceAll(string(data), "FILL-IN", "a"))); err != nil {
		t.Error(err)
	}
}
