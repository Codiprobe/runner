package result

import "testing"

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"CN=Zürich":               "CN=Zürich",
		"a\x1b[31m\u202eb\n":      "a?[31m?b?",
		"abcdefghijklmnopqrstuvw": "abcdefghijklmnop…",
	} {
		if got := Clean(in, 16); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Clean("ééééé", 5); got != "éé…" {
		t.Errorf("cut inside a character: %q", got)
	}
}
