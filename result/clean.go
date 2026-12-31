package result

import (
	"strings"
	"unicode"
)

// Clean makes text that a server chose short and printable, so it can't fill a result or change how the text around it is shown:
// control characters and those that turn the reading direction become "?".
func Clean(s string, longest int) string {
	if len(s) > longest {
		s = strings.ToValidUTF8(s[:longest], "") + "…"
	}
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}
