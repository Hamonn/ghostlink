package ui

import (
	"strings"
	"unicode/utf8"
)

// Printable neutralises terminal control sequences in text that came from a
// peer (or was typed by one): C0 controls other than newline and tab, DEL,
// C1 controls and bidi overrides become U+FFFD, so a message cannot clear
// the screen, spoof earlier lines, retitle the window or write the
// clipboard through OSC 52.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f, isBidiControl(r):
			return utf8.RuneError
		}
		return r
	}, s)
}

// Inline is Printable for single-line fields (names, reasons, addresses):
// line breaks and tabs become spaces, so the text cannot start a line of its
// own and impersonate other UI output.
func Inline(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		return r
	}, Printable(s))
}

// isBidiControl reports invisible direction controls and line separators
// that can reorder or split what is displayed.
func isBidiControl(r rune) bool {
	return (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) ||
		r == 0x200e || r == 0x200f || r == 0x061c || r == 0x2028 || r == 0x2029
}

// short abbreviates an ID for display (sanitised, cut by characters).
func short(id string) string {
	const n = 12
	r := []rune(Inline(id))
	if len(r) > n {
		r = r[:n]
	}
	return string(r)
}

// humanBytes renders a byte count with binary units.
func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return itoa(n) + " B"
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	whole := n / div
	tenth := n % div * 10 / div
	return itoa(whole) + "." + itoa(tenth) + " " + string("KMGTPE"[exp]) + "iB"
}

func itoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
