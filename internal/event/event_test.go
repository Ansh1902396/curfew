package event

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"plain\n\ttext, naïve 日本 🙂":              "plain\n\ttext, naïve 日本 🙂",
		"\x1b[2J\x1b]0;title\x07gone":            "[2J]0;titlegone",
		"over\rwritten\x08":                      "overwritten",
		"\u009b31mred":                           "31mred",
		"safe\u202egnp.exe":                      "safegnp.exe",
		"a\u2066b\u200fc" + string(rune(0x061c)): "abc",
		"bad\xffbyte":                            "badbyte",
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClipKeepsWholeCharacters(t *testing.T) {
	for n := range 12 {
		if got := Clip("日本語です", n); !utf8.ValidString(got) || len(got) > n+len("…") {
			t.Errorf("Clip to %d gave %q", n, got)
		}
	}
	if Clip("short", 5) != "short" {
		t.Error("shortened something that fits")
	}
}

func TestParse(t *testing.T) {
	if e := Parse([]byte(`{"from":"gateway","kind":"text","text":"hi"}`), Agent); e.From != Agent || e.Text != "hi" {
		t.Errorf("got %+v", e)
	}
	if e := Parse([]byte("not JSON"), Agent); e.Kind != Text || e.Text != "not JSON" {
		t.Errorf("got %+v", e)
	}
	if e := Parse([]byte(`{"kind":"`+strings.Repeat("k", 100)+`","text":"`+strings.Repeat("x", 2*MaxText)+`"}`), Agent); len(e.Text) > MaxText+3 || len(e.Kind) > 35 {
		t.Errorf("kept %d and %d bytes", len(e.Text), len(e.Kind))
	}
}
