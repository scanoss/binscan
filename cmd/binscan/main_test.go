package main

import (
	"bytes"
	"strings"
	"testing"
)

func lines(t *testing.T, args ...string) []string {
	t.Helper()
	var out bytes.Buffer
	if err := run(args, &out); err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(out.String()), "\n")
}

func TestCodesigOneHashPerLine(t *testing.T) {
	const tiny = "../../codesig/testdata/"
	want := "c22e44c592f52500 530685c70de1980d 371e300785f826b4"
	if got := strings.Join(lines(t, "codesig", "sign", tiny+"tiny.a"), " "); got != want {
		t.Errorf("sign = %s", got)
	}
	got := lines(t, "codesig", "fingerprint", tiny+"tiny")
	if len(got) != 3 {
		t.Fatalf("fingerprint = %v", got)
	}
	for _, l := range got {
		if len(l) != 16 {
			t.Errorf("line %q is not one 16-digit hash", l)
		}
	}
}

func TestStringsAndVersion(t *testing.T) {
	if got := lines(t, "strings", "../../codesig/testdata/tiny"); len(got) != 1 {
		t.Errorf("strings gave %d hashes, want 1 (the .interp path)", len(got))
	}
	if got := lines(t, "version"); got[0] != "codesig-1" || got[1] != "binsig-1" {
		t.Errorf("version = %v", got)
	}
	if err := run([]string{"bogus"}, &bytes.Buffer{}); err == nil {
		t.Error("unknown command accepted")
	}
}
