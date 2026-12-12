package literals

import (
	"strings"
	"testing"
)

func TestVersionStrings(t *testing.T) {
	got := VersionStrings([]string{
		"(GNU FriBidi) 1.0.16",
		"OpenSSL 3.0.13 30 Jan 2024",
		"1.2.3 at start is skipped",
		"short 1.2",
		"Example Lib v2.4.1",
		"(GNU FriBidi) 1.0.16",
	})
	idx := map[uint64]string{}
	for _, v := range got {
		idx[v.Hash] = v.Version
	}
	cases := map[string]string{
		"(GNU FriBidi) ": "1.0.16",
		"(GNU FriBidi)":  "1.0.16",
		"OpenSSL ":       "3.0.13",
		"Example Lib v":  "2.4.1",
		"Example Lib":    "2.4.1",
	}
	for lit, ver := range cases {
		if idx[Hash(lit)] != ver {
			t.Errorf("literal %q: version %q, want %q", lit, idx[Hash(lit)], ver)
		}
	}
	if _, ok := idx[Hash("short ")]; ok {
		t.Error("literal shorter than MinLen emitted")
	}
	if len(got) != len(cases) {
		t.Errorf("got %d candidates, want %d: %+v", len(got), len(cases), got)
	}
}

func TestVersionStringsLibssh2Banner(t *testing.T) {
	const prefix = "SSH-2.0-libssh2_"
	for _, v := range []string{"1.11.1", "1.11.0", "1.9.0"} {
		got := VersionStrings([]string{prefix + v, prefix + v})
		if len(got) != 1 || got[0] != (VersionString{Hash(prefix), v}) {
			t.Errorf("%s: got %+v, want only the full banner prefix and release", v, got)
		}
	}
	for _, s := range []string{
		"other " + prefix + "1.11.1", "SSH-2.0-other_1.11.1",
		prefix + "1.11", prefix + "1.11.1a", prefix + "1.11.1-rc.2.1",
		prefix + "1.11.1+build", prefix + "1.11.1.", prefix + "1.11.1.0",
		prefix + "1.11.1 custom", prefix + "v1.11.1", prefix + "1.11.1234567890",
	} {
		if got := VersionStrings([]string{s}); len(got) != 0 {
			t.Errorf("%q: unexpected hints %+v", s, got)
		}
	}
	a, b := prefix+"1.11.1", prefix+"1.11.0"
	for _, banners := range [][]string{{a, b}, {b, a}, {a, b, a}} {
		if got := VersionStrings(banners); len(got) != 0 {
			t.Errorf("%q: conflicting releases produced %+v", banners, got)
		}
	}
}

func TestVersionStringsSuppressesConflictingPrefixes(t *testing.T) {
	got := VersionStrings([]string{
		"(GNU FriBidi) 1.0.16",
		"OpenSSL 1.1.1w",
		"(GNU FriBidi) 1.0.17",
		"OpenSSL 1.1.1w",
		"(GNU FriBidi) 1.0.16",
		"libcurl/8.14.1",
	})
	if len(got) != 2 || got[0] != (VersionString{Hash("OpenSSL "), "1.1.1w"}) ||
		got[1] != (VersionString{Hash("libcurl/"), "8.14.1"}) {
		t.Errorf("got %+v, want OpenSSL then libcurl, without either FriBidi prefix", got)
	}
}

func TestVersionStringsKeepsPatchLetters(t *testing.T) {
	for _, v := range []string{"1.1.1w", "1.0.2zh", "3.5.10", "3.5"} {
		got := VersionStrings([]string{"OpenSSL " + v + "  11 Sep 2023"})
		if len(got) != 1 || got[0] != (VersionString{Hash: Hash("OpenSSL "), Version: v}) {
			t.Errorf("%s: got %+v, want the complete token", v, got)
		}
	}
}

func TestVersionStringsRejectsPartialTokens(t *testing.T) {
	for _, token := range []string{
		"v2.4.1-beta", "1.2.3-rc.2.1", "1.2.3+build.4.5", "1.2.3-FIPS",
		"1.2.3rc", "1.2.3cr", "1.2.3rc1", "1.2.3foo", "1.2.3_private",
		"192.168.10.1", "2.16.840.1.101.3.4.4.3", "name1.2.3", "namev1.2.3",
		"1.2.3:1234", "1.2.3/path", "1234567890.1", "1." + strings.Repeat("9", 10000) + ".2.3",
	} {
		if got := VersionStrings([]string{"Example Lib " + token}); len(got) != 0 {
			t.Errorf("%.40s: unexpected version candidates %+v", token, got)
		}
	}
}

func TestVersionStringsSkipsInvalidBeforeDedup(t *testing.T) {
	got := VersionStrings([]string{"OpenSSL 3.5.10-dev", "OpenSSL 3.5.9"})
	if len(got) != 1 || got[0].Version != "3.5.9" {
		t.Errorf("got %+v, want the first valid token", got)
	}
}

func TestVersionStringsPunctuation(t *testing.T) {
	for _, s := range []string{"Example Lib 1.2.3.", "Example Lib 1.2.3. See docs", "Example Lib \"1.2.3\"", "Example Lib '1.2.3'", "Example Lib,1.2.3"} {
		got := VersionStrings([]string{s})
		if len(got) == 0 || got[0].Version != "1.2.3" {
			t.Errorf("%q: got %+v, want 1.2.3", s, got)
		}
	}
	for _, s := range []string{"Example Lib 1.2.3..", "Example Lib 1.2.3.4.", "Example Lib 1.2.3./private"} {
		if got := VersionStrings([]string{s}); len(got) != 0 {
			t.Errorf("%q: got %+v, want no hints", s, got)
		}
	}
}
