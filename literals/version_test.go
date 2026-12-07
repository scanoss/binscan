package literals

import "testing"

func TestVersionStrings(t *testing.T) {
	got := VersionStrings([]string{
		"(GNU FriBidi) 1.0.16",
		"OpenSSL 3.0.13 30 Jan 2024",
		"1.2.3 at start is skipped",
		"short 1.2",
		"Example Lib v2.4.1-beta",
		"(GNU FriBidi) 1.0.17", // same literal again: first version wins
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
