package literals

import "testing"

func TestCodePointRanges(t *testing.T) {
	onig := []uint64{3, 0x30, 0x39, 0x41, 0x5a, 0x61, 0x7a} // count of pairs, then lo/hi pairs
	digits := []uint64{4, 0x39, 0x669, 0x6f9, 0x7c9}        // a count of single values
	nocase := []uint64{0x0, 0x41, 0x7a, 0xb5, 0xb5, 0xc0}   // no count
	big := []uint64{2, 0x10, 0x20, 0x30, 0xffffffff}        // not code points
	down := []uint64{2, 0x41, 0x5a, 0x30, 0x39}             // not ascending
	if !CodePointRanges(onig) {
		t.Error("range list not recognised")
	}
	for _, v := range [][]uint64{digits, nocase, big, down} {
		if CodePointRanges(v) {
			t.Errorf("%x taken for a range list", v)
		}
	}
}
