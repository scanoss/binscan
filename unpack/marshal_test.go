package unpack

import (
	"reflect"
	"testing"
)

func TestReadMarshalTOC(t *testing.T) {
	// [("a.b", (0, 16, 5)), ("pkg", (1, 21, 300))] with a short-ascii ref
	b := []byte{'[', 2, 0, 0, 0,
		')', 2,
		'z' | 0x80, 3, 'a', '.', 'b',
		')', 3, 'i', 0, 0, 0, 0, 'i', 16, 0, 0, 0, 'i', 5, 0, 0, 0,
		'(', 2, 0, 0, 0,
		'u', 3, 0, 0, 0, 'p', 'k', 'g',
		')', 3, 'i', 1, 0, 0, 0, 'i', 21, 0, 0, 0, 'i', 0x2c, 1, 0, 0}
	v, err := ReadMarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	l := v.([]any)
	if len(l) != 2 {
		t.Fatalf("len %d", len(l))
	}
	first := l[0].([]any)
	if first[0] != "a.b" {
		t.Fatalf("name %v", first[0])
	}
	if !reflect.DeepEqual(first[1], []any{int64(0), int64(16), int64(5)}) {
		t.Fatalf("entry %v", first[1])
	}
	if l[1].([]any)[1].([]any)[2] != int64(300) {
		t.Fatalf("second %v", l[1])
	}
}

func TestReadMarshalDictRefsLong(t *testing.T) {
	b := []byte{'{',
		'z' | 0x80, 1, 'k', // ref 0 = "k"
		'l', 2, 0, 0, 0, 0x01, 0x00, 0x01, 0x00, // 1 + (1<<15)
		'r', 0, 0, 0, 0, // key "k" again
		'N',
		'0'}
	v, err := ReadMarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	d := v.(Dict)
	if len(d) != 2 || d[0][0] != "k" || d[0][1] != int64(1+(1<<15)) || d[1][0] != "k" || d[1][1] != nil {
		t.Fatalf("dict %v", d)
	}
}

func TestReadMarshalErrors(t *testing.T) {
	for _, b := range [][]byte{{}, {'i', 1}, {'r', 5, 0, 0, 0}, {'(', 0xff, 0xff, 0xff, 0x7f}, {'c'}} {
		if _, err := ReadMarshal(b); err == nil {
			t.Fatalf("expected error for %v", b)
		}
	}
}
