package dotnet

import "testing"

func TestParseMethodSig(t *testing.T) {
	cases := []struct {
		name string
		sig  []byte
		want sigInfo
		ok   bool
	}{
		{"static void, no params", []byte{0x00, 0x00, 0x01}, sigInfo{Void: true}, true},
		{"instance void, 2 params", []byte{0x20, 0x02, 0x01, 0x08, 0x0E}, sigInfo{Params: 2, HasThis: true, Void: true}, true},
		{"static returning int, 1 param", []byte{0x00, 0x01, 0x08, 0x0E}, sigInfo{Params: 1}, true},
		{"generic method <T,U>, 3 params", []byte{0x30, 0x02, 0x03, 0x1C, 0x1E, 0x00, 0x1E, 0x01}, sigInfo{Params: 3, HasThis: true, Generic: 2}, true},
		{"two-byte param count 130", []byte{0x00, 0x80, 0x82, 0x01}, sigInfo{Params: 130, Void: true}, true},
		{"four-byte param count 70000", []byte{0x00, 0xC0, 0x01, 0x11, 0x70, 0x01}, sigInfo{Params: 70000, Void: true}, true},
		{"return type custom modifier", []byte{0x00, 0x00, 0x1F, 0x49, 0x01}, sigInfo{Void: true}, true},
		{"vararg", []byte{0x05, 0x01, 0x01, 0x08}, sigInfo{Params: 1, Void: true}, true},
		{"field signature", []byte{0x06, 0x08}, sigInfo{}, false},
		{"local signature", []byte{0x07, 0x01, 0x08}, sigInfo{}, false},
		{"truncated", []byte{0x30}, sigInfo{}, false},
	}
	for _, c := range cases {
		got, ok := parseMethodSig(c.sig)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("%s: got %+v ok=%v, want %+v ok=%v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestCodedSize(t *testing.T) {
	var rows [64]int
	for _, c := range []struct {
		name string
		def  int
		set  map[int]int
		want int
	}{
		{"TypeDefOrRef small", cTypeDefOrRef, map[int]int{tTypeDef: 100, tTypeRef: 100, tTypeSpec: 100}, 2},
		{"TypeDefOrRef at 2^14-1", cTypeDefOrRef, map[int]int{tTypeRef: 1<<14 - 1}, 2},
		{"TypeDefOrRef at 2^14", cTypeDefOrRef, map[int]int{tTypeRef: 1 << 14}, 4},
		{"ResolutionScope 2^14", cResolutionScope, map[int]int{tAssemblyRef: 1 << 14}, 4},
		{"MethodDefOrRef at 2^15-1", cMethodDefOrRef, map[int]int{tMemberRef: 1<<15 - 1}, 2},
		{"MethodDefOrRef at 2^15", cMethodDefOrRef, map[int]int{tMethodDef: 1 << 15}, 4},
		{"MemberRefParent 3 bits, 2^13", cMemberRefParent, map[int]int{tTypeSpec: 1 << 13}, 4},
		{"HasCustomAttribute 5 bits, 2^11-1", cHasCustomAttribute, map[int]int{tMethodDef: 1<<11 - 1}, 2},
		{"HasCustomAttribute 5 bits, 2^11", cHasCustomAttribute, map[int]int{tMethodSpec: 1 << 11}, 4},
		{"CustomAttributeType ignores unused tags", cCustomAttributeType, map[int]int{tMethodDef: 1 << 13}, 4},
		{"unrelated big table", cTypeOrMethodDef, map[int]int{tMemberRef: 1 << 20}, 2},
	} {
		rows = [64]int{}
		for k, v := range c.set {
			rows[k] = v
		}
		if got := codedSize(codedDefs[c.def], &rows); got != c.want {
			t.Errorf("%s: codedSize = %d, want %d", c.name, got, c.want)
		}
	}
}

func TestDecodeCoded(t *testing.T) {
	// MemberRefParent: tag 1 is TypeRef, value 5<<3|1.
	if tb, row := decodeCoded(codedDefs[cMemberRefParent], 5<<3|1); tb != tTypeRef || row != 5 {
		t.Fatalf("decodeCoded = %d,%d", tb, row)
	}
	if tb, _ := decodeCoded(codedDefs[cMemberRefParent], 7); tb != -1 {
		t.Fatalf("tag 7 should be unused, got table %d", tb)
	}
}

func TestSchemasCoverEveryTableBeforeMethodSpec(t *testing.T) {
	for i := 0; i <= tMethodSpec; i++ {
		if i >= 0x2D {
			break
		}
		if schemas[i] == nil {
			t.Errorf("table 0x%02x has no schema", i)
		}
	}
}

func TestWalkConstantsAndCalls(t *testing.T) {
	// ldc.i4.5; ldc.i4 1000; call 0x0A000001 (2 params, static, void); ret
	m := &meta{}
	w := &walker{m: m, memo: map[int]*target{0x0A000001: {owner: "N.T", name: "F", sig: sigInfo{Params: 2, Void: true}}}}
	code := []byte{0x1B, 0x20, 0xE8, 0x03, 0x00, 0x00, 0x28, 0x01, 0x00, 0x00, 0x0A, 0x2A}
	calls, _ := w.walk(code)
	if len(calls) != 1 || calls[0].Name != "F" || calls[0].Offset != 6 || calls[0].Args[0] != "5" || calls[0].Args[1] != "1000" {
		t.Fatalf("calls = %+v", calls)
	}
}

func TestDecodeSwitchAndPrefix(t *testing.T) {
	code := []byte{0x45, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFE, 0x06, 1, 0, 0, 0}
	in, ok := decode(code, 0)
	if !ok || in.size != 13 {
		t.Fatalf("switch size = %d ok=%v", in.size, ok)
	}
	in, ok = decode(code, 13)
	if !ok || in.size != 6 || in.op != 0x106 {
		t.Fatalf("ldftn size = %d op=%x ok=%v", in.size, in.op, ok)
	}
}

func TestTruncatedInputsDoNotPanic(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("MZ"), make([]byte, 4096)} {
		if _, err := Parse(b, "x.dll"); err == nil {
			t.Errorf("expected an error for %d bytes", len(b))
		}
	}
}
