package gobin

import (
	"debug/elf"
	"os"
	"testing"
)

// The test binary is itself a Go executable with build info.
func TestInfoOnGoBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	f, err := os.Open(exe)
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	claims, info, ok := Info(f)
	if !ok || info == nil || len(claims) == 0 || claims[0].Name != "stdlib" {
		t.Fatalf("Info = %v %v %v", claims, info, ok)
	}
	ef, err := elf.NewFile(f)
	if err != nil {
		t.Skip("not ELF")
	}
	fns, err := Functions(ef)
	if err != nil || len(fns) == 0 {
		t.Errorf("Functions = %d, %v", len(fns), err)
	}
}
