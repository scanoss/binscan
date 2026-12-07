package jvm

import (
	"reflect"
	"testing"
)

func TestParams(t *testing.T) {
	got := Params("(I[BLjava/lang/String;[[Ljava/security/Key;J)V")
	want := []string{"int", "byte[]", "java.lang.String", "java.security.Key[][]", "long"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Params = %v, want %v", got, want)
	}
}

func TestKey(t *testing.T) {
	if got := Key("io.x.Outer$1", "apply", "(Ljava/lang/Object;)Ljava/lang/Object;"); got != "io.x.(Outer$1).apply#1" {
		t.Fatalf("Key = %q", got)
	}
}
