package chain

import "testing"

func TestValidate(t *testing.T) {
	a := Node{"a", []string{"b"}}
	b := Node{"b", nil}
	if Validate([]Node{a, b}) != nil {
		t.Fatal("valid chain")
	}
	for _, bad := range [][]Node{{a}, {a, b, b}, {a, {"b", []string{"a"}}}, {{"c", []string{"c"}}}} {
		if Validate(bad) == nil {
			t.Fatal(bad)
		}
	}
}
