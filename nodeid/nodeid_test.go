package nodeid

import "testing"

func TestFormatAndParse(t *testing.T) {
	id := Format("demo", "Item", "abc-123")
	if id != "gid://demo/Item/abc-123" {
		t.Fatalf("got %q", id)
	}
	part, ok := Single(id, "demo", "Item")
	if !ok || part != "abc-123" {
		t.Fatalf("Single(%q) = %q, %v", id, part, ok)
	}
	for _, bad := range []string{
		"gid://other/Item/abc",
		"gid://demo/Item/../secret",
		"gid://demo/Item/a/b",
		"gid://demo/Item/a?x=1",
		"not-a-gid",
	} {
		if _, ok := Single(bad, "demo", "Item"); ok {
			t.Errorf("Single(%q) unexpectedly succeeded", bad)
		}
	}
}
