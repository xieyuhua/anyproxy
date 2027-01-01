package auth

import (
	"testing"
	"time"
)

func TestHashAndCheck(t *testing.T) {
	h, err := Hash("secret")
	if err != nil {
		t.Fatal(err)
	}
	if !IsHashed(h) {
		t.Fatalf("hash not recognized: %q", h)
	}
	if !Check(h, "secret") {
		t.Fatal("valid password rejected")
	}
	if Check(h, "wrong") {
		t.Fatal("wrong password accepted")
	}
	// Legacy plaintext still works.
	if !Check("secret", "secret") || Check("secret", "other") {
		t.Fatal("legacy plaintext check broken")
	}
	if Check("", "") {
		t.Fatal("empty hash must never match")
	}
}

func TestThrottle(t *testing.T) {
	th := NewThrottle(3, time.Minute)
	key := "1.2.3.4"
	for i := 0; i < 3; i++ {
		if th.Blocked(key) {
			t.Fatalf("blocked too early at %d", i)
		}
		th.Fail(key)
	}
	if !th.Blocked(key) {
		t.Fatal("should be blocked after 3 failures")
	}
	th.Reset(key)
	if th.Blocked(key) {
		t.Fatal("reset should clear throttle")
	}
	// Different key unaffected.
	th.Fail("9.9.9.9")
	if th.Blocked(key) {
		t.Fatal("other key should not affect this key")
	}
}
