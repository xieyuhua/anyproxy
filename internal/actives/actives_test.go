package actives

import (
	"testing"
	"time"
)

func TestTrackerLifecycle(t *testing.T) {
	tr := New()
	h := tr.Add(Conn{Kind: "forward", Remote: "1.2.3.4:1", Listen: ":9000", Target: "127.0.0.1:80", Rule: "web"})
	h.AddIn(10)
	h.AddOut(20)
	list := tr.List()
	if len(list) != 1 {
		t.Fatalf("len=%d", len(list))
	}
	if list[0].BytesIn != 10 || list[0].BytesOut != 20 {
		t.Fatalf("bytes = %+v", list[0])
	}
	if tr.Count() != 1 {
		t.Fatalf("count=%d", tr.Count())
	}
	h.Close()
	if tr.Count() != 0 {
		t.Fatalf("after close count=%d", tr.Count())
	}
}

func TestNilTracker(t *testing.T) {
	var tr *Tracker
	h := tr.Add(Conn{})
	h.AddIn(1)
	h.AddOut(1)
	h.Close()
	if tr.List() != nil || tr.Count() != 0 {
		t.Fatal("nil tracker should be a no-op")
	}
}

func TestListNewestFirst(t *testing.T) {
	tr := New()
	h1 := tr.Add(Conn{Remote: "a"})
	time.Sleep(time.Millisecond)
	h2 := tr.Add(Conn{Remote: "b"})
	list := tr.List()
	if len(list) != 2 || list[0].Remote != "b" || list[1].Remote != "a" {
		t.Fatalf("order: %+v", list)
	}
	h1.Close()
	h2.Close()
}
