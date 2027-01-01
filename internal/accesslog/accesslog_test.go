package accesslog

import (
	"testing"
	"time"
)

func TestRingCapacity(t *testing.T) {
	l := New(3)
	for i := 1; i <= 5; i++ {
		l.Add(Entry{Time: time.Unix(int64(i), 0), Remote: "r"})
	}
	if l.Len() != 3 {
		t.Fatalf("len=%d", l.Len())
	}
	if l.Total() != 5 {
		t.Fatalf("total=%d", l.Total())
	}
	// Newest first should contain times 5,4,3.
	got := l.List(10, 0)
	if len(got) != 3 {
		t.Fatalf("got %d", len(got))
	}
	want := []int64{5, 4, 3}
	for i, e := range got {
		if e.Time.Unix() != want[i] {
			t.Fatalf("idx %d = %d want %d", i, e.Time.Unix(), want[i])
		}
	}
}

func TestListAfterSeq(t *testing.T) {
	l := New(10)
	for i := 0; i < 5; i++ {
		l.Add(Entry{})
	}
	// seq numbers are 1..5; after=3 should return seq 5,4.
	got := l.List(10, 3)
	if len(got) != 2 {
		t.Fatalf("got %d entries", len(got))
	}
}

func TestClear(t *testing.T) {
	l := New(5)
	l.Add(Entry{})
	l.Clear()
	if l.Len() != 0 {
		t.Fatalf("len=%d", l.Len())
	}
}
