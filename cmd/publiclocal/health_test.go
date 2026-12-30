package main

import (
	"testing"

	"github.com/sevenoways/publiclocal/internal/client"
)

func TestHealthWatch(t *testing.T) {
	var w healthWatch
	hit := func(status int) (healthChange, bool) {
		return w.observe(client.Captured{Tunnel: 0, Path: "/", Status: status})
	}
	for i := 0; i < 5; i++ {
		if _, ch := hit(200); ch {
			t.Fatal("healthy traffic reported a change")
		}
	}
	// Two errors are not enough; the third flips it.
	hit(500)
	if _, ch := hit(502); ch {
		t.Fatal("flipped on two errors")
	}
	c, ch := hit(0)
	if !ch || !c.Down || c.Bad != 3 {
		t.Fatalf("expected down after three errors: %+v %v", c, ch)
	}
	// Further errors do not repeat the warning.
	if _, ch := hit(500); ch {
		t.Fatal("repeated the warning")
	}
	// Four good requests are not a recovery; the fifth is.
	for i := 0; i < 4; i++ {
		if _, ch := hit(204); ch {
			t.Fatal("recovered too early")
		}
	}
	c, ch = hit(200)
	if !ch || c.Down {
		t.Fatalf("expected recovery: %+v %v", c, ch)
	}
	// Mocked answers and the widget's own endpoints are ignored.
	if _, ch := w.observe(client.Captured{Path: "/.publiclocal/x", Status: 500}); ch {
		t.Fatal("internal path counted")
	}
	// Scattered errors under half the window, not in a run, are not a flip.
	var w2 healthWatch
	for i := 0; i < 4; i++ {
		w2.observe(client.Captured{Path: "/", Status: 200})
	}
	for i := 0; i < 3; i++ {
		w2.observe(client.Captured{Path: "/", Status: 200})
		if c, ch := w2.observe(client.Captured{Path: "/", Status: 500}); ch {
			t.Fatalf("flipped on scattered errors: %+v", c)
		}
	}
	// Tunnels are tracked apart.
	if c, ch := w2.observe(client.Captured{Tunnel: 1, Path: "/", Status: 500}); ch {
		t.Fatalf("other tunnel flipped on one error: %+v", c)
	}
}
