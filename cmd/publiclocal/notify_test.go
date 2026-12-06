package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestParseWhen(t *testing.T) {
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	if at, err := parseWhen("17:00", now); err != nil || at.Day() != 6 || at.Hour() != 17 {
		t.Fatalf("later today: %v %v", at, err)
	}
	if at, err := parseWhen("09:00", now); err != nil || at.Day() != 7 || at.Hour() != 9 {
		t.Fatalf("already passed, so tomorrow: %v %v", at, err)
	}
	if at, err := parseWhen("2026-12-24 09:30", now); err != nil || at.Month() != 12 || at.Minute() != 30 {
		t.Fatalf("date and time: %v %v", at, err)
	}
	if _, err := parseWhen("noon", now); err == nil {
		t.Fatal("words should fail")
	}
}

func TestNotifier(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		json.Unmarshal(b, &m)
		mu.Lock()
		got = append(got, m)
		mu.Unlock()
	}))
	defer srv.Close()
	n, err := newNotifier(srv.URL + "/hook")
	if err != nil {
		t.Fatal(err)
	}
	n.event("up", "https://x.example", "127.0.0.1:3000", "live", true)
	n.event("up", "https://x.example", "127.0.0.1:3000", "live again", true) // once only
	n.event("down", "https://x.example", "", "gone", false)
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		cnt := len(got)
		mu.Unlock()
		if cnt == 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	events := map[string]string{}
	for _, m := range got {
		events[m["event"].(string)] = m["message"].(string)
	}
	if len(got) != 2 || events["up"] != "live" || events["down"] != "gone" {
		t.Fatalf("webhooks: %v", got)
	}
	if _, err := newNotifier("ftp://x"); err == nil {
		t.Fatal("non-http webhook should be refused")
	}
	if s, _ := newNotifier("https://hooks.slack.com/services/x"); s.kind != "slack" {
		t.Fatal("slack not detected")
	}
}
