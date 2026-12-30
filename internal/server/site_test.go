package server

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Clean URLs: /recipes serves recipes/index.html and /recipes/x serves x.html.
func TestSiteCleanURLs(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "recipes"), 0o755)
	os.WriteFile(filepath.Join(dir, "recipes", "index.html"), []byte("<h1>all recipes</h1>"), 0o644)
	os.WriteFile(filepath.Join(dir, "recipes", "stripe.html"), []byte("<h1>stripe</h1>"), 0o644)
	os.MkdirAll(filepath.Join(dir, "verify"), 0o755)
	os.WriteFile(filepath.Join(dir, "verify", "index.html"), []byte("<h1>checker</h1>"), 0o644)
	os.WriteFile(filepath.Join(dir, "build.py"), []byte("print(1)"), 0o644)
	s := New(Config{Domain: "tunnel.test", SiteDir: dir, Logger: slog.New(slog.DiscardHandler)})
	hs := httptest.NewServer(s)
	defer hs.Close()
	get := func(path string) (int, string) {
		req, _ := http.NewRequest("GET", hs.URL+path, nil)
		req.Host = "tunnel.test"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b := make([]byte, 200)
		n, _ := resp.Body.Read(b)
		return resp.StatusCode, string(b[:n])
	}
	if code, body := get("/recipes"); code != 200 || !strings.Contains(body, "all recipes") {
		t.Fatalf("/recipes: %d %q", code, body)
	}
	if code, body := get("/verify/"); code != 200 || !strings.Contains(body, "checker") {
		t.Fatalf("/verify/: %d %q", code, body)
	}
	if code, body := get("/recipes/stripe"); code != 200 || !strings.Contains(body, "stripe") {
		t.Fatalf("/recipes/stripe: %d %q", code, body)
	}
	if code, _ := get("/recipes/nope"); code != 404 {
		t.Fatalf("missing recipe: %d", code)
	}
}
