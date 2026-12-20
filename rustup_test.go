package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRustup(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	stable, down := "stable-1", false
	var auth []string // Authorization headers upstream saw
	hit := func(path string) int {
		mu.Lock()
		defer mu.Unlock()
		return hits[path]
	}
	set := func(s string, d bool) {
		mu.Lock()
		stable, down = s, d
		mu.Unlock()
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		s, d := stable, down
		if a := r.Header.Get("Authorization"); a != "" {
			auth = append(auth, a)
		}
		mu.Unlock()
		p := r.URL.Path
		switch {
		case d:
			http.Error(w, "down", http.StatusServiceUnavailable)
		case p == "/dist/channel-rust-stable.toml":
			w.Header().Set("Content-Type", "binary/octet-stream")
			w.Header().Set("ETag", `"`+s+`"`)
			if r.Header.Get("If-None-Match") == `"`+s+`"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			io.WriteString(w, "manifest "+s+"\n")
		case strings.HasSuffix(p, ".sha256") && strings.Contains(p, "channel-rust-"):
			t.Errorf("upstream asked for %s", p)
		case p == "/dist/channel-rust-moved.toml":
			http.Redirect(w, r, "https://elsewhere.example/channel-rust-moved.toml", http.StatusFound)
		case strings.Contains(p, "nope"):
			http.NotFound(w, r)
		default:
			io.WriteString(w, "FILE:"+p)
		}
	}))
	defer up.Close()

	c := newCache(t.TempDir(), 0, 64)
	c.free = func() int64 { return 1 << 40 }
	reg, err := newRustup(c, "http://rustup.test:8080", up.URL, 1<<20, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(router{"rustup.test": reg})
	defer srv.Close()
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	fetch := func(path string, hdr ...string) (*http.Response, string) {
		t.Helper()
		resp, b := mustGet(t, cl, "GET", srv.URL+path, append([]string{"Host", "rustup.test"}, hdr...)...)
		settle(t, c)
		return resp, string(b)
	}
	sumOf := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return hex.EncodeToString(h[:]) + "  channel-rust-stable.toml\n"
	}
	// rustup's two requests for a manifest: the hash, then the manifest it
	// must match.
	const toml = "/dist/channel-rust-stable.toml"
	pair := func(cache, want string) {
		t.Helper()
		resp, sum := fetch(toml + ".sha256")
		expect(t, resp, 200, cache)
		resp, body := fetch(toml)
		if resp.StatusCode != 200 || body != want || sum != sumOf(body) {
			t.Fatalf("%q, %.20q for %q", body, sum, want)
		}
	}

	resp, body := fetch("/")
	if resp.StatusCode != 200 || !strings.Contains(body, "export RUSTUP_DIST_SERVER=http://rustup.test:8080\n") {
		t.Fatalf("health: %d %q", resp.StatusCode, body)
	}

	// The hash fills the manifest; the manifest is then a HIT.
	pair("MISS", "manifest stable-1\n")
	resp, _ = fetch(toml)
	expect(t, resp, 200, "HIT")
	if hit(toml) != 1 {
		t.Fatalf("manifest fetched %d times", hit(toml))
	}
	// HEAD: the hash's length, no body.
	resp, b := mustGet(t, cl, "HEAD", srv.URL+toml+".sha256", "Host", "rustup.test")
	if resp.StatusCode != 200 || resp.ContentLength != int64(len(sumOf(""))) || len(b) != 0 {
		t.Fatalf("HEAD: %d %d %q", resp.StatusCode, resp.ContentLength, b)
	}

	// expire ages every manifest entry past its TTL.
	expire := func() {
		t.Helper()
		for _, p := range files(t, filepath.Join(c.root, "rustup-meta")) {
			f, m, err := openEntry(p)
			if err != nil {
				t.Fatal(err)
			}
			f.Close()
			m.Expires = time.Now().Add(-time.Second)
			hdr, err := encodeMeta(m)
			if err == nil {
				f, err = os.OpenFile(p, os.O_WRONLY, 0)
			}
			if err == nil {
				_, err = f.WriteAt(hdr, 0)
				f.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	// A release: expired, the manifest is revalidated or refilled, and the
	// hash follows it.
	expire()
	pair("REVALIDATED", "manifest stable-1\n")
	expire()
	set("stable-2", false)
	pair("EXPIRED", "manifest stable-2\n")
	// Upstream down: both stale, still in agreement.
	expire()
	set("stable-3", true)
	pair("STALE", "manifest stable-2\n")
	set("stable-3", false)

	// A toolchain that doesn't exist: 404 for a minute, upstream asked once.
	const missing = "/dist/channel-rust-nope.toml"
	for range 2 {
		resp, _ = fetch(missing + ".sha256")
		if resp.StatusCode != 404 {
			t.Fatalf("%s.sha256: %d", missing, resp.StatusCode)
		}
	}
	if hit(missing) != 1 {
		t.Fatalf("missing manifest fetched %d times", hit(missing))
	}

	// Packages in a dated directory: a year. Dated manifests are metadata.
	for _, p := range []string{
		"/dist/2026-11-27/clippy-1.100.1-x86_64-unknown-linux-gnu.tar.xz",
		"/rustup/archive/1.29.4/x86_64-unknown-linux-gnu/rustup-init",
		"/dist/2026-12-20/channel-rust-nightly.toml",
		"/rustup/release-stable.toml",
	} {
		resp, _ = fetch(p)
		expect(t, resp, 200, "MISS")
		resp, body = fetch(p)
		expect(t, resp, 200, "HIT")
		if body != "FILE:"+p || hit(p) != 1 {
			t.Fatalf("%s: %q upstream=%d", p, body, hit(p))
		}
	}
	for zone, n := range map[string]int{"rustup-files": 2, "rustup-meta": 3} {
		got := 0
		for _, p := range files(t, filepath.Join(c.root, zone)) {
			f, m, err := openEntry(p)
			if err != nil {
				t.Fatal(err)
			}
			f.Close()
			if m.Status != 200 {
				continue
			}
			got++
			if left := time.Until(m.Expires); zone == "rustup-files" && left < 300*24*time.Hour ||
				zone == "rustup-meta" && left > 10*time.Minute {
				t.Fatalf("%s: %s expires in %v", zone, m.URL, left)
			}
		}
		if got != n {
			t.Fatalf("%s: %d entries", zone, got)
		}
	}
	// Missing packages aren't cached.
	const nope = "/dist/2026-11-27/nope.tar.xz"
	fetch(nope)
	if resp, _ = fetch(nope); resp.StatusCode != 404 || hit(nope) != 2 {
		t.Fatalf("%s: %d upstream=%d", nope, resp.StatusCode, hit(nope))
	}

	// What changes in place under one name is relayed; outside /dist/ and
	// /rustup/ nothing is.
	// A relay is a download like any other: nothing of the client's but the
	// path goes upstream, and no other method, query or body.
	for _, p := range []string{"/dist/rust-nightly-x86_64-unknown-linux-gnu.tar.gz", "/rustup/dist/x86_64-unknown-linux-gnu/rustup-init"} {
		for range 2 {
			resp, body = fetch(p, "Authorization", "Bearer secret")
			expect(t, resp, 200, "BYPASS")
		}
		if body != "FILE:"+p || hit(p) != 2 {
			t.Fatalf("%s: %q upstream=%d", p, body, hit(p))
		}
		for _, tc := range []struct {
			method, suffix string
			status         int
		}{{"POST", "", 405}, {"PUT", "", 405}, {"GET", "?x=1", 400}} {
			resp, _ = mustGet(t, cl, tc.method, srv.URL+p+tc.suffix, "Host", "rustup.test")
			if resp.StatusCode != tc.status || hit(p) != 2 {
				t.Fatalf("%s %s%s: %d upstream=%d", tc.method, p, tc.suffix, resp.StatusCode, hit(p))
			}
		}
	}
	mu.Lock()
	if len(auth) != 0 {
		t.Fatalf("Authorization reached upstream: %q", auth)
	}
	mu.Unlock()
	// A redirected manifest: no hash to give, and no redirect for one.
	resp, _ = fetch("/dist/channel-rust-moved.toml.sha256")
	if resp.StatusCode != 502 || resp.Header.Get("Location") != "" {
		t.Fatalf("redirected manifest: %d %v", resp.StatusCode, resp.Header)
	}
	for _, p := range []string{"/other", "/distx/a"} {
		if resp, _ = fetch(p); resp.StatusCode != 404 || hit(p) != 0 {
			t.Fatalf("%s: %d upstream=%d", p, resp.StatusCode, hit(p))
		}
	}
	// The hash takes the registry's checks: no query.
	if resp, _ = fetch(toml + ".sha256?x=1"); resp.StatusCode != 400 {
		t.Fatalf("query: %d", resp.StatusCode)
	}
}
