package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestApk(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	hit := func(path string) int {
		mu.Lock()
		defer mu.Unlock()
		return hits[path]
	}
	count := func(r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
	}
	r2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count(r)
		io.WriteString(w, "R2:"+r.URL.Path)
	}))
	defer r2.Close()
	// One fake plays apk.cgr.dev, packages.wolfi.dev and dl-cdn: their path
	// trees don't overlap.
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count(r)
		p := r.URL.Path
		switch {
		case p == "/os/x86_64/APKINDEX.tar.gz":
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("ETag", `"wolfi-1"`)
			io.WriteString(w, "WOLFI-INDEX")
		case strings.HasSuffix(p, "/APKINDEX.tar.gz") && !strings.Contains(p, "nope"):
			io.WriteString(w, "INDEX:"+p)
		case p == "/chainguard/x86_64/busybox-1.38.0-r4.apk":
			http.Redirect(w, r, "https://abc123.r2.cloudflarestorage.com/chainguard-apk-prod/Q1xyz?X-Amz-Signature=s", http.StatusSeeOther)
		case strings.HasSuffix(p, ".apk") && !strings.Contains(p, "nope"):
			io.WriteString(w, "APK:"+p)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	c := newCache(t.TempDir(), 0, 64)
	c.free = func() int64 { return 1 << 40 }
	for _, tr := range []*http.Transport{c.tr, c.ftr} {
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "abc123.r2.cloudflarestorage.com:443" {
				addr = r2.Listener.Addr().String()
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	wolfi, err := newWolfi(c, "http://wolfi.test:8080", up.URL, up.URL, 1<<20, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	alpine, err := newAlpine(c, "http://alpine.test:8080", up.URL, 1<<20, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(router{"wolfi.test": wolfi, "alpine.test": alpine})
	defer srv.Close()
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	fetch := func(host, path string, hdr ...string) (*http.Response, string) {
		t.Helper()
		resp, b := mustGet(t, cl, "GET", srv.URL+path, append([]string{"Host", host}, hdr...)...)
		settle(t, c)
		return resp, string(b)
	}
	// ttlIn is the longest remaining lifetime among zone's entries.
	ttlIn := func(zone string) (n int, longest time.Duration) {
		for _, p := range files(t, filepath.Join(c.root, zone)) {
			f, m, err := openEntry(p)
			if err != nil {
				t.Fatal(err)
			}
			f.Close()
			n++
			longest = max(longest, time.Until(m.Expires))
		}
		return n, longest
	}

	resp, body := fetch("wolfi.test", "/")
	if resp.StatusCode != 200 || !strings.Contains(body, "echo http://wolfi.test:8080/chainguard > /etc/apk/repositories") {
		t.Fatalf("health: %d %q", resp.StatusCode, body)
	}

	// Indexes: cached for our 5 minutes, packages.wolfi.dev's no-store
	// notwithstanding, and never gzipped again (already .tar.gz).
	for _, p := range []string{"/os/x86_64/APKINDEX.tar.gz", "/chainguard/aarch64/APKINDEX.tar.gz"} {
		resp, _ = fetch("wolfi.test", p, "Accept-Encoding", "gzip")
		expect(t, resp, 200, "MISS")
		resp, body = fetch("wolfi.test", p, "Accept-Encoding", "gzip")
		expect(t, resp, 200, "HIT")
		if resp.Header.Get("Content-Encoding") != "" || hit(p) != 1 || body == "" {
			t.Fatalf("%s: %q %v upstream=%d", p, body, resp.Header, hit(p))
		}
	}
	if n, ttl := ttlIn("wolfi-index"); n != 2 || ttl < 4*time.Minute || ttl > 5*time.Minute {
		t.Fatalf("wolfi-index: %d entries, ttl %v", n, ttl)
	}

	// Packages: a year. Chainguard's 303 to signed R2 is followed in the
	// fill and the 200 cached under our key.
	for p, want := range map[string]string{
		"/os/x86_64/curl-8.17.0-r0.apk":            "APK:/os/x86_64/curl-8.17.0-r0.apk",
		"/chainguard/x86_64/busybox-1.38.0-r4.apk": "R2:/chainguard-apk-prod/Q1xyz",
	} {
		resp, body = fetch("wolfi.test", p)
		expect(t, resp, 200, "MISS")
		resp, body = fetch("wolfi.test", p)
		expect(t, resp, 200, "HIT")
		if body != want || resp.Header.Get("Location") != "" {
			t.Fatalf("%s: %q %v", p, body, resp.Header)
		}
	}
	if hit("/chainguard-apk-prod/Q1xyz") != 1 {
		t.Fatalf("R2 fetched %d times", hit("/chainguard-apk-prod/Q1xyz"))
	}
	if n, ttl := ttlIn("wolfi-files"); n != 2 || ttl < 300*24*time.Hour {
		t.Fatalf("wolfi-files: %d entries, ttl %v", n, ttl)
	}

	// Outside the repository trees, or on the other registry's tree: 404
	// here, upstream never asked.
	for _, p := range []string{"/os/x86_64/", "/alpine/v3.22/main/x86_64/APKINDEX.tar.gz", "/other/x.apk"} {
		resp, _ = fetch("wolfi.test", p)
		if resp.StatusCode != 404 || hit(p) != 0 {
			t.Fatalf("%s: %d upstream=%d", p, resp.StatusCode, hit(p))
		}
	}

	// Alpine: release trees cached like Wolfi; a missing index 404 for a
	// minute, a missing package not at all.
	const idx, pkg = "/alpine/v3.22/main/x86_64/APKINDEX.tar.gz", "/alpine/v3.22/main/x86_64/musl-1.2.5-r10.apk"
	for _, p := range []string{idx, pkg} {
		resp, _ = fetch("alpine.test", p)
		expect(t, resp, 200, "MISS")
		resp, _ = fetch("alpine.test", p)
		expect(t, resp, 200, "HIT")
	}
	for p, cached := range map[string]bool{"/alpine/v3.22/nope/x86_64/APKINDEX.tar.gz": true, "/alpine/v3.22/main/x86_64/nope-1-r0.apk": false} {
		fetch("alpine.test", p)
		resp, _ = fetch("alpine.test", p)
		if resp.StatusCode != 404 || (hit(p) == 1) != cached {
			t.Fatalf("%s: %d upstream=%d", p, resp.StatusCode, hit(p))
		}
	}
	// latest-stable's packages change under the same name at each release:
	// relayed, never stored. Its index is ordinary metadata.
	const lsPkg = "/alpine/latest-stable/main/x86_64/musl-1.2.5-r10.apk"
	for range 2 {
		resp, body = fetch("alpine.test", lsPkg)
		expect(t, resp, 200, "BYPASS")
		if body != "APK:"+lsPkg {
			t.Fatalf("latest-stable: %q", body)
		}
	}
	resp, _ = fetch("alpine.test", "/alpine/latest-stable/main/x86_64/APKINDEX.tar.gz")
	resp, _ = fetch("alpine.test", "/alpine/latest-stable/main/x86_64/APKINDEX.tar.gz")
	expect(t, resp, 200, "HIT")
	if n, _ := ttlIn("alpine-files"); n != 1 || hit(lsPkg) != 2 {
		t.Fatalf("alpine-files: %d entries, latest-stable upstream=%d", n, hit(lsPkg))
	}
}

func TestFollowable(t *testing.T) {
	for _, tc := range []struct {
		host, follow string
		want         bool
	}{
		{"storage.googleapis.com", "storage.googleapis.com", true},
		{"Storage.GoogleAPIs.com", "storage.googleapis.com", true},
		{"x.storage.googleapis.com", "storage.googleapis.com", false},
		{"abc.r2.cloudflarestorage.com", ".r2.cloudflarestorage.com", true},
		{"a.b.r2.cloudflarestorage.com", ".r2.cloudflarestorage.com", true},
		{"r2.cloudflarestorage.com", ".r2.cloudflarestorage.com", false},
		{".r2.cloudflarestorage.com", ".r2.cloudflarestorage.com", false},
		{"evilr2.cloudflarestorage.com", ".r2.cloudflarestorage.com", false},
		{"abc.r2.cloudflarestorage.com.evil.test", ".r2.cloudflarestorage.com", false},
		{"anything", "", false},
	} {
		if got := followable(tc.host, tc.follow); got != tc.want {
			t.Errorf("followable(%q, %q) = %v", tc.host, tc.follow, got)
		}
	}
}
