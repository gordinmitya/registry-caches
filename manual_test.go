package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// DOMAIN's page is Markdown made from every registry's health page, in the
// order given; only / answers.
func TestManual(t *testing.T) {
	c := newCache(t.TempDir(), 0, 64)
	crates, err := newCrates(c, "https://crates.cache.test", "http://up", "http://up", 1<<20, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	wolfi, err := newWolfi(c, "https://wolfi.cache.test", "http://up", "http://up", 1<<20, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(router{"cache.test": newManual([]*registry{crates, wolfi})})
	defer srv.Close()

	resp, b := mustGet(t, http.DefaultClient, "GET", srv.URL+"/", "Host", "cache.test")
	want := "# simple-cache\n\nCaching proxies for package registries.\n" +
		"\n## crates\n\n<https://crates.cache.test>\n" +
		"\nUse it (.cargo/config.toml):\n" +
		"\n```\n[source.crates-io]\nreplace-with = \"mirror\"\n[registries.mirror]\nindex = \"sparse+https://crates.cache.test/index/\"\n```\n" +
		"\n## wolfi\n\n<https://wolfi.cache.test>\n" +
		"\nUse it:\n" +
		"\n```\necho https://wolfi.cache.test/chainguard > /etc/apk/repositories"
	if resp.StatusCode != 200 || !strings.HasPrefix(string(b), want) || !strings.HasSuffix(string(b), "```\n") ||
		!strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("%d %v\n%s", resp.StatusCode, resp.Header, b)
	}
	for _, p := range []string{"/x", "/?a=1"} {
		if resp, _ := mustGet(t, http.DefaultClient, "GET", srv.URL+p, "Host", "cache.test"); resp.StatusCode != 404 {
			t.Fatalf("%s: %d", p, resp.StatusCode)
		}
	}
	if resp, _ := mustGet(t, http.DefaultClient, "POST", srv.URL+"/", "Host", "cache.test"); resp.StatusCode != 405 {
		t.Fatalf("POST: %d", resp.StatusCode)
	}
}
