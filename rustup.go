package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// newRustup serves static.rust-lang.org for rustup: the channel manifests
// under /dist/, the dated directories their packages are in, and rustup's
// own releases under /rustup/. rustup itself replaces https://static.rust-lang.org
// in a manifest's package URLs with its RUSTUP_DIST_SERVER, so nothing is
// rewritten; it checks every package against the manifest's hashes.
func newRustup(c *Cache, public, up string, metaCap, filesCap int64) (*registry, error) {
	meta, err := c.addZone("rustup-meta", metaCap, true)
	if err != nil {
		return nil, err
	}
	files, err := c.addZone("rustup-files", filesCap, false)
	if err != nil {
		return nil, err
	}
	// static.rust-lang.org sends no Cache-Control on manifests; its ETags make
	// revalidation a cheap 304.
	const year, metaTTL, negTTL = 365 * 24 * time.Hour, 10 * time.Minute, time.Minute
	match := func(re string) func(string) bool { return regexp.MustCompile(re).MatchString }
	// channel-rust-{stable,beta,nightly,1.87,1.87.0}.toml, top level or under
	// a date (a toolchain like nightly-2025-06-01), and its signature.
	manifest := &rule{name: "manifest", match: match(`^/dist/(\d{4}-\d{2}-\d{2}/)?channel-rust-[\w.-]+\.toml(\.asc)?$`),
		upstream: up, path: same, zone: meta, ttl: metaTTL, negTTL: negTTL}
	// The rest changes in place under one name (rustup-init.sh's
	// /rustup/dist/<target>/rustup-init, /dist/rust-nightly-*.tar.gz):
	// relayed uncached, as a cached path is: GET or HEAD, and nothing of the
	// client's but the path goes upstream.
	relay := &rule{name: "relay", match: func(p string) bool {
		return strings.HasPrefix(p, "/dist/") || strings.HasPrefix(p, "/rustup/")
	}, upstream: up, path: same}
	relay.serve = func(w http.ResponseWriter, r *http.Request) { c.passthrough(w, r, relay, false) }
	reg := &registry{name: "rustup", public: public, c: c}
	reg.rules = []*rule{
		{name: "health", match: exact("/"), local: "rustup cache ok\n\nUse it:\n" +
			"  export RUSTUP_DIST_SERVER=" + public + "\n" +
			"  export RUSTUP_UPDATE_ROOT=" + public + "/rustup   # rustup's own updates\n"},
		{name: "manifest-sha256", match: func(p string) bool {
			m, ok := strings.CutSuffix(p, ".toml.sha256")
			return ok && manifest.match(m+".toml")
		}, serve: func(w http.ResponseWriter, r *http.Request) { serveSum(w, r, reg, manifest) }},
		manifest,
		// A dated directory is one release, never written again: a new
		// nightly or point release gets a new date.
		// 404 not cached: a file may be on a manifest a moment before the CDN
		// has it everywhere.
		{name: "dist", match: match(`^/dist/\d{4}-\d{2}-\d{2}/[^/]+$`), upstream: up, path: same,
			zone: files, ttl: year},
		// rustup update's check for a newer rustup, and the versioned
		// binaries it updates itself to.
		{name: "release", match: exact("/rustup/release-stable.toml"), upstream: up, path: same,
			zone: meta, ttl: metaTTL, negTTL: negTTL},
		{name: "archive", match: match(`^/rustup/archive/[\w.-]+/[\w.-]+/[^/]+$`), upstream: up, path: same,
			zone: files, ttl: year},
		relay,
	}
	return reg, nil
}

// serveSum answers a manifest's .sha256 with the hash of the manifest this
// cache serves, not with upstream's file. rustup fetches the two apart and
// fails when they disagree (rust-lang/rustup#3390): cached apart, they would
// expire apart, and for up to a TTL after every release one would be old
// and the other new. Derived, the two agree whatever the manifest's entry
// does, stale or refilled, except when it is refilled with a new release
// between the client's two requests (rustup fails once; a retry works).
// A redirect is no answer for the hash: its Location would name the
// manifest. static.rust-lang.org sends none.
func serveSum(w http.ResponseWriter, r *http.Request, reg *registry, manifest *rule) {
	p := strings.TrimSuffix(r.URL.EscapedPath(), ".sha256")
	u, err := url.Parse(p)
	if err != nil {
		refuse(w, r, "bad path", http.StatusBadRequest) // unreachable: the rule's pattern has no escapes
		return
	}
	// The manifest as a GET without the client's headers, but for asking
	// for a refresh.
	in, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "/", nil)
	if err != nil {
		refuse(w, r, "bad request", http.StatusBadRequest)
		return
	}
	in.URL, in.Host = u, r.Host
	copyHeaders(in.Header, r.Header, "Cache-Control", "Pragma")
	rec := &sumWriter{h: http.Header{}, sum: sha256.New()}
	reg.c.handle(rec, in, reg, manifest)
	if rec.status == 0 {
		return // client gone: the cache wrote nothing
	}
	if isRedirect(rec.status) {
		refuse(w, r, "upstream redirected the manifest", http.StatusBadGateway)
		return
	}
	h := w.Header()
	copyHeaders(h, rec.h, "X-Cache-Status", "Cache-Control", "Retry-After")
	body := rec.body.Bytes()
	if rec.status == http.StatusOK {
		body = []byte(hex.EncodeToString(rec.sum.Sum(nil)) + "  " + path.Base(p) + "\n")
		h.Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		copyHeaders(h, rec.h, "Content-Type")
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(rec.status)
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}

// sumWriter takes the cache's answer for a manifest: a 200's body only
// hashed, any other kept (up to maxSmall) to pass on.
type sumWriter struct {
	h      http.Header
	status int
	sum    hash.Hash
	body   bytes.Buffer
}

func (s *sumWriter) Header() http.Header { return s.h }

func (s *sumWriter) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
}

func (s *sumWriter) Write(p []byte) (int, error) {
	s.WriteHeader(http.StatusOK)
	if s.status == http.StatusOK {
		s.sum.Write(p)
	} else {
		s.body.Write(p[:min(len(p), max(0, maxSmall-s.body.Len()))])
	}
	return len(p), nil
}
