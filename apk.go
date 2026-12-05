package main

import (
	"net/http"
	"strings"
	"time"
)

// apkRepo is one upstream apk repository tree served under prefix, which is
// also its path upstream: our /<prefix>/... is upstream's /<prefix>/....
type apkRepo struct {
	prefix   string // "/alpine/"
	upstream string // scheme://host
	follow   string // redirect host policy for packages (see rule.follow)
}

// newApk serves apk repositories (Alpine, Wolfi, Chainguard): per repository
// <prefix>.../<arch>/APKINDEX.tar.gz and the <name>-<version>-r<N>.apk files
// it lists. apk verifies the index signature and every package's checksum
// itself, so nothing is rewritten and no keys are involved.
func newApk(c *Cache, name, public, usage string, repos []apkRepo, indexCap, filesCap int64) (*registry, error) {
	index, err := c.addZone(name+"-index", indexCap, true)
	if err != nil {
		return nil, err
	}
	files, err := c.addZone(name+"-files", filesCap, false)
	if err != nil {
		return nil, err
	}
	// The index is republished whenever a package lands; a few minutes stale
	// only delays new versions. Our own TTL whatever upstream says:
	// packages.wolfi.dev sends no-store, dl-cdn and apk.cgr.dev nothing.
	const year, indexTTL, negTTL = 365 * 24 * time.Hour, 5 * time.Minute, time.Minute
	rules := []*rule{{name: "health", match: exact("/"), local: name + " cache ok\n\nUse it:\n" + usage}}
	for _, rp := range repos {
		under := func(suffix string) func(string) bool {
			return func(p string) bool { return strings.HasPrefix(p, rp.prefix) && strings.HasSuffix(p, suffix) }
		}
		rules = append(rules,
			// Already gzip: no compress.
			&rule{name: "index", match: under("/APKINDEX.tar.gz"), upstream: rp.upstream, path: same,
				zone: index, ttl: indexTTL, fixedTTL: true, negTTL: negTTL, follow: rp.follow},
			// A rebuild bumps -r<N>, so a file name never changes content.
			// 404 not cached: a package may be on the index a moment before
			// its file reaches every mirror.
			// Except under Alpine's latest-stable, which moves to the next
			// release's tree, where the same file name is a different build:
			// apk would then fail its checksum against our copy. Those are
			// relayed uncached; images name the release (v3.22).
			&rule{name: "apk", match: under(".apk"), upstream: rp.upstream, path: same,
				zone: files, ttl: year, follow: rp.follow,
				pass: func(r *http.Request) bool { return strings.HasPrefix(r.URL.EscapedPath(), "/alpine/latest-stable/") }},
		)
	}
	return &registry{name: name, public: public, c: c, rules: rules}, nil
}

// newWolfi serves Chainguard's public repository (apk.cgr.dev/chainguard,
// what cgr.dev/chainguard/wolfi-base uses; it answers packages with a 303 to
// signed Cloudflare R2 URLs, followed here) and Wolfi's own
// (packages.wolfi.dev/os).
func newWolfi(c *Cache, public, cgUp, wolfiUp string, indexCap, filesCap int64) (*registry, error) {
	usage := "  echo " + public + "/chainguard > /etc/apk/repositories   # cgr.dev/chainguard/wolfi-base\n" +
		"  echo " + public + "/os > /etc/apk/repositories            # packages.wolfi.dev/os\n"
	return newApk(c, "wolfi", public, usage, []apkRepo{
		{prefix: "/chainguard/", upstream: cgUp, follow: ".r2.cloudflarestorage.com"},
		{prefix: "/os/", upstream: wolfiUp},
	}, indexCap, filesCap)
}

// newAlpine serves dl-cdn.alpinelinux.org/alpine.
func newAlpine(c *Cache, public, up string, indexCap, filesCap int64) (*registry, error) {
	usage := "  sed -i 's|https://dl-cdn.alpinelinux.org|" + public + "|' /etc/apk/repositories\n"
	return newApk(c, "alpine", public, usage, []apkRepo{{prefix: "/alpine/", upstream: up}}, indexCap, filesCap)
}
