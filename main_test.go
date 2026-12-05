package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Without DOMAIN every *_HOST but WOLFI_HOST and ALPINE_HOST is required.
// Two registries on one host name (after the router's normalisation) would
// leave one unreachable: refused, naming the variables.
func TestHostEnv(t *testing.T) {
	reset := func() {
		t.Setenv("DOMAIN", "")
		for _, v := range hostVars {
			t.Setenv(v.key, "")
		}
	}
	reset()
	if _, _, err := hostEnv(); err == nil || !strings.Contains(err.Error(), "PYPI_HOST is required") {
		t.Fatalf("unset: %v", err)
	}
	t.Setenv("CRATES_HOST", "crates.example.com")
	t.Setenv("GOPROXY_HOST", "goproxy.example.com")
	t.Setenv("PYPI_HOST", "pypi.example.com")
	for _, v := range []string{"crates.example.com", "Crates.Example.Com", "crates.example.com."} {
		t.Setenv("NPM_HOST", v)
		_, _, err := hostEnv()
		if err == nil || !strings.Contains(err.Error(), "CRATES_HOST") || !strings.Contains(err.Error(), "NPM_HOST") {
			t.Fatalf("NPM_HOST=%s: %v", v, err)
		}
	}
	t.Setenv("NPM_HOST", "Registry.Example.")
	names, domain, err := hostEnv()
	if err != nil || names["NPM_HOST"] != "registry.example" || domain != "" {
		t.Fatalf("%v %q %v", names, domain, err)
	}
	if _, ok := names["WOLFI_HOST"]; ok {
		t.Fatalf("unset WOLFI_HOST: %v", names)
	}
	t.Setenv("ALPINE_HOST", "pypi.example.com")
	if _, _, err := hostEnv(); err == nil || !strings.Contains(err.Error(), "ALPINE_HOST") {
		t.Fatalf("ALPINE_HOST duplicate: %v", err)
	}

	// DOMAIN alone turns every registry on under it; a variable overrides
	// its own, and overrides still can't collide.
	reset()
	t.Setenv("DOMAIN", "*.Cache.Example.com.")
	names, domain, err = hostEnv()
	if err != nil || domain != "cache.example.com" || len(names) != len(hostVars) ||
		names["GOPROXY_HOST"] != "go.cache.example.com" || names["ALPINE_HOST"] != "alpine.cache.example.com" {
		t.Fatalf("DOMAIN: %v %q %v", names, domain, err)
	}
	t.Setenv("NPM_HOST", "npm.example.org")
	if names, _, err = hostEnv(); err != nil || names["NPM_HOST"] != "npm.example.org" || names["PYPI_HOST"] != "pypi.cache.example.com" {
		t.Fatalf("override: %v %v", names, err)
	}
	for _, h := range []string{"pypi.cache.example.com", "cache.example.com"} {
		t.Setenv("NPM_HOST", h)
		if _, _, err = hostEnv(); err == nil || !strings.Contains(err.Error(), "NPM_HOST") {
			t.Fatalf("override collision with %s: %v", h, err)
		}
	}
}

// With DOMAIN, one wildcard; only hosts it can't cover (one label deep)
// get names of their own.
func TestCertNames(t *testing.T) {
	hosts := []string{"crates.cache.example.com", "npm.cache.example.com"}
	if got := certNames(hosts, ""); len(got) != 2 {
		t.Fatalf("no DOMAIN: %v", got)
	}
	if got := certNames(hosts, "cache.example.com"); len(got) != 1 || got[0] != "*.cache.example.com" {
		t.Fatalf("all covered: %v", got)
	}
	for _, h := range []string{"cache.example.com", "a.b.cache.example.com", "npm.example.com", "npmcache.example.com"} {
		if got := certNames(append(hosts, h), "cache.example.com"); len(got) != 2 || got[1] != h {
			t.Fatalf("%s: %v", h, got)
		}
	}
}

// Public URLs (rewritten bodies, redirect Locations) leave a default port out.
func TestPublicOrigin(t *testing.T) {
	for addr, want := range map[string]string{
		"": "https://npm.test", ":80": "http://npm.test", "127.0.0.1:80": "http://npm.test",
		":8080": "http://npm.test:8080",
	} {
		public, err := publicOrigin(addr)
		if err != nil || public("npm.test") != want {
			t.Fatalf("%q: %v", addr, err)
		}
	}
	if _, err := publicOrigin("8080"); err == nil {
		t.Fatal("no port accepted")
	}
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (d *deadlineRecorder) SetWriteDeadline(t time.Time) error { d.deadline = t; return nil }

// A header-only response (HEAD, 304) never calls Write, yet its final flush
// must still be bounded: WriteHeader alone installs the idle deadline.
func TestLogWriterHeaderOnlyDeadline(t *testing.T) {
	d := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	lw := &logWriter{ResponseWriter: d, rc: http.NewResponseController(d)}
	before := time.Now()
	lw.WriteHeader(http.StatusNotModified)
	if d.deadline.Before(before.Add(idle)) || d.deadline.After(time.Now().Add(idle)) {
		t.Fatalf("deadline %v, want ~now+%v", d.deadline, idle)
	}
}
