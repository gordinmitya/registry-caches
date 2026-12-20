# simple-cache

Caching proxy for crates.io, Go modules, npm, PyPI, Wolfi and Alpine apk
repositories, and rustup's static.rust-lang.org: one static Go binary, one hostname per registry under one
domain, TLS from Let's Encrypt via DNS-01 on Cloudflare.
Meant for an internal network; no client auth.

## Run

```sh
cat > .env <<'EOF'
CLOUDFLARE_API_TOKEN=...   # Zone.DNS:Edit
ACME_EMAIL=admin@example.com
DOMAIN=cache.example.com
EOF
docker compose up -d --build
```

with DNS for `cache.example.com` and `*.cache.example.com` pointing at the
host. That serves `crates.`, `go.`, `npm.`, `pypi.`, `wolfi.`, `alpine.` and
`rustup.cache.example.com` on one wildcard certificate, and on
`cache.example.com` itself how to use each of them (Markdown, as text/plain).

The access log has one line per request with
`cache=HIT|MISS|EXPIRED|REVALIDATED|STALE|BYPASS`; clients get it as
`X-Cache-Status`. Without ACME: `simple-cache -http-addr :8080` serves plain
HTTP.

## Clients

cargo, `.cargo/config.toml`:

```toml
[source.crates-io]
replace-with = "mirror"

[registries.mirror]
index = "sparse+https://crates.cache.example.com/index/"
```

Go: `GOPROXY=https://go.cache.example.com`. Keep `GOSUMDB` default; the
checksum database is proxied too. Set `GOPRIVATE` for private modules, or
their paths leak to proxy.golang.org.

npm: `registry=https://npm.cache.example.com/` in `.npmrc`; bun: `registry` under
`[install]` in `bunfig.toml`. Don't configure a token for this host: requests
with `Authorization` bypass the cache. bun ignores the registry for
registry.npmjs.org URLs already in `bun.lock`; rewrite or delete the lock.

PyPI: `PIP_INDEX_URL` / `UV_DEFAULT_INDEX=https://pypi.cache.example.com/simple/`.

Wolfi serves two repositories: `/chainguard` (apk.cgr.dev/chainguard, which
`cgr.dev/chainguard/wolfi-base` uses) and `/os` (packages.wolfi.dev/os). The
image already has the signing keys of both:

```dockerfile
FROM cgr.dev/chainguard/wolfi-base
RUN echo https://wolfi.cache.example.com/chainguard > /etc/apk/repositories \
 && apk add --no-cache git
```

Alpine, for images that name their release (`v3.22`; packages under
`latest-stable` are relayed uncached, since that tree changes builds under the
same file names at each release):

```dockerfile
FROM alpine:3.22
RUN sed -i 's|https://dl-cdn.alpinelinux.org|https://alpine.cache.example.com|' /etc/apk/repositories \
 && apk add --no-cache git
```

apko: list the same URLs under `contents.repositories`.

rustup (`rustup component add`, `rustup toolchain install`, `rustup update`):

```sh
export RUSTUP_DIST_SERVER=https://rustup.cache.example.com
export RUSTUP_UPDATE_ROOT=https://rustup.cache.example.com/rustup   # rustup's own updates
```

rustup points the package URLs in a channel manifest at `RUSTUP_DIST_SERVER`
itself. Packages under `/dist/<date>/` are cached for a year, channel manifests
as metadata. A manifest's `.sha256` is not fetched from upstream: it is
computed from the manifest this cache serves, so the two can't expire apart
(rustup refuses a manifest whose hash doesn't match). They can still disagree
if a new release lands between a client's two requests: rustup fails once,
and a retry works. Anything else (rustup-init.sh's
`/rustup/dist/<target>/rustup-init`, undated tarballs) changes in place, so it
is relayed uncached.

## Environment

| Variable | Default | |
|---|---|---|
| `CLOUDFLARE_API_TOKEN` | required for TLS | |
| `ACME_EMAIL` | | |
| `DOMAIN` | | every registry at `<name>.DOMAIN` on one `*.DOMAIN` certificate (host names stay out of CT logs); DOMAIN itself serves the usage page |
| `CRATES_HOST`, `GOPROXY_HOST`, `NPM_HOST`, `PYPI_HOST`, `WOLFI_HOST`, `ALPINE_HOST`, `RUSTUP_HOST` | `crates.DOMAIN`, `go.DOMAIN`, ... | override one registry's name; a name the wildcard doesn't cover gets its own certificate. Without `DOMAIN` the first four are required and the others, unset, are off |
| `CRATES_INDEX_MAX` / `CRATES_FILES_MAX` | `256m` / `3g` | zone caps |
| `GOPROXY_META_MAX` / `GOPROXY_FILES_MAX` | `128m` / `3g` | files at least `1g` |
| `NPM_META_MAX` / `NPM_FILES_MAX` | `512m` / `4g` | |
| `PYPI_INDEX_MAX` / `PYPI_FILES_MAX` | `512m` / `12g` | |
| `WOLFI_INDEX_MAX` / `WOLFI_FILES_MAX` | `256m` / `8g` | |
| `ALPINE_INDEX_MAX` / `ALPINE_FILES_MAX` | `64m` / `4g` | |
| `RUSTUP_META_MAX` / `RUSTUP_FILES_MAX` | `64m` / `8g` | |
| `CACHE_MIN_FREE` | `3g` | free disk kept; oldest entries go first |
| `MAX_FILLS` | `64` | concurrent upstream requests; more wait 10s, then 503 |
| `CACHE_DIR` | `/cache` | |
| `HTTPS_PROXY`, `NO_PROXY` | | egress proxy (Basic auth only) |
| `SSL_CERT_FILE` | | CA bundle for a TLS-intercepting proxy |

An object may take at most half its zone; bigger ones are proxied uncached.

## How it caches

- Files (crates, module zips, tarballs, wheels, .apk, Rust components) are immutable: kept a year,
  streamed to the client while being stored, published only when complete.
- Metadata (index files, packuments, simple pages) is fetched whole, kept
  for the upstream's `max-age` minus `Age` (5–10 minutes when it sends
  none, at most an hour), then revalidated. APKINDEX files are kept 5
  minutes whatever upstream says (packages.wolfi.dev sends `no-store`). Rust
  channel manifests are kept 10 minutes (static.rust-lang.org sends no
  `max-age`). 404s are cached for a minute.
- A request for a key that is already being fetched gets the stale copy if
  there is one, otherwise it is relayed uncached. There is no coalescing.
- Upstream 429/5xx or network errors serve the stale copy. After a network
  error the upstream is skipped for 30s for requests that have a stale copy.
- `Cache-Control: no-cache` from a client revalidates metadata; files always
  come from the cache.
- Responses carry `Cache-Control` (files immutable, metadata its remaining
  TTL), strong ETags, and gzip for text when the client accepts it.
- Redirects to signed storage URLs (proxy.golang.org's big zips,
  apk.cgr.dev's packages on Cloudflare R2) are followed here and the file
  cached under the original path.
- URLs in metadata are rewritten to point here; file bytes are never touched,
  so client hash checks hold. PyPI pages are served as JSON or as HTML (pip
  < 22.2), by `Accept`.
- Query strings and empty path segments get a 400 (except npm search).
- SIGTERM gives requests in flight 100s to finish.

## Purging an entry

Each entry file starts with a JSON header holding its upstream `url`:

```sh
docker compose stop cache
docker run --rm -v simple-cache_cache:/cache busybox \
  sh -c 'grep -rlF "files.pythonhosted.org/packages/.../bad.whl" /cache | xargs -r rm -v'
docker compose start cache
```
