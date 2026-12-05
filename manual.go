package main

import (
	"net/http"
	"strings"
)

// manual is the page on DOMAIN itself: Markdown on how to use every enabled
// registry, made from their own health pages so the two never disagree.
type manual string

func newManual(regs []*registry) manual {
	var b strings.Builder
	b.WriteString("# simple-cache\n\nCaching proxies for package registries.\n")
	for _, reg := range regs {
		for _, rt := range reg.rules {
			if rt.name == "health" {
				b.WriteString("\n## " + reg.name + "\n\n<" + reg.public + ">\n")
				_, usage, _ := strings.Cut(rt.local, "\n\n") // drop "<name> cache ok"
				b.WriteString(markdown(usage))
			}
		}
	}
	return manual(b.String())
}

// markdown turns a health page's usage text into Markdown: its indented
// lines are code, the rest prose.
func markdown(text string) string {
	var b strings.Builder
	code := false
	for line := range strings.Lines(text) {
		cl, isCode := strings.CutPrefix(line, "  ")
		if isCode != code {
			if code {
				b.WriteString("```\n")
			} else {
				b.WriteString("\n```\n")
			}
			code = isCode
		}
		if isCode {
			b.WriteString(cl)
		} else if strings.TrimSpace(line) != "" {
			b.WriteString("\n" + line)
		}
	}
	if code {
		b.WriteString("```\n")
	}
	return b.String()
}

func (m manual) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path != "/" || r.URL.RawQuery != "":
		refuse(w, r, "404 page not found", http.StatusNotFound)
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		w.Header().Set("Allow", "GET, HEAD")
		refuse(w, r, "method not allowed", http.StatusMethodNotAllowed)
	default:
		// Ours, cheap, and it changes with our config, like the health pages.
		// text/plain, not text/markdown: browsers show it instead of saving it.
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte(m))
	}
}
