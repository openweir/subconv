// Package mirrors is where OpenWeir's clients fetch what lives on GitHub: the hosts that serve a
// repository's files (jsDelivr, its mirror reachable in mainland China, then GitHub itself) and the
// ones that serve a release's assets (GitHub, then proxies of it). Its data is [JSON], which clients
// in other languages read as it is, so that every client asks the same hosts in the same order.
//
// A client times the hosts once with [Fastest] and then asks them in that order, falling back to the
// next on any failure. Mirrors and proxies are not trusted: what comes through one is checked against
// a hash or signature the client already trusts, or against what another operator serves.
package mirrors

import (
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed mirrors.json
var data []byte

// A Mirror is one host, as a URL template.
type Mirror struct {
	// URL holds {repo} (owner/name), and {ref} and {path} for a file or {release} and {file} for an
	// asset.
	URL string `json:"url"`
	// Operator names who runs the host. Hosts of one operator share a cache and an origin, so they
	// count as one source when hosts must agree.
	Operator string `json:"operator"`
	// Hops counts the caches between the host and GitHub: 0 for GitHub, 1 for jsDelivr or a proxy
	// of GitHub, 2 for a mirror of jsDelivr.
	Hops int `json:"hops"`
}

var table = func() (t struct {
	Files    []Mirror `json:"files"`
	Releases []Mirror `json:"releases"`
}) {
	if err := json.Unmarshal(data, &t); err != nil {
		panic("mirrors: " + err.Error())
	}
	return t
}()

// JSON returns the table as clients in other languages read it.
func JSON() []byte { return append([]byte(nil), data...) }

// FileHosts returns the hosts of a repository's files, each URL the root of ref with no trailing slash.
func FileHosts(repo, ref string) []Mirror {
	out := make([]Mirror, len(table.Files))
	for i, mirror := range table.Files {
		mirror.URL = strings.TrimSuffix(fill(mirror.URL, "{repo}", repo, "{ref}", ref), "/{path}")
		out[i] = mirror
	}
	return out
}

// Files returns the URLs of a file in a repository at ref, in the order to try them.
func Files(repo, ref, path string) []string {
	out := make([]string, len(table.Files))
	for i, mirror := range table.Files {
		out[i] = fill(mirror.URL, "{repo}", repo, "{ref}", ref, "{path}", strings.TrimPrefix(path, "/"))
	}
	return out
}

// Releases returns the URLs of a release's asset, in the order to try them; tag "latest" names the
// latest release.
func Releases(repo, tag, file string) []string {
	release := "download/" + tag
	if tag == "latest" {
		release = "latest/download"
	}
	out := make([]string, len(table.Releases))
	for i, mirror := range table.Releases {
		out[i] = fill(mirror.URL, "{repo}", repo, "{release}", release, "{file}", file)
	}
	return out
}

// ReleaseHosts returns the hosts of release assets.
func ReleaseHosts() []Mirror { return slices.Clone(table.Releases) }

func fill(template string, pairs ...string) string {
	return strings.NewReplacer(pairs...).Replace(template)
}

// Fastest returns urls in the order to try them: those that answered a HEAD within timeout, fastest
// first, then the rest in the order given.
func Fastest(ctx context.Context, client *http.Client, urls []string, timeout time.Duration) []string {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	took := make([]time.Duration, len(urls))
	var wait sync.WaitGroup
	for i, url := range urls {
		wait.Go(func() {
			took[i] = -1
			request, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
			if err != nil {
				return
			}
			start := time.Now()
			response, err := client.Do(request)
			if err != nil {
				return
			}
			response.Body.Close()
			if response.StatusCode < 400 {
				took[i] = time.Since(start)
			}
		})
	}
	wait.Wait()
	order := make([]int, len(urls))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		switch {
		case took[a] < 0 && took[b] < 0:
			return 0
		case took[a] < 0:
			return 1
		case took[b] < 0:
			return -1
		}
		return cmp.Compare(took[a], took[b])
	})
	out := make([]string, len(urls))
	for i, index := range order {
		out[i] = urls[index]
	}
	return out
}
