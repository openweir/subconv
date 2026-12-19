package subconv

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestImportFieldSurvival(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("testdata", "field-survival", name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	type fields struct {
		Proxies  []map[string]any
		Warnings []Warning
	}
	check := func(t *testing.T, inputs []string, format Format, want fields) {
		t.Helper()
		var result Result
		for _, input := range inputs {
			part, err := Convert([]byte(input))
			if err != nil {
				t.Fatal(err)
			}
			if part.Format != format {
				t.Errorf("format %q, want %q", part.Format, format)
			}
			result.Proxies = append(result.Proxies, part.Proxies...)
			result.Warnings = append(result.Warnings, part.Warnings...)
		}
		if !slices.Equal(result.Warnings, want.Warnings) {
			t.Errorf("warnings %v, want %v", result.Warnings, want.Warnings)
		}
		if len(result.Proxies) != len(want.Proxies) || len(want.Proxies) == 0 {
			t.Fatalf("got %d proxies, want %d", len(result.Proxies), len(want.Proxies))
		}
		for i, proxy := range result.Proxies {
			raw, err := json.Marshal(proxy)
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			expected := want.Proxies[i]
			for _, key := range union(got, expected) {
				if !reflect.DeepEqual(got[key], expected[key]) {
					t.Errorf("%s: %s is %v, want %v", expected["name"], key, got[key], expected[key])
				}
			}
		}
	}

	links := read("links.txt")
	var want fields
	readJSON(t, "testdata/field-survival/expected.json", &want)
	t.Run("links", func(t *testing.T) {
		check(t, strings.Split(strings.TrimSpace(string(links)), "\n"), FormatLinks, want)
	})
	t.Run("base64", func(t *testing.T) {
		check(t, []string{base64.StdEncoding.EncodeToString(links)}, FormatLinks, want)
	})

	clash := read("clash.yaml")
	t.Run("clash", func(t *testing.T) {
		var source fields
		if err := yaml.Unmarshal(clash, &source); err != nil {
			t.Fatal(err)
		}
		for _, p := range source.Proxies {
			name := p["name"].(string)
			ignored := func(detail string) {
				key, _, _ := strings.Cut(detail, " ")
				if _, ok := p[key]; !ok {
					t.Fatalf("%s: missing fixture field %s", name, key)
				}
				delete(p, key)
				source.Warnings = append(source.Warnings, Warning{Code: WarnIgnoredOption, Detail: name + ": " + detail})
			}
			if name == "yaml-"+p["type"].(string) {
				ignored("interface-name is the client's setting")
				ignored("routing-mark is the client's setting")
			}
			switch name {
			case "yaml-naive":
				ignored("certificate is a local file")
				ignored("client-fingerprint is Cronet's own")
				ignored("fingerprint is Cronet's own")
				ignored("alpn is Cronet's own")
				ignored("name-cert-verify is Cronet's own")
				ignored("private-key is a client key, which Cronet does not present")
			case "yaml-nowhere":
				ignored("client-fingerprint is not Nowhere's")
				ignored("alpn is not Nowhere's")
			case "yaml-legacy":
				p["ws-opts"] = map[string]any{"headers": p["ws-headers"]}
				delete(p, "ws-headers")
			case "yaml-tailscale", "yaml-zerotier":
				ignored("state-dir is the client's setting")
				if name == "yaml-zerotier" {
					ignored("planet is a local file")
				}
			}
		}
		// Compare YAML integers and JSON numbers in the same representation.
		raw, err := json.Marshal(source.Proxies)
		if err != nil {
			t.Fatal(err)
		}
		source.Proxies = nil
		if err := json.Unmarshal(raw, &source.Proxies); err != nil {
			t.Fatal(err)
		}
		check(t, []string{string(clash)}, FormatClash, source)
	})
}
