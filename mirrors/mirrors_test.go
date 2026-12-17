package mirrors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestFiles(t *testing.T) {
	got := Files("HatScripts/circle-flags", "2.9.0", "/flags/jp.svg")
	want := []string{
		"https://cdn.jsdelivr.net/gh/HatScripts/circle-flags@2.9.0/flags/jp.svg",
		"https://cdn.jsdmirror.com/gh/HatScripts/circle-flags@2.9.0/flags/jp.svg",
		"https://cdn.jsdmirror.cn/gh/HatScripts/circle-flags@2.9.0/flags/jp.svg",
		"https://fastly.jsdelivr.net/gh/HatScripts/circle-flags@2.9.0/flags/jp.svg",
		"https://gcore.jsdelivr.net/gh/HatScripts/circle-flags@2.9.0/flags/jp.svg",
		"https://testingcf.jsdelivr.net/gh/HatScripts/circle-flags@2.9.0/flags/jp.svg",
		"https://raw.githubusercontent.com/HatScripts/circle-flags/2.9.0/flags/jp.svg",
	}
	if !slices.Equal(got, want) {
		t.Errorf("Files = %q", got)
	}
	hosts := FileHosts("openweir/subconv", "rules")
	if hosts[0].URL != "https://cdn.jsdelivr.net/gh/openweir/subconv@rules" || hosts[len(hosts)-1].URL != "https://raw.githubusercontent.com/openweir/subconv/rules" || hosts[len(hosts)-1].Hops != 0 {
		t.Errorf("FileHosts = %+v", hosts)
	}
}

func TestReleases(t *testing.T) {
	if got := Releases("openweir/app-native", "latest", "latest.json"); got[0] != "https://github.com/openweir/app-native/releases/latest/download/latest.json" ||
		got[1] != "https://gh-proxy.com/https://github.com/openweir/app-native/releases/latest/download/latest.json" {
		t.Errorf("Releases latest = %q", got)
	}
	if got := Releases("openweir/app-native", "v1.2.0", "a.zip"); got[0] != "https://github.com/openweir/app-native/releases/download/v1.2.0/a.zip" {
		t.Errorf("Releases v1.2.0 = %q", got)
	}
}

func TestFastestPutsTheQuickestFirstAndTheFailedLast(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { time.Sleep(80 * time.Millisecond) }))
	fast := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	gone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer slow.Close()
	defer fast.Close()
	defer gone.Close()
	got := Fastest(context.Background(), http.DefaultClient, []string{gone.URL, slow.URL, fast.URL}, time.Second)
	if want := []string{fast.URL, slow.URL, gone.URL}; !slices.Equal(got, want) {
		t.Errorf("Fastest = %q, want %q", got, want)
	}
}
