package main

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type recordingTransport struct{ calls int }

func (r *recordingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	r.calls++
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}"))}, nil
}

type mavenExactTransport struct {
	urls   []string
	status int
}

func (r *mavenExactTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.urls = append(r.urls, req.URL.String())
	if req.URL.Path == "/maven2/org/example/demo/1.0.0/demo-1.0.0.pom" {
		status := r.status
		if status == 0 {
			status = http.StatusOK
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("<project/>")),
			Header: make(http.Header), Request: req}, nil
	}
	<-req.Context().Done()
	return nil, req.Context().Err()
}

func TestRejectsMalformedAndUnversionedPURLWithoutNetwork(t *testing.T) {
	for _, input := range []string{
		"not-a-purl", "pkg:npm/lodash",
		"pkg:npm/lodash@4.17.21?repository_url=https://example.invalid",
		"pkg:npm/lodash@4.17.21#subpath",
	} {
		got := resolve(time.Second, []string{input}, nil)
		if got.Status != "PROVIDER_ERROR" || len(got.Errors) != 1 || got.Errors[0].Kind != "MALFORMED" {
			t.Fatalf("resolve(%q) = %#v", input, got)
		}
	}
}

func TestRequiresExactlyOnePURL(t *testing.T) {
	got := resolve(time.Second, nil, nil)
	if got.Status != "PROVIDER_ERROR" || got.Errors[0].Kind != "MALFORMED" {
		t.Fatalf("resolve() = %#v", got)
	}
}

func TestProviderVersionIsPinned(t *testing.T) {
	if providerVersion != "github.com/git-pkgs/registries v0.14.0" {
		t.Fatalf("providerVersion = %q", providerVersion)
	}
}

func TestHostAllowTransportChecksInitialRequest(t *testing.T) {
	base := &recordingTransport{}
	transport := hostAllowTransport{base: base, hosts: map[string]bool{"allowed.example": true}}
	for _, rawURL := range []string{
		"https://blocked.example/data",
		"http://allowed.example/data",
		"https://user@allowed.example/data",
		"https://allowed.example:444/data",
	} {
		blocked, _ := http.NewRequest(http.MethodGet, rawURL, nil)
		if _, err := transport.RoundTrip(blocked); err == nil || base.calls != 0 {
			t.Fatalf("blocked initial request %q reached transport: calls=%d err=%v", rawURL, base.calls, err)
		}
	}
	allowed, _ := http.NewRequest(http.MethodGet, "https://allowed.example/data", nil)
	if _, err := transport.RoundTrip(allowed); err != nil || base.calls != 1 {
		t.Fatalf("allowed request was rejected: calls=%d err=%v", base.calls, err)
	}
}

func TestInitialAndRedirectURLPolicyIsIdentical(t *testing.T) {
	hosts := map[string]bool{"allowed.example": true}
	for _, rawURL := range []string{
		"http://allowed.example/data",
		"https://user@allowed.example/data",
		"https://allowed.example:444/data",
	} {
		req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
		if registryURLAllowed(req, hosts) {
			t.Fatalf("unsafe URL passed shared request policy: %q", rawURL)
		}
	}
}

func TestMavenExactResolutionSkipsPackageAndSearchEnrichment(t *testing.T) {
	transport := &mavenExactTransport{}
	started := time.Now()
	got := resolve(200*time.Millisecond,
		[]string{"pkg:maven/org.example/demo@1.0.0"}, transport)
	if got.Status != "FOUND" || got.ResolvedVersion != "1.0.0" {
		t.Fatalf("resolve() = %#v", got)
	}
	if elapsed := time.Since(started); elapsed >= 100*time.Millisecond {
		t.Fatalf("exact Maven resolution took %s", elapsed)
	}
	if len(transport.urls) != 1 || transport.urls[0] !=
		"https://repo.maven.apache.org/maven2/org/example/demo/1.0.0/demo-1.0.0.pom" {
		t.Fatalf("requests = %#v, want only exact POM", transport.urls)
	}
}

func TestMavenExactNotFoundDoesNotWaitForEnrichment(t *testing.T) {
	transport := &mavenExactTransport{status: http.StatusNotFound}
	got := resolve(200*time.Millisecond,
		[]string{"pkg:maven/org.example/demo@1.0.0"}, transport)
	if got.Status != "NOT_FOUND" || len(got.Errors) != 1 || got.Errors[0].Kind != "NOT_FOUND" {
		t.Fatalf("resolve() = %#v", got)
	}
	if len(transport.urls) != 1 {
		t.Fatalf("requests = %#v, want only exact POM", transport.urls)
	}
}
