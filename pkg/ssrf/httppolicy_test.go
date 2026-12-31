package ssrf

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestHTTPPolicyValidateURL(t *testing.T) {
	policy := HTTPPolicy{
		HTTP:  mustAllowedHosts(t, "10.0.0.1:80"),
		HTTPS: mustAllowedHosts(t, "external:443", "10.0.0.2:8443"),
	}
	for _, tt := range []struct {
		url     string
		wantErr error
	}{
		{"http://10.0.0.1/hook", nil},
		{"https://1.1.1.1/hook", nil},
		{"https://10.0.0.2:8443/hook", nil},
		{"http://1.1.1.1/hook", ErrHostNotAllowed},
		{"https://10.0.0.1/hook", ErrPrivateIP},
		{"https://1.1.1.1:8443/hook", ErrHostNotAllowed},
		{"https://LOCALHOST./hook", ErrPrivateIP},
		{"https://test.localhost/hook", ErrPrivateIP},
		{"https://localhost.localdomain/hook", ErrPrivateIP},
		{"https://169.254.169.254/hook", ErrPrivateIP},
		{"https://[::1]/hook", ErrPrivateIP},
		{"ftp://1.1.1.1/hook", ErrInvalidScheme},
		{"", ErrInvalidURL},
		{"http:///hook", ErrInvalidURL},
		{"http://1.1.1.1:/hook", ErrInvalidURL},
		{"http://1.1.1.1:0/hook", ErrInvalidURL},
		{"http://1.1.1.1:65536/hook", ErrInvalidURL},
	} {
		if err := policy.ValidateURL(t.Context(), tt.url); !errors.Is(err, tt.wantErr) {
			t.Errorf("ValidateURL(%q) = %v, want %v", tt.url, err, tt.wantErr)
		}
	}
}

func TestHTTPClientStopsRedirects(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client := NewHTTPClient(mustAllowedHosts(t, server.Listener.Addr().String()), nil)
	resp, err := client.Get(server.URL + "/start")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/next" {
		t.Fatalf("unexpected redirect response: %s, %v", resp.Status, resp.Header)
	}
}

func TestHTTPClientRechecksDNSAtDialTime(t *testing.T) {
	answers := map[string][]string{"hook.example": {"1.1.1.1"}}
	fakeResolver(t, answers)
	policy := HTTPPolicy{HTTP: mustAllowedHosts(t, "external")}
	const target = "http://hook.example/hook"
	if err := policy.ValidateURL(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	answers["hook.example"] = []string{"127.0.0.1"}
	client := policy.NewClient()
	for _, tt := range []struct {
		url     string
		wantErr error
	}{
		{target, ErrPrivateIP},
		{"https://hook.example/hook", ErrHostNotAllowed},
		{"ftp://hook.example/hook", ErrInvalidScheme},
	} {
		resp, err := client.Get(tt.url)
		if resp != nil {
			resp.Body.Close()
		}
		if !errors.Is(err, tt.wantErr) {
			t.Errorf("Get(%q) = %v, want %v", tt.url, err, tt.wantErr)
		}
	}
}

func TestIsPrivateOrInternal(t *testing.T) {
	for _, ip := range []string{
		"0.0.0.0", "127.0.0.1", "127.255.255.254", "10.255.255.255", "172.31.255.255", "192.168.255.255",
		"100.64.0.0", "100.127.255.255", "169.254.169.254", "224.0.0.1", "239.255.255.255", "240.0.0.1",
		"::", "::1", "fd00::1", "fdff::1", "fe80::1", "febf::1", "ff01::1", "ff02::1", "ffff::1",
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "::7f00:1", "192.88.99.1",
		"2002:7f00:1::", "2002:a9fe:a9fe::", "2002:808:808::", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe",
		"64:ff9b:1::7f00:1", "2001:0:4136:e378:8000:63bf:8001:5601",
	} {
		if !isPrivateOrInternal(netip.MustParseAddr(ip)) {
			t.Errorf("expected %s to be blocked", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "100.63.255.255", "100.128.0.0", "::ffff:8.8.8.8", "2001:4860:4860::8888", "2606:4700:4700::1111"} {
		if isPrivateOrInternal(netip.MustParseAddr(ip)) {
			t.Errorf("expected %s to be public", ip)
		}
	}
}
