package ssrf

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func mustAllowedHosts(t *testing.T, entries ...string) AllowedHosts {
	t.Helper()
	hosts, err := ParseAllowedHosts(entries)
	if err != nil {
		t.Fatalf("ParseAllowedHosts(%q): %v", entries, err)
	}
	return hosts
}

func fakeResolver(t *testing.T, table map[string][]string) {
	t.Helper()
	original := lookupIPAddr
	t.Cleanup(func() { lookupIPAddr = original })
	lookupIPAddr = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		ips, ok := table[host]
		if !ok {
			return nil, errors.New("resolver detail")
		}
		var addrs []netip.Addr
		for _, ip := range ips {
			addrs = append(addrs, netip.MustParseAddr(ip))
		}
		return addrs, nil
	}
}

func TestParseAllowedHostsRejectsBadEntries(t *testing.T) {
	for _, entry := range []string{"", " ", ":22", "host:abc", "host:65536", "10.0.0.0/33", "[fd00::/129]:22", "bad host", "0177.0.0.1", "*.example.com"} {
		if hosts, err := ParseAllowedHosts([]string{"external", entry}); err == nil || hosts != nil {
			t.Errorf("invalid entry %q: got %v, %v", entry, hosts, err)
		}
	}
}

func TestSplitHostPort(t *testing.T) {
	for _, tt := range []struct{ in, host, port string }{
		{"example.com", "example.com", ""},
		{"example.com:2222", "example.com", "2222"},
		{"10.0.0.0/8:2222", "10.0.0.0/8", "2222"},
		{"fd00::1", "fd00::1", ""},
		{"fd00::/8", "fd00::/8", ""},
		{"[fd00::1]", "fd00::1", ""},
		{"[fd00::1]:2222", "fd00::1", "2222"},
		{"[fd00::/8]:22", "fd00::/8", "22"},
	} {
		if host, port := splitHostPort(tt.in); host != tt.host || port != tt.port {
			t.Errorf("splitHostPort(%q) = %q, %q; want %q, %q", tt.in, host, port, tt.host, tt.port)
		}
	}
}

func TestAllowedHostsResolve(t *testing.T) {
	fakeResolver(t, map[string][]string{
		"inside.example":  {"10.1.2.3"},
		"INSIDE.example.": {"10.1.2.3"},
		"split.example":   {"1.1.1.1", "10.1.2.3"},
		"v6.example":      {"fd00::1"},
		"empty.example":   nil,
		"local.example":   {"::ffff:127.0.0.1"},
	})
	for _, tt := range []struct {
		name    string
		allow   []string
		host    string
		port    uint16
		want    []string
		wantErr error
	}{
		{"empty allowlist", nil, "1.1.1.1", 443, nil, ErrHostNotAllowed},
		{"exact hostname", []string{" inside.example:22 "}, "INSIDE.example.", 22, []string{"10.1.2.3"}, nil},
		{"subdomain", []string{"example"}, "inside.example", 22, nil, ErrHostNotAllowed},
		{"wrong port", []string{"inside.example:22"}, "inside.example", 443, nil, ErrHostNotAllowed},
		{"explicit hostname", []string{"split.example"}, "split.example", 443, []string{"1.1.1.1", "10.1.2.3"}, nil},
		{"literal", []string{"10.1.2.3"}, "10.1.2.3", 22, []string{"10.1.2.3"}, nil},
		{"different literal", []string{"10.1.2.3"}, "10.1.2.4", 22, nil, ErrHostNotAllowed},
		{"mapped IPv4", []string{"10.0.0.0/8"}, "::ffff:10.1.2.3", 22, []string{"10.1.2.3"}, nil},
		{"IPv6 network", []string{"[fd00::/8]:2222"}, "v6.example", 2222, []string{"fd00::1"}, nil},
		{"network port", []string{"10.0.0.0/8:2222"}, "inside.example", 22, nil, ErrHostNotAllowed},
		{"partial network match", []string{"1.1.1.1"}, "split.example", 443, nil, ErrHostNotAllowed},
		{"combined rules", []string{"external", "10.0.0.0/8"}, "split.example", 443, []string{"1.1.1.1", "10.1.2.3"}, nil},
		{"external only", []string{"external"}, "split.example", 443, nil, ErrPrivateIP},
		{"mapped loopback", []string{"external"}, "local.example", 443, nil, ErrPrivateIP},
		{"external port", []string{"external:443"}, "1.1.1.1", 80, nil, ErrHostNotAllowed},
		{"empty answer", []string{"external"}, "empty.example", 443, nil, ErrInvalidURL},
		{"missing host", []string{"external"}, "", 443, nil, ErrInvalidURL},
		{"zero port", []string{"external"}, "1.1.1.1", 0, nil, ErrInvalidURL},
		{"scoped address", []string{"external"}, "fe80::1%eth0", 443, nil, ErrAmbiguousHost},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := mustAllowedHosts(t, tt.allow...).Resolve(t.Context(), tt.host, tt.port)
			var want []netip.Addr
			for _, ip := range tt.want {
				want = append(want, netip.MustParseAddr(ip))
			}
			if !errors.Is(err, tt.wantErr) || !slices.Equal(got, want) {
				t.Fatalf("Resolve() = %v, %v; want %v, %v", got, err, want, tt.wantErr)
			}
		})
	}
}

func TestResolverErrorsHideDetails(t *testing.T) {
	fakeResolver(t, nil)
	allowed := mustAllowedHosts(t, "external")
	policy := GitRemotePolicy{HTTPSPolicy: allowed, GitPolicy: allowed}
	_, httpsErr := policy.ValidateRemote(t.Context(), "https://missing.example/x.git")
	_, gitErr := policy.ValidateRemote(t.Context(), "git://missing.example/x.git")
	for _, err := range []error{httpsErr, gitErr, allowed.ValidateURL(t.Context(), "https://missing.example/hook")} {
		if !errors.Is(err, ErrInvalidURL) || strings.Contains(err.Error(), "resolver detail") {
			t.Errorf("unexpected resolver error: %v", err)
		}
	}
}
