package ssrf

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// AllowedHosts is a parsed host allowlist. Build one with ParseAllowedHosts.
type AllowedHosts []allowedHost

// allowedHost is one allowlist entry: either a hostname or a prefix, plus an
// optional port.
type allowedHost struct {
	name     string
	prefix   netip.Prefix
	port     string
	external bool
}

// lookupIPAddr resolves hostnames for CIDR matching. Tests replace it so the
// matcher can be exercised without DNS.
var lookupIPAddr = net.DefaultResolver.LookupNetIP

// ParseAllowedHosts parses allowlist entries. Each is a hostname, IP address,
// CIDR range, or the keyword "external", with an optional port:
//
//	git.internal.example, gitlab.corp:2222, 10.0.0.0/8, [fd00::/8]:22
//
// It fails on the first entry it cannot read, so a typo in the config is
// reported when the config loads instead of silently matching nothing.
func ParseAllowedHosts(entries []string) (AllowedHosts, error) {
	hosts := make(AllowedHosts, 0, len(entries))
	for _, raw := range entries {
		h, err := parseAllowedHost(raw)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, h)
	}
	return hosts, nil
}

// parseAllowedHost parses one allowlist entry, treating a single IP address
// as a prefix that matches only that address.
func parseAllowedHost(raw string) (allowedHost, error) {
	entry := strings.TrimSpace(raw)
	if entry == "" {
		return allowedHost{}, fmt.Errorf("allowed host %q: empty entry", raw)
	}

	host, port := splitHostPort(entry)
	if port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return allowedHost{}, fmt.Errorf("allowed host %q: invalid port", raw)
		}
	}
	if host == "" {
		return allowedHost{}, fmt.Errorf("allowed host %q: missing host", raw)
	}

	if canonicalHostname(host) == "external" {
		return allowedHost{external: true, port: port}, nil
	}
	if strings.Contains(host, "/") {
		p, err := netip.ParsePrefix(host)
		if err != nil {
			return allowedHost{}, fmt.Errorf("allowed host %q: invalid network", raw)
		}
		return allowedHost{prefix: p.Masked(), port: port}, nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return allowedHost{prefix: netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()), port: port}, nil
	}
	if !isDNSName(host) {
		return allowedHost{}, fmt.Errorf("allowed host %q: not a hostname, address, or network", raw)
	}
	return allowedHost{name: canonicalHostname(host), port: port}, nil
}

// Resolve returns the addresses for host only if every address is allowed
// on port. An explicit hostname permits all its addresses. Otherwise each
// address must match an allowed network or qualify as external.
func (a AllowedHosts) Resolve(ctx context.Context, host string, port uint16) ([]netip.Addr, error) {
	if host == "" || port == 0 {
		return nil, ErrInvalidURL
	}
	addr, err := netip.ParseAddr(host)
	if addr.Zone() != "" || (err != nil && !isDNSName(host)) {
		return nil, ErrAmbiguousHost
	}
	name := canonicalHostname(host)
	var named, external bool
	var networks []netip.Prefix
	portText := strconv.Itoa(int(port))
	for _, entry := range a {
		if entry.port != "" && entry.port != portText {
			continue
		}
		if entry.name != "" && entry.name == name {
			named = true
			break
		}
		external = external || entry.external
		if entry.prefix.IsValid() {
			networks = append(networks, entry.prefix)
		}
	}
	if !named && len(networks) == 0 {
		if !external {
			return nil, ErrHostNotAllowed
		}
		if isLocalhost(name) {
			return nil, ErrPrivateIP
		}
	}
	addrs := []netip.Addr{addr}
	if !addr.IsValid() {
		addrs, err = lookupIPAddr(ctx, "ip", host)
		if err != nil || len(addrs) == 0 {
			return nil, fmt.Errorf("%w: cannot resolve hostname", ErrInvalidURL)
		}
	}
	for i, ip := range addrs {
		if !ip.IsValid() || ip.Zone() != "" {
			return nil, ErrHostNotAllowed
		}
		addrs[i] = ip.Unmap()
		if named || containsAddr(networks, addrs[i]) {
			continue
		}
		if !external {
			return nil, ErrHostNotAllowed
		}
		if isLocalhost(name) || isPrivateOrInternal(addrs[i]) {
			return nil, ErrPrivateIP
		}
	}
	return addrs, nil
}

// ValidateURL checks an HTTP or HTTPS URL against this allowlist, using
// the scheme's default port when the URL omits it.
func (a AllowedHosts) ValidateURL(ctx context.Context, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return ErrInvalidURL
	}
	var fallback uint16
	switch u.Scheme {
	case "http":
		fallback = 80
	case "https":
		fallback = 443
	default:
		return ErrInvalidScheme
	}
	port, err := parsePort(u.Port(), fallback)
	if err != nil {
		return err
	}
	_, err = a.Resolve(ctx, u.Hostname(), port)
	return err
}

// transport resolves and checks the host on each connection. Dialing the
// validated IP directly avoids a second DNS lookup after validation.
func (a AllowedHosts) transport() *http.Transport {
	dialer := net.Dialer{Timeout: 10 * time.Second}
	return &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, rawPort, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, ErrInvalidURL
			}
			port, err := parsePort(rawPort, 0)
			if err != nil {
				return nil, err
			}

			addrs, err := a.Resolve(ctx, host, port)
			if err != nil {
				return nil, err
			}
			for _, ip := range addrs {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), rawPort))
				if err == nil {
					return conn, nil
				}
			}

			return nil, fmt.Errorf("connection failed for host %s", host)
		},
	}
}

// canonicalHostname lower-cases a hostname and drops a trailing dot so the
// same name written two ways compares equal.
func canonicalHostname(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// splitHostPort splits an optional trailing ":port" off a host, address,
// network, or bracketed IPv6 form. Anything with more than one colon and no
// brackets is an IPv6 literal and has no port.
func splitHostPort(s string) (host, port string) {
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end < 0 {
			return s, ""
		}
		host = s[1:end]
		rest := s[end+1:]
		if strings.HasPrefix(rest, ":") {
			return host, rest[1:]
		}
		return host, ""
	}

	colon := strings.LastIndex(s, ":")
	if colon < 0 || strings.Count(s, ":") > 1 {
		return s, ""
	}
	return s[:colon], s[colon+1:]
}

// containsAddr reports whether addr belongs to any of the given networks.
func containsAddr(networks []netip.Prefix, addr netip.Addr) bool {
	for _, network := range networks {
		if network.Contains(addr) {
			return true
		}
	}
	return false
}
