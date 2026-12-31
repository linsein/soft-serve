package ssrf

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

var (
	// ErrHostNotAllowed is returned when the allowlist rejects a destination.
	ErrHostNotAllowed = errors.New("remote host is not allowed")
	// ErrPrivateIP is returned when a connection to a private or internal IP is blocked.
	ErrPrivateIP = errors.New("connection to private or internal IP address is not allowed")
	// ErrInvalidScheme is returned when a URL scheme is not http or https.
	ErrInvalidScheme = errors.New("URL must use http or https scheme")
	// ErrInvalidURL is returned when a URL is invalid.
	ErrInvalidURL = errors.New("invalid URL")
)

// isIPLiteral reports whether a host is already a canonical IP address.
func isIPLiteral(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

// isDNSName reports whether a host is a valid DNS name. The final label must
// not be all-numeric (RFC 1123 section 2.1), which is what separates a real
// hostname from an IPv4 literal that netip rejected as non-canonical.
func isDNSName(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}

	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range label {
			c := label[i]
			isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if !isAlnum && c != '-' && c != '_' {
				return false
			}
		}
	}

	// An all-numeric final label means this was meant as an IP address. Since
	// netip already rejected it as non-canonical, refuse rather than guess.
	last := labels[len(labels)-1]
	if _, err := strconv.ParseUint(last, 0, 64); err == nil {
		return false
	}

	return true
}

// parsePort parses a nonzero decimal port or returns fallback if raw is empty.
func parsePort(raw string, fallback uint16) (uint16, error) {
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || n == 0 {
		return 0, ErrInvalidURL
	}
	return uint16(n), nil
}

// blockedPrefixes lists every network an outbound request must not reach.
//
// Prefixes are used rather than byte comparisons so the ranges stay readable
// and auditable against the RFCs that define them. This is also how the
// standard library models the same address space internally.
//
// The IPv6 transition ranges need explanation. Each embeds an arbitrary IPv4
// address inside an IPv6 one, so an address that looks public to the IPv6
// checks can name a loopback, RFC1918, or cloud metadata host once a relay
// decodes it. They are blocked in full rather than decoded and re-checked,
// because nothing here has a legitimate reason to reach a host through one of
// these encodings. Blocking the range removes the whole class of bypass
// instead of depending on getting each decoding exactly right.
var blockedPrefixes = []netip.Prefix{
	// IPv4.
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("10.0.0.0/8"),      // RFC1918 private
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC6598 shared address space (CGNAT)
	netip.MustParsePrefix("127.0.0.0/8"),     // loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // link-local, includes cloud metadata
	netip.MustParsePrefix("172.16.0.0/12"),   // RFC1918 private
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("192.88.99.0/24"),  // RFC7526 6to4 relay anycast
	netip.MustParsePrefix("192.168.0.0/16"),  // RFC1918 private
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC2544 benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("224.0.0.0/4"),     // multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, includes broadcast

	// IPv6.
	netip.MustParsePrefix("::1/128"),        // loopback
	netip.MustParsePrefix("64:ff9b::/96"),   // RFC6052 NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"), // RFC8215 NAT64 local-use prefix
	netip.MustParsePrefix("100::/64"),       // RFC6666 discard-only
	netip.MustParsePrefix("2001::/32"),      // RFC4380 Teredo
	netip.MustParsePrefix("2001:db8::/32"),  // documentation
	netip.MustParsePrefix("2002::/16"),      // RFC3056 6to4
	netip.MustParsePrefix("fc00::/7"),       // unique local
	netip.MustParsePrefix("fe80::/10"),      // link-local
	netip.MustParsePrefix("ff00::/8"),       // multicast

	// IPv4-compatible IPv6 (::x.x.x.x), deprecated by RFC4291 but still
	// parsed. Unmap leaves this form alone, so the IPv4 prefixes above do not
	// apply to it. Covers the unspecified address too.
	netip.MustParsePrefix("::/96"),
}

// isPrivateOrInternal reports whether an IP address is private, internal, or
// otherwise unsafe to send an outbound request to.
func isPrivateOrInternal(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}

	// Treat an IPv4 address written in IPv6 form (::ffff:127.0.0.1) as the
	// IPv4 address it names, so the IPv4 prefixes apply to it.
	addr = addr.Unmap()

	return slices.ContainsFunc(blockedPrefixes, func(p netip.Prefix) bool {
		return p.Contains(addr)
	})
}

// isLocalhost reports whether the canonical name is localhost,
// localhost.localdomain, or a subdomain of localhost.
func isLocalhost(name string) bool {
	return name == "localhost" || name == "localhost.localdomain" || strings.HasSuffix(name, ".localhost")
}
