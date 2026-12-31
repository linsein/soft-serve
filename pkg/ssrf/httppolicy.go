package ssrf

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// HTTPPolicy specifies separate allowlists for HTTP and HTTPS requests.
type HTTPPolicy struct {
	HTTP, HTTPS AllowedHosts
}

// ValidateURL checks the URL's host and port against the allowlist for its
// scheme. NewClient checks them again when establishing a connection.
func (p HTTPPolicy) ValidateURL(ctx context.Context, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return ErrInvalidURL
	}
	var a AllowedHosts
	var fallback uint16
	switch u.Scheme {
	case "http":
		a, fallback = p.HTTP, 80
	case "https":
		a, fallback = p.HTTPS, 443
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

// NewClient returns an HTTP client that enforces the policy at dial time
// and returns redirect responses without following them.
func (p HTTPPolicy) NewClient() *http.Client {
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: httpTransport{p.HTTP.transport(), p.HTTPS.transport()},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type httpTransport struct {
	http, https *http.Transport
}

// RoundTrip selects the transport for the request scheme and rejects
// schemes other than HTTP and HTTPS.
func (t httpTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	switch req.URL.Scheme {
	case "http":
		return t.http.RoundTrip(req)
	case "https":
		return t.https.RoundTrip(req)
	default:
		return nil, ErrInvalidScheme
	}
}

// NewHTTPClient returns a client that uses plain for HTTP requests and
// secure for HTTPS requests.
func NewHTTPClient(plain, secure AllowedHosts) *http.Client {
	return HTTPPolicy{plain, secure}.NewClient()
}
