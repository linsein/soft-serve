package ssrf

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

var (
	// ErrUnsupportedRemoteScheme is returned when a git remote uses a scheme
	// that is neither a supported network transport nor safe to hand to the
	// git subprocess (e.g. file://, ext::, or a bare local path).
	ErrUnsupportedRemoteScheme = errors.New("remote scheme is not allowed")
	// ErrAmbiguousHost is returned when a remote host is neither a canonical
	// IP literal nor a valid DNS name. Non-canonical IPv4 literals such as
	// "0177.0.0.1" land here: Go reads them as one address and libcurl reads
	// them as another, so they can never be validated safely.
	ErrAmbiguousHost = errors.New("remote host is not a canonical IP or DNS name")
)

// GitRemoteTransport describes how a validated remote will be reached.
type GitRemoteTransport int

const (
	// GitTransportHTTP is an http remote. These are validated and
	// pinned to the resolved IP.
	GitTransportHTTP GitRemoteTransport = iota
	// GitTransportHTTPS is an https remote. These are validated and
	// pinned to the resolved IP.
	GitTransportHTTPS
	// GitTransportGit is a git:// remote. Git rewrites the URL to use the
	// validated IP because the git protocol does not use libcurl.
	GitTransportGit
	// GitTransportSSH is an ssh remote. SSH connects to the validated IP
	// but checks the host key under the original hostname.
	GitTransportSSH
)

// GitRemotePolicy specifies the allowed hosts for each git transport.
type GitRemotePolicy struct {
	SSHPolicy   AllowedHosts
	GitPolicy   AllowedHosts
	HTTPPolicy  AllowedHosts
	HTTPSPolicy AllowedHosts
}

// GitRemoteConfig holds git configuration overrides for a validated remote.
type GitRemoteConfig map[string]string

// ValidatedGitRemote is the result of validating a git remote URL.
type ValidatedGitRemote struct {
	// Transport is the transport the remote will use.
	Transport GitRemoteTransport
	Config    GitRemoteConfig

	SSHAddress, SSHHostKey string
}

// GitEnv returns the environment for a git subprocess accessing this remote.
// It restricts git to the validated transport, disables proxies and HTTP
// redirects, and applies the remote's configuration overrides.
func (remote ValidatedGitRemote) GitEnv() []string {
	env := []string{
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "NO_PROXY=*", "no_proxy=*",
	}
	switch remote.Transport {
	case GitTransportSSH:
		env = append(env, "GIT_ALLOW_PROTOCOL=ssh")
	case GitTransportGit:
		env = append(env, "GIT_ALLOW_PROTOCOL=git")
	case GitTransportHTTP:
		env = append(env, "GIT_ALLOW_PROTOCOL=http")
	case GitTransportHTTPS:
		env = append(env, "GIT_ALLOW_PROTOCOL=https")
	default:
		env = append(env, "GIT_ALLOW_PROTOCOL=")
	}

	entries := []struct{ key, val string }{{"http.followRedirects", "false"}}
	for k, v := range remote.Config {
		entries = append(entries, struct{ key, val string }{k, v})
	}

	env = append(env, fmt.Sprintf("GIT_CONFIG_COUNT=%d", len(entries)))
	for i, entry := range entries {
		env = append(env,
			fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, entry.key),
			fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, entry.val),
		)
		i += 1
	}
	return env
}

// ValidatedGitRemotes holds validated remotes in input order.
type ValidatedGitRemotes []ValidatedGitRemote

// ValidateRemotes validates each remote in order and returns no results if
// any remote fails validation.
func (p GitRemotePolicy) ValidateRemotes(ctx context.Context, remotes ...string) (ValidatedGitRemotes, error) {
	validated := make(ValidatedGitRemotes, 0, len(remotes))
	for _, r := range remotes {
		remote, err := p.ValidateRemote(ctx, r)
		if err != nil {
			return nil, err
		}
		validated = append(validated, remote)
	}
	return validated, nil
}

// ValidateRemote checks a git URL or scp-like SSH remote against the
// allowlist for its transport. For hostnames, it returns the settings needed
// to connect to the first validated address without another DNS lookup.
func (p GitRemotePolicy) ValidateRemote(ctx context.Context, remote string) (ValidatedGitRemote, error) {
	var r ValidatedGitRemote
	if remote == "" {
		return r, ErrInvalidURL
	}
	// scp-like syntax is recognized on git's own terms, never as "whatever
	// url.Parse rejects", since Go and libcurl disagree about what parses.
	if user, host, ok := parseBareSSHRemote(remote); ok {
		if strings.HasSuffix(host, ":") && !isIPLiteral(host) {
			return r, ErrInvalidURL
		}

		host, port := splitHostPort(host)

		return p.checkSSH(ctx, user, host, port)
	}

	// The parse error is dropped on purpose: these messages go back to the
	// user, and only the typed error is needed to act on them.
	u, err := url.Parse(remote)
	if err != nil {
		return ValidatedGitRemote{}, fmt.Errorf("%w: cannot parse remote", ErrInvalidURL)
	}
	host := u.Hostname()
	if u.Scheme != "" && !strings.HasPrefix(remote, u.Scheme+"://") {
		return r, ErrUnsupportedRemoteScheme
	}

	var allowed AllowedHosts
	var fallback uint16
	switch u.Scheme {
	case "ssh", "git+ssh", "ssh+git":
		// if err := validateSSHHost(u.User.Username(), u.Hostname()); err != nil {
		// 	return ValidatedGitRemote{}, err
		// }

		return p.checkSSH(ctx, u.User.Username(), host, u.Port())
	case "git":
		r.Transport = GitTransportGit
		allowed, fallback = p.GitPolicy, 9418
	case "http":
		r.Transport = GitTransportHTTP
		allowed, fallback = p.HTTPPolicy, 80
	case "https":
		r.Transport = GitTransportHTTPS
		allowed, fallback = p.HTTPSPolicy, 443
	default:
		// file://, ext::, and bare local paths land here. None are network
		// remotes, and ext:: is arbitrary command execution.
		return r, fmt.Errorf("%w: %q", ErrUnsupportedRemoteScheme, u.Scheme)
	}

	port, err := parsePort(u.Port(), fallback)
	if err != nil || (u.Port() != "" && u.Port() != strconv.Itoa(int(port))) {
		return r, ErrInvalidURL
	}

	addrs, err := allowed.Resolve(ctx, host, port)
	if err != nil {
		return r, err
	}

	if isIPLiteral(host) {
		return r, nil
	}
	ip := addrs[0].String()
	if addrs[0].Is6() {
		ip = "[" + ip + "]"
	}
	if u.Scheme == "git" {
		if u.User != nil || !strings.HasPrefix(remote, "git://"+u.Host+"/") {
			return r, ErrInvalidURL
		}
		r.Config = GitRemoteConfig(map[string]string{
			fmt.Sprintf("url.git://%s:%d/.insteadOf", ip, port): "git://" + u.Host + "/",
		})
	} else {
		r.Config = GitRemoteConfig(map[string]string{
			"http.curloptResolve": fmt.Sprintf("%s:%d:%s", host, port, ip),
		})
	}
	return r, nil
}

// checkSSH applies the policy to an ssh host and port ("" meaning the ssh
// default).
func (p GitRemotePolicy) checkSSH(ctx context.Context, user, host, rawPort string) (ValidatedGitRemote, error) {
	if strings.HasPrefix(user, "-") || strings.HasPrefix(host, "-") || strings.ContainsAny(user, "@/\r\n") {
		return ValidatedGitRemote{}, ErrInvalidURL
	}
	port, err := parsePort(rawPort, 22)
	if err != nil {
		return ValidatedGitRemote{}, err
	}

	addrs, err := p.SSHPolicy.Resolve(ctx, host, port)
	if err != nil {
		return ValidatedGitRemote{}, err
	}

	alias := canonicalHostname(host)
	if port != 22 {
		alias = fmt.Sprintf("[%s]:%d", alias, port)
	}

	return ValidatedGitRemote{Transport: GitTransportSSH, SSHAddress: addrs[0].String(), SSHHostKey: alias}, nil
}

// parseBareSSHRemote recognizes git's scp-like remote syntax
// (user@host:path, [user@host:port]:path, user@[v6:addr]:path) and returns
// the user and host. The rules mirror git's connect.c: "://" is a URL, a
// slash before the first colon is a local path, "::" selects a remote helper,
// and brackets count only at the start or right after "user@".
func parseBareSSHRemote(remote string) (user, host string, ok bool) {
	colon, slash := strings.IndexByte(remote, ':'), strings.IndexByte(remote, '/')
	if strings.Contains(remote, "://") || colon < 0 || (slash >= 0 && slash < colon) {
		return "", "", false
	}
	userHost, rest := remote[:colon], remote[colon:]
	if open := strings.IndexByte(remote, '['); open == 0 || (open > 0 && open < colon && remote[open-1] == '@') {
		end := strings.IndexByte(remote, ']')
		if end < 0 {
			return "", "", false
		}
		userHost, rest = remote[:open]+remote[open+1:end], remote[end+1:]
	}
	if !strings.HasPrefix(rest, ":") || strings.HasPrefix(rest, "::") {
		return "", "", false
	}
	if at := strings.LastIndexByte(userHost, '@'); at >= 0 {
		return userHost[:at], userHost[at+1:], true
	}
	return "", userHost, true
}
