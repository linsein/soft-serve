package ssrf

import (
	"errors"
	"slices"
	"strconv"
	"testing"
)

func TestValidateRemote(t *testing.T) {
	allowed := mustAllowedHosts(t, "external")
	policy := GitRemotePolicy{HTTPPolicy: allowed, HTTPSPolicy: allowed, GitPolicy: allowed, SSHPolicy: allowed}
	for _, tt := range []struct {
		remote    string
		transport GitRemoteTransport
		wantErr   error
	}{
		{"http://1.1.1.1/x.git", GitTransportHTTP, nil},
		{"https://1.1.1.1:8443/x.git", GitTransportHTTPS, nil},
		{"https://[2606:4700::1111]/x.git", GitTransportHTTPS, nil},
		{"git://1.1.1.1/x.git", GitTransportGit, nil},
		{"ssh://git@1.1.1.1/x.git", GitTransportSSH, nil},
		{"git+ssh://git@1.1.1.1/x.git", GitTransportSSH, nil},
		{"ssh+git://git@1.1.1.1/x.git", GitTransportSSH, nil},
		{"1.1.1.1:x.git", GitTransportSSH, nil},
		{"git@[2606:4700::1111]:x.git", GitTransportSSH, nil},
		{"http://127.0.0.1/x.git", 0, ErrPrivateIP},
		{"https://[::ffff:127.0.0.1]/x.git", 0, ErrPrivateIP},
		{"git://169.254.169.254/x.git", 0, ErrPrivateIP},
		{"git@10.0.0.1:x.git", 0, ErrPrivateIP},
		{"http://0177.0.0.1/x.git", 0, ErrAmbiguousHost},
		{"http://0x7f.1/x.git", 0, ErrAmbiguousHost},
		{"http://127.1/x.git", 0, ErrAmbiguousHost},
		{"http://2130706433/x.git", 0, ErrAmbiguousHost},
		{"ssh://git@gît.example/x.git", 0, ErrAmbiguousHost},
		{"file:///repo.git", 0, ErrUnsupportedRemoteScheme},
		{"ext::helper", 0, ErrUnsupportedRemoteScheme},
		{"dir/host:x", 0, ErrUnsupportedRemoteScheme},
		{"/data/repos/x.git", 0, ErrUnsupportedRemoteScheme},
		{"user@host", 0, ErrUnsupportedRemoteScheme},
		{"", 0, ErrInvalidURL},
		{"https:///x.git", 0, ErrInvalidURL},
		{"ssh:///x.git", 0, ErrInvalidURL},
		{"http://a{b@127.0.0.1:8080/", 0, ErrInvalidURL},
		{"git://a{b@127.0.0.1:9418/x", 0, ErrInvalidURL},
		{"http://1.1.1.1:80x/", 0, ErrInvalidURL},
		{"https://1.1.1.1:0443/x.git", 0, ErrInvalidURL},
		{"ssh://git@1.1.1.1:0/x.git", 0, ErrInvalidURL},
		{"-user@host:x", 0, ErrInvalidURL},
		{"user@-host:x", 0, ErrInvalidURL},
		{"ssh://-user@example.com/x", 0, ErrInvalidURL},
		{":path", 0, ErrInvalidURL},
	} {
		t.Run(tt.remote, func(t *testing.T) {
			got, err := policy.ValidateRemote(t.Context(), tt.remote)
			if !errors.Is(err, tt.wantErr) || (err == nil && got.Transport != tt.transport) {
				t.Fatalf("ValidateRemote() = %+v, %v; want transport %v, error %v", got, err, tt.transport, tt.wantErr)
			}
		})
	}
}

func TestValidateRemotes(t *testing.T) {
	policy := GitRemotePolicy{
		HTTPPolicy:  mustAllowedHosts(t, "1.1.1.1:80"),
		HTTPSPolicy: mustAllowedHosts(t, "1.1.1.1:443"),
		GitPolicy:   mustAllowedHosts(t, "1.1.1.1:9418"),
		SSHPolicy:   mustAllowedHosts(t, "1.1.1.1:22"),
	}
	got, err := policy.ValidateRemotes(t.Context(), "git://1.1.1.1/x", "1.1.1.1:x", "https://1.1.1.1/x", "http://1.1.1.1/x")
	if err != nil || len(got) != 4 {
		t.Fatalf("ValidateRemotes() = %v, %v", got, err)
	}
	for i, want := range []GitRemoteTransport{GitTransportGit, GitTransportSSH, GitTransportHTTPS, GitTransportHTTP} {
		if got[i].Transport != want {
			t.Errorf("remote %d: got %v, want %v", i, got[i].Transport, want)
		}
	}
	for _, remote := range []string{"http://1.1.1.1:443/x", "https://1.1.1.1:80/x", "git://1.1.1.1:22/x", "ssh://1.1.1.1:9418/x"} {
		if got, err := policy.ValidateRemotes(t.Context(), "1.1.1.1:x", remote); got != nil || !errors.Is(err, ErrHostNotAllowed) {
			t.Errorf("ValidateRemotes(%q) = %v, %v", remote, got, err)
		}
	}
}

func TestRemoteAddressPinning(t *testing.T) {
	fakeResolver(t, map[string][]string{
		"git.example": {"10.1.2.3", "10.1.2.4"},
		"v6.example":  {"fd00::1"},
	})
	allowed := mustAllowedHosts(t, "10.0.0.0/8", "fd00::/8")
	policy := GitRemotePolicy{HTTPPolicy: allowed, HTTPSPolicy: allowed, GitPolicy: allowed, SSHPolicy: allowed}
	for _, tt := range []struct {
		remote, protocol, key, value string
	}{
		{"http://git.example/x.git", "http", "http.curloptResolve", "git.example:80:10.1.2.3"},
		{"https://v6.example:8443/x.git", "https", "http.curloptResolve", "v6.example:8443:[fd00::1]"},
		{"git://git.example/x.git", "git", "url.git://10.1.2.3:9418/.insteadOf", "git://git.example/"},
		{"git://v6.example:1234/x.git", "git", "url.git://[fd00::1]:1234/.insteadOf", "git://v6.example:1234/"},
		{"git@git.example:x.git", "ssh", "10.1.2.3", "git.example"},
		{"[git@git.example:2222]:x.git", "ssh", "10.1.2.3", "[git.example]:2222"},
		{"ssh://git@v6.example:2222/x.git", "ssh", "fd00::1", "[v6.example]:2222"},
	} {
		t.Run(tt.remote, func(t *testing.T) {
			remote, err := policy.ValidateRemote(t.Context(), tt.remote)
			if err != nil {
				t.Fatal(err)
			}
			count := 2
			if tt.protocol == "ssh" {
				count = 1
				if remote.SSHAddress != tt.key || remote.SSHHostKey != tt.value || len(remote.Config) != 0 {
					t.Fatalf("unexpected SSH settings: %+v", remote)
				}
			}
			env := remote.GitEnv()
			want := []string{"GIT_ALLOW_PROTOCOL=" + tt.protocol, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "NO_PROXY=*", "no_proxy=*", "GIT_CONFIG_COUNT=" + strconv.Itoa(count), "GIT_CONFIG_KEY_0=http.followRedirects", "GIT_CONFIG_VALUE_0=false"}
			if count == 2 {
				want = append(want, "GIT_CONFIG_KEY_1="+tt.key, "GIT_CONFIG_VALUE_1="+tt.value)
			}
			for _, entry := range want {
				if !slices.Contains(env, entry) {
					t.Errorf("missing %q in %v", entry, env)
				}
			}
		})
	}
	for _, remote := range []string{"git://user@git.example/x", "git://git.example"} {
		if _, err := policy.ValidateRemote(t.Context(), remote); !errors.Is(err, ErrInvalidURL) {
			t.Errorf("ValidateRemote(%q) = %v, want ErrInvalidURL", remote, err)
		}
	}
}
