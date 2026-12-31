package backend

import (
	"path/filepath"
	"strings"

	"github.com/charmbracelet/soft-serve/pkg/config"
	"github.com/charmbracelet/soft-serve/pkg/ssrf"
)

// RemoteGitEnv returns the environment for a git subprocess accessing one
// validated remote. For SSH, it directs the server's client to the validated
// IP while keeping the original host name for host key verification.
func RemoteGitEnv(cfg *config.Config, r ssrf.ValidatedGitRemote) []string {
	env := r.GitEnv()
	gitSSHCMDEnv := gitSSHCommandEnv(cfg)
	if r.SSHAddress != "" {
		gitSSHCMDEnv += " -o HostName=" +
			shellQuote(r.SSHAddress) +
			" -o HostKeyAlias=" +
			shellQuote(r.SSHHostKey)
	}
	env = append(env, gitSSHCMDEnv)

	return env
}

// gitSSHCommandEnv is the GIT_SSH_COMMAND entry for the server's ssh client:
// its own known_hosts under the data path, the configured host key policy,
// no prompting, and the client key.
func gitSSHCommandEnv(cfg *config.Config) string {
	knownHosts := filepath.Join(cfg.DataPath, "ssh", "known_hosts")

	// ssh splits an option value on whitespace even when the shell handed it
	// over as one argument, but honours double quotes inside the value. The
	// data path is kept free of double quotes and newlines by config
	// validation, since nothing escapes them inside ssh's quotes.
	knownHostsOpt := `UserKnownHostsFile="` + sshEscape(knownHosts) + `"`

	// git runs this through the shell, so each argument is single-quoted.
	return "GIT_SSH_COMMAND=ssh" +
		" -o " + shellQuote(knownHostsOpt) +
		" -o StrictHostKeyChecking=" + cfg.Outbound.Git.StrictHostKeyChecking +
		" -o BatchMode=yes" +
		" -i " + shellQuote(sshEscape(cfg.Outbound.Git.ClientKeyPath))
}

// sshEscape doubles % so ssh's token expansion (%d, %u, ...) leaves the
// path alone. ssh expands tokens in identity files given with -i as well.
func sshEscape(path string) string {
	return strings.ReplaceAll(path, "%", "%%")
}

// shellQuote wraps s in single quotes so the shell takes it literally.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
