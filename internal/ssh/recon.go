// Package sshutil provides SSH connectivity and command execution helpers.
package sshutil

import (
	"context"
	"fmt"
	"strings"

	xssh "golang.org/x/crypto/ssh"
)

// SudoPrivilege holds the parsed output of `sudo -l` from the victim.
type SudoPrivilege struct {
	User      string
	Binaries  []string // Absolute binary paths found (e.g. /usr/bin/vim)
	Keywords  []string // Privilege keywords found (e.g. NOPASSWD, ALL)
	RawOutput string
}

// EnumerateSudo runs `sudo -l` on the remote host and parses the result.
func EnumerateSudo(ctx context.Context, client *xssh.Client) (*SudoPrivilege, error) {
	output, err := RunCommand(ctx, client, "sudo -l")
	if err != nil {
		return nil, fmt.Errorf("sudo -l failed: %w", err)
	}

	privs := &SudoPrivilege{RawOutput: output}
	lines := strings.Split(output, "\n")

	// Extract username from first line (e.g. "Matching Defaults entries for alice on ...")
	if len(lines) > 0 {
		if parts := strings.Fields(lines[0]); len(parts) >= 2 {
			privs.User = strings.TrimSuffix(parts[1], ":")
		}
	}

	for _, line := range lines {
		line = strings.TrimSpace(line)
		// Extract binary paths from lines like "(ALL) NOPASSWD: /usr/bin/vim, /usr/bin/find"
		if strings.Contains(line, ":") {
			parts := strings.Split(line, ":")
			cmdPart := strings.TrimSpace(parts[len(parts)-1])
			for _, f := range strings.Fields(cmdPart) {
				f = strings.TrimRight(f, ",")
				if strings.HasPrefix(f, "/") && !strings.Contains(f, " ") && !strings.HasSuffix(f, "/bin") {
					privs.Binaries = append(privs.Binaries, f)
				}
			}
		}
		// Collect privilege keywords
		for _, kw := range []string{"NOPASSWD", "ALL", "SETENV", "PASSWD"} {
			if strings.Contains(line, kw) {
				privs.Keywords = append(privs.Keywords, kw)
			}
		}
	}

	return privs, nil
}
