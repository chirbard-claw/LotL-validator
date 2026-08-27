// Package sshutil provides SSH connectivity and command execution helpers.
package sshutil

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	xssh "golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// Connect establishes an SSH connection using key-based or password auth.
// keyPath and password are both optional; at least one must be provided.
func Connect(user, host, port, keyPath, password string, timeout time.Duration) (*xssh.Client, error) {
	var authMethods []xssh.AuthMethod

	if keyPath != "" {
		expanded, err := expandTilde(keyPath)
		if err != nil {
			return nil, fmt.Errorf("expand key path: %w", err)
		}
		key, err := os.ReadFile(expanded)
		if err != nil {
			return nil, fmt.Errorf("read SSH key: %w", err)
		}
		signer, err := xssh.ParsePrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("parse SSH key: %w", err)
		}
		authMethods = append(authMethods, xssh.PublicKeys(signer))
	}

	if password != "" {
		authMethods = append(authMethods, xssh.Password(password))
	}

	if len(authMethods) == 0 {
		return nil, fmt.Errorf("no SSH auth method provided (use -key or -password)")
	}

	cfg := &xssh.ClientConfig{
		User:            user,
		Auth:            authMethods,
		HostKeyCallback: xssh.InsecureIgnoreHostKey(), // ⚠️ For testing only
		Timeout:         timeout,
	}

	return xssh.Dial("tcp", fmt.Sprintf("%s:%s", host, port), cfg)
}

// RunCommand executes cmd on the remote host and returns combined stdout+stderr output.
func RunCommand(ctx context.Context, client *xssh.Client, cmd string) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("create session: %w", err)
	}
	defer func() { _ = session.Close() }()

	var stdout, stderr strings.Builder
	session.Stdout = &stdout
	session.Stderr = &stderr

	done := make(chan error, 1)
	go func() { done <- session.Run(cmd) }()

	select {
	case err := <-done:
		output := stdout.String()
		if stderr.String() != "" {
			output += "\n[stderr] " + stderr.String()
		}
		if err != nil {
			return output, fmt.Errorf("command failed: %w", err)
		}
		return output, nil
	case <-ctx.Done():
		_ = session.Close()
		return "", fmt.Errorf("command cancelled: %w", ctx.Err())
	case <-time.After(60 * time.Second):
		_ = session.Close()
		return "", fmt.Errorf("command timed out after 60s")
	}
}

// RunExploitCommand executes an exploit command with a PTY so that spawned
// interactive shells (e.g. /bin/sh via find -exec or vim :!/bin/sh) have a
// terminal to attach to and do not exit immediately. After a short delay it
// writes "id\nexit\n" to stdin so any spawned shell emits privilege info and
// then closes, allowing the session to finish cleanly.
func RunExploitCommand(ctx context.Context, client *xssh.Client, cmd string) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("create session: %w", err)
	}
	defer func() { _ = session.Close() }()

	// Request a PTY — required for interactive shells spawned by GTFOBins exploits.
	if err := session.RequestPty("xterm", 24, 80, xssh.TerminalModes{
		xssh.ECHO:          0, // disable echo so stdin writes don't pollute captured output
		xssh.TTY_OP_ISPEED: 14400,
		xssh.TTY_OP_OSPEED: 14400,
	}); err != nil {
		return "", fmt.Errorf("request PTY: %w", err)
	}

	stdinPipe, err := session.StdinPipe()
	if err != nil {
		return "", fmt.Errorf("stdin pipe: %w", err)
	}

	var buf strings.Builder
	session.Stdout = &buf
	session.Stderr = &buf

	if err := session.Start(cmd); err != nil {
		return "", fmt.Errorf("start command: %w", err)
	}

	// After the exploit runs and potentially drops to a shell, send id to verify
	// privilege level, then exit to close the spawned shell (and session).
	go func() {
		time.Sleep(1 * time.Second)
		_, _ = fmt.Fprintf(stdinPipe, "id\n")
		time.Sleep(500 * time.Millisecond)
		_, _ = fmt.Fprintf(stdinPipe, "exit\n")
		_ = stdinPipe.Close()
	}()

	done := make(chan error, 1)
	go func() { done <- session.Wait() }()

	select {
	case <-done:
		return buf.String(), nil
	case <-ctx.Done():
		return buf.String(), fmt.Errorf("cancelled: %w", ctx.Err())
	case <-time.After(15 * time.Second):
		return buf.String(), fmt.Errorf("timed out after 15s")
	}
}

// InteractiveShell opens a full interactive PTY shell on the remote host,
// wiring the local terminal directly to it. Returns when the user exits.
func InteractiveShell(client *xssh.Client) error {
	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	defer func() { _ = session.Close() }()

	session.Stdin = os.Stdin
	session.Stdout = os.Stdout
	session.Stderr = os.Stderr

	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		oldState, err := term.MakeRaw(fd)
		if err != nil {
			return fmt.Errorf("make raw terminal: %w", err)
		}
		defer func() { _ = term.Restore(fd, oldState) }()

		w, h, _ := term.GetSize(fd)
		if err := session.RequestPty("xterm-256color", h, w, xssh.TerminalModes{
			xssh.ECHO:          1,
			xssh.TTY_OP_ISPEED: 14400,
			xssh.TTY_OP_OSPEED: 14400,
		}); err != nil {
			return fmt.Errorf("request PTY: %w", err)
		}
	}

	if err := session.Shell(); err != nil {
		return fmt.Errorf("start shell: %w", err)
	}
	return session.Wait()
}

// expandTilde replaces a leading ~ with the current user's home directory.
func expandTilde(path string) (string, error) {
	if path == "" || path[0] != '~' {
		return path, nil
	}
	if len(path) > 1 && path[1] == '/' {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("get home dir: %w", err)
		}
		return filepath.Join(homeDir, path[1:]), nil
	}
	return "", fmt.Errorf("unsupported tilde expansion: %s", path)
}
