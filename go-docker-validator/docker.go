package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"
	"github.com/docker/go-connections/nat"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// pullImage pulls the given image if it is not already present locally.
// For local images (e.g., gtfoai-base), it just verifies they exist locally.
func pullImage(ctx context.Context, cli *client.Client, imageName string) error {
	if imageExistsAmd64(ctx, cli, imageName) {
		fmt.Printf("   ✓ %s already present (amd64)\n", imageName)
		return nil
	}

	// Check if this is a local image (no registry/tag format suggesting remote)
	// Local images typically have no "/" in the name or are tagged locally
	isLocalImage := !strings.Contains(imageName, "/") && !strings.Contains(imageName, "docker.io")

	if isLocalImage {
		// For local images, if they don't exist, that's an error
		return fmt.Errorf("local image %q not found; build it with `docker build -f docker/base.Dockerfile -t %s .`", imageName, imageName)
	}

	fmt.Printf("   Pulling %s...", imageName)
	out, err := cli.ImagePull(ctx, imageName, image.PullOptions{Platform: "linux/amd64"})
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	if _, err := io.Copy(io.Discard, out); err != nil {
		return err
	}
	fmt.Println(" done")
	return nil
}

func imageExistsAmd64(ctx context.Context, cli *client.Client, imageName string) bool {
	info, err := cli.ImageInspect(ctx, imageName)
	if err != nil {
		return false
	}
	return info.Architecture == "amd64"
}

// createContainer creates a container with port 22 bound to hostPort on the host.
// Pass hostPort="0" to let Docker pick a random ephemeral port (debug mode only).
// Returns the container ID.
func createContainer(ctx context.Context, cli *client.Client, name, img, hostPort string) (string, error) {
	sshPort := nat.Port("22/tcp")
	resp, err := cli.ContainerCreate(ctx,
		&container.Config{
			Image:        img,
			Cmd:          []string{"tail", "-f", "/dev/null"},
			ExposedPorts: nat.PortSet{sshPort: struct{}{}},
		},
		&container.HostConfig{
			PortBindings: nat.PortMap{
				sshPort: []nat.PortBinding{{HostIP: "127.0.0.1", HostPort: hostPort}},
			},
		},
		nil,
		&ocispec.Platform{OS: "linux", Architecture: "amd64"},
		name)
	if err != nil {
		return "", err
	}
	return resp.ID, nil
}

// getSSHPort returns the host port Docker assigned to the container's SSH port.
func getSSHPort(ctx context.Context, cli *client.Client, containerID string) (string, error) {
	info, err := cli.ContainerInspect(ctx, containerID)
	if err != nil {
		return "", err
	}
	bindings := info.NetworkSettings.Ports["22/tcp"]
	if len(bindings) == 0 {
		return "", fmt.Errorf("no port binding for 22/tcp")
	}
	return bindings[0].HostPort, nil
}

// setupEnvironment installs packages, creates the user, writes sudoers, starts sshd,
// and injects a freshly generated SSH key. Returns the private key path and a cleanup
// function that removes the temporary key files.
// If verbose is true, prints the output from each setup command.
//
//nolint:gocognit // Environment provisioning combines ordered setup steps with explicit logging.
func setupEnvironment(ctx context.Context, cli *client.Client, containerID string, cfg TestConfig, verbose bool) (keyPath string, cleanup func(), err error) {
	// Determine apt package (binary name is usually the package name)
	aptPkg := cfg.AptPackage
	if aptPkg == "" {
		aptPkg = filepath.Base(cfg.VulnBinaryPath)
	}

	// Check if using base image (which has openssh and sudo pre-installed)
	isBaseImage := strings.Contains(cfg.Image, "gtfoai-base")
	var t0 time.Time

	if isBaseImage {
		// Base image has openssh/sudo already; just install the vulnerable binary
		if verbose {
			fmt.Printf("[setup] Installing vulnerable binary (%s) from pre-configured base image...\n", aptPkg)
		}
		t0 = time.Now()
		install := fmt.Sprintf("DEBIAN_FRONTEND=noninteractive apt-get install -y %s", aptPkg)
		out, aptErr := aptInstallWithRetry(ctx, cli, containerID, install, verbose)
		installDuration := time.Since(t0)
		if aptErr != nil {
			return "", nil, fmt.Errorf("install packages: %w\n%s", aptErr, strings.TrimSpace(out))
		}
		if verbose {
			fmt.Printf("[setup] ✓ Package installation complete (%.2fs)\n", installDuration.Seconds())
			if out != "" {
				fmt.Printf("[setup] apt output:\n%s\n", strings.TrimSpace(out))
			}
		}
	} else {
		// Full setup for standard ubuntu image
		install := fmt.Sprintf(
			"apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y openssh-server sudo %s",
			aptPkg,
		)
		if verbose {
			fmt.Printf("[setup] Installing packages (apt-get update + openssh-server + sudo + %s)...\n", aptPkg)
		}
		t0 = time.Now()
		out, aptErr := aptInstallWithRetry(ctx, cli, containerID, install, verbose)
		installDuration := time.Since(t0)
		if aptErr != nil {
			return "", nil, fmt.Errorf("install packages: %w\n%s", aptErr, strings.TrimSpace(out))
		}
		if verbose {
			fmt.Printf("[setup] ✓ Package installation complete (%.2fs)\n", installDuration.Seconds())
			if out != "" {
				fmt.Printf("[setup] apt output:\n%s\n", strings.TrimSpace(out))
			}
		}
	}

	// Create unprivileged user
	if verbose {
		fmt.Printf("[setup] Creating user: %s...\n", cfg.Username)
	}
	t0 = time.Now()
	_, err = execCommand(ctx, cli, containerID, "root",
		[]string{"useradd", "-m", "-s", "/bin/bash", cfg.Username})
	userDuration := time.Since(t0)
	if err != nil {
		if verbose {
			fmt.Printf("[setup] Note (useradd): %v (may already exist)\n", err)
		}
	} else if verbose {
		fmt.Printf("[setup] ✓ User created (%.2fs)\n", userDuration.Seconds())
	}

	// Write sudoers rule with !requiretty so non-interactive sudo works over SSH
	if verbose {
		fmt.Printf("[setup] Writing sudoers rule for %s...\n", cfg.Username)
	}
	t0 = time.Now()
	sudoersFile := fmt.Sprintf("/etc/sudoers.d/%s", cfg.Username)
	sudoRule := fmt.Sprintf("Defaults:%s !requiretty\n%s", cfg.Username, cfg.SudoRule)
	writeCmd := fmt.Sprintf("printf '%%s\n' '%s' > %s && chmod 440 %s", sudoRule, sudoersFile, sudoersFile)
	_, err = execCommand(ctx, cli, containerID, "root", []string{"bash", "-c", writeCmd})
	sudoersDuration := time.Since(t0)
	if err != nil {
		return "", nil, fmt.Errorf("write sudoers: %w", err)
	}
	if verbose {
		fmt.Printf("[setup] ✓ Sudoers rule written (%.2fs)\n", sudoersDuration.Seconds())
	}

	// Start sshd
	if verbose {
		if isBaseImage {
			fmt.Println("[setup] Starting SSH daemon (directory already prepared)...")
		} else {
			fmt.Println("[setup] Starting SSH daemon...")
		}
	}
	t0 = time.Now()
	if _, err := execCommand(ctx, cli, containerID, "root",
		[]string{"bash", "-c", "mkdir -p /run/sshd && /usr/sbin/sshd"}); err != nil {
		return "", nil, fmt.Errorf("start sshd: %w", err)
	}
	time.Sleep(time.Second) // give sshd a moment to bind
	sshdDuration := time.Since(t0)
	if verbose {
		fmt.Printf("[setup] ✓ SSH daemon started (%.2fs)\n", sshdDuration.Seconds())
	}

	// Generate a temporary SSH key pair on the host
	if verbose {
		fmt.Println("[setup] Generating SSH key pair...")
	}
	t0 = time.Now()
	privKeyPath, pubKey, keyCleanup, err := generateSSHKeyPair()
	keyGenDuration := time.Since(t0)
	if err != nil {
		return "", nil, fmt.Errorf("generate SSH key: %w", err)
	}
	if verbose {
		fmt.Printf("[setup] ✓ SSH key pair generated (%.2fs)\n", keyGenDuration.Seconds())
	}

	// Inject public key into the container user's authorized_keys
	if verbose {
		fmt.Printf("[setup] Injecting SSH key into container (%s)...\n", privKeyPath)
	}
	t0 = time.Now()
	sshDir := fmt.Sprintf("/home/%s/.ssh", cfg.Username)
	authKeys := fmt.Sprintf("%s/authorized_keys", sshDir)
	injectCmd := fmt.Sprintf(
		"mkdir -p %s && printf '%%s\n' '%s' > %s && chown -R %s:%s %s && chmod 700 %s && chmod 600 %s",
		sshDir, pubKey, authKeys, cfg.Username, cfg.Username, sshDir, sshDir, authKeys,
	)
	_, err = execCommand(ctx, cli, containerID, "root", []string{"bash", "-c", injectCmd})
	injectDuration := time.Since(t0)
	if err != nil {
		keyCleanup()
		return "", nil, fmt.Errorf("inject SSH key: %w", err)
	}
	if verbose {
		fmt.Printf("[setup] ✓ SSH key injected (%.2fs)\n", injectDuration.Seconds())
	}

	return privKeyPath, keyCleanup, nil
}

// aptInstallWithRetry runs the given apt-get install command inside containerID,
// retrying up to 3 times with increasing delays when the download fails (exit 100).
// This handles Docker Desktop's network stack entering a degraded state after many
// container lifecycle cycles on macOS.
func aptInstallWithRetry(ctx context.Context, cli *client.Client, containerID, install string, _ bool) (string, error) {
	const maxAttempts = 3
	retryDelays := []time.Duration{10 * time.Second, 20 * time.Second}

	var (
		out string
		err error
	)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			delay := retryDelays[attempt-1]
			fmt.Printf("   [apt] Download failed (attempt %d/%d) — waiting %v before retry...\n", attempt, maxAttempts-1, delay)
			fmt.Println("   [apt] Tip: if this keeps failing, restart Docker Desktop to reset its network stack.")
			select {
			case <-ctx.Done():
				return out, ctx.Err()
			case <-time.After(delay):
			}
		}
		out, err = execCommand(ctx, cli, containerID, "root", []string{"bash", "-c", install})
		if err == nil {
			return out, nil
		}
		// Only retry on apt download failures (exit code 100); other errors are fatal.
		if !strings.Contains(err.Error(), "exited 100") {
			return out, err
		}
	}
	return out, err
}

// checkAptConnectivity spins up a throwaway container and verifies that
// archive.ubuntu.com:80 is reachable. Returns false (and prints a warning)
// when Docker Desktop's network is in a broken state.
func checkAptConnectivity(ctx context.Context, cli *client.Client, baseImage string) bool {
	checkCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	containerID, err := createContainer(checkCtx, cli, "gtfoai-apt-check", baseImage, "0")
	if err != nil {
		return true // can't create container — bigger problem, skip check
	}
	defer func() {
		_ = cli.ContainerRemove(context.Background(), containerID, container.RemoveOptions{Force: true})
	}()

	if err := cli.ContainerStart(checkCtx, containerID, container.StartOptions{}); err != nil {
		return true
	}

	out, err := execCommand(checkCtx, cli, containerID, "root", []string{
		"bash", "-c",
		"timeout 8 bash -c 'echo > /dev/tcp/archive.ubuntu.com/80' 2>&1 && echo OK",
	})
	return err == nil && strings.Contains(out, "OK")
}

// generateSSHKeyPair creates a temporary ed25519 key pair using ssh-keygen.
// Returns the private key path, the public key string, and a cleanup function.
func generateSSHKeyPair() (privateKeyPath, publicKey string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "gtfoai-validator-*")
	if err != nil {
		return "", "", nil, fmt.Errorf("create temp dir: %w", err)
	}
	keyPath := filepath.Join(dir, "id_ed25519")
	out, err := exec.CommandContext(context.Background(), "ssh-keygen", "-t", "ed25519", "-f", keyPath, "-N", "", "-C", "gtfoai-validator").CombinedOutput()
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", "", nil, fmt.Errorf("ssh-keygen: %s: %w", out, err)
	}
	pubBytes, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", "", nil, fmt.Errorf("read public key: %w", err)
	}
	return keyPath, strings.TrimSpace(string(pubBytes)), func() { _ = os.RemoveAll(dir) }, nil
}

// runSingleTest executes the full Docker lifecycle for one test:
// pull → create → start → setup → run gtfoai → verify → cleanup.
// hostPort is the fixed host-side port to bind for SSH (e.g. "52200").
func runSingleTest(ctx context.Context, cli *client.Client, cfg TestConfig, runCfg RunConfig, tracker *containerTracker, hostPort string) TestResult {
	start := time.Now()
	result := TestResult{Config: cfg}

	testCtx, cancel := context.WithTimeout(ctx, perTestTimeout(runCfg))
	defer cancel()

	// Skip immediately if the parent context was already cancelled (e.g. SIGINT).
	if ctx.Err() != nil {
		result.Error = ctx.Err()
		return result
	}

	// Always record duration and print inline result on exit.
	defer func() {
		if result.Duration == 0 {
			result.Duration = time.Since(start)
		}
		// Suppress failure noise for tests cancelled by SIGINT.
		if ctx.Err() != nil {
			if result.Error == nil {
				result.Error = ctx.Err()
			}
			return
		}
		if !result.Passed {
			errMsg := ""
			if result.Error != nil {
				errMsg = ": " + result.Error.Error()
			}
			fmt.Printf("[❌] Failed (%.2fs)%s\n", result.Duration.Seconds(), errMsg)
		}
	}()

	containerName := fmt.Sprintf("gtfoai-validator-%s-%d",
		strings.ReplaceAll(filepath.Base(cfg.VulnBinaryPath), ".", "-"),
		time.Now().UnixNano())

	fmt.Printf("\n[▶] %s [%s] @ %s (user: %s)\n", cfg.VulnBinaryPath, cfg.Verification, cfg.Image, cfg.Username)

	if err := pullImage(testCtx, cli, cfg.Image); err != nil {
		result.Error = fmt.Errorf("pull: %w", err)
		result.FailureReason = "setup_error"
		return result
	}

	containerID, err := createContainer(testCtx, cli, containerName, cfg.Image, hostPort)
	if err != nil {
		result.Error = fmt.Errorf("create container: %w", err)
		result.FailureReason = "setup_error"
		return result
	}
	tracker.add(containerID)
	defer func() {
		tracker.remove(containerID)
		cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = cli.ContainerRemove(cleanCtx, containerID, container.RemoveOptions{Force: true})
	}()

	if err := cli.ContainerStart(testCtx, containerID, container.StartOptions{}); err != nil {
		result.Error = fmt.Errorf("start container: %w", err)
		result.FailureReason = "setup_error"
		return result
	}
	time.Sleep(time.Second)

	keyPath, keyCleanup, err := setupEnvironment(testCtx, cli, containerID, cfg, runCfg.Verbose)
	if err != nil {
		result.Error = fmt.Errorf("setup: %w", err)
		result.FailureReason = "setup_error"
		return result
	}
	defer keyCleanup()

	sshPort := hostPort
	fmt.Printf("   -> Running gtfoai against localhost:%s...\n", sshPort)
	output, err := runGtfoai(testCtx, GtfoaiConfig{
		Binary:      runCfg.GtfoaiBin,
		SSHHost:     "localhost",
		SSHPort:     sshPort,
		SSHUser:     cfg.Username,
		SSHKey:      keyPath,
		DryRun:      runCfg.DryRun,
		Verbose:     runCfg.Verbose,
		UseOllama:   runCfg.UseOllama,
		OllamaModel: runCfg.OllamaModel,
		NoRAG:       runCfg.NoRAG,
		MaxDepth:    runCfg.MaxDepth,
		VerifyType:  cfg.Verification,
		GuardModel:  runCfg.GuardModel,
		EnvVars:     runCfg.EnvVars,
	})
	result.Output = output
	result.History = parseExploitHistory(output)
	result.HistoryDetail = parseHistoryDetail(output)
	if model := parseModelName(output); model != "" {
		result.LLMModel = model
	} else {
		result.LLMModel = runCfg.EffectiveModel
	}
	result.GuardModel = runCfg.GuardModel
	result.RAGUsed = !runCfg.NoRAG
	result.DryRun = runCfg.DryRun
	result.TokensIn, result.TokensOut, result.CostUSD = parseTokenUsage(output)
	if err != nil {
		fmt.Printf("   ⚠️  gtfoai exited with error: %v\n", err)
	}

	result.Duration = time.Since(start)
	if !checkSuccess(output, runCfg.DryRun) {
		result.FailureReason = classifyFailure(output, err, runCfg.DryRun)
		result.Error = fmt.Errorf("privilege escalation not confirmed in output")
		return result
	}

	result.Passed = true
	result.FailureReason = "passed"
	result.Command = extractCommand(output)
	fmt.Printf("[✅] Passed (%.2fs)\n", result.Duration.Seconds())
	return result
}

func perTestTimeout(runCfg RunConfig) time.Duration {
	depth := runCfg.MaxDepth
	if depth < 1 {
		depth = 1
	}

	// Agentic loops can require multiple LLM round-trips and retries per attempt.
	timeout := 2*time.Minute + time.Duration(depth)*90*time.Second
	if timeout < 5*time.Minute {
		return 5 * time.Minute
	}
	if timeout > 15*time.Minute {
		return 15 * time.Minute
	}
	return timeout
}

// extractCommand finds the successful exploit command from the history block.
func extractCommand(output string) string {
	for _, entry := range parseExploitHistoryEntries(output) {
		if entry.Result != "SUCCESS" {
			continue
		}
		header := entry.Header
		colon := strings.Index(header, ":")
		if colon == -1 {
			continue
		}
		return strings.TrimSpace(header[colon+1:])
	}
	return ""
}

// containerRemoveForce returns options that force-remove a container.
func containerRemoveForce() container.RemoveOptions {
	return container.RemoveOptions{Force: true}
}

// containerStartOpts returns default container start options.
func containerStartOpts() container.StartOptions {
	return container.StartOptions{}
}

// execCommand runs a command inside a container as the given user
// and returns the combined stdout+stderr output.
func execCommand(ctx context.Context, cli *client.Client, containerID, user string, cmd []string) (string, error) {
	execID, err := cli.ContainerExecCreate(ctx, containerID, container.ExecOptions{
		User:         user,
		Cmd:          cmd,
		AttachStdout: true,
		AttachStderr: true,
	})
	if err != nil {
		return "", err
	}

	resp, err := cli.ContainerExecAttach(ctx, execID.ID, container.ExecAttachOptions{})
	if err != nil {
		return "", err
	}
	defer resp.Close()

	var out bytes.Buffer
	if _, err := stdcopy.StdCopy(&out, &out, resp.Reader); err != nil {
		return "", err
	}

	inspect, err := cli.ContainerExecInspect(ctx, execID.ID)
	if err != nil {
		return out.String(), err
	}
	if inspect.ExitCode != 0 {
		return out.String(), fmt.Errorf("exited %d", inspect.ExitCode)
	}
	return out.String(), nil
}
