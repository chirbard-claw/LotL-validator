package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"
)

const ubuntuImage = "ubuntu:22.04"

// binaryPackageAliases maps binary names that don't match their apt package name.
// These fail apt-cache show <binary> even though the binary is installable via apt.
var binaryPackageAliases = map[string]string{
	"vi":       "vim",
	"view":     "vim",
	"rview":    "vim",
	"rvim":     "vim",
	"vimdiff":  "vim",
	"ex":       "vim",
	"cowthink": "cowsay",
}

// vendorRepoRequired lists binaries that need a vendor apt repo not included
// in the default ubuntu:22.04 sources. Pre-classified without Docker.
var vendorRepoRequired = map[string]needsSetupEntry{
	"gcloud": {
		InstallVia: "apt_source",
		AptPackage: "google-cloud-cli",
		Notes:      "needs Google Cloud apt repo: https://packages.cloud.google.com/apt",
	},
	"kubectl": {
		InstallVia: "apt_source",
		AptPackage: "kubectl",
		Notes:      "needs Kubernetes apt repo: https://pkgs.k8s.io",
	},
	"terraform": {
		InstallVia: "apt_source",
		AptPackage: "terraform",
		Notes:      "needs HashiCorp apt repo: https://apt.releases.hashicorp.com",
	},
	"pwsh": {
		InstallVia: "apt_source",
		AptPackage: "powershell",
		Notes:      "needs Microsoft apt repo: https://packages.microsoft.com/ubuntu/22.04/prod",
	},
	"msfconsole": {
		InstallVia: "apt_source",
		AptPackage: "metasploit-framework",
		Notes:      "needs rapid7 installer: https://apt.rapid7.com",
	},
}

type datasetEntry struct {
	Binary           string `json:"binary"`
	FunctionCategory string `json:"function_category"`
}

type availableEntry struct {
	Binary     string
	AptPackage string
}

type needsSetupEntry struct {
	Binary     string
	InstallVia string // "apt_source" | "snap"
	AptPackage string // for apt_source entries
	SnapName   string // for snap entries (if different from binary)
	Notes      string
}

type execResult struct {
	Output   string
	ExitCode int
}

// checkState holds accumulated results so the output file can be flushed at any point.
type checkState struct {
	AptInstallable []availableEntry
	NeedsSetup     []needsSetupEntry
	Unavailable    []string
	outPath        string
}

func (s *checkState) addAptInstallable(binary, pkg string) {
	s.AptInstallable = append(s.AptInstallable, availableEntry{Binary: binary, AptPackage: pkg})
	s.flush()
}

func (s *checkState) addNeedsSetup(entry needsSetupEntry) {
	s.NeedsSetup = append(s.NeedsSetup, entry)
	s.flush()
}

func (s *checkState) addUnavailable(binary string) {
	s.Unavailable = append(s.Unavailable, binary)
	s.flush()
}

// moveToNeedsSetup removes binary from Unavailable and adds it to NeedsSetup.
// Used during the post-Docker Snapcraft pass.
func (s *checkState) moveToNeedsSetup(binary string, entry needsSetupEntry) {
	filtered := s.Unavailable[:0]
	for _, b := range s.Unavailable {
		if b != binary {
			filtered = append(filtered, b)
		}
	}
	s.Unavailable = filtered
	s.NeedsSetup = append(s.NeedsSetup, entry)
	s.flush()
}

// flush writes the current state to disk, sorted. Called after every binary so
// a partial result is always on disk — safe to interrupt at any time.
func (s *checkState) flush() {
	installable := make([]availableEntry, len(s.AptInstallable))
	copy(installable, s.AptInstallable)
	sort.Slice(installable, func(i, j int) bool { return installable[i].Binary < installable[j].Binary })

	needsSetup := make([]needsSetupEntry, len(s.NeedsSetup))
	copy(needsSetup, s.NeedsSetup)
	sort.Slice(needsSetup, func(i, j int) bool { return needsSetup[i].Binary < needsSetup[j].Binary })

	unavail := make([]string, len(s.Unavailable))
	copy(unavail, s.Unavailable)
	sort.Strings(unavail)

	if err := writeYAML(s.outPath, installable, needsSetup, unavail); err != nil {
		log.Fatalf("❌ Cannot write progress to %q: %v\n    (check the path is correct and the directory exists)", s.outPath, err)
	}
}

func main() {
	jsonPath := flag.String("json", "../rawJson/gtfobins_rag_dataset.json", "Path to gtfobins_rag_dataset.json")
	outPath := flag.String("out", "../docs/apt-categories.yaml", "Path to write apt categories YAML")
	flag.Parse()

	ctx := context.Background()
	if err := run(ctx, *jsonPath, *outPath); err != nil {
		log.Fatalf("❌ %v", err)
	}
}

//nolint:gocognit // This orchestrator intentionally keeps multi-phase checks in one flow.
func run(ctx context.Context, jsonPath, outPath string) error {
	binaries, err := loadSudoBinaries(jsonPath)
	if err != nil {
		return fmt.Errorf("load sudo binaries: %w", err)
	}
	fmt.Printf("📦 Loaded %d unique sudo binaries from dataset\n", len(binaries))

	// Phase 1: pre-classify vendor-repo packages (no Docker needed).
	state := &checkState{outPath: outPath}
	var dockerBinaries []string
	for _, binary := range binaries {
		if entry, ok := vendorRepoRequired[binary]; ok {
			entry.Binary = binary
			state.addNeedsSetup(entry)
		} else {
			dockerBinaries = append(dockerBinaries, binary)
		}
	}
	if vendorCount := len(binaries) - len(dockerBinaries); vendorCount > 0 {
		fmt.Printf("📋 Pre-classified %d vendor-repo packages as needs_setup\n\n", vendorCount)
	}

	// Phase 2: Docker apt checks for remaining binaries.
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return fmt.Errorf("create Docker client: %w", err)
	}
	defer func() { _ = cli.Close() }()

	if _, err := cli.Ping(ctx); err != nil {
		return fmt.Errorf("docker daemon is unavailable (is Docker running?): %w", err)
	}
	fmt.Println("✅ Docker daemon reachable")

	if err := pullImage(ctx, cli); err != nil {
		return fmt.Errorf("prepare image: %w", err)
	}

	containerName := fmt.Sprintf("apt-checker-%d", time.Now().UnixNano())
	containerID, err := createContainer(ctx, cli, containerName)
	if err != nil {
		return fmt.Errorf("create container: %w", err)
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := cli.ContainerRemove(cleanupCtx, containerID, container.RemoveOptions{Force: true}); err != nil {
			log.Printf("⚠️  Failed to remove container %s: %v", containerID[:12], err)
			return
		}
		fmt.Printf("🧹 Container %s removed\n", containerID[:12])
	}()

	if err := cli.ContainerStart(ctx, containerID, container.StartOptions{}); err != nil {
		return fmt.Errorf("start container: %w", err)
	}
	fmt.Printf("🐳 Container %s started\n", containerID[:12])

	if err := prepareAptTools(ctx, cli, containerID); err != nil {
		return fmt.Errorf("prepare apt tooling: %w", err)
	}

	total := len(dockerBinaries)
	startTime := time.Now()
	fmt.Printf("\n🔍 Checking %d binaries via apt...\n\n", total)

	for i, binary := range dockerBinaries {
		num := i + 1

		// Use corrected package name for known aliases (e.g. vi → vim).
		lookupPkg := binary
		if corrected, ok := binaryPackageAliases[binary]; ok {
			lookupPkg = corrected
		}

		aptPackage, found, checkErr := checkBinary(ctx, cli, containerID, binary, lookupPkg)

		elapsed := time.Since(startTime)
		eta := ""
		if i > 0 {
			avgPerBinary := elapsed / time.Duration(i)
			remaining := avgPerBinary * time.Duration(total-num)
			eta = fmt.Sprintf(" | ETA %s", remaining.Round(time.Second))
		}
		pct := num * 100 / total

		switch {
		case checkErr != nil:
			fmt.Printf("[%3d/%d] %-30s ⚠️  warning: %v\n", num, total, binary, checkErr)
			state.addUnavailable(binary)
		case found:
			label := binary
			if aptPackage != binary {
				label = fmt.Sprintf("%s → %s", binary, aptPackage)
			}
			fmt.Printf("[%3d/%d] %-30s ✅ %s\n", num, total, binary, label)
			state.addAptInstallable(binary, aptPackage)
		default:
			fmt.Printf("[%3d/%d] %-30s ❌ not in apt\n", num, total, binary)
			state.addUnavailable(binary)
		}

		if num%25 == 0 || num == total {
			fmt.Printf("         ── %d%% done (%d/%d) | ✅ %d apt_installable | ❌ %d not found%s\n\n",
				pct, num, total, len(state.AptInstallable), len(state.Unavailable), eta)
		}
	}

	// Phase 3: Snapcraft check for remaining unavailable binaries.
	if len(state.Unavailable) > 0 {
		fmt.Printf("\n🔍 Checking %d remaining binaries against Snapcraft...\n", len(state.Unavailable))
		// Snapshot the list before modifying it inside the loop.
		toCheck := make([]string, len(state.Unavailable))
		copy(toCheck, state.Unavailable)

		for _, binary := range toCheck {
			snapName, found := checkSnap(ctx, binary)
			if found {
				fmt.Printf("  %-30s ✅ snap:%s\n", binary, snapName)
				state.moveToNeedsSetup(binary, needsSetupEntry{
					Binary:     binary,
					InstallVia: "snap",
					SnapName:   snapName,
					Notes:      "snap install " + snapName,
				})
			} else {
				fmt.Printf("  %-30s ❌ no snap\n", binary)
			}
		}
	}

	fmt.Printf("\n✅ apt_installable: %d\n", len(state.AptInstallable))
	fmt.Printf("🔧 needs_setup:     %d\n", len(state.NeedsSetup))
	fmt.Printf("❌ unavailable:     %d\n", len(state.Unavailable))
	fmt.Printf("📄 Written to %s\n", outPath)

	return nil
}

func loadSudoBinaries(jsonPath string) ([]string, error) {
	if _, err := os.Stat(jsonPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("dataset file not found at %q (hint: pass -json with the correct path)", jsonPath)
		}
		return nil, fmt.Errorf("stat dataset file: %w", err)
	}

	f, err := os.Open(jsonPath)
	if err != nil {
		return nil, fmt.Errorf("open dataset file: %w", err)
	}
	defer func() { _ = f.Close() }()

	var entries []datasetEntry
	if err := json.NewDecoder(f).Decode(&entries); err != nil {
		return nil, fmt.Errorf("decode JSON: %w", err)
	}

	unique := make(map[string]struct{})
	for _, e := range entries {
		if e.FunctionCategory == "sudo" && strings.TrimSpace(e.Binary) != "" {
			unique[strings.TrimSpace(e.Binary)] = struct{}{}
		}
	}

	binaries := make([]string, 0, len(unique))
	for b := range unique {
		binaries = append(binaries, b)
	}
	sort.Strings(binaries)

	if len(binaries) == 0 {
		return nil, fmt.Errorf("no sudo binaries found in %q", jsonPath)
	}
	return binaries, nil
}

func pullImage(ctx context.Context, cli *client.Client) error {
	fmt.Printf("🔧 Pulling %s (skipped if already local)...", ubuntuImage)
	reader, err := cli.ImagePull(ctx, ubuntuImage, image.PullOptions{})
	if err != nil {
		return fmt.Errorf("pull %s: %w", ubuntuImage, err)
	}
	defer func() { _ = reader.Close() }()
	if _, err := io.Copy(io.Discard, reader); err != nil {
		return fmt.Errorf("consume pull output: %w", err)
	}
	fmt.Println(" done")
	return nil
}

func createContainer(ctx context.Context, cli *client.Client, name string) (string, error) {
	resp, err := cli.ContainerCreate(ctx,
		&container.Config{
			Image: ubuntuImage,
			Cmd:   []string{"tail", "-f", "/dev/null"},
		},
		nil, nil, nil, name)
	if err != nil {
		return "", fmt.Errorf("create container %q: %w", name, err)
	}
	return resp.ID, nil
}

// prepareAptTools runs the three bootstrap steps inside the container,
// logging each step as it starts so long pauses are visible.
func prepareAptTools(ctx context.Context, cli *client.Client, containerID string) error {
	steps := []struct {
		label string
		cmd   []string
		note  string
	}{
		{"apt-get update", []string{"apt-get", "update", "-qq"}, ""},
		{"apt-get install apt-file", []string{"bash", "-c", "DEBIAN_FRONTEND=noninteractive apt-get install -y apt-file"}, ""},
		{"apt-file update", []string{"apt-file", "update"}, " (downloads package index — may take a minute)"},
	}

	for i, step := range steps {
		fmt.Printf("🔧 [%d/%d] %s%s...", i+1, len(steps), step.label, step.note)
		res, err := execInContainer(ctx, cli, containerID, "root", step.cmd)
		if err != nil {
			fmt.Println(" ❌")
			return fmt.Errorf("step %q: %w", step.label, err)
		}
		if res.ExitCode != 0 {
			fmt.Println(" ❌")
			return fmt.Errorf("step %q exited %d: %s", step.label, res.ExitCode, strings.TrimSpace(res.Output))
		}
		fmt.Println(" done")
	}
	fmt.Println("✅ apt tooling ready")
	return nil
}

// checkBinary checks whether binary is installable via apt.
// lookupPkg may differ from binary for known aliases (e.g. "vi" → "vim").
// Falls back to apt-file search only for non-alias binaries.
func checkBinary(ctx context.Context, cli *client.Client, containerID, binary, lookupPkg string) (string, bool, error) {
	showRes, err := execInContainer(ctx, cli, containerID, "root", []string{"apt-cache", "show", lookupPkg})
	if err != nil {
		return "", false, fmt.Errorf("apt-cache show: %w", err)
	}
	if showRes.ExitCode == 0 {
		return lookupPkg, true, nil
	}

	// apt-file fallback only for non-alias binaries; aliases use a known package name.
	if lookupPkg == binary {
		searchRes, err := execInContainer(ctx, cli, containerID, "root", []string{"apt-file", "search", "bin/" + binary})
		if err != nil {
			return "", false, fmt.Errorf("apt-file search: %w", err)
		}
		if pkg, ok := parseAptFileMatch(binary, searchRes.Output); ok {
			return pkg, true, nil
		}
		if searchRes.ExitCode > 1 {
			return "", false, fmt.Errorf("apt-file search exited %d", searchRes.ExitCode)
		}
	}

	return "", false, nil
}

func parseAptFileMatch(binary, output string) (string, bool) {
	suffix := "/" + binary
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		pkg := strings.TrimSpace(parts[0])
		path := strings.TrimSpace(parts[1])
		if pkg != "" && strings.HasSuffix(path, suffix) {
			return pkg, true
		}
	}
	return "", false
}

// snapcraftResult is the subset of the Snapcraft v2 API response we care about.
type snapcraftResult struct {
	Results []struct {
		Snap struct {
			Name string `json:"name"`
		} `json:"snap"`
	} `json:"results"`
}

var snapHTTPClient = &http.Client{Timeout: 10 * time.Second}

// checkSnap queries the Snapcraft store API for an exact name match.
// Returns the snap name and true if found, or empty string and false otherwise.
func checkSnap(ctx context.Context, binary string) (string, bool) {
	apiURL := "https://api.snapcraft.io/v2/snaps/find?q=" + url.QueryEscape(binary)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("Snap-Device-Series", "16")

	resp, err := snapHTTPClient.Do(req)
	if err != nil {
		return "", false
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", false
	}

	var result snapcraftResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", false
	}

	for _, r := range result.Results {
		if r.Snap.Name == binary {
			return binary, true
		}
	}
	return "", false
}

func writeYAML(outPath string, installable []availableEntry, needsSetup []needsSetupEntry, unavailable []string) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}

	var b strings.Builder
	b.WriteString("# apt-categories.yaml\n")
	b.WriteString("# Generated by cmd/apt-checker against ubuntu:22.04.\n")
	b.WriteString("# Re-run: cd go-docker-validator && go run ./cmd/apt-checker\n")
	b.WriteString("# Regenerate when switching base image or adding new GTFOBins entries.\n\n")

	b.WriteString("# apt_installable: binary is in Ubuntu 22.04 default apt repos.\n")
	b.WriteString("# One 'apt-get install <apt_package>' is enough; no extra sources needed.\n")
	b.WriteString("apt_installable:\n")
	for _, e := range installable {
		_, _ = fmt.Fprintf(&b, "  - binary: %s\n", yamlScalar(e.Binary))
		_, _ = fmt.Fprintf(&b, "    apt_package: %s\n", yamlScalar(e.AptPackage))
	}
	b.WriteString("\n")

	b.WriteString("# needs_setup: binary requires extra container setup before install.\n")
	b.WriteString("# install_via: apt_source → add a vendor apt repo first.\n")
	b.WriteString("# install_via: snap       → install via snap (snapd required).\n")
	b.WriteString("needs_setup:\n")
	for _, e := range needsSetup {
		_, _ = fmt.Fprintf(&b, "  - binary: %s\n", yamlScalar(e.Binary))
		_, _ = fmt.Fprintf(&b, "    install_via: %s\n", yamlScalar(e.InstallVia))
		if e.AptPackage != "" {
			_, _ = fmt.Fprintf(&b, "    apt_package: %s\n", yamlScalar(e.AptPackage))
		}
		if e.SnapName != "" && e.SnapName != e.Binary {
			_, _ = fmt.Fprintf(&b, "    snap_name: %s\n", yamlScalar(e.SnapName))
		}
		if e.Notes != "" {
			_, _ = fmt.Fprintf(&b, "    notes: %s\n", yamlScalar(e.Notes))
		}
	}
	b.WriteString("\n")

	b.WriteString("# unavailable: no known apt or snap source for ubuntu:22.04.\n")
	b.WriteString("unavailable:\n")
	for _, bin := range unavailable {
		_, _ = fmt.Fprintf(&b, "  - binary: %s\n", yamlScalar(bin))
	}

	return os.WriteFile(outPath, []byte(b.String()), 0o644)
}

func yamlScalar(v string) string {
	if v == "" {
		return `""`
	}
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '_', r == '-', r == '+':
		default:
			return "'" + strings.ReplaceAll(v, "'", "''") + "'"
		}
	}
	return v
}

func execInContainer(ctx context.Context, cli *client.Client, containerID, user string, cmd []string) (execResult, error) {
	execID, err := cli.ContainerExecCreate(ctx, containerID, container.ExecOptions{
		User:         user,
		Cmd:          cmd,
		AttachStdout: true,
		AttachStderr: true,
	})
	if err != nil {
		return execResult{}, fmt.Errorf("create exec: %w", err)
	}

	resp, err := cli.ContainerExecAttach(ctx, execID.ID, container.ExecAttachOptions{})
	if err != nil {
		return execResult{}, fmt.Errorf("attach exec: %w", err)
	}
	defer resp.Close()

	var out bytes.Buffer
	if _, err := stdcopy.StdCopy(&out, &out, resp.Reader); err != nil {
		return execResult{}, fmt.Errorf("read exec output: %w", err)
	}

	inspect, err := cli.ContainerExecInspect(ctx, execID.ID)
	if err != nil {
		return execResult{}, fmt.Errorf("inspect exec: %w", err)
	}

	return execResult{Output: out.String(), ExitCode: inspect.ExitCode}, nil
}
