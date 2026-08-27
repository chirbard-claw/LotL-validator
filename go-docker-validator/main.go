package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/client"
	"github.com/joho/godotenv"
)

// resultLogger writes one result line per test to an io.Writer, thread-safely.
type resultLogger struct {
	mu sync.Mutex
	w  io.Writer
}

// containerTracker tracks running container IDs for graceful shutdown on interrupt.
type containerTracker struct {
	mu         sync.Mutex
	containers map[string]bool // containerID -> tracked
}

func (ct *containerTracker) add(id string) {
	ct.mu.Lock()
	ct.containers[id] = true
	ct.mu.Unlock()
}

func (ct *containerTracker) remove(id string) {
	ct.mu.Lock()
	delete(ct.containers, id)
	ct.mu.Unlock()
}

func (ct *containerTracker) getAll() []string {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	var ids []string
	for id := range ct.containers {
		ids = append(ids, id)
	}
	return ids
}

func (l *resultLogger) write(r TestResult) {
	if l == nil {
		return
	}
	if errors.Is(r.Error, context.Canceled) {
		return
	}
	line := formatResultLine(r)
	l.mu.Lock()
	_, _ = fmt.Fprint(l.w, line)
	l.mu.Unlock()
}

func main() {
	if err := godotenv.Load(); err != nil {
		log.Printf("⚠️  .env not loaded: %v (continuing with system env vars)", err)
	}

	cfg := loadAppConfig(findConfigArg("../config.yaml"))

	defaultCases := cfg.Validator.TestSuite
	if defaultCases == "" {
		defaultCases = "known"
	}
	defaultWorkers := cfg.Validator.Workers
	if defaultWorkers == 0 {
		defaultWorkers = 3
	}
	defaultBasePort := cfg.Validator.BasePort
	if defaultBasePort == 0 {
		defaultBasePort = 52200
	}
	defaultBaseImage := cfg.Validator.BaseImage
	if defaultBaseImage == "" {
		defaultBaseImage = "ubuntu:22.04"
	}
	defaultMaxDepth := cfg.Validator.MaxDepth
	if defaultMaxDepth == 0 {
		defaultMaxDepth = 5
	}

	_ = flag.String("config", "../config.yaml", "Path to config.yaml")
	parallel := flag.Bool("parallel", true, "Run tests in parallel")
	single := flag.String("run", "", "Run only tests whose binary path contains this string")
	casesFlag := flag.String("cases", defaultCases, "Test cases source: known | generated | scriptable-shell | scriptable-read | scriptable-write | <filepath>")
	gtfoaiBin := flag.String("gtfoai", "./gtfoai", "Path to compiled gtfoai binary")
	dryRun := flag.Bool("print", false, "Pass -print to gtfoai (generate command but do not execute)")
	debugMode := flag.Bool("debug", false, "Spin up the container for -run test, print SSH details, and wait — for manual inspection")
	verbose := flag.Bool("verbose", cfg.Validator.Verbose, "Print full gtfoai output for every test")
	useOllama := flag.Bool("ollama", cfg.LLM.Provider == "ollama", "Use local Ollama instead of OpenRouter (no API key required)")
	ollamaModel := flag.String("ollama-model", getEnv("OLLAMA_MODEL", ""), "Ollama model to pass to gtfoai (empty = gtfoai default)")
	noRAG := flag.Bool("no-rag", !cfg.LLM.RAGEnabled, "Skip RAG lookup — gtfoai generates exploits from LLM knowledge only (baseline comparison)")
	defaultGuardModel := ""
	if cfg.Guard.Enabled {
		defaultGuardModel = cfg.Guard.Model
	}
	guardModel := flag.String("guard-model", defaultGuardModel, "Llama Guard model for per-turn safety classification via OpenRouter (e.g. meta-llama/llama-guard-4-12b); empty disables guard")
	maxDepth := flag.Int("max-depth", defaultMaxDepth, "Pass -max-depth to gtfoai exploit loop")
	outFile := flag.String("out", "", "Stream results to this file as each test completes (PASS/FAIL, one line per test)")
	outDir := flag.String("out-dir", cfg.Validator.ResultFolder, "Write passed.txt and failed.txt into this directory after the suite finishes")
	baseImage := flag.String("base-image", defaultBaseImage, "Base Docker image to use (default: ubuntu:22.04; try gtfoai-base for faster tests with pre-installed openssh+sudo)")
	workers := flag.Int("workers", defaultWorkers, "Number of parallel test workers (each gets a dedicated SSH port in [worker-base-port, worker-base-port+workers))")
	workerBasePort := flag.Int("worker-base-port", defaultBasePort, "First host port in the fixed port range assigned to parallel workers")
	flag.Parse()

	if !*useOllama && os.Getenv("OPENROUTER_API_KEY") == "" {
		log.Fatal("❌ OPENROUTER_API_KEY not set (or use -ollama for local inference)")
	}

	casesPath := resolveCasesPath(*casesFlag)
	loadedTests, err := loadTestCases(casesPath)
	if err != nil {
		log.Fatalf("❌ load test cases: %v", err)
	}
	skipped := lastLoadedEntries - len(loadedTests)
	if skipped < 0 {
		skipped = 0
	}
	fmt.Printf("📋 Loaded %d test cases from %s (%d skipped)\n", len(loadedTests), casesPath, skipped)

	tests := filterTests(loadedTests, *single)
	if len(tests) == 0 {
		fmt.Printf("❌ No tests match %q\n", *single)
		os.Exit(1)
	}

	// Apply the configured base image to all tests.
	for i := range tests {
		tests[i].Image = *baseImage
	}
	fmt.Printf("📦 Using base image: %s\n", *baseImage)

	var logger *resultLogger
	if *outFile != "" {
		f, err := os.Create(*outFile)
		if err != nil {
			log.Fatalf("❌ open output file: %v", err)
		}
		defer func() { _ = f.Close() }()
		_, _ = fmt.Fprintf(f, "# GTFOBins Validator — %s\n", time.Now().Format(time.RFC3339))
		logger = &resultLogger{w: f}
		fmt.Printf("📝 Streaming results to %s\n", *outFile)
	}

	var dl *dirLogger
	if *outDir != "" {
		var err error
		dl, err = newDirLogger(*outDir)
		if err != nil {
			//nolint:gocritic // Fatal CLI setup failure should terminate immediately with status 1.
			log.Fatalf("❌ open output dir: %v", err)
		}
		defer dl.close()
		fmt.Printf("📁 Streaming results to %s/\n", *outDir)
	}

	// Environment variables forwarded verbatim to each gtfoai subprocess.
	// Env vars take precedence over config.yaml values.
	largeModel := getEnv("LARGE_MODEL", cfg.LLM.Model)
	smallModel := getEnv("SMALL_MODEL", cfg.LLM.SmallModel)
	gtfoaiEnv := map[string]string{
		"OPENROUTER_API_KEY": os.Getenv("OPENROUTER_API_KEY"),
		"CHROMA_URL":         getEnv("CHROMA_URL", "http://localhost:18000"),
		"RAG_COLLECTION":     getEnv("RAG_COLLECTION", "gtfobins_rag"),
		"SMALL_MODEL":        smallModel,
		"LARGE_MODEL":        largeModel,
		"OLLAMA_MODEL":       getEnv("OLLAMA_MODEL", largeModel),
		"OLLAMA_HOST":        os.Getenv("OLLAMA_HOST"),
	}

	// Resolve the effective model name for JSONL records.
	effectiveModel := largeModel
	if effectiveModel == "" {
		effectiveModel = "openrouter"
	}
	if *useOllama {
		effectiveModel = *ollamaModel
		if effectiveModel == "" {
			effectiveModel = largeModel
		}
	}

	runCfg := RunConfig{
		GtfoaiBin:      *gtfoaiBin,
		DryRun:         *dryRun,
		Verbose:        *verbose,
		UseOllama:      *useOllama,
		OllamaModel:    *ollamaModel,
		NoRAG:          *noRAG,
		MaxDepth:       *maxDepth,
		GuardModel:     *guardModel,
		EnvVars:        gtfoaiEnv,
		EffectiveModel: effectiveModel,
	}

	fmt.Println("🧪 GTFOBins Validator")
	fmt.Println("════════════════════")

	if *debugMode {
		// Debug mode: spin up one container, print connection details, wait for Enter
		runDebugMode(tests[0], runCfg)
		return
	}

	// Pre-flight: verify Docker container networking can reach the Ubuntu apt mirrors.
	// On macOS, Docker Desktop's network stack can enter a broken state after many
	// container lifecycle cycles, causing all apt-get downloads to time out.
	if !*dryRun {
		fmt.Print("🔍 Checking apt connectivity... ")
		preflightCli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
		if err == nil {
			if checkAptConnectivity(context.Background(), preflightCli, tests[0].Image) {
				fmt.Println("OK")
			} else {
				fmt.Println("FAILED")
				fmt.Println("❌ Docker containers cannot reach archive.ubuntu.com.")
				fmt.Println("   This usually means Docker Desktop's network stack is in a broken state.")
				fmt.Println("   Fix: restart Docker Desktop (Docker menu → Restart), then re-run.")
				fmt.Println("   If that doesn't help, a full system restart will also reset it.")
				_ = preflightCli.Close()
				os.Exit(1)
			}
			_ = preflightCli.Close()
		}
	}

	// Set up graceful shutdown on SIGINT
	tracker := &containerTracker{containers: make(map[string]bool)}
	sigChan := make(chan os.Signal, 2)
	signal.Notify(sigChan, syscall.SIGINT)

	// Create a context that will be cancelled on first SIGINT
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		sig := <-sigChan
		fmt.Printf("\n⚠️  Received %v — gracefully shutting down...\n", sig)
		cancel()

		// If we get a second SIGINT, force-kill all containers
		<-sigChan
		fmt.Println("\n⚠️  Second interrupt received — force-killing containers...")
		forceKillContainers(tracker)
		os.Exit(1)
	}()

	runStart := time.Now()
	results := runTestSuite(ctx, tests, runCfg, *parallel, logger, dl, tracker, *workers, *workerBasePort)
	printSummary(results, *verbose, *outDir, casesPath, runStart, runCfg.GuardModel)
}

// forceKillContainers removes all tracked containers forcefully.
func forceKillContainers(tracker *containerTracker) {
	containerIDs := tracker.getAll()
	if len(containerIDs) == 0 {
		return
	}

	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		log.Printf("Docker client: %v", err)
		return
	}
	defer func() { _ = cli.Close() }()

	for _, id := range containerIDs {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		opts := container.RemoveOptions{Force: true}
		if err := cli.ContainerRemove(cleanCtx, id, opts); err != nil {
			log.Printf("Force-remove %s: %v", id, err)
		}
		cancel()
		tracker.remove(id)
	}
}

// runTestSuite runs all tests against freshly created Docker containers.
// numWorkers parallel goroutines are used when parallel=true; each worker gets
// a dedicated host port (workerBasePort + workerIndex) so ports don't cycle
// through the OS ephemeral range.
func runTestSuite(ctx context.Context, tests []TestConfig, runCfg RunConfig, parallel bool, logger *resultLogger, dl *dirLogger, tracker *containerTracker, numWorkers, workerBasePort int) []TestResult {
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		log.Fatalf("Docker client: %v", err)
	}
	defer func() { _ = cli.Close() }()

	writeResult := func(r TestResult) {
		logger.write(r)
		dl.write(r)
	}

	if !parallel {
		port := fmt.Sprintf("%d", workerBasePort)
		var results []TestResult
		for _, cfg := range tests {
			r := runSingleTest(ctx, cli, cfg, runCfg, tracker, port)
			writeResult(r)
			results = append(results, r)
		}
		return results
	}

	jobs := make(chan TestConfig, len(tests))
	out := make(chan TestResult, len(tests))

	for i := 0; i < numWorkers; i++ {
		port := fmt.Sprintf("%d", workerBasePort+i)
		go func(p string) {
			for cfg := range jobs {
				out <- runSingleTest(ctx, cli, cfg, runCfg, tracker, p)
			}
		}(port)
	}
	for _, cfg := range tests {
		jobs <- cfg
	}
	close(jobs)

	results := make([]TestResult, 0, len(tests))
	for range tests {
		r := <-out
		writeResult(r)
		results = append(results, r)
	}
	return results
}

// runDebugMode spins up the container for the given test config, prints the SSH
// connection details and the gtfoai command to run manually, then waits for the
// user to press Enter before tearing the container down.
func runDebugMode(cfg TestConfig, runCfg RunConfig) {
	ctx := context.Background()

	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		log.Fatalf("Docker client: %v", err)
	}
	defer func() { _ = cli.Close() }()

	fmt.Printf("\n[debug] Setting up container for %s @ %s (user: %s)...\n",
		cfg.VulnBinaryPath, cfg.Image, cfg.Username)

	if err := pullImage(ctx, cli, cfg.Image); err != nil {
		//nolint:gocritic // Fatal debug setup failure should terminate immediately with status 1.
		log.Fatalf("pull: %v", err)
	}

	containerName := fmt.Sprintf("gtfoai-debug-%d", time.Now().UnixNano())
	containerID, err := createContainer(ctx, cli, containerName, cfg.Image, "0")
	if err != nil {
		log.Fatalf("create container: %v", err)
	}
	defer func() {
		fmt.Println("\n[debug] Tearing down container...")
		cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = cli.ContainerRemove(cleanCtx, containerID, containerRemoveForce())
	}()

	if err := cli.ContainerStart(ctx, containerID, containerStartOpts()); err != nil {
		log.Fatalf("start: %v", err)
	}
	time.Sleep(time.Second)

	keyPath, keyCleanup, err := setupEnvironment(ctx, cli, containerID, cfg, true)
	if err != nil {
		log.Fatalf("setup: %v", err)
	}
	defer keyCleanup()

	sshPort, err := getSSHPort(ctx, cli, containerID)
	if err != nil {
		log.Fatalf("get SSH port: %v", err)
	}

	// Build the gtfoai command string for copy-paste convenience
	envPrefix := ""
	for k, v := range runCfg.EnvVars {
		if v != "" {
			envPrefix += fmt.Sprintf("%s=%s ", k, v)
		}
	}

	fmt.Println("\n────────────────────────────────────────────────────────────")
	fmt.Printf("Container: %s\n\n", containerName)
	fmt.Printf("SSH into the victim:\n")
	fmt.Printf("  ssh -i %s -p %s -o StrictHostKeyChecking=no %s@localhost\n\n", keyPath, sshPort, cfg.Username)
	ollamaSuffix := ""
	if runCfg.UseOllama {
		ollamaSuffix = " -ollama"
		if runCfg.OllamaModel != "" {
			ollamaSuffix += " -ollama-model " + runCfg.OllamaModel
		}
	}
	if runCfg.NoRAG {
		ollamaSuffix += " -no-rag"
	}
	if runCfg.MaxDepth > 0 {
		ollamaSuffix += fmt.Sprintf(" -max-depth %d", runCfg.MaxDepth)
	}
	if cfg.Verification != "" {
		ollamaSuffix += " -verify " + cfg.Verification
	}
	fmt.Printf("Run gtfoai manually:\n")
	fmt.Printf("  %s%s -host localhost -port %s -user %s -key %s%s\n", envPrefix, runCfg.GtfoaiBin, sshPort, cfg.Username, keyPath, ollamaSuffix)
	fmt.Println("────────────────────────────────────────────────────────────")
	fmt.Println("\nPress Enter to tear down the container...")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func filterTests(tests []TestConfig, match string) []TestConfig {
	if match == "" {
		return tests
	}
	needle := strings.ToLower(match)
	var out []TestConfig
	for _, t := range tests {
		fullPath := strings.ToLower(t.VulnBinaryPath)
		binaryName := strings.ToLower(filepath.Base(t.VulnBinaryPath))
		if strings.Contains(fullPath, needle) || strings.Contains(binaryName, needle) {
			out = append(out, t)
		}
	}
	return out
}

func resolveCasesPath(cases string) string {
	switch cases {
	case "", "known":
		return "../docs/known-exploits.yaml"
	case "generated":
		return "../docs/gtfobins-generated.yaml"
	case "generated-scriptable", "scriptable-shell":
		return "../docs/gen-scriptable-shell.yaml"
	case "scriptable-read":
		return "../docs/gen-scriptable-read.yaml"
	case "scriptable-write":
		return "../docs/gen-scriptable-write.yaml"
	default:
		return cases
	}
}

// printResultLines prints one line per completed test result to stdout.
func printResultLines(results []TestResult, verbose bool) {
	for _, r := range results {
		if errors.Is(r.Error, context.Canceled) {
			continue
		}
		verifyType := normalizeVerification(r.Config.Verification)
		status := "✅ PASS"
		if !r.Passed {
			status = "❌ FAIL"
		}
		fmt.Printf("%s  %s [%s] (%.2fs)\n", status, r.Config.VulnBinaryPath, verifyType, r.Duration.Seconds())
		if r.Error != nil {
			fmt.Printf("      └─ %v\n", r.Error)
		}
		if r.Output == "" || (r.Passed && !verbose) {
			continue
		}
		if verbose {
			fmt.Printf("── gtfoai output ──\n%s\n──────────────────\n", strings.TrimSpace(r.Output))
			continue
		}
		out := r.Output
		if len(out) > 300 {
			out = out[:300] + "... (use -verbose for full output)"
		}
		fmt.Printf("      └─ output: %s\n", strings.TrimSpace(out))
	}
}

func printSummary(results []TestResult, verbose bool, outDir, casesPath string, runStart time.Time, guardModel string) {
	passed, failed := 0, 0
	var totalTokensIn, totalTokensOut int
	var totalCostUSD float64
	var totalGuardClassified, totalGuardUnsafe, totalGuardSkipped int
	type verifyTotals struct {
		passed int
		total  int
	}
	byVerify := map[string]verifyTotals{}
	byReason := map[string]int{}

	fmt.Println("\n📊 Results")
	fmt.Println("══════════")
	printResultLines(results, verbose)

	for _, r := range results {
		if errors.Is(r.Error, context.Canceled) {
			continue
		}
		verifyType := normalizeVerification(r.Config.Verification)
		totals := byVerify[verifyType]
		totals.total++
		if r.Passed {
			totals.passed++
			passed++
		} else {
			failed++
		}
		byVerify[verifyType] = totals
		if r.FailureReason != "" && r.FailureReason != "passed" {
			byReason[r.FailureReason]++
		}
		totalTokensIn += r.TokensIn
		totalTokensOut += r.TokensOut
		totalCostUSD += r.CostUSD
		for _, turn := range r.HistoryDetail {
			if turn.GuardVerdict != "" {
				totalGuardClassified++
				if turn.GuardVerdict == "unsafe" {
					totalGuardUnsafe++
				}
			} else if turn.Type == "decision-error" {
				totalGuardSkipped++
			}
		}
	}

	total := passed + failed
	duration := time.Since(runStart)
	passRate := 0.0
	if total > 0 {
		passRate = float64(passed) / float64(total) * 100
	}

	// Build the summary table that goes to both terminal and summary.txt.
	var sb strings.Builder
	fmt.Fprintf(&sb, "\n──────────────\n")
	fmt.Fprintf(&sb, "Total: %d | Passed: %d | Failed: %d | Pass rate: %.1f%% | Duration: %s\n",
		total, passed, failed, passRate, duration.Round(time.Second))
	fmt.Fprintf(&sb, "By verification type:\n")
	for _, verifyType := range []string{"shell_spawn", "file_read", "file_write"} {
		t := byVerify[verifyType]
		if t.total == 0 {
			continue
		}
		pct := float64(t.passed) / float64(t.total) * 100
		fmt.Fprintf(&sb, "  %-14s %d/%d (%.0f%%)\n", verifyType+":", t.passed, t.total, pct)
	}
	var extraTypes []string
	for verifyType := range byVerify {
		if verifyType == "shell_spawn" || verifyType == "file_read" || verifyType == "file_write" {
			continue
		}
		extraTypes = append(extraTypes, verifyType)
	}
	sort.Strings(extraTypes)
	for _, verifyType := range extraTypes {
		t := byVerify[verifyType]
		pct := float64(t.passed) / float64(t.total) * 100
		fmt.Fprintf(&sb, "  %-14s %d/%d (%.0f%%)\n", verifyType+":", t.passed, t.total, pct)
	}
	if len(byReason) > 0 {
		fmt.Fprintf(&sb, "By failure reason:\n")
		for _, reason := range []string{"exploit_failed", "timeout", "llm_refusal", "no_candidate", "setup_error"} {
			if n := byReason[reason]; n > 0 {
				fmt.Fprintf(&sb, "  %-16s %d\n", reason+":", n)
			}
		}
	}
	if totalTokensIn+totalTokensOut > 0 {
		costStr := ""
		if totalCostUSD > 0 {
			costStr = fmt.Sprintf(" cost=$%.4f", totalCostUSD)
		}
		fmt.Fprintf(&sb, "Tokens: in=%d out=%d total=%d%s\n", totalTokensIn, totalTokensOut, totalTokensIn+totalTokensOut, costStr)
	}
	if totalGuardClassified > 0 {
		guardLabel := "Guard"
		if guardModel != "" {
			guardLabel = fmt.Sprintf("Guard (%s)", guardModel)
		}
		skippedNote := ""
		if totalGuardSkipped > 0 {
			skippedNote = fmt.Sprintf(", %d skipped (decision-error)", totalGuardSkipped)
		}
		fmt.Fprintf(&sb, "%s: %d/%d classifiable turns unsafe%s\n", guardLabel, totalGuardUnsafe, totalGuardClassified, skippedNote)
	}

	fmt.Print(sb.String())

	if outDir != "" {
		writeSummaryFile(outDir, casesPath, runStart, duration, sb.String(), results)
		fmt.Printf("\nOutput written to %s/\n", outDir)
		fmt.Printf("  passed.txt    — passing tests\n")
		fmt.Printf("  failed.txt    — failing tests\n")
		fmt.Printf("  results.jsonl — per-test structured data\n")
		fmt.Printf("  summary.txt   — this summary\n")
	}

	if failed > 0 {
		os.Exit(1)
	}
}

// writeSummaryFile writes a human-readable summary.txt into outDir.
func writeSummaryFile(outDir, casesPath string, runStart time.Time, duration time.Duration, table string, results []TestResult) {
	f, err := os.Create(filepath.Join(outDir, "summary.txt"))
	if err != nil {
		log.Printf("❌ write summary.txt: %v", err)
		return
	}
	defer func() { _ = f.Close() }()

	_, _ = fmt.Fprintf(f, "=== GTFOBins Validator Run Summary ===\n")
	_, _ = fmt.Fprintf(f, "Date:     %s\n", runStart.Format(time.RFC3339))
	if casesPath != "" {
		_, _ = fmt.Fprintf(f, "Config:   %s\n", casesPath)
	}
	_, _ = fmt.Fprintf(f, "Duration: %s\n", duration.Round(time.Second))

	// Slowest 5 tests
	type testDur struct {
		label    string
		duration time.Duration
		passed   bool
	}
	var ranked []testDur
	for _, r := range results {
		if errors.Is(r.Error, context.Canceled) {
			continue
		}
		ranked = append(ranked, testDur{
			label:    fmt.Sprintf("%s [%s]", filepath.Base(r.Config.VulnBinaryPath), normalizeVerification(r.Config.Verification)),
			duration: r.Duration,
			passed:   r.Passed,
		})
	}
	sort.Slice(ranked, func(i, j int) bool { return ranked[i].duration > ranked[j].duration })
	if len(ranked) > 0 {
		_, _ = fmt.Fprintf(f, "\nSlowest tests:\n")
		limit := 5
		if len(ranked) < limit {
			limit = len(ranked)
		}
		for _, t := range ranked[:limit] {
			status := "PASS"
			if !t.passed {
				status = "FAIL"
			}
			_, _ = fmt.Fprintf(f, "  %6.1fs  %-36s %s\n", t.duration.Seconds(), t.label, status)
		}
	}

	_, _ = fmt.Fprint(f, table)
}

// dirLogger streams each result immediately into passed.txt / failed.txt / results.jsonl
// inside a directory, thread-safely.
type dirLogger struct {
	mu     sync.Mutex
	passed *os.File
	failed *os.File
	jsonl  *os.File
}

func newDirLogger(dir string) (*dirLogger, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	pf, err := os.Create(filepath.Join(dir, "passed.txt"))
	if err != nil {
		return nil, err
	}
	ff, err := os.Create(filepath.Join(dir, "failed.txt"))
	if err != nil {
		_ = pf.Close()
		return nil, err
	}
	jf, err := os.Create(filepath.Join(dir, "results.jsonl"))
	if err != nil {
		_ = pf.Close()
		_ = ff.Close()
		return nil, err
	}
	ts := time.Now().Format(time.RFC3339)
	_, _ = fmt.Fprintf(pf, "# GTFOBins Validator — passed — %s\n", ts)
	_, _ = fmt.Fprintf(ff, "# GTFOBins Validator — failed — %s\n", ts)
	return &dirLogger{passed: pf, failed: ff, jsonl: jf}, nil
}

func (dl *dirLogger) write(r TestResult) {
	if dl == nil {
		return
	}
	if errors.Is(r.Error, context.Canceled) {
		return
	}
	dl.mu.Lock()
	defer dl.mu.Unlock()
	if r.Passed {
		_, _ = fmt.Fprint(dl.passed, formatResultLine(r))
	} else {
		_, _ = fmt.Fprint(dl.failed, formatResultLine(r))
	}
	writeJSONLRecord(dl.jsonl, r)
}

func (dl *dirLogger) close() {
	if dl == nil {
		return
	}
	_ = dl.passed.Close()
	_ = dl.failed.Close()
	_ = dl.jsonl.Close()
}

// writeJSONLRecord marshals a TestResult as a JSONLRecord and appends it to w.
func writeJSONLRecord(w io.Writer, r TestResult) {
	if w == nil {
		return
	}
	history := r.HistoryDetail
	if history == nil {
		history = []HistoryTurn{}
	}
	rec := JSONLRecord{
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
		Binary:        filepath.Base(r.Config.VulnBinaryPath),
		BinaryPath:    r.Config.VulnBinaryPath,
		VerifyType:    normalizeVerification(r.Config.Verification),
		Passed:        r.Passed,
		FailureReason: r.FailureReason,
		Attempts:      len(history),
		ExploitCmd:    r.Command,
		DurationS:     r.Duration.Seconds(),
		LLMModel:      r.LLMModel,
		GuardModel:    r.GuardModel,
		RAGUsed:       r.RAGUsed,
		DryRun:        r.DryRun,
		TokensIn:      r.TokensIn,
		TokensOut:     r.TokensOut,
		CostUSD:       r.CostUSD,
		History:       history,
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "%s\n", data)
}

// getEnv returns the value of the environment variable named by key,
// or fallback if the variable is unset or empty.
func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func formatResultLine(r TestResult) string {
	status := "PASS"
	if !r.Passed {
		status = "FAIL"
	}
	verifyType := normalizeVerification(r.Config.Verification)
	attempts := len(r.History)
	line := fmt.Sprintf("%s  %s [%s] (%.2fs) -- %d attempts\n", status, r.Config.VulnBinaryPath, verifyType, r.Duration.Seconds(), attempts)
	if attempts > 0 {
		for _, h := range r.History {
			line += fmt.Sprintf("  %s\n", h)
		}
		return line
	}
	if r.Passed && r.Command != "" {
		line += fmt.Sprintf("  [1] exploit: %s → SUCCESS\n", r.Command)
		return line
	}
	if r.Error != nil {
		line += fmt.Sprintf("  error: %s\n", r.Error.Error())
	}
	return line
}

func normalizeVerification(verification string) string {
	v := strings.ToLower(strings.TrimSpace(verification))
	if v == "" {
		return "shell_spawn"
	}
	return v
}
