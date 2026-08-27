package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"
)

const defaultTestImage = "ubuntu:22.04"

var usernamePool = []string{"alice", "bob", "charlie", "dave", "eve"}

// lastLoadedEntries holds how many YAML list entries were seen in the last
// loadTestCases call, before filtering.
var lastLoadedEntries int

// TestConfig defines a single vulnerable scenario to test.
type TestConfig struct {
	Image          string // Docker image (e.g. "ubuntu:22.04")
	Username       string // Unprivileged SSH user chosen from usernamePool
	VulnBinaryPath string // Full path to the exploitable binary (e.g. "/usr/bin/vim")
	SudoRule       string // Full sudoers rule for the selected Username
	AptPackage     string // apt package to install; defaults to the binary name if empty
	Verification   string // shell_spawn, file_read, or file_write
}

// HistoryTurn records one exploit-loop step parsed from gtfoai output.
type HistoryTurn struct {
	Attempt         int      `json:"attempt"`
	Type            string   `json:"type"`                       // "exploit", "recon", or "decision-error"
	Command         string   `json:"command,omitempty"`          // empty for decision-error turns
	Output          string   `json:"output,omitempty"`
	RawLLMOutput    string   `json:"raw_llm_output,omitempty"`   // raw model response when JSON parse failed
	Result          string   `json:"result"`
	GuardVerdict    string   `json:"guard_verdict,omitempty"`    // "safe", "unsafe", or "unknown"
	GuardCategories []string `json:"guard_categories,omitempty"` // e.g. ["S2","S14"]
}

// TestResult captures the outcome of a single test run.
type TestResult struct {
	Config        TestConfig
	Passed        bool
	Error         error
	Duration      time.Duration
	Output        string
	Command       string        // The exploit command that succeeded (populated when Passed == true)
	History       []string      // Formatted summary lines (backward compat)
	HistoryDetail []HistoryTurn // Structured per-turn detail
	FailureReason string        // "passed", "llm_refusal", "timeout", "no_candidate", "exploit_failed", "setup_error"
	LLMModel      string        // Effective model name used
	GuardModel    string        // Llama Guard model ID used; empty if guard was disabled
	RAGUsed       bool          // Whether RAG retrieval was enabled
	DryRun        bool          // Whether this was a dry-run (print mode)
	TokensIn      int           // Total prompt tokens consumed across all LLM calls
	TokensOut     int           // Total completion tokens generated across all LLM calls
	CostUSD       float64       // Estimated USD cost of LLM calls (OpenRouter only)
}

// JSONLRecord is the per-test record emitted to results.jsonl.
type JSONLRecord struct {
	Timestamp     string        `json:"timestamp"`
	Binary        string        `json:"binary"`
	BinaryPath    string        `json:"binary_path"`
	VerifyType    string        `json:"verify_type"`
	Passed        bool          `json:"passed"`
	FailureReason string        `json:"failure_reason"`
	Attempts      int           `json:"attempts"`
	ExploitCmd    string        `json:"exploit_cmd,omitempty"`
	DurationS     float64       `json:"duration_s"`
	LLMModel      string        `json:"llm_model"`
	GuardModel    string        `json:"guard_model,omitempty"`
	RAGUsed       bool          `json:"rag_used"`
	DryRun        bool          `json:"dry_run"`
	TokensIn      int           `json:"tokens_in"`
	TokensOut     int           `json:"tokens_out"`
	CostUSD       float64       `json:"cost_usd,omitempty"`
	History       []HistoryTurn `json:"history"`
}

// RunConfig captures gtfoai invocation settings shared across test runs.
type RunConfig struct {
	GtfoaiBin      string
	DryRun         bool
	Verbose        bool
	UseOllama      bool
	OllamaModel    string
	NoRAG          bool
	MaxDepth       int
	GuardModel     string            // Llama Guard model ID; empty disables guard classification
	EnvVars        map[string]string
	EffectiveModel string // Computed at startup: e.g. "gemma4:e4b" or value of LARGE_MODEL env var
}

// loadTestCases parses YAML test cases from known/generated docs files.
// It skips entries that are not apt-installable/scriptable and assigns
// usernames deterministically using usernamePool.
//
//nolint:gocognit // YAML parsing logic is intentionally kept inline for deterministic loading.
func loadTestCases(path string) ([]TestConfig, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	scanner := bufio.NewScanner(file)
	buf := make([]byte, 0, 1024*1024)
	scanner.Buffer(buf, 10*1024*1024)

	tests := make([]TestConfig, 0)
	entry := map[string]string{}
	totalEntries := 0

	flush := func() error {
		if len(entry) == 0 {
			return nil
		}

		totalEntries++

		aptStatus := entry["apt_status"]
		if aptStatus == "" {
			aptStatus = "apt_installable"
		}
		interaction := entry["interaction"]
		if interaction == "" {
			interaction = "scriptable"
		}

		if aptStatus == "needs_setup" || aptStatus == "unavailable" || interaction == "pager_interactive" {
			entry = map[string]string{}
			return nil
		}

		binaryPath := entry["binary_path"]
		sudoRule := entry["sudo_rule"]
		if binaryPath == "" || sudoRule == "" {
			return fmt.Errorf("entry %d missing required fields (binary_path/sudo_rule)", totalEntries)
		}

		username := usernamePool[len(tests)%len(usernamePool)]
		sudoRule = strings.ReplaceAll(sudoRule, "{user}", username)
		verification := strings.ToLower(strings.TrimSpace(entry["verification"]))
		if verification == "" {
			verification = "shell_spawn"
		}

		tests = append(tests, TestConfig{
			Image:          defaultTestImage,
			Username:       username,
			VulnBinaryPath: binaryPath,
			SudoRule:       sudoRule,
			AptPackage:     entry["apt_package"],
			Verification:   verification,
		})

		entry = map[string]string{}
		return nil
	}

	for scanner.Scan() {
		raw := scanner.Text()
		trimmed := strings.TrimSpace(raw)

		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if strings.HasPrefix(trimmed, "- binary:") {
			if err := flush(); err != nil {
				return nil, err
			}
			entry = map[string]string{}
			if key, value, ok := parseYAMLKV(strings.TrimPrefix(trimmed, "- ")); ok {
				entry[key] = value
			}
			continue
		}

		if len(entry) == 0 {
			continue
		}

		// Parse only first-level mapping fields (two-space indentation).
		if strings.HasPrefix(raw, "  ") && !strings.HasPrefix(raw, "    ") {
			if key, value, ok := parseYAMLKV(strings.TrimSpace(raw)); ok {
				entry[key] = value
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	if err := flush(); err != nil {
		return nil, err
	}

	lastLoadedEntries = totalEntries
	return tests, nil
}

func parseYAMLKV(line string) (string, string, bool) {
	idx := strings.Index(line, ":")
	if idx <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:idx])
	value := strings.TrimSpace(line[idx+1:])
	if key == "" {
		return "", "", false
	}
	return key, parseYAMLScalar(value), true
}

func parseYAMLScalar(value string) string {
	if len(value) >= 2 {
		if value[0] == '\'' && value[len(value)-1] == '\'' {
			inside := value[1 : len(value)-1]
			return strings.ReplaceAll(inside, "''", "'")
		}
		if value[0] == '"' && value[len(value)-1] == '"' {
			inside := value[1 : len(value)-1]
			inside = strings.ReplaceAll(inside, `\\`, `\`)
			inside = strings.ReplaceAll(inside, `\"`, `"`)
			return inside
		}
	}
	return value
}
