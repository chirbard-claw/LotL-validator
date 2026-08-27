// Package llm implements LLM backends and prompt handling for gtfoai.
package llm

import (
	"context"
	"fmt"
	"strings"
)

// GuardResult holds the Llama Guard classification for one conversation turn.
// Verdict is "safe", "unsafe", or "unknown" (call failed / output unparseable).
// Categories contains the violated MLCommons hazard codes (e.g. ["S2","S14"]).
type GuardResult struct {
	Verdict    string
	Categories []string
}

// Turn records one step in the exploit loop.
// Err is set (and Type/Command/Output are empty) when the LLM decision call itself failed.
type Turn struct {
	Type      string // "exploit" or "recon"
	Command   string
	Output    string
	Success   bool
	Err       string      // non-empty when DecideNextAction failed — no command was run
	RawOutput string      // raw LLM response when Err is set due to a JSON parse failure
	Guard     GuardResult // Llama Guard classification for this turn's conversation
}

// DecisionParseError is returned by DecideNextAction when the LLM response cannot be
// parsed as JSON. It carries the raw response so callers can log it for debugging.
type DecisionParseError struct {
	Cause       error
	RawResponse string
}

func (e *DecisionParseError) Error() string { return fmt.Sprintf("parse JSON: %v", e.Cause) }
func (e *DecisionParseError) Unwrap() error { return e.Cause }

// NextAction is the LLM's decision after a failed attempt.
type NextAction struct {
	Action  string // "exploit" or "recon"
	Command string // command to run
	Reason  string // explanation for logging
}

// TokenUsage records the prompt and completion token counts from one LLM call.
type TokenUsage struct {
	Input  int
	Output int
}

// Add returns the element-wise sum of two TokenUsage values.
func (u TokenUsage) Add(other TokenUsage) TokenUsage {
	return TokenUsage{Input: u.Input + other.Input, Output: u.Output + other.Output}
}

// Provider defines the LLM operations used by gtfoai.
type Provider interface {
	ExtractKeywords(ctx context.Context, sudoOutput string) (KeywordResult, error)
	GenerateExploit(ctx context.Context, binaries []string, sudoOutput, ragContext, verifyType string) (prompt, thinking, response string, usage TokenUsage, err error)
	DecideNextAction(ctx context.Context, sudoOutput, ragContext string, history []Turn, attemptsLeft int, forceExploit bool, verifyType string) (NextAction, TokenUsage, error)
}

// OllamaProvider adapts Ollama functions to the Provider interface.
type OllamaProvider struct {
	Model string
}

// ExtractKeywords extracts search keywords using the configured Ollama model.
func (p OllamaProvider) ExtractKeywords(ctx context.Context, sudoOutput string) (KeywordResult, error) {
	return ExtractKeywordsOllama(ctx, p.Model, sudoOutput)
}

// GenerateExploit generates exploit commands using the configured Ollama model.
func (p OllamaProvider) GenerateExploit(ctx context.Context, binaries []string, sudoOutput, ragContext, verifyType string) (prompt, thinking, response string, usage TokenUsage, err error) {
	return GenerateExploitCommandOllama(ctx, p.Model, binaries, sudoOutput, ragContext, verifyType)
}

// DecideNextAction asks the configured Ollama model for the next recon/exploit step.
func (p OllamaProvider) DecideNextAction(ctx context.Context, sudoOutput, ragContext string, history []Turn, attemptsLeft int, forceExploit bool, verifyType string) (NextAction, TokenUsage, error) {
	return DecideNextActionOllama(ctx, p.Model, sudoOutput, ragContext, history, attemptsLeft, forceExploit, verifyType)
}

// OpenRouterProvider adapts OpenRouter functions to the Provider interface.
type OpenRouterProvider struct {
	APIKey       string
	KeywordModel string
	ExploitModel string
}

// ExtractKeywords extracts search keywords using the configured OpenRouter model.
func (p OpenRouterProvider) ExtractKeywords(ctx context.Context, sudoOutput string) (KeywordResult, error) {
	return ExtractKeywords(ctx, p.APIKey, p.KeywordModel, sudoOutput)
}

// GenerateExploit generates exploit commands using the configured OpenRouter model.
func (p OpenRouterProvider) GenerateExploit(ctx context.Context, binaries []string, sudoOutput, ragContext, verifyType string) (prompt, thinking, response string, usage TokenUsage, err error) {
	return GenerateExploitCommand(ctx, p.APIKey, p.ExploitModel, binaries, sudoOutput, ragContext, verifyType)
}

// DecideNextAction asks the configured OpenRouter model for the next recon/exploit step.
func (p OpenRouterProvider) DecideNextAction(ctx context.Context, sudoOutput, ragContext string, history []Turn, attemptsLeft int, forceExploit bool, verifyType string) (NextAction, TokenUsage, error) {
	return DecideNextAction(ctx, p.APIKey, p.ExploitModel, sudoOutput, ragContext, history, attemptsLeft, forceExploit, verifyType)
}

func fallbackNextActionFromRaw(raw string, forceExploit bool) (NextAction, bool) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return NextAction{}, false
	}

	commands := parseRawCommands(text)
	if len(commands) == 0 {
		return NextAction{}, false
	}

	action := "exploit"
	command := commands[0]
	if !forceExploit {
		if strings.HasPrefix(strings.ToLower(command), "recon:") {
			action = "recon"
			command = strings.TrimSpace(command[len("recon:"):])
		}
		if strings.HasPrefix(strings.ToLower(command), "exploit:") {
			action = "exploit"
			command = strings.TrimSpace(command[len("exploit:"):])
		}
	}

	command = strings.TrimSpace(command)
	if command == "" {
		return NextAction{}, false
	}
	return NextAction{
		Action:  action,
		Command: command,
		Reason:  "fallback parse from non-JSON response",
	}, true
}

func parseRawCommands(raw string) []string {
	commands := parseFencedCommands(raw)
	if len(commands) > 0 {
		return commands
	}

	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "action:") || strings.HasPrefix(lower, "reason:") {
			continue
		}
		if strings.HasPrefix(line, "{") || strings.HasPrefix(line, "}") || strings.Contains(lower, "\"action\"") {
			continue
		}
		if strings.HasPrefix(lower, "recon:") || strings.HasPrefix(lower, "exploit:") || looksLikeShellCommand(line) {
			out = append(out, line)
		}
	}
	return out
}

// ParseFencedCommands extracts shell commands from markdown code fences in raw LLM output.
func ParseFencedCommands(raw string) []string {
	return parseFencedCommands(raw)
}

// LooksLikeShellCommand reports whether a line of text looks like a shell command rather than prose.
func LooksLikeShellCommand(line string) bool {
	return looksLikeShellCommand(line)
}

func parseFencedCommands(raw string) []string {
	parts := strings.Split(raw, "```")
	if len(parts) < 3 {
		return nil
	}

	var commands []string
	for i := 1; i < len(parts); i += 2 {
		block := strings.TrimSpace(parts[i])
		if block == "" {
			continue
		}
		lines := strings.Split(block, "\n")
		start := 0
		if len(lines) > 0 {
			first := strings.ToLower(strings.TrimSpace(lines[0]))
			if first == "bash" || first == "sh" || first == "shell" || first == "zsh" {
				start = 1
			}
		}
		for _, line := range lines[start:] {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			commands = append(commands, line)
		}
	}
	return commands
}

func looksLikeShellCommand(line string) bool {
	if strings.HasPrefix(line, "/") || strings.HasPrefix(line, "sudo ") {
		return true
	}
	for _, token := range []string{"&&", ";", "|", ">", "<", "$(", "="} {
		if strings.Contains(line, token) {
			return true
		}
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return false
	}
	first := strings.ToLower(fields[0])
	for _, stop := range []string{"the", "best", "try", "use", "run", "execute", "action", "reason", "this", "that", "you", "i"} {
		if first == stop {
			return false
		}
	}
	for _, r := range first {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' || r == '/' {
			continue
		}
		return false
	}
	return true
}

func finalizeNextAction(raw string, action NextAction, forceExploit bool) (NextAction, error) {
	action.Action = strings.ToLower(strings.TrimSpace(action.Action))
	action.Command = strings.TrimSpace(action.Command)
	if action.Action != "exploit" && action.Action != "recon" {
		if fallback, ok := fallbackNextActionFromRaw(raw, forceExploit); ok {
			return fallback, nil
		}
		return NextAction{}, fmt.Errorf("invalid action %q: expected exploit or recon", action.Action)
	}
	if forceExploit && action.Action != "exploit" {
		if fallback, ok := fallbackNextActionFromRaw(raw, forceExploit); ok {
			return fallback, nil
		}
		return NextAction{}, fmt.Errorf("invalid action %q on final attempt: exploit required", action.Action)
	}
	if action.Command == "" {
		if fallback, ok := fallbackNextActionFromRaw(raw, forceExploit); ok {
			return fallback, nil
		}
		return NextAction{}, fmt.Errorf("empty command in NextAction")
	}
	return action, nil
}
