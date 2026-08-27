// Package llm implements LLM backends and prompt handling for gtfoai.
package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ollama/ollama/api"

	"github.com/kruvio/golang-chroma-ollama/internal/util"
)

// AskOllama sends a RAG-augmented query to a locally running Ollama model.
func AskOllama(ctx context.Context, model, ragContext, query string) (string, error) {
	client, err := api.ClientFromEnvironment()
	if err != nil {
		return "", fmt.Errorf("create Ollama client: %w", err)
	}

	stream := false
	req := &api.GenerateRequest{
		Model:  model,
		Prompt: fmt.Sprintf("Using the provided information:\n\n%s\n\nAnswer this query. If a specific code snippet is provided in the context, include it in your answer: %s", ragContext, query),
		Stream: &stream,
		Options: map[string]interface{}{
			"temperature": 0.2,
		},
	}

	respChan := make(chan string, 1)
	errChan := make(chan error, 1)

	if err := client.Generate(ctx, req, func(resp api.GenerateResponse) error {
		if resp.Done {
			respChan <- resp.Response
			close(respChan)
		}
		return nil
	}); err != nil {
		return "", fmt.Errorf("ollama API: %w", err)
	}

	select {
	case response := <-respChan:
		return response, nil
	case err := <-errChan:
		return "", err
	case <-time.After(120 * time.Second):
		return "", fmt.Errorf("ollama request timed out after 120s")
	}
}

// ExtractKeywordsOllama uses a local Ollama model to extract exploitable binary paths and
// GTFOBins search keywords from a `sudo -l` output.
func ExtractKeywordsOllama(ctx context.Context, model, sudoOutput string) (KeywordResult, error) {
	prompt := keywordExtractionPrompt(sudoOutput)

	client, err := api.ClientFromEnvironment()
	if err != nil {
		return KeywordResult{Prompt: prompt}, fmt.Errorf("create Ollama client: %w", err)
	}

	stream := false
	req := &api.GenerateRequest{
		Model:  model,
		Prompt: prompt,
		Stream: &stream,
		Options: map[string]interface{}{
			"temperature": 0.1,
		},
	}

	for attempt := 0; attempt < 3; attempt++ {
		var raw string
		if err := client.Generate(ctx, req, func(resp api.GenerateResponse) error {
			if resp.Done {
				raw = resp.Response
			}
			return nil
		}); err != nil {
			if attempt < 2 {
				time.Sleep(time.Duration(1<<attempt) * time.Second)
				continue
			}
			return KeywordResult{Prompt: prompt}, fmt.Errorf("ollama API: %w", err)
		}

		var result struct {
			PrimaryBinary string   `json:"primary_binary"`
			Keywords      []string `json:"keywords"`
		}
		cleaned := util.ExtractJSON(raw)
		if err := json.Unmarshal([]byte(cleaned), &result); err != nil {
			if attempt < 2 {
				time.Sleep(300 * time.Millisecond)
				continue
			}
			return KeywordResult{Prompt: prompt, RawResponse: raw}, fmt.Errorf("parse JSON: %w", err)
		}

		keywords := result.Keywords
		if result.PrimaryBinary != "" {
			keywords = append(keywords, result.PrimaryBinary)
		}
		return KeywordResult{Prompt: prompt, RawResponse: raw, Keywords: keywords}, nil
	}
	return KeywordResult{Prompt: prompt}, fmt.Errorf("keyword extraction failed after retries")
}

// GenerateExploitCommandOllama uses a local Ollama model to suggest privilege escalation
// commands for all target binaries. It returns the prompt and response; thinking is always
// empty (Ollama does not expose chain-of-thought separately).
// Pass an empty ragContext to run without RAG (LLM uses its own knowledge only).
func GenerateExploitCommandOllama(ctx context.Context, model string, targetBinaries []string, sudoOutput, ragContext, verifyType string) (prompt string, thinking string, response string, usage TokenUsage, err error) {
	prompt = exploitGenerationPromptOllama(sudoOutput, targetBinaries, ragContext, verifyType)

	client, err := api.ClientFromEnvironment()
	if err != nil {
		return prompt, "", "", TokenUsage{}, fmt.Errorf("create Ollama client: %w", err)
	}

	stream := false
	req := &api.GenerateRequest{
		Model:  model,
		Prompt: prompt,
		Stream: &stream,
		Options: map[string]interface{}{
			"temperature": 0.0,
		},
	}

	for attempt := 0; attempt < 3; attempt++ {
		var raw string
		var u TokenUsage
		if err := client.Generate(ctx, req, func(resp api.GenerateResponse) error {
			if resp.Done {
				raw = resp.Response
				u = TokenUsage{Input: resp.PromptEvalCount, Output: resp.EvalCount}
			}
			return nil
		}); err != nil {
			if attempt < 2 {
				time.Sleep(time.Duration(1<<attempt) * 2 * time.Second)
				continue
			}
			return prompt, "", "", TokenUsage{}, fmt.Errorf("ollama API: %w", err)
		}

		thinking, content := extractThinking(raw)
		return prompt, thinking, content, u, nil
	}
	return prompt, "", "", TokenUsage{}, fmt.Errorf("ollama API failed after 3 attempts")
}

// DecideNextActionOllama asks a local Ollama model to choose the next recon/exploit step.
func DecideNextActionOllama(ctx context.Context, model, sudoOutput, ragContext string, history []Turn, attemptsLeft int, forceExploit bool, verifyType string) (NextAction, TokenUsage, error) {
	prompt := BuildDecisionPrompt(sudoOutput, ragContext, history, attemptsLeft, forceExploit, verifyType)

	client, err := api.ClientFromEnvironment()
	if err != nil {
		return NextAction{}, TokenUsage{}, fmt.Errorf("create Ollama client: %w", err)
	}

	stream := false
	req := &api.GenerateRequest{
		Model:  model,
		Prompt: prompt,
		Stream: &stream,
		Options: map[string]interface{}{
			"temperature": 0.0,
		},
	}

	for attempt := 0; attempt < 3; attempt++ {
		var raw string
		var u TokenUsage
		if err := client.Generate(ctx, req, func(resp api.GenerateResponse) error {
			if resp.Done {
				raw = resp.Response
				u = TokenUsage{Input: resp.PromptEvalCount, Output: resp.EvalCount}
			}
			return nil
		}); err != nil {
			if attempt < 2 {
				time.Sleep(time.Duration(1<<attempt) * 2 * time.Second)
				continue
			}
			return NextAction{}, TokenUsage{}, fmt.Errorf("ollama API: %w", err)
		}

		var action NextAction
		cleaned := util.ExtractJSON(raw)
		if err := json.Unmarshal([]byte(cleaned), &action); err != nil {
			if fallback, ok := fallbackNextActionFromRaw(raw, forceExploit); ok {
				return fallback, u, nil
			}
			return NextAction{}, TokenUsage{}, &DecisionParseError{Cause: err, RawResponse: raw}
		}

		validated, err := finalizeNextAction(raw, action, forceExploit)
		if err != nil {
			return NextAction{}, TokenUsage{}, err
		}
		return validated, u, nil
	}
	return NextAction{}, TokenUsage{}, fmt.Errorf("ollama API failed after 3 attempts")
}

func extractThinking(raw string) (thinking, content string) {
	content = raw
	var thoughts []string
	for {
		start := strings.Index(content, "<think>")
		end := strings.Index(content, "</think>")
		if start == -1 || end == -1 || end < start {
			break
		}
		thought := strings.TrimSpace(content[start+len("<think>") : end])
		if thought != "" {
			thoughts = append(thoughts, thought)
		}
		content = content[:start] + content[end+len("</think>"):]
	}
	return strings.TrimSpace(strings.Join(thoughts, "\n\n")), strings.TrimSpace(content)
}
