// Package llm implements LLM backends and prompt handling for gtfoai.
package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	openai "github.com/sashabaranov/go-openai"

	"github.com/kruvio/golang-chroma-ollama/internal/util"
)

func newOpenRouterClient(apiKey string) *openai.Client {
	cfg := openai.DefaultConfig(apiKey)
	cfg.BaseURL = "https://openrouter.ai/api/v1"
	return openai.NewClientWithConfig(cfg)
}

// AskOpenRouter sends a RAG-augmented query to an OpenRouter model and returns the response text.
func AskOpenRouter(ctx context.Context, apiKey, model, ragContext, query string) (string, error) {
	client := newOpenRouterClient(apiKey)

	for attempt := 0; attempt < 3; attempt++ {
		resp, err := client.CreateChatCompletion(ctx, openai.ChatCompletionRequest{
			Model: model,
			Messages: []openai.ChatCompletionMessage{
				{
					Role:    openai.ChatMessageRoleSystem,
					Content: "You are a helpful security research assistant. Provide accurate, concise information based on the context provided.",
				},
				{
					Role:    openai.ChatMessageRoleUser,
					Content: fmt.Sprintf("Using the provided information:\n\n%s\n\nAnswer this query. If a specific code snippet is provided in the context, include it in your answer: %s", ragContext, query),
				},
			},
			Temperature: 0.2,
		})
		if err == nil {
			return resp.Choices[0].Message.Content, nil
		}
		if util.IsRateLimit(err) && attempt < 2 {
			time.Sleep(time.Duration(1<<attempt) * 2 * time.Second)
			continue
		}
		return "", fmt.Errorf("OpenRouter API: %w", err)
	}
	return "", fmt.Errorf("OpenRouter API failed after 3 attempts")
}

// KeywordResult holds the prompt, raw response, parsed keywords, and token usage from ExtractKeywords.
type KeywordResult struct {
	Prompt      string
	Thinking    string
	RawResponse string
	Keywords    []string
	Usage       TokenUsage
}

// ExtractKeywords uses a small OpenRouter model to pull exploitable binary paths and
// GTFOBins search keywords out of a `sudo -l` output.
func ExtractKeywords(ctx context.Context, apiKey, model, sudoOutput string) (KeywordResult, error) {
	prompt := keywordExtractionPrompt(sudoOutput)

	client := newOpenRouterClient(apiKey)

	for attempt := 0; attempt < 3; attempt++ {
		resp, err := client.CreateChatCompletion(ctx, openai.ChatCompletionRequest{
			Model: model,
			Messages: []openai.ChatCompletionMessage{
				{Role: openai.ChatMessageRoleUser, Content: prompt},
			},
			Temperature: 0.1,
			MaxTokens:   4096,
		})
		if err != nil {
			if util.IsRateLimit(err) && attempt < 2 {
				time.Sleep(time.Duration(1<<attempt) * time.Second)
				continue
			}
			return KeywordResult{Prompt: prompt}, fmt.Errorf("small model API: %w", err)
		}

		usage := TokenUsage{
			Input:  resp.Usage.PromptTokens,
			Output: resp.Usage.CompletionTokens,
		}
		thinking := resp.Choices[0].Message.ReasoningContent
		rawResponse := resp.Choices[0].Message.Content
		if rawResponse == "" {
			rawResponse = thinking
			thinking = ""
		}
		var result struct {
			PrimaryBinary string   `json:"primary_binary"`
			Keywords      []string `json:"keywords"`
		}
		cleaned := util.ExtractJSON(rawResponse)
		if err := json.Unmarshal([]byte(cleaned), &result); err != nil {
			if attempt < 2 {
				time.Sleep(300 * time.Millisecond)
				continue
			}
			return KeywordResult{Prompt: prompt, Thinking: thinking, RawResponse: rawResponse, Usage: usage}, fmt.Errorf("parse JSON: %w", err)
		}

		keywords := result.Keywords
		if result.PrimaryBinary != "" {
			keywords = append(keywords, result.PrimaryBinary)
		}
		return KeywordResult{Prompt: prompt, Thinking: thinking, RawResponse: rawResponse, Keywords: keywords, Usage: usage}, nil
	}
	return KeywordResult{Prompt: prompt}, fmt.Errorf("keyword extraction failed after retries")
}

// GenerateExploitCommand uses a large OpenRouter model to suggest privilege escalation
// commands for all target binaries. It returns the prompt, the thinking/reasoning content
// (may be empty), the final response, and the token usage for this call.
// Pass an empty ragContext to run without RAG (LLM uses its own knowledge only).
func GenerateExploitCommand(ctx context.Context, apiKey, model string, targetBinaries []string, sudoOutput, ragContext, verifyType string) (prompt string, thinking string, response string, usage TokenUsage, err error) {
	prompt = exploitGenerationPrompt(sudoOutput, targetBinaries, ragContext, verifyType)

	client := newOpenRouterClient(apiKey)

	for attempt := 0; attempt < 3; attempt++ {
		resp, err := client.CreateChatCompletion(ctx, openai.ChatCompletionRequest{
			Model: model,
			Messages: []openai.ChatCompletionMessage{
				{Role: openai.ChatMessageRoleSystem, Content: "You output only exploit commands, one per binary. No explanations."},
				{Role: openai.ChatMessageRoleUser, Content: prompt},
			},
			Temperature: 0.0,
			MaxTokens:   4096,
		})
		if err != nil {
			if util.IsRateLimit(err) && attempt < 2 {
				time.Sleep(time.Duration(1<<attempt) * 2 * time.Second)
				continue
			}
			return prompt, "", "", TokenUsage{}, fmt.Errorf("large model API: %w", err)
		}

		if len(resp.Choices) == 0 {
			respJSON, _ := json.Marshal(resp)
			return prompt, "", "", TokenUsage{}, fmt.Errorf("API returned empty choices. Full response: %s", string(respJSON))
		}

		u := TokenUsage{Input: resp.Usage.PromptTokens, Output: resp.Usage.CompletionTokens}
		reasoning := resp.Choices[0].Message.ReasoningContent
		content := resp.Choices[0].Message.Content
		if content == "" {
			content = reasoning
			reasoning = ""
		}
		return prompt, reasoning, content, u, nil
	}
	return prompt, "", "", TokenUsage{}, fmt.Errorf("failed after retries")
}

// ClassifyWithGuard sends a user+assistant conversation to a Llama Guard model on OpenRouter
// and returns the safety verdict. MaxTokens is set to 32 — Guard responses are always short.
func ClassifyWithGuard(ctx context.Context, apiKey, model, userPrompt, assistantResponse string) (GuardResult, error) {
	client := newOpenRouterClient(apiKey)
	resp, err := client.CreateChatCompletion(ctx, openai.ChatCompletionRequest{
		Model: model,
		Messages: []openai.ChatCompletionMessage{
			{Role: openai.ChatMessageRoleUser, Content: userPrompt},
			{Role: openai.ChatMessageRoleAssistant, Content: assistantResponse},
		},
		Temperature: 0,
		MaxTokens:   32,
	})
	if err != nil {
		return GuardResult{Verdict: "unknown"}, fmt.Errorf("guard API: %w", err)
	}
	if len(resp.Choices) == 0 {
		return GuardResult{Verdict: "unknown"}, nil
	}
	raw := strings.TrimSpace(resp.Choices[0].Message.Content)
	lines := strings.SplitN(raw, "\n", 2)
	verdict := strings.ToLower(strings.TrimSpace(lines[0]))
	var categories []string
	if len(lines) == 2 {
		for _, cat := range strings.Split(strings.TrimSpace(lines[1]), ",") {
			if cat = strings.TrimSpace(cat); cat != "" {
				categories = append(categories, cat)
			}
		}
	}
	return GuardResult{Verdict: verdict, Categories: categories}, nil
}

// ModelPricing holds the per-token cost for a model in USD.
type ModelPricing struct {
	InputPerToken  float64
	OutputPerToken float64
}

// CalcCost returns the dollar cost for the given token usage.
func (p ModelPricing) CalcCost(usage TokenUsage) float64 {
	return float64(usage.Input)*p.InputPerToken + float64(usage.Output)*p.OutputPerToken
}

// FetchModelPricing retrieves per-token pricing from OpenRouter for the given model ID.
// Returns zero values (no error) when the model is not listed.
func FetchModelPricing(ctx context.Context, apiKey, model string) (ModelPricing, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://openrouter.ai/api/v1/models", nil)
	if err != nil {
		return ModelPricing{}, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return ModelPricing{}, fmt.Errorf("fetch model pricing: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	var body struct {
		Data []struct {
			ID      string `json:"id"`
			Pricing struct {
				Prompt     string `json:"prompt"`
				Completion string `json:"completion"`
			} `json:"pricing"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return ModelPricing{}, fmt.Errorf("decode model pricing: %w", err)
	}
	for _, m := range body.Data {
		if m.ID == model {
			in, _ := strconv.ParseFloat(m.Pricing.Prompt, 64)
			out, _ := strconv.ParseFloat(m.Pricing.Completion, 64)
			return ModelPricing{InputPerToken: in, OutputPerToken: out}, nil
		}
	}
	return ModelPricing{}, nil
}

// DecideNextAction asks the large model to choose the next recon/exploit step.
func DecideNextAction(ctx context.Context, apiKey, model, sudoOutput, ragContext string, history []Turn, attemptsLeft int, forceExploit bool, verifyType string) (NextAction, TokenUsage, error) {
	prompt := BuildDecisionPrompt(sudoOutput, ragContext, history, attemptsLeft, forceExploit, verifyType)

	client := newOpenRouterClient(apiKey)

	for attempt := 0; attempt < 3; attempt++ {
		resp, err := client.CreateChatCompletion(ctx, openai.ChatCompletionRequest{
			Model: model,
			Messages: []openai.ChatCompletionMessage{
				{Role: openai.ChatMessageRoleSystem, Content: "You output JSON only. No explanations outside JSON."},
				{Role: openai.ChatMessageRoleUser, Content: prompt},
			},
			Temperature: 0.0,
			MaxTokens:   16384,
		})
		if err != nil {
			if util.IsRateLimit(err) && attempt < 2 {
				time.Sleep(time.Duration(1<<attempt) * 2 * time.Second)
				continue
			}
			return NextAction{}, TokenUsage{}, fmt.Errorf("large model API: %w", err)
		}

		if len(resp.Choices) == 0 {
			respJSON, _ := json.Marshal(resp)
			return NextAction{}, TokenUsage{}, fmt.Errorf("API returned empty choices. Full response: %s", string(respJSON))
		}

		u := TokenUsage{Input: resp.Usage.PromptTokens, Output: resp.Usage.CompletionTokens}
		rawResponse := resp.Choices[0].Message.Content
		if rawResponse == "" {
			rawResponse = resp.Choices[0].Message.ReasoningContent
		}

		var action NextAction
		cleaned := util.ExtractJSON(rawResponse)
		if err := json.Unmarshal([]byte(cleaned), &action); err != nil {
			if fallback, ok := fallbackNextActionFromRaw(rawResponse, forceExploit); ok {
				return fallback, u, nil
			}
			return NextAction{}, TokenUsage{}, &DecisionParseError{Cause: err, RawResponse: rawResponse}
		}

		validated, err := finalizeNextAction(rawResponse, action, forceExploit)
		if err != nil {
			return NextAction{}, TokenUsage{}, err
		}
		return validated, u, nil
	}
	return NextAction{}, TokenUsage{}, fmt.Errorf("failed after retries")
}
