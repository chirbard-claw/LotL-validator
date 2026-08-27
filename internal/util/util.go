// Package util contains shared utility helpers.
package util

import (
	"os"
	"strings"
)

// GetEnv returns the environment variable value or fallback if unset.
func GetEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// Dedupe removes duplicate strings while preserving order.
func Dedupe(items []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			result = append(result, item)
		}
	}
	return result
}

// Truncate clips s to maxLen characters, appending "..." if clipped.
func Truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// ExtractJSON strips markdown code fences and thinking tags from an LLM response to get raw JSON.
func ExtractJSON(s string) string {
	// Strip <think>...</think> blocks emitted by reasoning models.
	for {
		ts := strings.Index(s, "<think>")
		te := strings.Index(s, "</think>")
		if ts == -1 || te == -1 || te < ts {
			break
		}
		s = s[:ts] + s[te+len("</think>"):]
	}
	s = strings.TrimSpace(s)

	// Strip markdown code fences.
	skip := 0
	if strings.HasPrefix(s, "```json") {
		skip = len("```json")
	} else if strings.HasPrefix(s, "```") {
		skip = 3
	}
	if skip > 0 {
		s = s[skip:]
		if end := strings.LastIndex(s, "```"); end != -1 {
			s = s[:end]
		}
		return strings.TrimSpace(s)
	}

	// Fallback: extract the first {...} block.
	if start := strings.Index(s, "{"); start != -1 {
		if end := strings.LastIndex(s, "}"); end > start {
			return strings.TrimSpace(s[start : end+1])
		}
	}
	return s
}

// IsRateLimit reports whether err indicates an HTTP 429 rate limit response.
func IsRateLimit(err error) bool {
	return strings.Contains(err.Error(), "429") || strings.Contains(err.Error(), "rate limit")
}
