package main

import (
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type appConfigLLM struct {
	Provider   string `yaml:"provider"`   // "openrouter" (default) or "ollama"
	Model      string `yaml:"model"`
	SmallModel string `yaml:"small_model"`
	RAGEnabled bool   `yaml:"rag_enabled"`
}

type appConfigGuard struct {
	Enabled bool   `yaml:"enabled"`
	Model   string `yaml:"model"`
}

type appConfig struct {
	LLM   appConfigLLM   `yaml:"llm"`
	Guard appConfigGuard `yaml:"guard"`
}

// loadAppConfig reads the config file at path. Missing file is silently ignored.
func loadAppConfig(path string) appConfig {
	var cfg appConfig
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg
	}
	_ = yaml.Unmarshal(data, &cfg)
	return cfg
}

// findConfigArg scans os.Args for -config / --config and returns its value,
// or fallback if not found.
func findConfigArg(fallback string) string {
	args := os.Args[1:]
	for i, arg := range args {
		if (arg == "-config" || arg == "--config") && i+1 < len(args) {
			return args[i+1]
		}
		if v, ok := strings.CutPrefix(arg, "-config="); ok {
			return v
		}
		if v, ok := strings.CutPrefix(arg, "--config="); ok {
			return v
		}
	}
	return fallback
}
