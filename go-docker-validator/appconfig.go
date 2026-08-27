package main

import (
	"os"
	"path/filepath"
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

type appConfigValidator struct {
	TestSuite    string `yaml:"test_suite"`
	Workers      int    `yaml:"workers"`
	BasePort     int    `yaml:"base_port"`
	BaseImage    string `yaml:"base_image"`
	MaxDepth     int    `yaml:"max_depth"`
	ResultFolder string `yaml:"result_folder"`
	Verbose      bool   `yaml:"verbose"`
}

type appConfig struct {
	LLM       appConfigLLM       `yaml:"llm"`
	Guard     appConfigGuard     `yaml:"guard"`
	Validator appConfigValidator `yaml:"validator"`
}

// loadAppConfig reads config.yaml from path. Paths inside the config that are
// relative are resolved relative to the directory containing the config file.
// Missing file is silently ignored (returns zero-value config).
func loadAppConfig(path string) appConfig {
	var cfg appConfig
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg
	}
	_ = yaml.Unmarshal(data, &cfg)
	base := filepath.Dir(path)
	if cfg.Validator.TestSuite != "" && !filepath.IsAbs(cfg.Validator.TestSuite) {
		cfg.Validator.TestSuite = filepath.Join(base, cfg.Validator.TestSuite)
	}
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
