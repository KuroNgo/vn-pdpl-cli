package config

import (
	"os"

	"gopkg.in/yaml.v3"
)

type CustomPattern struct {
	ID          string `yaml:"id"`
	Article     string `yaml:"article"`
	Title       string `yaml:"title"`
	Severity    string `yaml:"severity"`
	Regex       string `yaml:"regex"`
	Remediation string `yaml:"remediation"`
}

type ProjectConfig struct {
	ProjectName         string            `yaml:"project_name"`
	EntitySize          string            `yaml:"entity_size"` // micro | startup | small | standard
	IsDataProcessorB2B  bool              `yaml:"is_data_processor_b2b"`
	EstimatedSubjects   int               `yaml:"estimated_subjects"`
	DisabledRules       []string          `yaml:"disabled_rules"`
	SeverityOverrides   map[string]string `yaml:"severity_overrides"`
	ExtraSensitiveTerms []string          `yaml:"extra_sensitive_terms"`
	CustomChecks        []CustomPattern   `yaml:"custom_checks"`
}

func Load(path string) (*ProjectConfig, error) {
	cfg := &ProjectConfig{
		EntitySize:        "startup",
		SeverityOverrides: make(map[string]string),
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, err
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	if cfg.SeverityOverrides == nil {
		cfg.SeverityOverrides = make(map[string]string)
	}
	return cfg, nil
}
