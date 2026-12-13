package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad_MissingFileReturnsDefault(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "non-existent.yml"))
	if err != nil {
		t.Fatalf("expected no error when config file does not exist, got: %v", err)
	}
	if cfg.EntitySize != "startup" {
		t.Errorf("expected default entity_size 'startup', got %q", cfg.EntitySize)
	}
	if cfg.SeverityOverrides == nil {
		t.Errorf("expected non-nil SeverityOverrides map")
	}
}

func TestLoad_ValidConfigFile(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, ".pdpl.yml")

	yamlContent := `
project_name: hercules-test
entity_size: small
is_data_processor_b2b: true
estimated_subjects: 120000
disabled_rules:
  - pdpl_sensitive_location_gps
severity_overrides:
  pdpl_cross_border_cloud_storage: HIGH
extra_sensitive_terms:
  - sepay_webhook_payload
custom_checks:
  - id: custom_tawk_gate
    article: "Điều 6"
    title: "Check Tawk widget consent"
    severity: MEDIUM
    regex: 'embed\.tawk\.to'
    remediation: "Gate behind cookie consent"
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("failed to write temp config: %v", err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load returned unexpected error: %v", err)
	}

	if cfg.ProjectName != "hercules-test" {
		t.Errorf("expected ProjectName 'hercules-test', got %q", cfg.ProjectName)
	}
	if cfg.EntitySize != "small" {
		t.Errorf("expected EntitySize 'small', got %q", cfg.EntitySize)
	}
	if !cfg.IsDataProcessorB2B {
		t.Errorf("expected IsDataProcessorB2B to be true")
	}
	if cfg.EstimatedSubjects != 120000 {
		t.Errorf("expected EstimatedSubjects 120000, got %d", cfg.EstimatedSubjects)
	}
	if len(cfg.DisabledRules) != 1 || cfg.DisabledRules[0] != "pdpl_sensitive_location_gps" {
		t.Errorf("unexpected DisabledRules: %+v", cfg.DisabledRules)
	}
	if cfg.SeverityOverrides["pdpl_cross_border_cloud_storage"] != "HIGH" {
		t.Errorf("unexpected SeverityOverrides: %+v", cfg.SeverityOverrides)
	}
	if len(cfg.CustomChecks) != 1 || cfg.CustomChecks[0].ID != "custom_tawk_gate" {
		t.Errorf("unexpected CustomChecks: %+v", cfg.CustomChecks)
	}
}
