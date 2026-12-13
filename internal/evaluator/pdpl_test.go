package evaluator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KuroNgo/vn-pdpl-cli/internal/bearer"
	"github.com/KuroNgo/vn-pdpl-cli/internal/config"
)

func TestEvaluate_Article41Exemption_GrantedForStartupBasicData(t *testing.T) {
	tmpDir := t.TempDir()
	rep := &bearer.Report{
		Medium: []bearer.Finding{
			{
				ID:          "pdpl_cross_border_cloud_storage",
				Title:       "Cloud Storage",
				Severity:    "MEDIUM",
				Filename:    "config/storage.yml",
				LineNumber:  12,
				CodeExtract: "endpoint: https://example.r2.cloudflarestorage.com",
			},
		},
	}
	cfg := &config.ProjectConfig{
		EntitySize:        "startup",
		EstimatedSubjects: 5000,
		SeverityOverrides: map[string]string{},
	}

	sum, err := Evaluate(tmpDir, rep, cfg)
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if sum.HasSensitiveData {
		t.Errorf("expected HasSensitiveData=false")
	}
	if !sum.HasCrossBorder {
		t.Errorf("expected HasCrossBorder=true")
	}
	if !strings.Contains(sum.ExemptionStatus, "ĐƯỢC MIỄN") {
		t.Errorf("expected Article 41 exemption granted, got %q", sum.ExemptionStatus)
	}
}

func TestEvaluate_Article41Exemption_RevokedWhenSensitiveDataDetected(t *testing.T) {
	tmpDir := t.TempDir()
	rep := &bearer.Report{
		High: []bearer.Finding{
			{
				ID:          "pdpl_sensitive_location_gps",
				Title:       "GPS Coordinates",
				Severity:    "HIGH",
				Filename:    "internal/profile/model.go",
				LineNumber:  24,
				CodeExtract: "Latitude float64 `json:\"latitude\"`",
			},
		},
	}
	cfg := &config.ProjectConfig{
		EntitySize:        "startup",
		EstimatedSubjects: 100,
		SeverityOverrides: map[string]string{},
	}

	sum, err := Evaluate(tmpDir, rep, cfg)
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if !sum.HasSensitiveData {
		t.Errorf("expected HasSensitiveData=true")
	}
	if !strings.Contains(sum.ExemptionStatus, "KHÔNG ĐƯỢC MIỄN ĐIỀU 41") {
		t.Errorf("expected Article 41 exemption revoked due to sensitive data, got %q", sum.ExemptionStatus)
	}
}

func TestEvaluate_Article41Exemption_RevokedAt100kSubjectsAndB2BProcessor(t *testing.T) {
	tmpDir := t.TempDir()
	rep := &bearer.Report{}
	cfg := &config.ProjectConfig{
		EntitySize:         "micro",
		IsDataProcessorB2B: true,
		EstimatedSubjects:  100000,
		SeverityOverrides:  map[string]string{},
	}

	sum, err := Evaluate(tmpDir, rep, cfg)
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if !strings.Contains(sum.ExemptionStatus, "KHÔNG ĐƯỢC MIỄN ĐIỀU 41") {
		t.Errorf("expected exemption revoked, got %q", sum.ExemptionStatus)
	}

	joinedFilings := strings.Join(sum.RequiredFilings, "\n")
	if !strings.Contains(joinedFilings, "Mẫu số 10") {
		t.Errorf("expected Mẫu số 10 in RequiredFilings, got %v", sum.RequiredFilings)
	}
	if !strings.Contains(joinedFilings, "Mẫu số 04") {
		t.Errorf("expected Mẫu số 04 (B2B processor license) in RequiredFilings, got %v", sum.RequiredFilings)
	}
}

func TestEvaluate_DisabledRulesSeverityOverrideAndCustomChecks(t *testing.T) {
	tmpDir := t.TempDir()
	vueFile := filepath.Join(tmpDir, "HelpWidget.vue")
	vueCode := `<script setup>
const url = "https://embed.tawk.to/123456/default";
const webhook = sepay_webhook_payload;
</script>`
	if err := os.WriteFile(vueFile, []byte(vueCode), 0o600); err != nil {
		t.Fatalf("failed to write temp vue file: %v", err)
	}

	rep := &bearer.Report{
		High: []bearer.Finding{
			{
				ID:         "pdpl_sensitive_location_gps",
				Title:      "Disabled GPS Rule",
				Severity:   "HIGH",
				Filename:   "ignored.go",
				LineNumber: 1,
			},
		},
		Medium: []bearer.Finding{
			{
				ID:         "pdpl_dsar_gdpr_30_day_timer",
				Title:      "30-day retention",
				Severity:   "MEDIUM",
				Filename:   "jobs/cleanup.go",
				LineNumber: 40,
			},
		},
	}

	cfg := &config.ProjectConfig{
		EntitySize:    "startup",
		DisabledRules: []string{"pdpl_sensitive_location_gps"},
		SeverityOverrides: map[string]string{
			"pdpl_dsar_gdpr_30_day_timer": "CRITICAL",
		},
		ExtraSensitiveTerms: []string{"sepay_webhook_payload"},
		CustomChecks: []config.CustomPattern{
			{
				ID:          "custom_tawk_gate",
				Article:     "Điều 6",
				Title:       "Tawk widget check",
				Severity:    "HIGH",
				Regex:       `embed\.tawk\.to`,
				Remediation: "Gate behind functional consent",
			},
		},
	}

	sum, err := Evaluate(tmpDir, rep, cfg)
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}

	if sum.TotalIssues != 3 {
		t.Fatalf("expected 3 issues (1 bearer + 1 extra term + 1 custom check), got %d: %+v", sum.TotalIssues, sum.Issues)
	}

	foundOverride := false
	foundCustom := false
	for _, iss := range sum.Issues {
		if iss.RuleID == "pdpl_sensitive_location_gps" {
			t.Errorf("disabled rule should not appear in issues")
		}
		if iss.RuleID == "pdpl_dsar_gdpr_30_day_timer" && iss.Severity == "CRITICAL" {
			foundOverride = true
		}
		if iss.RuleID == "custom_tawk_gate" && iss.Article == "Điều 6" {
			foundCustom = true
		}
	}
	if !foundOverride {
		t.Errorf("expected severity override to CRITICAL for pdpl_dsar_gdpr_30_day_timer")
	}
	if !foundCustom {
		t.Errorf("expected custom_tawk_gate issue to be detected")
	}
}
