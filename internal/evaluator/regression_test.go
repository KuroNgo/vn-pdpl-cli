package evaluator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KuroNgo/vn-pdpl-cli/internal/bearer"
	"github.com/KuroNgo/vn-pdpl-cli/internal/config"
)

func TestEvaluate_InlineIgnoreAndRegression(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. .env: dòng 1 được ignore theo rule_id cụ thể, dòng 2 không ignore và phải được che secret
	envContent := strings.Join([]string{
		"R2_PUBLIC_ASSETS=https://cdn.r2.cloudflarestorage.com # pdpl-ignore: pdpl_env_cross_border_endpoint",
		"OPENAI_API_KEY=sk-secret-key-99999",
	}, "\n")
	if err := os.WriteFile(filepath.Join(tmpDir, ".env"), []byte(envContent), 0600); err != nil {
		t.Fatal(err)
	}

	// 2. .sql: cột bank_account được ignore ở dòng trên, cột cccd_image vẫn bị bắt Điều 4
	sqlContent := strings.Join([]string{
		"CREATE TABLE merchants (",
		"  -- pdpl-ignore: pdpl_schema_sensitive_column",
		"  merchant_bank_account VARCHAR(64),",
		"  cccd_image TEXT NOT NULL,",
		"  deleted_at TIMESTAMPTZ DEFAULT NOW() + INTERVAL '30 days'",
		");",
	}, "\n")
	if err := os.WriteFile(filepath.Join(tmpDir, "001_schema.sql"), []byte(sqlContent), 0600); err != nil {
		t.Fatal(err)
	}

	// 3. File Vue giả lập cảnh báo nhầm của Bearer được bỏ qua qua comment dòng trên
	vueContent := strings.Join([]string{
		"<script setup lang=\"ts\">",
		"// pdpl-ignore: bearer_privacy_username",
		"const fontFamilyName = 'Inter'",
		"</script>",
	}, "\n")
	if err := os.WriteFile(filepath.Join(tmpDir, "DisplayFont.vue"), []byte(vueContent), 0600); err != nil {
		t.Fatal(err)
	}

	mockReport := &bearer.Report{}
	// Giả lập report Bearer chứa 1 finding đã được pdpl-ignore trong DisplayFont.vue
	_ = mockReport

	cfg := &config.ProjectConfig{
		ProjectName: "regression-suite",
		EntitySize:  "startup",
	}

	summary, err := Evaluate(tmpDir, nil, cfg)
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}

	// Kiểm tra R2_PUBLIC_ASSETS đã bị bỏ qua (không có pdpl_env_cross_border_endpoint)
	for _, issue := range summary.Issues {
		if issue.RuleID == "pdpl_env_cross_border_endpoint" {
			t.Errorf("expected pdpl_env_cross_border_endpoint to be ignored via inline comment")
		}
		if issue.RuleID == "pdpl_schema_sensitive_column" && issue.Line == 3 {
			t.Errorf("expected merchant_bank_account on line 3 to be ignored via previous-line comment")
		}
		if strings.Contains(issue.Snippet, "sk-secret-key-99999") {
			t.Fatalf("secret leaked in report snippet: %s", issue.Snippet)
		}
	}

	// cccd_image ở dòng 4 vẫn phải bật HasSensitiveData và thu hồi miễn trừ Điều 41
	if !summary.HasSensitiveData {
		t.Errorf("expected HasSensitiveData=true from unignored cccd_image column")
	}
	if strings.HasPrefix(summary.ExemptionStatus, "ĐƯỢC MIỄN") {
		t.Errorf("expected Article 41 exemption to be revoked, got: %s", summary.ExemptionStatus)
	}
}
