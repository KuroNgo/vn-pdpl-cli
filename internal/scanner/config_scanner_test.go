package scanner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/KuroNgo/vn-pdpl-cli/internal/config"
)

func TestScanProject_RulesIgnoreAndRedaction(t *testing.T) {
	tmp := t.TempDir()

	// 1. File .env chứa endpoint xuyên biên giới -> phải bắt và che secret
	envContent := "R2_ENDPOINT=https://account.r2.cloudflarestorage.com/bucket\nOPENAI_API_KEY=sk-secret-123\n"
	if err := os.WriteFile(filepath.Join(tmp, ".env.prod"), []byte(envContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. File Go có 1 dòng gắn pdpl-ignore và 2 dòng khớp biến thể camelCase
	goContent := `package payment
// pdpl-ignore: pdpl_custom_sensitive_terms
type SepayWebhookPayload struct{}

func handle() {
	var userBankAccount string
	_ = userBankAccount
}`
	if err := os.WriteFile(filepath.Join(tmp, "handler.go"), []byte(goContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. File generated *.pb.go -> phải tự động bỏ qua
	if err := os.WriteFile(filepath.Join(tmp, "user.pb.go"), []byte("var userBankAccount string"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultConfig("test-app")
	cfg.ExtraSensitiveTerms = []string{"sepay_webhook_payload", "sepayWebhookPayload"}

	findings, err := ScanProject(tmp, cfg)
	if err != nil {
		t.Fatalf("ScanProject failed: %v", err)
	}

	if len(findings) != 5 {
		t.Fatalf("expected 5 findings (3 from .env.prod + 2 from handler.go), got %d: %+v", len(findings), findings)
	}

	for _, f := range findings {
		if f.File == "user.pb.go" {
			t.Errorf("generated file user.pb.go should be skipped")
		}
		if f.RuleID == "pdpl_env_third_party_ai_analytics" && f.Snippet != "OPENAI_API_KEY=***REDACTED***" {
			t.Errorf("expected redacted snippet, got %q", f.Snippet)
		}
	}
}

func TestExpandTermVariants(t *testing.T) {
	variants := ExpandTermVariants("sepay_webhook_payload")
	expected := map[string]bool{
		"sepay_webhook_payload": false,
		"sepayWebhookPayload":   false,
		"SepayWebhookPayload":   false,
		"SEPAY_WEBHOOK_PAYLOAD": false,
	}
	for _, v := range variants {
		if _, ok := expected[v]; ok {
			expected[v] = true
		}
	}
	for k, found := range expected {
		if !found {
			t.Errorf("missing expected variant %q in %v", k, variants)
		}
	}
}
