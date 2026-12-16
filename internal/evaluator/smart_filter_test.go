package evaluator

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSmartFilter_ContextAwareness(t *testing.T) {
	tmp := t.TempDir()

	// 1. Tạo file hóa đơn PDF doanh nghiệp (maroto/data.go)
	invoiceFile := filepath.Join("internal", "services", "billing_service", "shared", "pdf", "maroto", "data.go")
	if err := os.MkdirAll(filepath.Join(tmp, filepath.Dir(invoiceFile)), 0o755); err != nil {
		t.Fatal(err)
	}
	invoiceSrc := `package maroto
type BankAccount struct {
	AccountHolder string
	BankName      string
	SwiftCode     string
}`
	if err := os.WriteFile(filepath.Join(tmp, invoiceFile), []byte(invoiceSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Tạo file OTel Collector trỏ ra hạ tầng ngoài Việt Nam
	otelFile := filepath.Join("deploy", "otel-collector-config.yaml")
	if err := os.MkdirAll(filepath.Join(tmp, "deploy"), 0o755); err != nil {
		t.Fatal(err)
	}
	otelSrc := `exporters:
  otlphttp/grafana:
    endpoint: "https://otlp-gateway-prod-ap-southeast-1.grafana.net/otlp"`
	if err := os.WriteFile(filepath.Join(tmp, otelFile), []byte(otelSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	sf := NewSmartFilter(tmp)
	findings := []PDPLIssue{
		// Cảnh báo giả 1: BankAccount trên hóa đơn doanh nghiệp -> phải được lọc bỏ
		{
			RuleID:   "pdpl_custom_sensitive_terms",
			Severity: "HIGH",
			File:     invoiceFile,
			Line:     2,
			Snippet:  "type BankAccount struct {",
		},
		// Cảnh báo giả 2: Biến font/display bị nhận nhầm username -> phải được lọc bỏ
		{
			RuleID:   "bearer_privacy_username",
			Severity: "MEDIUM",
			File:     "src/modules/tenant_service/components/settings/DisplayFontSettingsCard.vue",
			Line:     0,
		},
		// Cảnh báo thật 1: Endpoint OTel đặt tại ap-southeast-1 -> phải giữ lại để ghi nhận Điều 17
		{
			RuleID:   "pdpl_env_cross_border_endpoint",
			Severity: "MEDIUM",
			File:     otelFile,
			Line:     3,
			Snippet:  `endpoint: "https://otlp-gateway-prod-ap-southeast-1.grafana.net/otlp"`,
		},
		// Cảnh báo thật 2: Tài khoản ngân hàng cá nhân của người dùng -> phải giữ lại
		{
			RuleID:   "pdpl_custom_sensitive_terms",
			Severity: "HIGH",
			File:     "internal/services/kyc/payout.go",
			Line:     14,
			Snippet:  "user_id := req.UserID; userBankAccount := req.BankAccount",
		},
	}

	got := sf.Apply(findings)
	if len(got) != 2 {
		t.Fatalf("expected 2 true findings after smart filter, got %d: %+v", len(got), got)
	}
}
