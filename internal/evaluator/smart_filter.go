package evaluator

import (
	"os"
	"path/filepath"
	"strings"
)

// SmartFilter áp dụng phân tích ngữ cảnh để giảm cảnh báo giả trước khi xuất báo cáo.
type SmartFilter struct {
	rootDir   string
	fileCache map[string][]string
}

func NewSmartFilter(rootDir string) *SmartFilter {
	return &SmartFilter{
		rootDir:   rootDir,
		fileCache: make(map[string][]string),
	}
}

func (sf *SmartFilter) Apply(issues []PDPLIssue) []PDPLIssue {
	filtered := make([]PDPLIssue, 0, len(issues))
	for _, iss := range issues {
		if sf.ShouldSuppress(iss) {
			continue
		}
		filtered = append(filtered, iss)
	}
	return filtered
}

func (sf *SmartFilter) ShouldSuppress(iss PDPLIssue) bool {
	pathLower := strings.ToLower(filepath.ToSlash(iss.File))
	ctxLower := strings.ToLower(sf.readContextWindow(iss.File, iss.Line, 6) + "\n" + iss.Snippet + "\n" + iss.Title)

	// 0. Tài liệu Markdown (README.md, SKILL.md, docs/*.md) không phải mã nguồn hay schema thực thi
	if strings.HasSuffix(pathLower, ".md") &&
		(iss.RuleID == "pdpl_custom_sensitive_terms" || strings.HasPrefix(iss.RuleID, "bearer_privacy_")) {
		return true
	}

	// 1. Bỏ qua nội dung tĩnh marketing, tài liệu, test và fixture đối với nhóm kiểm kê LOW
	if strings.EqualFold(iss.Severity, "LOW") && isNonRuntimeContentPath(pathLower) {
		return true
	}

	// 2. Bỏ qua cảnh báo giả username tại các component giao diện/font/theme
	if iss.RuleID == "bearer_privacy_username" && isUIDisplayContext(pathLower, ctxLower) {
		return true
	}

	// 3. Phân biệt tài khoản ngân hàng thụ hưởng của doanh nghiệp (hóa đơn PDF/merchant) với tài khoản cá nhân
	if isBankAccountFinding(iss) && isCorporateEntityBankContext(pathLower, ctxLower) {
		return true
	}

	// 4. Bỏ qua endpoint Telemetry (OTel/Grafana) nếu file cấu hình đã có bộ lọc xóa IP/email
	if iss.RuleID == "pdpl_env_cross_border_endpoint" && sf.isSanitizedTelemetryConfig(iss.File, pathLower, ctxLower) {
		return true
	}

	return false
}

func isNonRuntimeContentPath(rawPaths string) bool {
	parts := strings.Split(rawPaths, ",")
	if len(parts) == 0 {
		return false
	}
	nonRuntimeDirs := []string{
		"marketing_site/", "/marketing/", "/blog/", "/landing/",
		"/docs/", "/testdata/", "/fixtures/", "/__tests__/",
	}
	for _, part := range parts {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		isNonRuntime := strings.HasSuffix(p, "_test.go") ||
			strings.HasSuffix(p, ".spec.ts") ||
			strings.HasSuffix(p, ".test.ts")
		if !isNonRuntime {
			for _, dir := range nonRuntimeDirs {
				if strings.HasPrefix(p, strings.TrimPrefix(dir, "/")) || strings.Contains(p, dir) {
					isNonRuntime = true
					break
				}
			}
		}
		if !isNonRuntime {
			return false
		}
	}
	return true
}

func isUIDisplayContext(pathLower, ctxLower string) bool {
	uiSignals := []string{"font", "theme", "display", "appearance", "typography", "palette"}
	authSignals := []string{"login", "auth", "register", "password", "credential", "signin", "signup"}

	hasUI := containsAny(pathLower, uiSignals) || containsAny(ctxLower, uiSignals)
	hasAuth := containsAny(pathLower, authSignals) || containsAny(ctxLower, authSignals)
	return hasUI && !hasAuth
}

func isBankAccountFinding(iss PDPLIssue) bool {
	if iss.RuleID != "pdpl_custom_sensitive_terms" && iss.RuleID != "pdpl_schema_sensitive_column" {
		return false
	}
	combined := strings.ToLower(iss.Title + " " + iss.Snippet)
	return containsAny(combined, []string{"bankaccount", "bank_account", "tai_khoan_ngan_hang", "taikhoannganhang"})
}

func isCorporateEntityBankContext(pathLower, ctxLower string) bool {
	corporateSignals := []string{
		"invoice", "maroto", "footer", "merchant", "settlement",
		"company", "billing", "swiftcode", "swift_code", "routingnumber",
		"routing_number", "beneficiary", "remittance", "vat",
	}
	personalSignals := []string{
		"user_id", "userid", "customer_id", "customerid",
		"employee", "kyc", "cccd", "cmnd", "citizen", "passport", "payroll", "salary",
	}

	hasCorporate := containsAny(pathLower, corporateSignals) || containsAny(ctxLower, corporateSignals)
	hasPersonal := containsAny(ctxLower, personalSignals)
	return hasCorporate && !hasPersonal
}

func (sf *SmartFilter) isSanitizedTelemetryConfig(relFile, pathLower, ctxLower string) bool {
	telemetrySignals := []string{"otel", "grafana.net", "jaeger", "tempo", "prometheus", "datadog", "newrelic", "sentry"}
	if !containsAny(pathLower, telemetrySignals) && !containsAny(ctxLower, telemetrySignals) {
		return false
	}

	lines := sf.loadFileLines(relFile)
	if len(lines) == 0 {
		return false
	}
	fullText := strings.ToLower(strings.Join(lines, "\n"))

	hasProcessor := strings.Contains(fullText, "attributes/") || strings.Contains(fullText, "redaction")
	stripsIP := containsAny(fullText, []string{"client.address", "http.client_ip", "net.peer.ip", "network.peer.address"})
	stripsEmail := containsAny(fullText, []string{"user.email", "enduser.id", "user_email"})
	hasDeleteAction := strings.Contains(fullText, "action: delete") || strings.Contains(fullText, "action: hash")

	return hasProcessor && hasDeleteAction && (stripsIP || stripsEmail)
}

func (sf *SmartFilter) readContextWindow(relFile string, lineNum, radius int) string {
	if lineNum <= 0 {
		return ""
	}
	lines := sf.loadFileLines(relFile)
	if len(lines) == 0 {
		return ""
	}
	start := lineNum - 1 - radius
	if start < 0 {
		start = 0
	}
	end := lineNum + radius
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[start:end], "\n")
}

func (sf *SmartFilter) loadFileLines(relFile string) []string {
	firstPath := strings.TrimSpace(strings.Split(relFile, ",")[0])
	if lines, ok := sf.fileCache[firstPath]; ok {
		return lines
	}
	fullPath := firstPath
	if !filepath.IsAbs(fullPath) && sf.rootDir != "" {
		fullPath = filepath.Join(sf.rootDir, firstPath)
	}
	data, err := os.ReadFile(fullPath)
	if err != nil {
		sf.fileCache[firstPath] = nil
		return nil
	}
	lines := strings.Split(string(data), "\n")
	sf.fileCache[firstPath] = lines
	return lines
}

func containsAny(haystack string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}
