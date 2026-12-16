package evaluator

import (
	"fmt"
	"strings"

	"github.com/KuroNgo/vn-pdpl-cli/internal/bearer"
	"github.com/KuroNgo/vn-pdpl-cli/internal/config"
	"github.com/KuroNgo/vn-pdpl-cli/internal/scanner"
)

type PDPLIssue struct {
	RuleID      string `json:"rule_id"`
	Article     string `json:"article"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Code        string `json:"code,omitempty"`
	Snippet     string `json:"snippet,omitempty"`
	Remediation string `json:"remediation"`
}

type EvaluationSummary struct {
	ProjectName      string      `json:"project_name"`
	TotalIssues      int         `json:"total_issues"`
	HasSensitiveData bool        `json:"has_sensitive_data"`
	HasCrossBorder   bool        `json:"has_cross_border"`
	ExemptionStatus  string      `json:"exemption_status"`
	RequiredFilings  []string    `json:"required_filings"`
	Issues           []PDPLIssue `json:"issues"`
}

type Summary = EvaluationSummary
type Issue = PDPLIssue

type evaluatedFinding struct {
	issue         PDPLIssue
	isSensitive   bool
	isCrossBorder bool
}

var basicPrivacySubjects = map[string]bool{
	"country":           true,
	"email address":     true,
	"firstname":         true,
	"lastname":          true,
	"fullname":          true,
	"ip address":        true,
	"image":             true,
	"telephone number":  true,
	"physical address":  true,
	"unique identifier": true,
	"device identifier": true,
	"interactions":      true,
	"spoken languages":  true,
	"group membership":  true,
	"geographic":        true,
}

var sensitivePrivacySubjects = map[string]bool{
	"bank account": true,
	"credit card":  true,
	"biometric":    true,
	"health":       true,
	"medical":      true,
	"genetic":      true,
	"location":     true,
	"geolocation":  true,
	"gps":          true,
}

func Evaluate(target string, report *bearer.Report, cfg *config.ProjectConfig, skipGlobs ...string) (*EvaluationSummary, error) {
	if cfg == nil {
		cfg = config.DefaultConfig("")
	}

	disabled := make(map[string]bool, len(cfg.DisabledRules))
	for _, id := range cfg.DisabledRules {
		disabled[strings.TrimSpace(id)] = true
	}

	smartFilter := NewSmartFilter(target)
	var collected []evaluatedFinding

	if report != nil {
		for _, f := range report.AllFindings() {
			if disabled[f.ID] {
				continue
			}
			if f.Filename != "" && f.LineNumber > 0 {
				lines := smartFilter.loadFileLines(f.Filename)
				if scanner.IsLineIgnored(lines, f.LineNumber-1, f.ID) {
					continue
				}
			}

			article, sev, remediation, isSensitive, isCrossBorder := classifyFinding(f, cfg)
			codeExtract := strings.TrimSpace(f.CodeExtract)

			collected = append(collected, evaluatedFinding{
				issue: PDPLIssue{
					RuleID:      f.ID,
					Article:     article,
					Title:       f.Title,
					Severity:    sev,
					File:        f.Filename,
					Line:        f.LineNumber,
					Code:        codeExtract,
					Snippet:     codeExtract,
					Remediation: remediation,
				},
				isSensitive:   isSensitive,
				isCrossBorder: isCrossBorder,
			})
		}
	}

	configFindings, err := scanner.ScanProject(target, cfg, skipGlobs...)
	if err != nil {
		return nil, err
	}
	for _, cf := range configFindings {
		collected = append(collected, evaluatedFinding{
			issue: PDPLIssue{
				RuleID:      cf.RuleID,
				Article:     cf.Article,
				Title:       cf.Title,
				Severity:    cf.Severity,
				File:        cf.File,
				Line:        cf.Line,
				Code:        cf.Snippet,
				Snippet:     cf.Snippet,
				Remediation: cf.Remediation,
			},
			isSensitive:   cf.IsSensitive,
			isCrossBorder: cf.IsCrossBorder,
		})
	}

	summary := &EvaluationSummary{
		ProjectName: cfg.ProjectName,
	}
	for _, item := range collected {
		if smartFilter.ShouldSuppress(item.issue) {
			continue
		}
		if item.isSensitive {
			summary.HasSensitiveData = true
		}
		if item.isCrossBorder {
			summary.HasCrossBorder = true
		}
		summary.Issues = append(summary.Issues, item.issue)
	}

	summary.TotalIssues = len(summary.Issues)
	summary.ExemptionStatus, summary.RequiredFilings = evaluateArticle41(
		cfg,
		summary.HasSensitiveData,
		summary.HasCrossBorder,
	)

	return summary, nil
}

func classifyFinding(f bearer.Finding, cfg *config.ProjectConfig) (article, sev, remediation string, isSensitive, isCrossBorder bool) {
	idLower := strings.ToLower(f.ID)
	dtLower := strings.ToLower(strings.TrimSpace(f.DataType))

	if strings.HasPrefix(idLower, "bearer_privacy_") && dtLower != "" {
		switch {
		case dtLower == "passwords":
			article, sev = "Điều 12", "LOW"
			remediation = "Đảm bảo mật khẩu luôn được băm an toàn (Argon2id/bcrypt), không ghi log plaintext và mã hóa kênh truyền (Điều 12)."
		case sensitivePrivacySubjects[dtLower]:
			isSensitive = true
			article, sev = "Điều 4", "HIGH"
			remediation = "Gắn nhãn nhạy cảm, siết RBAC, mã hóa at-rest/in-transit và hiển thị cảnh báo 'dữ liệu cá nhân nhạy cảm' khi xin consent (Điều 4 & Điều 6)."
		case basicPrivacySubjects[dtLower]:
			article, sev = "Điều 3 & Điều 12", "LOW"
			remediation = "Kiểm soát phạm vi thu thập dữ liệu cơ bản, mã hóa truyền tải/lưu trữ và hỗ trợ quyền chủ thể dữ liệu (Điều 5 & Điều 12)."
		default:
			article, sev = "Điều 3 & Điều 12", "MEDIUM"
			remediation = "Kiểm soát phạm vi thu thập, mã hóa truyền tải/lưu trữ và ghi nhận luồng dữ liệu cho hồ sơ tuân thủ."
		}
	} else {
		article, sev, remediation, isSensitive, isCrossBorder = mapRuleToDecree356(f.ID, f.Severity)
	}

	if overrideSev, ok := cfg.SeverityOverrides[f.ID]; ok && strings.TrimSpace(overrideSev) != "" {
		sev = strings.ToUpper(strings.TrimSpace(overrideSev))
	} else if f.Severity != "" && !strings.HasPrefix(idLower, "bearer_privacy_") {
		sev = strings.ToUpper(strings.TrimSpace(f.Severity))
	}

	return article, sev, remediation, isSensitive, isCrossBorder
}

func mapRuleToDecree356(ruleID, fallbackSev string) (article, sev, remediation string, isSensitive, isCrossBorder bool) {
	id := strings.ToLower(ruleID)
	sev = strings.ToUpper(strings.TrimSpace(fallbackSev))
	if sev == "" {
		sev = "MEDIUM"
	}

	isSensitive = strings.Contains(id, "sensitive") ||
		strings.Contains(id, "cccd") ||
		strings.Contains(id, "bank") ||
		strings.Contains(id, "gps") ||
		strings.Contains(id, "biometric") ||
		strings.Contains(id, "health")

	isCrossBorder = strings.Contains(id, "cross_border") ||
		strings.Contains(id, "cloud_storage") ||
		strings.Contains(id, "transfer")

	switch {
	case isSensitive && isCrossBorder:
		return "Điều 4 & Điều 17", sev, "Dữ liệu nhạy cảm chuyển ra nước ngoài: gắn nhãn nhạy cảm, siết RBAC, mã hóa at-rest/in-transit và lập hồ sơ đánh giá tác động (Mẫu số 09 & Mẫu số 10).", true, true
	case isSensitive:
		return "Điều 4", sev, "Gắn nhãn nhạy cảm, siết RBAC, mã hóa at-rest/in-transit và hiển thị cảnh báo 'dữ liệu cá nhân nhạy cảm' khi xin consent (Điều 4 & Điều 6).", true, false
	case isCrossBorder:
		return "Điều 17", sev, "Rà soát luồng chuyển dữ liệu ra nước ngoài, kiểm tra phương thức lưu trữ và chuẩn bị hồ sơ đánh giá tác động chuyển dữ liệu nếu thuộc diện bắt buộc.", false, true
	case strings.Contains(id, "consent"):
		return "Điều 6", sev, "Đảm bảo opt-in chủ động, không tích sẵn mặc định và lưu log đồng thuận có thể rút lại dễ dàng.", false, false
	case strings.Contains(id, "dsar") || strings.Contains(id, "retention") || strings.Contains(id, "30_day"):
		return "Điều 5", sev, "Cấu hình thời hạn xử lý yêu cầu và xóa/ẩn danh dữ liệu đúng quy định hiện hành thay vì mặc định 30 ngày kiểu GDPR.", false, false
	default:
		return "Điều 12", sev, "Rà soát biện pháp bảo mật kỹ thuật và phân quyền truy cập dữ liệu cá nhân.", false, false
	}
}

func evaluateArticle41(cfg *config.ProjectConfig, hasSensitive, hasCrossBorder bool) (string, []string) {
	var filings []string
	var reasons []string

	entitySize := strings.ToLower(strings.TrimSpace(cfg.EntitySize))
	if entitySize == "medium" || entitySize == "large" || entitySize == "enterprise" {
		reasons = append(reasons, fmt.Sprintf("Quy mô tổ chức (%s) không thuộc nhóm doanh nghiệp nhỏ/siêu nhỏ/startup", cfg.EntitySize))
	}

	if hasSensitive {
		reasons = append(reasons, "Có dấu hiệu trực tiếp xử lý dữ liệu cá nhân nhạy cảm (Điều 4)")
		filings = append(filings, "Hồ sơ đánh giá tác động xử lý dữ liệu cá nhân - Mẫu số 10 (nộp Cục A05 trong 60 ngày)")
		filings = append(filings, "Quyết định chỉ định nhân sự/bộ phận bảo vệ dữ liệu cá nhân - DPO (Điều 13)")
	}
	if cfg.IsDataProcessorB2B {
		reasons = append(reasons, "Hoạt động cung cấp dịch vụ xử lý dữ liệu cá nhân thay mặt bên khác (B2B)")
		filings = append(filings, "Hồ sơ cấp phép kinh doanh dịch vụ xử lý dữ liệu cá nhân - Mẫu số 04 (Điều 21)")
	}
	if cfg.EstimatedSubjects >= 100000 {
		reasons = append(reasons, fmt.Sprintf("Quy mô ước lượng chủ thể dữ liệu đạt ngưỡng >= 100.000 (%d)", cfg.EstimatedSubjects))
		filings = append(filings, "Hồ sơ đánh giá tác động xử lý dữ liệu cá nhân - Mẫu số 10 (nộp Cục A05 trong 60 ngày)")
		filings = append(filings, "Quyết định chỉ định nhân sự/bộ phận bảo vệ dữ liệu cá nhân - DPO (Điều 13)")
	}

	if len(reasons) == 0 {
		if hasCrossBorder {
			filings = append(filings, "Được miễn/hoãn nộp Mẫu số 09 (chuyển dữ liệu xuyên biên giới) trong 5 năm theo Điều 41, nhưng vẫn cần lưu hợp đồng/cam kết bảo vệ dữ liệu với nhà cung cấp hạ tầng.")
		}
		filings = append(filings, "Vẫn phải tuân thủ xin Consent (Điều 6), SLA DSAR (Điều 5) và bảo mật dữ liệu (Điều 12).")
		return "ĐƯỢC MIỄN / HOÃN THỦ TỤC HÀNH CHÍNH (Điều 41: miễn DPIA & DPO)", filings
	}

	if hasCrossBorder {
		filings = append(filings, "Hồ sơ đánh giá tác động chuyển dữ liệu cá nhân ra nước ngoài - Mẫu số 09 (nộp Cục A05 trong 60 ngày)")
	}
	if len(filings) == 0 {
		filings = append(filings, "Hồ sơ đánh giá tác động xử lý dữ liệu cá nhân - Mẫu số 10 (nộp Cục A05 trong 60 ngày)")
		filings = append(filings, "Quyết định chỉ định nhân sự/bộ phận bảo vệ dữ liệu cá nhân - DPO (Điều 13)")
	}

	return fmt.Sprintf("KHÔNG ĐƯỢC MIỄN ĐIỀU 41 (%s)", strings.Join(reasons, "; ")), filings
}
