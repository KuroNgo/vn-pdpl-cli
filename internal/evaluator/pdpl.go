package evaluator

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/KuroNgo/pdpi-cli/internal/bearer"
	"github.com/KuroNgo/pdpi-cli/internal/config"
)

type PDPLIssue struct {
	RuleID      string `json:"rule_id"`
	Article     string `json:"article"`
	Category    string `json:"category"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Snippet     string `json:"snippet"`
	Remediation string `json:"remediation"`
}

type Summary struct {
	TotalIssues      int         `json:"total_issues"`
	HasSensitiveData bool        `json:"has_sensitive_data"`
	HasCrossBorder   bool        `json:"has_cross_border"`
	ExemptionStatus  string      `json:"exemption_status"`
	RequiredFilings  []string    `json:"required_filings"`
	Issues           []PDPLIssue `json:"issues"`
}

func Evaluate(target string, rep *bearer.Report, cfg *config.ProjectConfig) (*Summary, error) {
	disabled := make(map[string]bool)
	for _, id := range cfg.DisabledRules {
		disabled[id] = true
	}

	sum := &Summary{}

	for _, f := range rep.AllFindings() {
		if disabled[f.ID] {
			continue
		}
		sev := strings.ToUpper(f.Severity)
		if override, ok := cfg.SeverityOverrides[f.ID]; ok {
			sev = strings.ToUpper(override)
		}

		article, category, remediation := mapRuleToDecree356(f)
		if article == "Điều 4" {
			sum.HasSensitiveData = true
		}
		if article == "Điều 17-20" {
			sum.HasCrossBorder = true
		}

		sum.Issues = append(sum.Issues, PDPLIssue{
			RuleID:      f.ID,
			Article:     article,
			Category:    category,
			Title:       f.Title,
			Severity:    sev,
			File:        f.Filename,
			Line:        f.LineNumber,
			Snippet:     strings.TrimSpace(f.CodeExtract),
			Remediation: remediation,
		})
	}

	// Quét bổ sung từ khóa nhạy cảm riêng của dự án và custom_checks trong .pdpl.yml
	customIssues, err := runCustomProjectChecks(target, cfg, disabled)
	if err != nil {
		return nil, err
	}
	for _, ci := range customIssues {
		if ci.Article == "Điều 4" {
			sum.HasSensitiveData = true
		}
		if ci.Article == "Điều 17-20" {
			sum.HasCrossBorder = true
		}
		sum.Issues = append(sum.Issues, ci)
	}

	sum.TotalIssues = len(sum.Issues)
	sum.ExemptionStatus, sum.RequiredFilings = evaluateArticle41(cfg, sum.HasSensitiveData, sum.HasCrossBorder)
	return sum, nil
}

func mapRuleToDecree356(f bearer.Finding) (article, category, remediation string) {
	id := strings.ToLower(f.ID)
	dt := strings.ToLower(f.DataType)

	switch {
	case strings.Contains(id, "sensitive") ||
		strings.Contains(dt, "location") ||
		strings.Contains(dt, "geolocation") ||
		strings.Contains(dt, "credit_card") ||
		strings.Contains(dt, "bank") ||
		strings.Contains(dt, "biometric") ||
		strings.Contains(dt, "health"):
		return "Điều 4", "Dữ liệu cá nhân nhạy cảm",
			"Gắn nhãn nhạy cảm, siết RBAC, mã hóa at-rest/in-transit và hiển thị cảnh báo 'dữ liệu cá nhân nhạy cảm' khi xin consent (Điều 4 & Điều 6)."

	case strings.Contains(id, "consent"):
		return "Điều 6", "Sự đồng ý của chủ thể dữ liệu",
			"Bỏ cờ đồng ý mặc định, tách checkbox theo mục đích và lưu audit log (ai, thời điểm, nội dung đồng ý)."

	case strings.Contains(id, "dsar") || strings.Contains(id, "sla"):
		return "Điều 5", "Quyền chủ thể dữ liệu & SLA",
			"Đảm bảo phản hồi trong 02 ngày làm việc; hoàn tất xem/sửa <= 10 ngày, rút consent <= 15 ngày, xóa cứng <= 20 ngày."

	case strings.Contains(id, "cross_border") || strings.Contains(id, "cloud"):
		return "Điều 17-20", "Chuyển dữ liệu xuyên biên giới",
			"Kiểm tra region máy chủ/cloud ngoài Việt Nam; lập Mẫu số 09 nộp Cục A05 trong 60 ngày nếu không thuộc diện miễn Điều 41."

	default:
		return "Điều 3 & Điều 12", "Dữ liệu cá nhân cơ bản & Bảo mật hệ thống",
			"Kiểm soát phạm vi thu thập, mã hóa truyền tải/lưu trữ và ghi nhận luồng dữ liệu cho Mẫu số 10."
	}
}

func evaluateArticle41(cfg *config.ProjectConfig, hasSensitive, hasCrossBorder bool) (string, []string) {
	var reasons []string
	if cfg.IsDataProcessorB2B {
		reasons = append(reasons, "Kinh doanh dịch vụ xử lý dữ liệu cá nhân (Điều 21)")
	}
	if hasSensitive {
		reasons = append(reasons, "Có dấu hiệu trực tiếp xử lý dữ liệu cá nhân nhạy cảm (Điều 4)")
	}
	if cfg.EstimatedSubjects >= 100000 {
		reasons = append(reasons, "Quy mô đạt từ 100.000 chủ thể dữ liệu trở lên")
	}

	isSmallOrMicro := cfg.EntitySize == "micro" || cfg.EntitySize == "startup" || cfg.EntitySize == "small"

	if isSmallOrMicro && len(reasons) == 0 {
		return "ĐƯỢC MIỄN / HOÃN THỦ TỤC HÀNH CHÍNH (Điều 41: miễn DPIA & DPO)",
			[]string{"Vẫn phải tuân thủ xin Consent (Điều 6), SLA DSAR (Điều 5) và bảo mật dữ liệu (Điều 12)."}
	}

	filings := []string{
		"Hồ sơ đánh giá tác động xử lý dữ liệu cá nhân - Mẫu số 10 (nộp Cục A05 trong 60 ngày)",
		"Quyết định chỉ định nhân sự/bộ phận bảo vệ dữ liệu cá nhân - DPO (Điều 13)",
	}
	if hasCrossBorder {
		filings = append(filings, "Hồ sơ đánh giá tác động chuyển dữ liệu cá nhân xuyên biên giới - Mẫu số 09 (nộp Cục A05 trong 60 ngày)")
	}
	if cfg.IsDataProcessorB2B {
		filings = append(filings, "Giấy chứng nhận đủ điều kiện kinh doanh dịch vụ xử lý dữ liệu cá nhân - Mẫu số 04 (Điều 22-25)")
	}

	status := "BẮT BUỘC NỘP HỒ SƠ ĐẦY ĐỦ"
	if len(reasons) > 0 {
		status = fmt.Sprintf("KHÔNG ĐƯỢC MIỄN ĐIỀU 41 (%s)", strings.Join(reasons, "; "))
	}
	return status, filings
}

func runCustomProjectChecks(target string, cfg *config.ProjectConfig, disabled map[string]bool) ([]PDPLIssue, error) {
	checks := append([]config.CustomPattern{}, cfg.CustomChecks...)
	if len(cfg.ExtraSensitiveTerms) > 0 {
		escaped := make([]string, 0, len(cfg.ExtraSensitiveTerms))
		for _, t := range cfg.ExtraSensitiveTerms {
			if strings.TrimSpace(t) != "" {
				escaped = append(escaped, regexp.QuoteMeta(strings.TrimSpace(t)))
			}
		}
		if len(escaped) > 0 {
			checks = append(checks, config.CustomPattern{
				ID:          "pdpl_custom_sensitive_terms",
				Article:     "Điều 4",
				Title:       "Custom Sensitive Field Matched",
				Severity:    "HIGH",
				Regex:       fmt.Sprintf(`(?i)\b(%s)\b`, strings.Join(escaped, "|")),
				Remediation: "Kiểm tra phân quyền, mã hóa và thông báo dữ liệu nhạy cảm cho trường dữ liệu tùy chỉnh này.",
			})
		}
	}

	if len(checks) == 0 {
		return nil, nil
	}

	type compiled struct {
		cfg config.CustomPattern
		re  *regexp.Regexp
	}
	var list []compiled
	for _, c := range checks {
		if disabled[c.ID] || c.Regex == "" {
			continue
		}
		re, err := regexp.Compile(c.Regex)
		if err != nil {
			return nil, fmt.Errorf("regex không hợp lệ ở rule %s: %w", c.ID, err)
		}
		list = append(list, compiled{cfg: c, re: re})
	}

	var issues []PDPLIssue
	validExts := map[string]bool{
		".go": true, ".ts": true, ".vue": true, ".js": true,
		".sql": true, ".yml": true, ".yaml": true, ".json": true, ".env": true,
	}

	err := filepath.WalkDir(target, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !validExts[strings.ToLower(filepath.Ext(path))] {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		lines := strings.Split(string(raw), "\n")
		for idx, line := range lines {
			for _, item := range list {
				if item.re.MatchString(line) {
					sev := strings.ToUpper(item.cfg.Severity)
					if override, ok := cfg.SeverityOverrides[item.cfg.ID]; ok {
						sev = strings.ToUpper(override)
					}
					art := item.cfg.Article
					if art == "" {
						art = "Điều 4"
					}
					issues = append(issues, PDPLIssue{
						RuleID:      item.cfg.ID,
						Article:     art,
						Category:    "Custom Project Rule",
						Title:       item.cfg.Title,
						Severity:    sev,
						File:        path,
						Line:        idx + 1,
						Snippet:     strings.TrimSpace(line),
						Remediation: item.cfg.Remediation,
					})
				}
			}
		}
		return nil
	})
	return issues, err
}
