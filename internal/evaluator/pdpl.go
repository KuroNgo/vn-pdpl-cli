package evaluator

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/KuroNgo/vn-pdpl-cli/internal/bearer"
	"github.com/KuroNgo/vn-pdpl-cli/internal/config"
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

type fileScope string

const (
	scopeAll      fileScope = "all"
	scopeEnvInfra fileScope = "env_infra"
	scopeSchema   fileScope = "schema"
)

type compiledCheck struct {
	id          string
	article     string
	title       string
	severity    string
	remediation string
	re          *regexp.Regexp
	scope       fileScope
	isSensitive bool
	isCross     bool
}

var (
	article4Regex           = regexp.MustCompile(`(?i)(?:^|[^\p{L}0-9])điều\s*4(?:$|[^0-9])`)
	crossBorderArticleRegex = regexp.MustCompile(`(?i)(?:^|[^\p{L}0-9])điều\s*(?:17|18|19|20)(?:$|[^0-9])`)
	ignoreDirectiveRegex    = regexp.MustCompile(`(?i)(?://|#|--|/\*|<!--)\s*pdpl-ignore(?:\s*:\s*([a-zA-Z0-9_,\s*-]+))?`)
)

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

var builtinNonCodeChecks = []compiledCheck{
	{
		id:          "pdpl_env_cross_border_endpoint",
		article:     "Điều 17",
		title:       "Cross-Border Cloud / Database Endpoint in Config",
		severity:    "MEDIUM",
		remediation: "Hạ tầng lưu trữ/DB đặt ngoài Việt Nam kích hoạt nghĩa vụ đánh giá tác động chuyển dữ liệu xuyên biên giới (Mẫu số 09) trừ khi được miễn theo Điều 41.",
		re:          regexp.MustCompile(`(?i)(?:r2\.cloudflarestorage\.com|amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|digitaloceanspaces\.com|backblazeb2\.com|mongodb\.net|firestore\.googleapis\.com|firebaseio\.com|supabase\.co|neon\.tech|upstash\.io|planetscale\.com|\b(?:ap-southeast-1|ap-southeast-2|ap-northeast-1|asia-southeast1|asia-east1|us-east-1|us-east-2|us-west-1|us-west-2|eu-west-1|eu-central-1)\b)`),
		scope:       scopeEnvInfra,
		isCross:     true,
	},
	{
		id:          "pdpl_env_cross_border_storage_key",
		article:     "Điều 17",
		title:       "External Cloud Storage / Region Env Variable",
		severity:    "MEDIUM",
		remediation: "Kiểm tra khu vực máy chủ của biến cấu hình S3/R2/Cloud Region; lưu trữ ngoài lãnh thổ Việt Nam cần kê khai Mẫu số 09 (Điều 17) nếu không thuộc diện miễn Điều 41.",
		re:          regexp.MustCompile(`(?i)^[A-Z0-9_]*(?:S3_ENDPOINT|R2_ENDPOINT|R2_ACCOUNT_ID|AWS_REGION|GCP_REGION|CLOUDFLARE_R2)[A-Z0-9_]*\s*=`),
		scope:       scopeEnvInfra,
		isCross:     true,
	},
	{
		id:          "pdpl_env_third_party_ai_analytics",
		article:     "Điều 10 & Điều 17",
		title:       "Third-Party AI / Analytics Service Key in Config",
		severity:    "MEDIUM",
		remediation: "Đảm bảo không gửi dữ liệu cá nhân chưa ẩn danh tới dịch vụ AI/Analytics nước ngoài và có cơ chế xin đồng ý rõ ràng (Điều 6, Điều 10).",
		re:          regexp.MustCompile(`(?i)^[A-Z0-9_]*(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|POSTHOG_KEY|MIXPANEL_TOKEN|SEGMENT_WRITE_KEY|GA_MEASUREMENT_ID|SENTRY_DSN)[A-Z0-9_]*\s*=`),
		scope:       scopeEnvInfra,
		isCross:     true,
	},
	{
		id:          "pdpl_schema_sensitive_column",
		article:     "Điều 4",
		title:       "Sensitive Personal Data Column in DB Schema",
		severity:    "HIGH",
		remediation: "Cột dữ liệu nhạy cảm theo Điều 4 NĐ 356/2025/NĐ-CP: bắt buộc phân quyền RBAC chặt chẽ, mã hóa at-rest và làm mất quyền miễn trừ Điều 41.",
		re:          regexp.MustCompile(`(?i)\b(?:cccd_?image|cmnd_?image|anh_?cccd|id_?card_?front|id_?card_?back|bank_?account|so_?tai_?khoan|card_?number|iban|swift_?code|bank_?transaction|latitude|longitude|gps_?coords|biometric|health_?record|medical_?history)\b`),
		scope:       scopeSchema,
		isSensitive: true,
	},
	{
		id:          "pdpl_schema_basic_pii_column",
		article:     "Điều 3 & Điều 12",
		title:       "Basic Personal Data Column in DB Schema",
		severity:    "LOW",
		remediation: "Cột dữ liệu cá nhân cơ bản: áp dụng mã hóa lưu trữ (Điều 12) và đảm bảo quy trình xóa/trích xuất đúng hạn DSAR 10–20 ngày (Điều 5).",
		re:          regexp.MustCompile(`(?i)\b(?:cccd|cmnd|so_?cccd|passport_?number|phone_?number|so_?dien_?thoai|date_?of_?birth|ngay_?sinh|permanent_?address|dia_?chi_?thuong_?tru)\b`),
		scope:       scopeSchema,
	},
	{
		id:          "pdpl_schema_gdpr_30_day_retention",
		article:     "Điều 5",
		title:       "30-Day Retention/Purge Interval in DB Schema (Exceeds 20-Day DSAR SLA)",
		severity:    "MEDIUM",
		remediation: "Điều chỉnh chu kỳ xóa/ẩn danh dữ liệu xuống tối đa 20 ngày để đáp ứng SLA xóa dữ liệu theo Điều 5 Nghị định 356/2025/NĐ-CP.",
		re:          regexp.MustCompile(`(?i)(?:interval\s*['"]30\s*days?['"]|\b(?:retention|delete_?after|purge_?after|grace_?period)_?days\b\s*[:=]\s*30\b)`),
		scope:       scopeSchema,
	},
}

func Evaluate(target string, report *bearer.Report, cfg *config.ProjectConfig) (*EvaluationSummary, error) {
	if cfg == nil {
		cfg = &config.ProjectConfig{EntitySize: "startup"}
	}

	disabled := make(map[string]bool, len(cfg.DisabledRules))
	for _, id := range cfg.DisabledRules {
		disabled[strings.TrimSpace(id)] = true
	}

	summary := &EvaluationSummary{
		ProjectName: cfg.ProjectName,
	}

	fileLinesCache := make(map[string][]string)

	if report != nil {
		for _, f := range report.AllFindings() {
			if disabled[f.ID] {
				continue
			}

			if f.Filename != "" && f.LineNumber > 0 {
				lines := loadFileLines(target, f.Filename, fileLinesCache)
				if isLineIgnored(lines, f.LineNumber-1, f.ID) {
					continue
				}
			}

			article, sev, remediation, isSensitive, isCrossBorder := classifyFinding(f, cfg)
			if isSensitive {
				summary.HasSensitiveData = true
			}
			if isCrossBorder {
				summary.HasCrossBorder = true
			}

			codeExtract := strings.TrimSpace(f.CodeExtract)
			summary.Issues = append(summary.Issues, PDPLIssue{
				RuleID:      f.ID,
				Article:     article,
				Title:       f.Title,
				Severity:    sev,
				File:        f.Filename,
				Line:        f.LineNumber,
				Code:        codeExtract,
				Snippet:     codeExtract,
				Remediation: remediation,
			})
		}
	}

	customIssues, customSensitive, customCrossBorder, err := runCustomProjectChecks(target, cfg, disabled, fileLinesCache)
	if err != nil {
		return nil, err
	}
	if customSensitive {
		summary.HasSensitiveData = true
	}
	if customCrossBorder {
		summary.HasCrossBorder = true
	}
	summary.Issues = append(summary.Issues, customIssues...)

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
		if dtLower == "passwords" {
			article = "Điều 12"
			sev = "LOW"
			remediation = "Đảm bảo mật khẩu luôn được băm an toàn (Argon2id/bcrypt), không ghi log plaintext và mã hóa kênh truyền (Điều 12)."
		} else if sensitivePrivacySubjects[dtLower] {
			isSensitive = true
			article = "Điều 4"
			sev = "HIGH"
			remediation = "Gắn nhãn nhạy cảm, siết RBAC, mã hóa at-rest/in-transit và hiển thị cảnh báo 'dữ liệu cá nhân nhạy cảm' khi xin consent (Điều 4 & Điều 6)."
		} else if basicPrivacySubjects[dtLower] {
			article = "Điều 3 & Điều 12"
			sev = "LOW"
			remediation = "Kiểm soát phạm vi thu thập dữ liệu cơ bản, mã hóa truyền tải/lưu trữ và hỗ trợ quyền chủ thể dữ liệu (Điều 5 & Điều 12)."
		} else {
			article = "Điều 3 & Điều 12"
			sev = "MEDIUM"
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

func runCustomProjectChecks(target string, cfg *config.ProjectConfig, disabled map[string]bool, cache map[string][]string) ([]PDPLIssue, bool, bool, error) {
	if target == "" {
		return nil, false, false, nil
	}

	var issues []PDPLIssue
	var hasSensitive, hasCrossBorder bool
	var checks []compiledCheck

	for _, bc := range builtinNonCodeChecks {
		if !disabled[bc.id] {
			checks = append(checks, bc)
		}
	}

	if !disabled["pdpl_custom_sensitive_terms"] {
		for _, term := range cfg.ExtraSensitiveTerms {
			t := strings.TrimSpace(term)
			if t == "" {
				continue
			}
			re, err := regexp.Compile(`(?i)(?:^|[^a-zA-Z0-9_])` + regexp.QuoteMeta(t) + `(?:$|[^a-zA-Z0-9_])`)
			if err != nil {
				return nil, false, false, fmt.Errorf("lỗi biên dịch từ khóa nhạy cảm %q: %w", t, err)
			}
			checks = append(checks, compiledCheck{
				id:          "pdpl_custom_sensitive_terms",
				article:     "Điều 4",
				title:       fmt.Sprintf("Custom Sensitive Field Matched (%s)", t),
				severity:    "HIGH",
				remediation: "Kiểm tra phân quyền, mã hóa và thông báo dữ liệu nhạy cảm cho trường dữ liệu tùy chỉnh này.",
				re:          re,
				scope:       scopeAll,
				isSensitive: true,
			})
		}
	}

	for _, c := range cfg.CustomChecks {
		if disabled[c.ID] || strings.TrimSpace(c.Regex) == "" {
			continue
		}
		re, err := regexp.Compile(c.Regex)
		if err != nil {
			return nil, false, false, fmt.Errorf("lỗi biên dịch custom check %q: %w", c.ID, err)
		}
		art := strings.TrimSpace(c.Article)
		if art == "" {
			art = "Điều 12"
		}
		sev := strings.ToUpper(strings.TrimSpace(c.Severity))
		if sev == "" {
			sev = "MEDIUM"
		}
		rem := strings.TrimSpace(c.Remediation)
		if rem == "" {
			rem = "Rà soát cấu hình và mã nguồn theo quy định PDPL / Nghị định 356/2025/NĐ-CP."
		}
		checks = append(checks, compiledCheck{
			id:          c.ID,
			article:     art,
			title:       c.Title,
			severity:    sev,
			remediation: rem,
			re:          re,
			scope:       scopeAll,
			isSensitive: article4Regex.MatchString(art),
			isCross:     crossBorderArticleRegex.MatchString(art),
		})
	}

	if len(checks) == 0 {
		return nil, false, false, nil
	}

	skipDirs := map[string]bool{
		".git": true, "vendor": true, "node_modules": true, "bin": true,
		".idea": true, "test_fixture": true, "dist": true, "build": true,
		".next": true, ".nuxt": true, ".output": true, "venv": true,
		".venv": true, "__pycache__": true, ".tmp-pdpl": true,
	}

	err := filepath.Walk(target, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		base := filepath.Base(path)
		if info.IsDir() {
			if skipDirs[base] {
				return filepath.SkipDir
			}
			return nil
		}
		if shouldSkipFile(path, base, info.Size()) {
			return nil
		}

		relPath, relErr := filepath.Rel(target, path)
		if relErr != nil {
			relPath = path
		}
		relPath = filepath.ToSlash(relPath)
		currentScope := detectFileScope(base)

		lines := loadFileLines(target, relPath, cache)
		if len(lines) == 0 {
			return nil
		}

		for idx, line := range lines {
			codeLine := strings.TrimSpace(line)
			if isCommentLine(codeLine) {
				continue
			}
			for _, chk := range checks {
				if chk.scope != scopeAll && chk.scope != currentScope {
					continue
				}
				if isLineIgnored(lines, idx, chk.id) {
					continue
				}
				if chk.re.MatchString(line) {
					sev := chk.severity
					if ov, ok := cfg.SeverityOverrides[chk.id]; ok && strings.TrimSpace(ov) != "" {
						sev = strings.ToUpper(strings.TrimSpace(ov))
					}
					if chk.isSensitive {
						hasSensitive = true
					}
					if chk.isCross {
						hasCrossBorder = true
					}
					safeSnippet := sanitizeSnippet(base, codeLine)
					issues = append(issues, PDPLIssue{
						RuleID:      chk.id,
						Article:     chk.article,
						Title:       chk.title,
						Severity:    sev,
						File:        relPath,
						Line:        idx + 1,
						Code:        safeSnippet,
						Snippet:     safeSnippet,
						Remediation: chk.remediation,
					})
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, false, false, err
	}

	return issues, hasSensitive, hasCrossBorder, nil
}

func loadFileLines(target, filename string, cache map[string][]string) []string {
	cleanName := filepath.Clean(filename)
	if lines, ok := cache[cleanName]; ok {
		return lines
	}

	fullPath := cleanName
	if !filepath.IsAbs(fullPath) && target != "" {
		fullPath = filepath.Join(target, cleanName)
	}

	content, err := os.ReadFile(fullPath)
	if err != nil {
		cache[cleanName] = nil
		return nil
	}

	lines := strings.Split(string(content), "\n")
	cache[cleanName] = lines
	return lines
}

func isLineIgnored(lines []string, lineIdx int, ruleID string) bool {
	if len(lines) == 0 || lineIdx < 0 || lineIdx >= len(lines) {
		return false
	}

	targetRule := strings.ToLower(strings.TrimSpace(ruleID))
	if matchesIgnoreDirective(lines[lineIdx], targetRule) {
		return true
	}

	for i := lineIdx - 1; i >= 0; i-- {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || !isCommentLine(trimmed) {
			break
		}
		if matchesIgnoreDirective(trimmed, targetRule) {
			return true
		}
	}

	return false
}

func matchesIgnoreDirective(line, targetRule string) bool {
	matches := ignoreDirectiveRegex.FindAllStringSubmatch(line, -1)
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		rawRules := strings.TrimSpace(m[1])
		if rawRules == "" || rawRules == "*" {
			return true
		}
		for _, part := range strings.Split(rawRules, ",") {
			id := strings.ToLower(strings.TrimSpace(part))
			if id == "*" || (id != "" && id == targetRule) {
				return true
			}
		}
	}
	return false
}

func detectFileScope(baseName string) fileScope {
	lower := strings.ToLower(baseName)
	if lower == ".env" || strings.HasPrefix(lower, ".env.") || strings.HasSuffix(lower, ".env") {
		return scopeEnvInfra
	}
	switch filepath.Ext(lower) {
	case ".sql", ".prisma":
		return scopeSchema
	case ".yml", ".yaml", ".toml", ".tf", ".hcl", ".ini", ".conf":
		return scopeEnvInfra
	default:
		return scopeAll
	}
}

func shouldSkipFile(fullPath, baseName string, size int64) bool {
	if size == 0 || size > 2*1024*1024 {
		return true
	}
	lower := strings.ToLower(baseName)
	if lower == ".pdpl.yml" || lower == ".pdpl.example.yml" ||
		lower == "package-lock.json" || lower == "pnpm-lock.yaml" ||
		lower == "yarn.lock" || lower == "go.sum" || lower == "cargo.lock" ||
		strings.HasSuffix(lower, "_test.go") {
		return true
	}
	if strings.Contains(filepath.ToSlash(fullPath), "rules/pdpl/") {
		return true
	}
	return false
}

func sanitizeSnippet(baseName, codeLine string) string {
	lower := strings.ToLower(baseName)
	isEnv := lower == ".env" || strings.HasPrefix(lower, ".env.") || strings.HasSuffix(lower, ".env")
	if !isEnv {
		return codeLine
	}
	if idx := strings.Index(codeLine, "="); idx != -1 {
		key := strings.TrimSpace(codeLine[:idx])
		val := strings.TrimSpace(codeLine[idx+1:])
		if val != "" && !strings.HasPrefix(val, "${") {
			return key + "=***REDACTED***"
		}
	}
	return codeLine
}

func isCommentLine(trimmedLine string) bool {
	if trimmedLine == "" {
		return true
	}
	if strings.HasPrefix(trimmedLine, "//") ||
		strings.HasPrefix(trimmedLine, "#") ||
		strings.HasPrefix(trimmedLine, "/*") ||
		strings.HasPrefix(trimmedLine, "*") ||
		strings.HasPrefix(trimmedLine, "<!--") {
		return true
	}
	return strings.HasPrefix(trimmedLine, "--") && !strings.HasPrefix(trimmedLine, "---")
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
