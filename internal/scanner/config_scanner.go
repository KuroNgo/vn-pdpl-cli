package scanner

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/KuroNgo/vn-pdpl-cli/internal/config"
)

type ConfigFinding struct {
	RuleID        string
	Article       string
	Title         string
	Severity      string
	File          string
	Line          int
	Snippet       string
	Remediation   string
	IsSensitive   bool
	IsCrossBorder bool
}

type fileScope string

const (
	scopeAll      fileScope = "all"
	scopeEnvInfra fileScope = "env_infra"
	scopeSchema   fileScope = "schema"
)

type compiledRule struct {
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
	article4Regex            = regexp.MustCompile(`(?i)(?:^|[^\p{L}0-9])điều\s*4(?:$|[^0-9])`)
	crossBorderArticleRegex  = regexp.MustCompile(`(?i)(?:^|[^\p{L}0-9])điều\s*(?:17|18|19|20)(?:$|[^0-9])`)
	ignoreDirectiveRegex     = regexp.MustCompile(`(?i)(?://|#|--|/\*|<!--)\s*pdpl-ignore(?:\s*:\s*([a-zA-Z0-9_,\s*-]+))?`)
	fileIgnoreDirectiveRegex = regexp.MustCompile(`(?i)(?://|#|--|/\*|<!--)\s*pdpl-ignore-file(?:\s*:\s*([a-zA-Z0-9_,\s*-]+))?`)
	sensitiveSecretKeyRegex  = regexp.MustCompile(`(?i)(?:secret|token|password|pass|api_?key|private_?key|dsn|dns|uri)`)
)

var builtinNonCodeRules = []compiledRule{
	{
		id:          "pdpl_env_cross_border_endpoint",
		article:     "Điều 17",
		title:       "Cross-Border Cloud / Database Endpoint in Config or Code",
		severity:    "MEDIUM",
		remediation: "Hạ tầng lưu trữ/DB đặt ngoài Việt Nam kích hoạt nghĩa vụ đánh giá tác động chuyển dữ liệu xuyên biên giới (Mẫu số 09) trừ khi được miễn theo Điều 41.",
		re:          regexp.MustCompile(`(?i)(?:r2\.cloudflarestorage\.com|amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|digitaloceanspaces\.com|backblazeb2\.com|mongodb\.net|firestore\.googleapis\.com|firebaseio\.com|supabase\.co|neon\.tech|upstash\.io|planetscale\.com|\b(?:ap-southeast-1|ap-southeast-2|ap-northeast-1|asia-southeast1|asia-east1|us-east-1|us-east-2|us-west-1|us-west-2|eu-west-1|eu-central-1)\b)`),
		scope:       scopeAll,
		isCross:     true,
	},
	{
		id:          "pdpl_env_cross_border_storage_key",
		article:     "Điều 17",
		title:       "External Cloud Storage / Database Config Block or Variable",
		severity:    "MEDIUM",
		remediation: "Kiểm tra khu vực máy chủ của dịch vụ lưu trữ/DB nước ngoài (R2/S3/Firebase/GCP); lưu trữ ngoài lãnh thổ Việt Nam cần kê khai Mẫu số 09 (Điều 17) nếu không thuộc diện miễn Điều 41.",
		re:          regexp.MustCompile(`(?i)(?:^\s*["']?[A-Z0-9_]*(?:S3_ENDPOINT|R2_ENDPOINT|R2_ACCOUNT_ID|CF_ACCOUNT_ID|CLOUDFLARE_ACCOUNT_ID|CLOUDFLARE_R2|STORAGE_ENDPOINT|BUCKET_ENDPOINT|AWS_REGION|GCP_REGION|GCP_PROJECT_ID|GOOGLE_CLOUD_PROJECT|FIRESTORE_PROJECT_ID)[A-Z0-9_]*["']?\s*[:=]|^\s*["']?(?:cloudflare_?r2|firebase|firestore|aws_?s3|google_?cloud|gcs)["']?\s*:\s*\{)`),
		scope:       scopeEnvInfra,
		isCross:     true,
	},
	{
		id:          "pdpl_env_third_party_ai_analytics",
		article:     "Điều 10 & Điều 17",
		title:       "Third-Party Foreign SaaS / AI / Payment / Email Service in Config",
		severity:    "MEDIUM",
		remediation: "Đảm bảo không gửi dữ liệu cá nhân chưa ẩn danh tới dịch vụ bên thứ ba nước ngoài (AI, Email, Payment, Telemetry, OAuth) và có cơ chế xin đồng ý rõ ràng (Điều 6, Điều 10, Điều 17).",
		re:          regexp.MustCompile(`(?i)(?:^\s*["']?[A-Z0-9_]*(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|POSTHOG_KEY|MIXPANEL_TOKEN|SEGMENT_WRITE_KEY|GA_MEASUREMENT_ID|SENTRY_DSN|RESEND_API_KEY|BREVO_API_KEY|SENDGRID_API_KEY|MAILGUN_API_KEY|STRIPE_SECRET_KEY|PAYPAL_CLIENT_ID)[A-Z0-9_]*["']?\s*[:=]|^\s*["']?(?:sentry|resend|sendgrid|mailgun|postmark|brevo|stripe|paypal|google_?oauth2?|turnstile|posthog|mixpanel|segment|openai|anthropic|gemini)["']?\s*:\s*\{)`),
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

var skipDirs = map[string]bool{
	".git": true, "vendor": true, "node_modules": true, "bin": true,
	".idea": true, "test_fixture": true, "dist": true, "build": true,
	".next": true, ".nuxt": true, ".output": true, "venv": true,
	".venv": true, "__pycache__": true, ".tmp-pdpl": true, ".github": true,
}

// ScanProject quét toàn bộ cấu hình hạ tầng (.env, YAML, JSON, Terraform), schema DB (.sql, .prisma)
// và các trường dữ liệu nhạy cảm/custom regex trên toàn bộ cây thư mục dự án.
func ScanProject(targetDir string, cfg *config.ProjectConfig, skipGlobs ...string) ([]ConfigFinding, error) {
	if targetDir == "" {
		return nil, nil
	}
	if cfg == nil {
		cfg = config.DefaultConfig("")
	}

	effectiveSkips := skipGlobs
	if len(effectiveSkips) == 0 {
		effectiveSkips = ResolveSkipPaths("", false)
	}

	disabled := make(map[string]bool, len(cfg.DisabledRules))
	for _, id := range cfg.DisabledRules {
		disabled[strings.TrimSpace(id)] = true
	}

	rules, err := buildProjectRules(cfg, disabled)
	if err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, nil
	}

	var findings []ConfigFinding

	err = filepath.WalkDir(targetDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		base := d.Name()
		if d.IsDir() {
			if skipDirs[base] {
				return filepath.SkipDir
			}
			return nil
		}

		info, infoErr := d.Info()
		if infoErr != nil || shouldSkipFile(path, base, info.Size(), effectiveSkips) {
			return nil
		}

		relPath, relErr := filepath.Rel(targetDir, path)
		if relErr != nil {
			relPath = path
		}
		slashRel := filepath.ToSlash(relPath)

		content, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}

		lines := strings.Split(string(content), "\n")
		currentScope := detectFileScope(base)

		activeRules := make([]compiledRule, 0, len(rules))
		for _, r := range rules {
			if (r.scope == scopeAll || r.scope == currentScope) && !IsFileIgnored(lines, r.id) {
				activeRules = append(activeRules, r)
			}
		}
		if len(activeRules) == 0 {
			return nil
		}

		for idx, line := range lines {
			codeLine := strings.TrimSpace(line)
			if IsCommentLine(codeLine) {
				continue
			}
			for _, r := range activeRules {
				if IsLineIgnored(lines, idx, r.id) {
					continue
				}
				if r.re.MatchString(line) {
					sev := r.severity
					if ov, ok := cfg.SeverityOverrides[r.id]; ok && strings.TrimSpace(ov) != "" {
						sev = strings.ToUpper(strings.TrimSpace(ov))
					}
					findings = append(findings, ConfigFinding{
						RuleID:        r.id,
						Article:       r.article,
						Title:         r.title,
						Severity:      sev,
						File:          slashRel,
						Line:          idx + 1,
						Snippet:       sanitizeSnippet(base, codeLine),
						Remediation:   r.remediation,
						IsSensitive:   r.isSensitive,
						IsCrossBorder: r.isCross,
					})
				}
			}
		}
		return nil
	})

	return findings, err
}

func buildProjectRules(cfg *config.ProjectConfig, disabled map[string]bool) ([]compiledRule, error) {
	var rules []compiledRule

	for _, br := range builtinNonCodeRules {
		if !disabled[br.id] {
			rules = append(rules, br)
		}
	}

	if !disabled["pdpl_custom_sensitive_terms"] {
		for _, t := range mergeSensitiveTerms(config.BuiltinSensitiveTerms, cfg.ExtraSensitiveTerms) {
			re, err := CompileSensitiveTermsRegex([]string{t})
			if err != nil {
				return nil, fmt.Errorf("lỗi biên dịch từ khóa nhạy cảm %q: %w", t, err)
			}
			if re == nil {
				continue
			}
			rules = append(rules, compiledRule{
				id:          "pdpl_custom_sensitive_terms",
				article:     "Điều 4",
				title:       fmt.Sprintf("Sensitive Personal Data Field Matched (%s)", t),
				severity:    "HIGH",
				remediation: "Kiểm tra phân quyền, mã hóa và thông báo dữ liệu nhạy cảm cho trường dữ liệu này (Điều 4 & Điều 12).",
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
			return nil, fmt.Errorf("lỗi biên dịch custom check %q: %w", c.ID, err)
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
		rules = append(rules, compiledRule{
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

	return rules, nil
}

func mergeSensitiveTerms(builtinTerms, extraTerms []string) []string {
	seen := make(map[string]struct{}, len(builtinTerms)+len(extraTerms))
	var out []string
	for _, group := range [][]string{builtinTerms, extraTerms} {
		for _, raw := range group {
			t := strings.TrimSpace(raw)
			if t == "" {
				continue
			}
			key := strings.Join(splitIdentifierTokens(t), "_")
			if key == "" {
				key = strings.ToLower(t)
			}
			if _, ok := seen[key]; !ok {
				seen[key] = struct{}{}
				out = append(out, t)
			}
		}
	}
	return out
}

func detectFileScope(baseName string) fileScope {
	lower := strings.ToLower(baseName)
	if lower == ".env" || lower == "env" ||
		strings.HasPrefix(lower, ".env.") || strings.HasPrefix(lower, "env.") ||
		strings.HasSuffix(lower, ".env") {
		return scopeEnvInfra
	}
	switch filepath.Ext(lower) {
	case ".sql", ".prisma":
		return scopeSchema
	case ".yml", ".yaml", ".toml", ".tf", ".hcl", ".ini", ".conf", ".json":
		return scopeEnvInfra
	default:
		return scopeAll
	}
}

func shouldSkipFile(fullPath, baseName string, size int64, skipGlobs []string) bool {
	if size == 0 || size > 2*1024*1024 {
		return true
	}
	lower := strings.ToLower(baseName)
	if lower == ".pdpl.yml" || lower == ".pdpl.example.yml" ||
		lower == "package.json" || lower == "package-lock.json" ||
		lower == "tsconfig.json" || lower == "jsconfig.json" ||
		lower == "components.json" || lower == "manifest.json" ||
		lower == "pnpm-lock.yaml" || lower == "yarn.lock" ||
		lower == "go.sum" || lower == "cargo.lock" ||
		strings.HasSuffix(lower, "_test.go") {
		return true
	}
	slashPath := filepath.ToSlash(fullPath)
	if strings.Contains(slashPath, "rules/pdpl/") {
		return true
	}
	for _, g := range skipGlobs {
		clean := strings.TrimPrefix(strings.TrimSpace(g), "**/")
		if clean == "" {
			continue
		}
		if matched, _ := filepath.Match(clean, baseName); matched {
			return true
		}
	}
	return false
}

func sanitizeSnippet(baseName, codeLine string) string {
	lower := strings.ToLower(baseName)
	isEnv := lower == ".env" || lower == "env" ||
		strings.HasPrefix(lower, ".env.") || strings.HasPrefix(lower, "env.") ||
		strings.HasSuffix(lower, ".env")
	if isEnv {
		if idx := strings.Index(codeLine, "="); idx != -1 {
			key := strings.TrimSpace(codeLine[:idx])
			val := strings.TrimSpace(codeLine[idx+1:])
			if val != "" && !strings.HasPrefix(val, "${") {
				return key + "=***REDACTED***"
			}
		}
		return codeLine
	}

	ext := filepath.Ext(lower)
	if (ext == ".json" || ext == ".yml" || ext == ".yaml") && strings.Contains(codeLine, ":") {
		idx := strings.Index(codeLine, ":")
		keyPart := strings.TrimSpace(codeLine[:idx])
		valPart := strings.TrimSpace(strings.TrimSuffix(codeLine[idx+1:], ","))
		if sensitiveSecretKeyRegex.MatchString(keyPart) &&
			valPart != "" && valPart != `""` && valPart != "''" &&
			valPart != "{" && valPart != "[" && !strings.Contains(valPart, "${") {
			return keyPart + ": ***REDACTED***"
		}
	}
	return codeLine
}

// IsFileIgnored kiểm tra directive `pdpl-ignore-file` trong 25 dòng đầu của tệp.
func IsFileIgnored(lines []string, ruleID string) bool {
	limit := len(lines)
	if limit > 25 {
		limit = 25
	}
	targetRule := strings.ToLower(strings.TrimSpace(ruleID))
	for i := 0; i < limit; i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || !IsCommentLine(trimmed) {
			continue
		}
		if matchesDirectiveWithRegex(fileIgnoreDirectiveRegex, trimmed, targetRule) {
			return true
		}
	}
	return false
}

// IsLineIgnored kiểm tra directive `pdpl-ignore` trên chính dòng đó hoặc khối comment ngay phía trên.
func IsLineIgnored(lines []string, lineIdx int, ruleID string) bool {
	if len(lines) == 0 || lineIdx < 0 || lineIdx >= len(lines) {
		return false
	}

	targetRule := strings.ToLower(strings.TrimSpace(ruleID))
	if matchesIgnoreDirective(lines[lineIdx], targetRule) {
		return true
	}

	for i := lineIdx - 1; i >= 0; i-- {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || !IsCommentLine(trimmed) {
			break
		}
		if matchesIgnoreDirective(trimmed, targetRule) {
			return true
		}
	}
	return false
}

func matchesIgnoreDirective(line, targetRule string) bool {
	return matchesDirectiveWithRegex(ignoreDirectiveRegex, line, targetRule)
}

func matchesDirectiveWithRegex(re *regexp.Regexp, line, targetRule string) bool {
	matches := re.FindAllStringSubmatch(line, -1)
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

// IsCommentLine kiểm tra dòng hiện tại có phải comment của Go/TS/SQL/YAML/HTML không.
func IsCommentLine(trimmedLine string) bool {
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
