package scanner

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ConfigFinding tương thích với struct Finding hiện tại của pdpi
type ConfigFinding struct {
	RuleID        string
	RuleName      string
	Severity      string // CRITICAL, HIGH, MEDIUM, LOW
	Article       string // VD: "Điều 4", "Điều 17", "Điều 3"
	File          string
	Line          int
	Suggestion    string
	IsSensitive   bool
	IsCrossBorder bool
}

type configRule struct {
	ID            string
	Name          string
	Severity      string
	Article       string
	Suggestion    string
	IsSensitive   bool
	IsCrossBorder bool
	FileScope     string // "all", "env_infra", "schema"
	Pattern       *regexp.Regexp
}

var nonCodeRules = []configRule{
	{
		ID:            "pdpl_env_cross_border_endpoint",
		Name:          "PDPL Cross-Border Cloud / Database Endpoint in Config (Article 17)",
		Severity:      "MEDIUM",
		Article:       "Điều 17",
		Suggestion:    "Hạ tầng lưu trữ/DB đặt ngoài Việt Nam kích hoạt nghĩa vụ đánh giá tác động chuyển dữ liệu xuyên biên giới (Mẫu số 09) trừ khi được miễn theo Điều 41.",
		IsCrossBorder: true,
		FileScope:     "env_infra",
		Pattern:       regexp.MustCompile(`(?i)(?:r2\.cloudflarestorage\.com|amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|digitaloceanspaces\.com|mongodb\.net|firestore\.googleapis\.com|firebaseio\.com|supabase\.co|neon\.tech|\b(?:ap-southeast-1|ap-southeast-2|ap-northeast-1|asia-southeast1|asia-east1|us-east-1|us-west-1|eu-west-1)\b)`),
	},
	{
		ID:            "pdpl_env_cross_border_region_key",
		Name:          "PDPL Cloud Region / External Storage Configuration (Article 17)",
		Severity:      "MEDIUM",
		Article:       "Điều 17",
		Suggestion:    "Kiểm tra khu vực máy chủ của biến cấu hình S3/R2/Cloud Region; lưu trữ ngoài lãnh thổ Việt Nam cần kê khai Mẫu số 09 (Điều 17).",
		IsCrossBorder: true,
		FileScope:     "env_infra",
		Pattern:       regexp.MustCompile(`(?i)^[A-Z0-9_]*(?:S3_ENDPOINT|R2_ENDPOINT|R2_ACCOUNT_ID|AWS_REGION|GCP_REGION|CLOUDFLARE_R2)[A-Z0-9_]*\s*=`),
	},
	{
		ID:            "pdpl_env_third_party_ai_analytics",
		Name:          "PDPL Third-Party AI / Analytics Service Integration (Article 10 & 17)",
		Severity:      "MEDIUM",
		Article:       "Điều 10 & Điều 17",
		Suggestion:    "Đảm bảo không gửi dữ liệu cá nhân chưa ẩn danh tới dịch vụ AI/Analytics nước ngoài và có cơ chế xin đồng ý rõ ràng (Điều 6, Điều 10).",
		IsCrossBorder: true,
		FileScope:     "env_infra",
		Pattern:       regexp.MustCompile(`(?i)^[A-Z0-9_]*(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|POSTHOG_KEY|MIXPANEL_TOKEN|SEGMENT_WRITE_KEY|SENTRY_DSN)[A-Z0-9_]*\s*=`),
	},
	{
		ID:          "pdpl_schema_sensitive_column",
		Name:        "PDPL Sensitive Personal Data Column in DB Schema (Article 4)",
		Severity:    "HIGH",
		Article:     "Điều 4",
		Suggestion:  "Cột dữ liệu nhạy cảm theo Điều 4 NĐ 356/2025/NĐ-CP: bắt buộc phân quyền RBAC chặt chẽ, mã hóa và làm mất quyền miễn trừ Điều 41.",
		IsSensitive: true,
		FileScope:   "schema",
		Pattern:     regexp.MustCompile(`(?i)\b(?:cccd_?image|cmnd_?image|anh_?cccd|id_?card_?front|id_?card_?back|bank_?account|so_?tai_?khoan|card_?number|iban|swift_?code|latitude|longitude|gps_?coords|biometric|health_?record|medical_?history)\b`),
	},
	{
		ID:         "pdpl_schema_basic_pii_column",
		Name:       "PDPL Basic Personal Data Column in DB Schema (Article 3)",
		Severity:   "LOW",
		Article:    "Điều 3",
		Suggestion: "Cột dữ liệu cá nhân cơ bản: áp dụng mã hóa lưu trữ (Điều 12) và đảm bảo quy trình xóa/trích xuất đúng hạn DSAR 10–20 ngày (Điều 5).",
		FileScope:  "schema",
		Pattern:    regexp.MustCompile(`(?i)\b(?:cccd|cmnd|so_?cccd|passport_?number|phone_?number|so_?dien_?thoai|date_?of_?birth|ngay_?sinh|permanent_?address|dia_?chi_?thuong_?tru)\b`),
	},
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "dist": true, "build": true,
	".next": true, ".nuxt": true, ".output": true, "vendor": true,
	"venv": true, ".venv": true, "__pycache__": true, "bin": true,
	".tmp-pdpl": true, ".github": true,
}

func classifyNonCodeFile(name string) string {
	lower := strings.ToLower(name)
	if lower == "package-lock.json" || lower == "pnpm-lock.yaml" || lower == "yarn.lock" || lower == "go.sum" {
		return ""
	}
	if lower == ".env" || strings.HasPrefix(lower, ".env.") || strings.HasSuffix(lower, ".env") {
		return "env_infra"
	}
	ext := filepath.Ext(lower)
	switch ext {
	case ".sql", ".prisma":
		return "schema"
	case ".yml", ".yaml", ".toml", ".tf", ".hcl", ".ini", ".conf":
		return "env_infra"
	}
	return ""
}

// ScanNonCodeFiles quét các file .env, config hạ tầng và schema DB ngoài phạm vi ngôn ngữ lập trình của Bearer
func ScanNonCodeFiles(targetDir string) ([]ConfigFinding, error) {
	var findings []ConfigFinding

	err := filepath.WalkDir(targetDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}

		// Bỏ qua chính thư mục rules của pdpi nếu quét nội bộ
		if strings.Contains(filepath.ToSlash(path), "rules/pdpl/") {
			return nil
		}

		scope := classifyNonCodeFile(d.Name())
		if scope == "" {
			return nil
		}

		relPath, err := filepath.Rel(targetDir, path)
		if err != nil {
			relPath = path
		}

		fileFindings := scanSingleConfigFile(path, relPath, scope)
		findings = append(findings, fileFindings...)
		return nil
	})

	return findings, err
}

func scanSingleConfigFile(fullPath, relPath, scope string) []ConfigFinding {
	f, err := os.Open(fullPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var results []ConfigFinding
	sc := bufio.NewScanner(f)
	lineNum := 0

	for sc.Scan() {
		lineNum++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "--") || strings.HasPrefix(line, "//") {
			continue
		}

		for _, rule := range nonCodeRules {
			if rule.FileScope != "all" && rule.FileScope != scope {
				continue
			}
			if rule.Pattern.MatchString(line) {
				results = append(results, ConfigFinding{
					RuleID:        rule.ID,
					RuleName:      rule.Name,
					Severity:      rule.Severity,
					Article:       rule.Article,
					File:          filepath.ToSlash(relPath),
					Line:          lineNum,
					Suggestion:    rule.Suggestion,
					IsSensitive:   rule.IsSensitive,
					IsCrossBorder: rule.IsCrossBorder,
				})
			}
		}
	}

	return results
}
