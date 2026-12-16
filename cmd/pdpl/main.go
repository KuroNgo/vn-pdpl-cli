package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	vnpdplcli "github.com/KuroNgo/vn-pdpl-cli"
	"github.com/KuroNgo/vn-pdpl-cli/internal/bearer"
	"github.com/KuroNgo/vn-pdpl-cli/internal/config"
	"github.com/KuroNgo/vn-pdpl-cli/internal/evaluator"
	"github.com/KuroNgo/vn-pdpl-cli/internal/reporter"
	"github.com/KuroNgo/vn-pdpl-cli/internal/scanner"
)

const defaultConfigTemplate = `# Cấu hình đối chiếu Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 & Nghị định 356/2025/NĐ-CP
# Tài liệu: https://github.com/KuroNgo/vn-pdpl-cli

project_name: my-saas-app
entity_size: startup          # micro | startup | small | standard
is_data_processor_b2b: false  # true nếu kinh doanh dịch vụ xử lý dữ liệu thay mặt khách hàng (Điều 21)
estimated_subjects: 5000      # >= 100000 sẽ mất miễn trừ Điều 41

# Tắt các rule không áp dụng cho kiến trúc dự án
disabled_rules: []
  # - pdpl_sensitive_location_gps

# Ghi đè mức độ nghiêm trọng theo rule_id (CRITICAL | HIGH | MEDIUM | LOW)
severity_overrides: {}
  # pdpl_cross_border_cloud_storage: HIGH

# Bổ sung từ khóa dữ liệu nhạy cảm đặc thù của riêng repo (Điều 4 NĐ 356/2025/NĐ-CP)
# Công cụ tự động mở rộng các biến thể snake_case, camelCase, PascalCase và UPPER_SNAKE_CASE.
# Lưu ý: Không đưa số CCCD thuần túy hoặc mã số thuế doanh nghiệp (Điều 3) vào đây.
extra_sensitive_terms: []
  # - sepay_webhook_payload
  # - customer_bank_account

# Tự định nghĩa thêm rule regex riêng không cần sửa code Go
custom_checks: []
  # - id: custom_vn_national_id_log
  #   article: "Điều 4 & Điều 12"
  #   title: "Ghi log trường CCCD/CMND"
  #   severity: HIGH
  #   regex: '(?i)(log|logger|fmt\.Print).*\b(cccd|cmnd)\b'
  #   remediation: "Che (mask) hoặc loại bỏ số CCCD/CMND trước khi ghi log."
`

func main() {
	os.Exit(run())
}

func run() int {
	if len(os.Args) > 1 && os.Args[1] == "init" {
		return runInit(os.Args[2:])
	}

	target := flag.String("target", ".", "Thư mục mã nguồn cần quét")
	rulesDir := flag.String("rules", "", "Thư mục chứa PDPL YAML rules tùy chỉnh (mặc định dùng bộ rules nhúng sẵn)")
	cfgPath := flag.String("config", ".pdpl.yml", "Đường dẫn file cấu hình dự án (.pdpl.yml)")
	format := flag.String("format", "text", "Định dạng xuất báo cáo: text | json")
	diffMode := flag.Bool("diff", false, "Chỉ quét các thay đổi mới trên branch/PR (bearer --diff)")
	ignoreFile := flag.String("ignore-file", "", "Đường dẫn bearer ignore file")
	skipPath := flag.String("skip-path", "", "Đường dẫn bổ sung cần bỏ qua khi quét (phân tách bằng dấu phẩy)")
	includeGenerated := flag.Bool("include-generated", false, "Quét cả các tệp sinh tự động (*.pb.go, *swagger*, *Api.ts, wire_gen.go)")
	showInventory := flag.Bool("inventory", false, "Hiển thị chi tiết từng luồng dữ liệu cơ bản (Điều 3 LOW)")
	failOnHigh := flag.Bool("fail-on-high", false, "Trả exit code 1 nếu có lỗi CRITICAL hoặc HIGH")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Sử dụng:\n")
		fmt.Fprintf(os.Stderr, "  pdpl [flags]            Quét mã nguồn và đối chiếu Luật BVDLCN 91/2025/QH15 & NĐ 356/2025/NĐ-CP\n")
		fmt.Fprintf(os.Stderr, "  pdpl init [--force]     Tạo file cấu hình mẫu .pdpl.yml tại thư mục hiện tại\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	resolvedRules, cleanupRules, err := resolveRulesDir(*rulesDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Lỗi nạp rules: %v\n", err)
		return 2
	}
	if cleanupRules != nil {
		defer cleanupRules()
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Lỗi đọc config %s: %v\n", *cfgPath, err)
		return 2
	}
	if cfg.ProjectName == "" {
		if absTarget, absErr := filepath.Abs(*target); absErr == nil {
			cfg.ProjectName = filepath.Base(absTarget)
		}
	}

	skipGlobs := scanner.ResolveSkipPaths(*skipPath, *includeGenerated)

	rep, err := bearer.RunScan(bearer.ScanOptions{
		Target:     *target,
		RulesDir:   resolvedRules,
		DiffMode:   *diffMode,
		IgnoreFile: *ignoreFile,
		SkipPath:   strings.Join(skipGlobs, ","),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Lỗi quét: %v\n", err)
		return 2
	}

	summary, err := evaluator.Evaluate(*target, rep, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Lỗi đánh giá PDPL: %v\n", err)
		return 2
	}

	if *format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(summary)
	} else {
		reporter.PrintTerminal(os.Stdout, summary, *showInventory)
	}

	if *failOnHigh {
		for _, iss := range summary.Issues {
			if iss.Severity == "CRITICAL" || iss.Severity == "HIGH" {
				return 1
			}
		}
	}

	return 0
}

func runInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	cfgPath := fs.String("config", ".pdpl.yml", "Đường dẫn file cấu hình cần tạo")
	force := fs.Bool("force", false, "Ghi đè nếu file cấu hình đã tồn tại")
	_ = fs.Parse(args)

	if !*force {
		if _, err := os.Stat(*cfgPath); err == nil {
			fmt.Printf("File %s đã tồn tại. Dùng 'pdpl init --force' nếu bạn muốn tạo lại từ đầu.\n", *cfgPath)
			return 0
		}
	}

	if err := os.WriteFile(*cfgPath, []byte(defaultConfigTemplate), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "Không thể tạo file %s: %v\n", *cfgPath, err)
		return 2
	}

	fmt.Printf("Đã tạo file cấu hình mẫu %s.\n", *cfgPath)
	fmt.Println("Bạn có thể chỉnh sửa entity_size, estimated_subjects rồi chạy: pdpl --target .")
	return 0
}

func resolveRulesDir(requested string) (string, func(), error) {
	if requested == "" {
		return vnpdplcli.ExtractEmbeddedRules()
	}

	if info, err := os.Stat(requested); err == nil && info.IsDir() {
		return requested, nil, nil
	}

	// Tương thích ngược nếu người dùng gõ --rules ./rules/pdpl bên ngoài thư mục repo
	if requested == "./rules/pdpl" || requested == "rules/pdpl" {
		return vnpdplcli.ExtractEmbeddedRules()
	}

	return "", nil, fmt.Errorf("không tìm thấy thư mục rules tại %q", requested)
}
