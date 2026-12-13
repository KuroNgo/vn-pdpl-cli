package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/KuroNgo/vn-pdpl-cli/internal/bearer"
	"github.com/KuroNgo/vn-pdpl-cli/internal/config"
	"github.com/KuroNgo/vn-pdpl-cli/internal/evaluator"
)

func main() {
	target := flag.String("target", ".", "Thư mục mã nguồn cần quét")
	rulesDir := flag.String("rules", "./rules/pdpl", "Thư mục chứa PDPL YAML rules cho Bearer")
	cfgPath := flag.String("config", ".pdpl.yml", "Đường dẫn file cấu hình dự án (.pdpl.yml)")
	format := flag.String("format", "text", "Định dạng xuất báo cáo: text | json")
	diffMode := flag.Bool("diff", false, "Chỉ quét các thay đổi mới trên branch/PR (bearer --diff)")
	ignoreFile := flag.String("ignore-file", "", "Đường dẫn bearer ignore file")
	skipPath := flag.String("skip-path", "", "Đường dẫn bỏ qua khi quét")
	failOnHigh := flag.Bool("fail-on-high", false, "Trả exit code 1 nếu có lỗi CRITICAL hoặc HIGH")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Lỗi đọc config %s: %v\n", *cfgPath, err)
		os.Exit(2)
	}

	rep, err := bearer.RunScan(bearer.ScanOptions{
		Target:     *target,
		RulesDir:   *rulesDir,
		DiffMode:   *diffMode,
		IgnoreFile: *ignoreFile,
		SkipPath:   *skipPath,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Lỗi quét: %v\n", err)
		os.Exit(2)
	}

	summary, err := evaluator.Evaluate(*target, rep, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Lỗi đánh giá PDPL: %v\n", err)
		os.Exit(2)
	}

	if *format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(summary)
	} else {
		printTextReport(summary)
	}

	if *failOnHigh {
		for _, iss := range summary.Issues {
			if iss.Severity == "CRITICAL" || iss.Severity == "HIGH" {
				os.Exit(1)
			}
		}
	}
}

func printTextReport(s *evaluator.Summary) {
	fmt.Println("=== BÁO CÁO ĐỐI CHIẾU LUẬT BVDLCN 91/2025/QH15 & NĐ 356/2025/NĐ-CP ===")
	fmt.Printf("Tổng số điểm phát hiện : %d\n", s.TotalIssues)
	fmt.Printf("Dữ liệu nhạy cảm (Đ.4) : %v\n", s.HasSensitiveData)
	fmt.Printf("Xuyên biên giới (Đ.17) : %v\n", s.HasCrossBorder)
	fmt.Printf("Trạng thái miễn Đ.41   : %s\n\n", s.ExemptionStatus)

	fmt.Println("--- Hồ sơ & nghĩa vụ cần lưu ý ---")
	for _, f := range s.RequiredFilings {
		fmt.Printf("  • %s\n", f)
	}
	fmt.Println()

	if len(s.Issues) == 0 {
		fmt.Println("Không phát hiện điểm cảnh báo nào.")
		return
	}

	fmt.Println("--- Chi tiết các điểm cần rà soát ---")
	for i, iss := range s.Issues {
		fmt.Printf("[%d] [%s] [%s] %s (%s)\n", i+1, iss.Severity, iss.Article, iss.Title, iss.RuleID)
		fmt.Printf("    Vị trí : %s:%d\n", iss.File, iss.Line)
		if iss.Snippet != "" {
			fmt.Printf("    Code   : %s\n", iss.Snippet)
		}
		fmt.Printf("    Gợi ý  : %s\n\n", iss.Remediation)
	}
}
