package reporter

import (
	"fmt"
	"io"
	"strings"

	"github.com/KuroNgo/vn-pdpl-cli/internal/evaluator"
)

func PrintTerminal(w io.Writer, s *evaluator.EvaluationSummary, showInventory bool) {
	var actionable, inventory []evaluator.PDPLIssue
	for _, iss := range s.Issues {
		if strings.EqualFold(iss.Severity, "LOW") {
			inventory = append(inventory, iss)
		} else {
			actionable = append(actionable, iss)
		}
	}

	_, _ = fmt.Fprintln(w, "=== BÁO CÁO ĐỐI CHIẾU LUẬT BVDLCN 91/2025/QH15 & NĐ 356/2025/NĐ-CP ===")
	_, _ = fmt.Fprintf(w, "Lỗi cần xử lý (HIGH/MED) : %d\n", len(actionable))
	_, _ = fmt.Fprintf(w, "Dữ liệu cơ bản (Đ.3 LOW) : %d luồng\n", len(inventory))
	_, _ = fmt.Fprintf(w, "Dữ liệu nhạy cảm (Đ.4)   : %v\n", s.HasSensitiveData)
	_, _ = fmt.Fprintf(w, "Xuyên biên giới (Đ.17)   : %v\n", s.HasCrossBorder)
	_, _ = fmt.Fprintf(w, "Trạng thái miễn Đ.41     : %s\n\n", s.ExemptionStatus)

	_, _ = fmt.Fprintln(w, "--- Hồ sơ & nghĩa vụ cần lưu ý ---")
	for _, f := range s.RequiredFilings {
		_, _ = fmt.Fprintf(w, "  • %s\n", f)
	}
	_, _ = fmt.Fprintln(w)

	if len(actionable) == 0 {
		_, _ = fmt.Fprintln(w, "[OK] Không phát hiện vi phạm mức MEDIUM/HIGH/CRITICAL cần xử lý.")
	} else {
		_, _ = fmt.Fprintln(w, "--- Chi tiết các điểm cần xử lý ---")
		for i, iss := range actionable {
			printIssue(w, i+1, iss)
		}
	}

	if len(inventory) > 0 {
		if showInventory {
			_, _ = fmt.Fprintln(w, "\n--- Bản đồ kiểm kê dữ liệu cá nhân cơ bản (Điều 3 & Điều 12) ---")
			for i, iss := range inventory {
				printIssue(w, i+1, iss)
			}
		} else {
			_, _ = fmt.Fprintf(w, "\nKiểm kê Đ.3 (%d luồng): %s (thêm --inventory để xem chi tiết từng file)\n", len(inventory), summarizeInventory(inventory))
		}
	}
}

func printIssue(w io.Writer, idx int, iss evaluator.PDPLIssue) {
	_, _ = fmt.Fprintf(w, "[%d] [%s] [%s] %s (%s)\n", idx, iss.Severity, iss.Article, iss.Title, iss.RuleID)
	if iss.File != "" {
		if iss.Line > 0 {
			_, _ = fmt.Fprintf(w, "    Vị trí : %s:%d\n", iss.File, iss.Line)
		} else {
			_, _ = fmt.Fprintf(w, "    Vị trí : %s\n", iss.File)
		}
	} else {
		_, _ = fmt.Fprintln(w, "    Phạm vi: Tổng hợp toàn dự án")
	}
	if iss.Snippet != "" {
		_, _ = fmt.Fprintf(w, "    Code   : %s\n", strings.TrimSpace(iss.Snippet))
	}
	_, _ = fmt.Fprintf(w, "    Gợi ý  : %s\n\n", iss.Remediation)
}

func summarizeInventory(items []evaluator.PDPLIssue) string {
	names := make([]string, 0, len(items))
	for _, it := range items {
		label := strings.TrimPrefix(it.Title, "Bearer Privacy Subject: ")
		if cutIdx := strings.Index(label, " (count="); cutIdx > 0 {
			label = label[:cutIdx]
		}
		names = append(names, label)
	}
	return strings.Join(names, ", ")
}
