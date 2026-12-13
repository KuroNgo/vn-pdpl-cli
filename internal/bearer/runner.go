package bearer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

type Finding struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	Filename    string `json:"filename"`
	LineNumber  int    `json:"line_number"`
	CodeExtract string `json:"code_extract"`
	DataType    string `json:"data_type"`
}

type PrivacySubject struct {
	SubjectName              string `json:"subject_name"`
	Name                     string `json:"name"`
	DetectionCount           int    `json:"detection_count"`
	CriticalRiskFailureCount int    `json:"critical_risk_failure_count"`
	HighRiskFailureCount     int    `json:"high_risk_failure_count"`
	MediumRiskFailureCount   int    `json:"medium_risk_failure_count"`
	LowRiskFailureCount      int    `json:"low_risk_failure_count"`
}

type Report struct {
	Subjects []PrivacySubject `json:"subjects"`
	Critical []Finding        `json:"critical"`
	High     []Finding        `json:"high"`
	Medium   []Finding        `json:"medium"`
	Low      []Finding        `json:"low"`
	Warning  []Finding        `json:"warning"`
	Findings []Finding        `json:"findings"`
}

func (r *Report) AllFindings() []Finding {
	var all []Finding

	for _, s := range r.Subjects {
		if s.DetectionCount <= 0 {
			continue
		}
		sev := "MEDIUM"
		switch {
		case s.CriticalRiskFailureCount > 0:
			sev = "CRITICAL"
		case s.HighRiskFailureCount > 0 || strings.EqualFold(s.Name, "Bank Account"):
			sev = "HIGH"
		case s.MediumRiskFailureCount > 0 || strings.EqualFold(s.Name, "Geographic"):
			sev = "MEDIUM"
		case s.LowRiskFailureCount > 0:
			sev = "LOW"
		}

		ruleID := "bearer_privacy_" + strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s.Name), " ", "_"))
		all = append(all, Finding{
			ID:          ruleID,
			Title:       fmt.Sprintf("Bearer Privacy Subject: %s (count=%d)", s.Name, s.DetectionCount),
			Description: fmt.Sprintf("Detected %d occurrence(s) for subject %s (group: %s)", s.DetectionCount, s.Name, s.SubjectName),
			Severity:    sev,
			DataType:    s.Name,
		})
	}

	all = append(all, r.Findings...)
	all = append(all, r.Critical...)
	all = append(all, r.High...)
	all = append(all, r.Medium...)
	all = append(all, r.Low...)
	all = append(all, r.Warning...)
	return all
}

type ScanOptions struct {
	Target     string
	RulesDir   string
	DiffMode   bool
	IgnoreFile string
	SkipPath   string
}

func RunScan(opts ScanOptions) (*Report, error) {
	if _, err := exec.LookPath("bearer"); err != nil {
		return nil, errors.New("không tìm thấy binary 'bearer' trong PATH; hãy cài đặt Bearer CLI trước")
	}

	args := []string{
		"scan", opts.Target,
		"--report", "privacy",
		"--format", "json",
		"--quiet",
	}
	if opts.RulesDir != "" {
		args = append(args, "--external-rule-dir", opts.RulesDir)
	}
	if opts.DiffMode {
		args = append(args, "--diff")
	}
	if opts.IgnoreFile != "" {
		args = append(args, "--ignore-file", opts.IgnoreFile)
	}
	if opts.SkipPath != "" {
		args = append(args, "--skip-path", opts.SkipPath)
	}

	cmd := exec.Command("bearer", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	_ = cmd.Run()

	if stdout.Len() == 0 {
		return nil, fmt.Errorf("bearer scan thất bại: %s", stderr.String())
	}

	var rep Report
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		return nil, fmt.Errorf("lỗi parse JSON từ bearer: %w", err)
	}
	return &rep, nil
}
