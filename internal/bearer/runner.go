package bearer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
)

const RecommendedBearerVersion = "v2.1.3"

type Finding struct {
	ID           string   `json:"id"`
	Title        string   `json:"title"`
	Description  string   `json:"description"`
	Severity     string   `json:"severity"`
	Filename     string   `json:"filename"`
	LineNumber   int      `json:"line_number"`
	CodeExtract  string   `json:"code_extract"`
	DataType     string   `json:"data_type"`
	MatchedFiles []string `json:"-"`
}

type SubjectLocation struct {
	Detector     string `json:"detector"`
	FullFilename string `json:"full_filename"`
	Filename     string `json:"filename"`
	LineNumber   int    `json:"line_number"`
	Line         int    `json:"line"`
	CodeExtract  string `json:"code_extract"`
	Extract      string `json:"extract"`
}

type PrivacySubject struct {
	SubjectName              string            `json:"subject_name"`
	Name                     string            `json:"name"`
	DetectionCount           int               `json:"detection_count"`
	CriticalRiskFailureCount int               `json:"critical_risk_failure_count"`
	HighRiskFailureCount     int               `json:"high_risk_failure_count"`
	MediumRiskFailureCount   int               `json:"medium_risk_failure_count"`
	LowRiskFailureCount      int               `json:"low_risk_failure_count"`
	Locations                []SubjectLocation `json:"locations"`
}

type DataflowNode struct {
	Filename    string `json:"filename"`
	LineNumber  int    `json:"line_number"`
	Line        int    `json:"line"`
	CodeExtract string `json:"code_extract"`
	Extract     string `json:"extract"`
}

type DataflowPath struct {
	DataType  string            `json:"data_type"`
	DataTypes []string          `json:"data_types"`
	Source    DataflowNode      `json:"source"`
	Sink      DataflowNode      `json:"sink"`
	Locations []SubjectLocation `json:"locations"`
}

type DataflowDetector struct {
	Name      string            `json:"name"`
	Locations []SubjectLocation `json:"locations"`
}

type DataflowDataType struct {
	Name      string             `json:"name"`
	Locations []SubjectLocation  `json:"locations"`
	Detectors []DataflowDetector `json:"detectors"`
}

type DataflowReport struct {
	DataTypes []DataflowDataType `json:"data_types"`
	Paths     []DataflowPath     `json:"paths"`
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

func summarizeSubjectLocations(s PrivacySubject) (string, int, string, []string) {
	hasLineForFile := make(map[string]bool)
	normalized := make([]SubjectLocation, 0, len(s.Locations))

	for _, loc := range s.Locations {
		if loc.Filename == "" {
			continue
		}
		line := loc.LineNumber
		if line == 0 {
			line = loc.Line
		}
		loc.LineNumber = line
		if loc.CodeExtract == "" {
			loc.CodeExtract = loc.Extract
		}
		if line > 0 {
			hasLineForFile[loc.Filename] = true
		}
		normalized = append(normalized, loc)
	}

	seenLoc := make(map[string]bool)
	seenFile := make(map[string]bool)
	var withLine []SubjectLocation
	var withoutLine []SubjectLocation
	var files []string

	for _, loc := range normalized {
		// Bỏ qua mục line=0 nếu file đó đã có tọa độ dòng cụ thể
		if loc.LineNumber == 0 && hasLineForFile[loc.Filename] {
			continue
		}
		if !seenFile[loc.Filename] {
			seenFile[loc.Filename] = true
			files = append(files, loc.Filename)
		}

		key := fmt.Sprintf("%s:%d", loc.Filename, loc.LineNumber)
		if seenLoc[key] {
			continue
		}
		seenLoc[key] = true

		if loc.LineNumber > 0 {
			withLine = append(withLine, loc)
		} else {
			withoutLine = append(withoutLine, loc)
		}
	}

	unique := append(withLine, withoutLine...)
	if len(unique) == 0 {
		return "", 0, "", nil
	}
	if len(unique) == 1 {
		return unique[0].Filename, unique[0].LineNumber, unique[0].CodeExtract, files
	}

	maxShow := 3
	if len(unique) < maxShow {
		maxShow = len(unique)
	}
	parts := make([]string, 0, maxShow)
	for i := 0; i < maxShow; i++ {
		if unique[i].LineNumber > 0 {
			parts = append(parts, fmt.Sprintf("%s:%d", unique[i].Filename, unique[i].LineNumber))
		} else {
			parts = append(parts, unique[i].Filename)
		}
	}

	summary := strings.Join(parts, ", ")
	if len(unique) > maxShow {
		summary = fmt.Sprintf("%s (+%d vị trí khác)", summary, len(unique)-maxShow)
	}
	return summary, 0, unique[0].CodeExtract, files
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

		fileDisplay, lineNum, snippet, matchedFiles := summarizeSubjectLocations(s)
		ruleID := "bearer_privacy_" + strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s.Name), " ", "_"))

		all = append(all, Finding{
			ID:           ruleID,
			Title:        fmt.Sprintf("Bearer Privacy Subject: %s (count=%d)", s.Name, s.DetectionCount),
			Description:  fmt.Sprintf("Detected %d occurrence(s) for subject %s (group: %s)", s.DetectionCount, s.Name, s.SubjectName),
			Severity:     sev,
			Filename:     fileDisplay,
			LineNumber:   lineNum,
			CodeExtract:  snippet,
			DataType:     s.Name,
			MatchedFiles: matchedFiles,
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

func execBearerRaw(args []string) ([]byte, error) {
	cmd := exec.Command("bearer", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	_ = cmd.Run()

	if stdout.Len() == 0 {
		return nil, fmt.Errorf("bearer scan thất bại: %s", strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func execBearerReport(args []string) (*Report, error) {
	raw, err := execBearerRaw(args)
	if err != nil {
		return nil, err
	}
	var rep Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, fmt.Errorf("lỗi parse JSON từ bearer: %w", err)
	}
	return &rep, nil
}

func nodeToLocation(n DataflowNode) (SubjectLocation, bool) {
	if n.Filename == "" {
		return SubjectLocation{}, false
	}
	line := n.LineNumber
	if line == 0 {
		line = n.Line
	}
	extract := n.CodeExtract
	if extract == "" {
		extract = n.Extract
	}
	return SubjectLocation{
		Filename:    n.Filename,
		LineNumber:  line,
		CodeExtract: extract,
	}, true
}

func appendPathLocations(locByType map[string][]SubjectLocation, rawType string, p DataflowPath) {
	key := strings.ToLower(strings.TrimSpace(rawType))
	if key == "" {
		return
	}
	if srcLoc, ok := nodeToLocation(p.Source); ok {
		locByType[key] = append(locByType[key], srcLoc)
	}
	if sinkLoc, ok := nodeToLocation(p.Sink); ok {
		locByType[key] = append(locByType[key], sinkLoc)
	}
	if len(p.Locations) > 0 {
		locByType[key] = append(locByType[key], p.Locations...)
	}
}

func attachDataflowLocations(rep *Report, rawDataflow []byte) {
	var df DataflowReport
	if err := json.Unmarshal(rawDataflow, &df); err != nil {
		return
	}

	locByType := make(map[string][]SubjectLocation, len(df.DataTypes))

	// 1. Ưu tiên tọa độ có line_number từ dataflow paths (source & sink)
	for _, p := range df.Paths {
		if p.DataType != "" {
			appendPathLocations(locByType, p.DataType, p)
		}
		for _, dtName := range p.DataTypes {
			appendPathLocations(locByType, dtName, p)
		}
	}

	// 2. Bổ sung danh sách file cấp schema từ data_types
	for _, dt := range df.DataTypes {
		key := strings.ToLower(strings.TrimSpace(dt.Name))
		if key == "" {
			continue
		}
		for _, det := range dt.Detectors {
			locByType[key] = append(locByType[key], det.Locations...)
		}
		locByType[key] = append(locByType[key], dt.Locations...)
	}

	for i := range rep.Subjects {
		key := strings.ToLower(strings.TrimSpace(rep.Subjects[i].Name))
		if locs, ok := locByType[key]; ok {
			rep.Subjects[i].Locations = append(rep.Subjects[i].Locations, locs...)
		}
	}
}

func RunScan(opts ScanOptions) (*Report, error) {
	if _, err := exec.LookPath("bearer"); err != nil {
		return nil, fmt.Errorf(
			"không tìm thấy 'bearer' trong PATH; vui lòng cài bản tương thích (%s): curl -sfL https://raw.githubusercontent.com/Bearer/bearer/main/contrib/install.sh | sh -s -- -b \"$HOME/.local/bin\" %s",
			RecommendedBearerVersion,
			RecommendedBearerVersion,
		)
	}

	baseFlags := []string{"--format", "json", "--quiet"}
	if opts.DiffMode {
		baseFlags = append(baseFlags, "--diff")
	}
	if opts.IgnoreFile != "" {
		baseFlags = append(baseFlags, "--ignore-file", opts.IgnoreFile)
	}
	if opts.SkipPath != "" {
		baseFlags = append(baseFlags, "--skip-path", opts.SkipPath)
	}

	// Lượt 1: Lấy danh sách nhóm PII từ --report privacy
	privacyArgs := append([]string{"scan", opts.Target, "--report", "privacy"}, baseFlags...)
	privacyRep, err := execBearerReport(privacyArgs)
	if err != nil {
		return nil, err
	}

	// Lượt 2: Kéo tọa độ file & dòng code thật từ --report dataflow (.paths & .data_types)
	dataflowArgs := append([]string{"scan", opts.Target, "--report", "dataflow"}, baseFlags...)
	if rawDF, dfErr := execBearerRaw(dataflowArgs); dfErr == nil {
		attachDataflowLocations(privacyRep, rawDF)
	}

	// Lượt 3: Chạy bộ rule YAML PDPL tùy chỉnh
	if opts.RulesDir != "" {
		ruleArgs := append([]string{
			"scan", opts.Target,
			"--report", "security",
			"--disable-default-rules",
			"--external-rule-dir", opts.RulesDir,
		}, baseFlags...)

		if ruleRep, ruleErr := execBearerReport(ruleArgs); ruleErr == nil && ruleRep != nil {
			privacyRep.Critical = append(privacyRep.Critical, ruleRep.Critical...)
			privacyRep.High = append(privacyRep.High, ruleRep.High...)
			privacyRep.Medium = append(privacyRep.Medium, ruleRep.Medium...)
			privacyRep.Low = append(privacyRep.Low, ruleRep.Low...)
			privacyRep.Warning = append(privacyRep.Warning, ruleRep.Warning...)
			privacyRep.Findings = append(privacyRep.Findings, ruleRep.Findings...)
		}
	}

	return privacyRep, nil
}
