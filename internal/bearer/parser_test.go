// internal/bearer/parser_test.go
package bearer

import "testing"

func TestParseReport_GroupedBySeverityAndFlat(t *testing.T) {
	raw := []byte(`{
		"high": [{"id": "pdpl_sensitive_location_gps", "title": "GPS", "severity": "HIGH", "filename": "a.go", "line_number": 10}],
		"findings": [{"id": "pdpl_dsar_gdpr_30_day_timer", "title": "30d", "severity": "MEDIUM", "filename": "b.go", "line_number": 20}]
	}`)

	rep, err := ParseReport(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := len(rep.AllFindings()); got != 2 {
		t.Fatalf("expected 2 findings, got %d", got)
	}
}
