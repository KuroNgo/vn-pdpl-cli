// internal/bearer/parser.go
package bearer

import (
	"encoding/json"
	"fmt"
)

func ParseReport(data []byte) (*Report, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("bearer output empty")
	}
	var rep Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("lỗi parse JSON từ bearer: %w", err)
	}
	return &rep, nil
}
