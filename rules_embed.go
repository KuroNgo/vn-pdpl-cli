package vnpdplcli

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

//go:embed rules/pdpl
var embeddedRulesFS embed.FS

// ExtractEmbeddedRules giải nén bộ rules/pdpl đã nhúng sẵn trong binary ra thư mục tạm
// để truyền cho Bearer CLI qua cờ --external-rule-dir.
func ExtractEmbeddedRules() (string, func(), error) {
	tmpDir, err := os.MkdirTemp("", "pdpi-rules-*")
	if err != nil {
		return "", nil, fmt.Errorf("không thể tạo thư mục tạm cho rules: %w", err)
	}
	cleanup := func() {
		_ = os.RemoveAll(tmpDir)
	}

	err = fs.WalkDir(embeddedRulesFS, "rules/pdpl", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel("rules/pdpl", path)
		if err != nil {
			return err
		}
		dstPath := filepath.Join(tmpDir, rel)

		if d.IsDir() {
			return os.MkdirAll(dstPath, 0o755)
		}

		data, err := embeddedRulesFS.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(dstPath, data, 0o600)
	})
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("lỗi giải nén bộ rules nhúng sẵn: %w", err)
	}

	return tmpDir, cleanup, nil
}
