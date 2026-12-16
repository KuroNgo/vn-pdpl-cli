package scanner

import "strings"

// DefaultSkipGlobs là danh sách mẫu file sinh tự động được bỏ qua mặc định.
var DefaultSkipGlobs = []string{
	"*.pb.go",
	"*.pb.gw.go",
	"*_grpc.pb.go",
	"*_swagger.json",
	"*_swagger.yaml",
	"swagger*.json",
	"swagger*.yaml",
	"openapi*.json",
	"openapi*.yaml",
	"*Api.ts",
	"*.generated.ts",
	"*.gen.ts",
	"*.gen.go",
	"*_gen.go",
	"wire_gen.go",
	"mock_*.go",
	"*_mock.go",
}

// ResolveSkipPaths gộp danh sách loại trừ mặc định với --skip-path của người dùng.
func ResolveSkipPaths(userSkipCSV string, includeGenerated bool) []string {
	seen := make(map[string]struct{})
	var result []string

	add := func(glob string) {
		g := strings.TrimSpace(glob)
		if g == "" {
			return
		}
		if _, exists := seen[g]; !exists {
			seen[g] = struct{}{}
			result = append(result, g)
		}
	}

	if !includeGenerated {
		for _, g := range DefaultSkipGlobs {
			add(g)
		}
	}
	if userSkipCSV != "" {
		for _, g := range strings.Split(userSkipCSV, ",") {
			add(g)
		}
	}
	return result
}
