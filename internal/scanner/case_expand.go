package scanner

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// ExpandTermVariants sinh các biến thể snake_case, camelCase, PascalCase và UPPER_SNAKE_CASE.
func ExpandTermVariants(term string) []string {
	tokens := splitIdentifierTokens(term)
	if len(tokens) == 0 {
		return nil
	}

	snake := strings.Join(tokens, "_")
	upper := strings.ToUpper(snake)

	var camelBuilder, pascalBuilder strings.Builder
	for i, tok := range tokens {
		if tok == "" {
			continue
		}
		titled := strings.ToUpper(tok[:1]) + tok[1:]
		pascalBuilder.WriteString(titled)
		if i == 0 {
			camelBuilder.WriteString(tok)
		} else {
			camelBuilder.WriteString(titled)
		}
	}

	raw := []string{
		strings.TrimSpace(term),
		snake,
		camelBuilder.String(),
		pascalBuilder.String(),
		upper,
	}

	seen := make(map[string]struct{}, len(raw))
	var out []string
	for _, v := range raw {
		if v == "" {
			continue
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

// CompileSensitiveTermsRegex biên dịch danh sách từ khóa (kèm tự động mở rộng case) thành RE2 regex.
func CompileSensitiveTermsRegex(terms []string) (*regexp.Regexp, error) {
	seen := make(map[string]struct{})
	var escaped []string

	for _, t := range terms {
		for _, variant := range ExpandTermVariants(t) {
			lower := strings.ToLower(variant)
			if _, ok := seen[lower]; ok {
				continue
			}
			seen[lower] = struct{}{}
			escaped = append(escaped, regexp.QuoteMeta(variant))
		}
	}
	if len(escaped) == 0 {
		return nil, nil
	}

	pattern := fmt.Sprintf(`(?i)(?:^|[^a-zA-Z0-9_])(%s)(?:$|[^a-zA-Z0-9_])`, strings.Join(escaped, "|"))
	return regexp.Compile(pattern)
}

func splitIdentifierTokens(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}

	var tokens []string
	var cur []rune
	runes := []rune(s)

	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}

	for i, r := range runes {
		if r == '_' || r == '-' || unicode.IsSpace(r) {
			flush()
			continue
		}
		if i > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextIsLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return tokens
}
