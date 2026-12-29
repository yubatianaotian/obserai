package redact

import "regexp"

var (
	kvPattern     = regexp.MustCompile(`(?i)(password|passwd|pwd|token|secret|api[_-]?key|authorization|access[_-]?key)(\s*[:=]\s*)(?:Bearer\s+)?[^\s,;"']+`)
	bearerPattern = regexp.MustCompile(`(?i)Bearer\s+[\w.~-]+`)
)

// Text redacts sensitive credentials and truncates to 600 chars for error/audit messages.
func Text(s string) string {
	out := kvPattern.ReplaceAllString(s, `${1}${2}[REDACTED]`)
	out = bearerPattern.ReplaceAllString(out, "Bearer [REDACTED]")
	if len(out) > 600 {
		return out[:600]
	}
	return out
}

// Log redacts sensitive credentials and keeps the tail up to limit bytes.
func Log(s string, limit int) string {
	if limit <= 0 {
		limit = 3500
	}
	out := kvPattern.ReplaceAllString(s, `${1}${2}[REDACTED]`)
	out = bearerPattern.ReplaceAllString(out, "Bearer [REDACTED]")
	if len(out) > limit {
		return out[len(out)-limit:]
	}
	return out
}
