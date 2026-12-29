package redact

import (
	"strings"
	"testing"
)

func TestRedactSecrets(t *testing.T) {
	in := "connect failed: password=my-secret-pass Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def api_key=sk-12345"
	out := Text(in)
	for _, leaked := range []string{"my-secret-pass", "eyJhbGciOiJIUzI1NiJ9", "sk-12345"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("secret leaked in redacted output: %s", out)
		}
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in: %s", out)
	}
}
