package collector

import (
	"strings"
	"testing"
)

func TestAnalyzeLogErrorsAndSpikeDetection(t *testing.T) {
	raw := strings.Join([]string{
		`2026-12-29T02:10:01Z INFO order processed ok errors: 0 err=nil`,
		`2026-12-29T02:10:02Z INFO healthcheck status=200 no errors`,
		`2026-12-29T02:10:03Z ERROR [OrderController] NullPointerException: couponService is null req_id=123e4567-e89b-12d3-a456-426614174001`,
		`2026-12-29T02:10:04Z ERROR [OrderController] NullPointerException: couponService is null req_id=123e4567-e89b-12d3-a456-426614174002`,
		`2026-12-29T02:10:05Z ERROR [OrderController] NullPointerException: couponService is null req_id=123e4567-e89b-12d3-a456-426614174003`,
		`2026-12-29T02:10:06Z ERROR [OrderController] NullPointerException: couponService is null req_id=123e4567-e89b-12d3-a456-426614174004`,
		`2026-12-29T02:10:07Z ERROR [OrderController] NullPointerException: couponService is null req_id=123e4567-e89b-12d3-a456-426614174005`,
		`2026-12-29T02:10:08Z 10.0.0.1 - "POST /api/v2/checkout HTTP/1.1" 500 245`,
	}, "\n")

	cnt, top, excerpt := AnalyzeLogErrors(raw)
	if cnt != 6 {
		t.Fatalf("expected 6 real errors (false positives ignored), got %d", cnt)
	}
	if len(top) < 2 || !strings.HasPrefix(top[0], "[x5]") {
		t.Fatalf("expected deduplicated top signature [x5]..., got: %+v", top)
	}
	if !strings.Contains(excerpt, "NullPointerException") {
		t.Fatalf("expected excerpt to contain NullPointerException: %s", excerpt)
	}

	// Spike over baseline 0 triggers
	spike := EvaluateLogSpike(cnt, 0, top)
	if spike == nil || spike.ErrorCount != 6 || !strings.Contains(spike.Summary, "突增 6 条") {
		t.Fatalf("expected spike over baseline 0, got: %+v", spike)
	}

	// Same count over baseline 4 (1.5x < 3.0x) does NOT falsely trigger
	if noSpike := EvaluateLogSpike(6, 4, top); noSpike != nil {
		t.Fatalf("expected no spike for 1.5x ratio, got: %+v", noSpike)
	}

	// 15 errors over baseline 4 (3.8x >= 3.0x) DOES trigger
	if bigSpike := EvaluateLogSpike(15, 4, top); bigSpike == nil || bigSpike.Ratio < 3.0 {
		t.Fatalf("expected spike for 15 vs 4 baseline, got: %+v", bigSpike)
	}
}
