package protocol

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func TestCanonicalJSONMatchesPython(t *testing.T) {
	// Python: json.dumps({"b": 1, "a": "a<b&c", "c": [true, None]}, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
	// => {"a":"a<b&c","b":1,"c":[true,null]}
	input := map[string]any{
		"b": 1,
		"a": "a<b&c",
		"c": []any{true, nil},
	}
	got, err := CanonicalJSON(input)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":"a<b&c","b":1,"c":[true,null]}`
	if string(got) != want {
		t.Fatalf("CanonicalJSON mismatch:\n got: %s\nwant: %s", string(got), want)
	}
}

func TestCheckEnvelopeValidAndTampered(t *testing.T) {
	now := time.Unix(1798450000, 0)
	token := "super-secret-agent-token"

	// Simulate Hub's exact Python envelope() output with fractional timestamp
	msgJSON := `{"ai_execution_required":true,"commands":[],"decisions":{},"environment":"prod-cluster","expires_at":1798450090.5,"issued_at":1798450000.5,"policy":{"cooldown_seconds":1800,"demo_cleanup":false,"enabled":true,"max_actions_per_day":2,"memory_resize":false,"namespaces":["application"],"pod_grace_seconds":120,"pod_restart":true,"pvc_expand":false,"pvc_growth_percent":20,"pvc_max_gib":200,"pvc_threshold_percent":90,"verification_seconds":900},"revision":3}`
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte(msgJSON))
	sig := hex.EncodeToString(mac.Sum(nil))

	packet := `{"message":` + msgJSON + `,"signature":"` + sig + `"}`
	msg, err := CheckEnvelope([]byte(packet), token, now.Add(5*time.Second))
	if err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}
	if msg.Environment != "prod-cluster" || msg.Revision != 3 || !msg.Policy.Enabled {
		t.Fatalf("unexpected decoded message: %+v", msg)
	}

	// Tampering detection
	tampered := `{"message":` + msgJSON + `,"signature":"deadbeef"}`
	if _, err := CheckEnvelope([]byte(tampered), token, now.Add(5*time.Second)); err == nil {
		t.Fatal("expected tampered signature to fail")
	}

	// Expired envelope detection
	if _, err := CheckEnvelope([]byte(packet), token, now.Add(120*time.Second)); err == nil {
		t.Fatal("expected expired envelope to fail")
	}
}

func TestEffectivePolicyNeverExceedsCeiling(t *testing.T) {
	remote := Policy{
		Enabled:          true,
		Namespaces:       []string{"application", "kube-system", "spf"},
		PodRestart:       true,
		PVCExpand:        true,
		PVCMaxGiB:        500,
		MaxActionsPerDay: 10,
		CooldownSeconds:  60,
	}
	ceiling := LocalCeiling{
		AutoNamespaces:   []string{"application"},
		PodRestart:       true,
		PVCExpand:        false,
		PVCMaxGiB:        200,
		MaxActionsPerDay: 2,
		CooldownSeconds:  300,
	}
	eff := EffectivePolicy(remote, ceiling)
	raw, _ := json.Marshal(eff.Namespaces)
	if string(raw) != `["application"]` {
		t.Fatalf("expected namespaces=[application], got %s", string(raw))
	}
	if eff.PVCExpand {
		t.Fatal("PVCExpand should be narrowed to false by ceiling")
	}
	if eff.PVCMaxGiB != 200 || eff.MaxActionsPerDay != 2 || eff.CooldownSeconds != 300 {
		t.Fatalf("ceiling limits not enforced: %+v", eff)
	}
}
