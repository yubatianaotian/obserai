package protocol

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"
)

// CanonicalJSON serializes an arbitrary JSON value identically to Python's
// json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).
func CanonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		buf.WriteString(val.String())
	case float64:
		buf.WriteString(strconv.FormatFloat(val, 'f', -1, 64))
	case int:
		buf.WriteString(strconv.Itoa(val))
	case int64:
		buf.WriteString(strconv.FormatInt(val, 10))
	case string:
		b, err := marshalStringNoHTMLEscape(val)
		if err != nil {
			return err
		}
		buf.Write(b)
	case []any:
		buf.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := marshalStringNoHTMLEscape(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonical(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		// Normalize arbitrary structs via JSON round-trip with UseNumber.
		raw, err := json.Marshal(val)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var generic any
		if err := dec.Decode(&generic); err != nil {
			return err
		}
		return writeCanonical(buf, generic)
	}
	return nil
}

func marshalStringNoHTMLEscape(s string) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	out := b.Bytes()
	return bytes.TrimSuffix(out, []byte("\n")), nil
}

// Sign computes HMAC-SHA256 hex digest matching common.sign(value, token).
func Sign(v any, token string) (string, error) {
	canon, err := CanonicalJSON(v)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write(canon)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// CheckEnvelope verifies Hub's signed response packet using exact json.Number preservation.
func CheckEnvelope(rawPacket []byte, token string, now time.Time) (*HubResponseMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(rawPacket))
	dec.UseNumber()
	var packet map[string]any
	if err := dec.Decode(&packet); err != nil {
		return nil, fmt.Errorf("解析响应包失败: %w", err)
	}

	sig, _ := packet["signature"].(string)
	msgRaw, ok := packet["message"]
	if !ok || sig == "" {
		return nil, errors.New("响应缺少 message 或 signature")
	}

	expectedSig, err := Sign(msgRaw, token)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal([]byte(expectedSig), []byte(sig)) {
		return nil, errors.New("响应签名不匹配")
	}

	// Unmarshal verified message into typed struct
	msgBytes, err := CanonicalJSON(msgRaw)
	if err != nil {
		return nil, err
	}
	var msg HubResponseMessage
	if err := json.Unmarshal(msgBytes, &msg); err != nil {
		return nil, fmt.Errorf("解码 message 失败: %w", err)
	}

	nowSec := float64(now.UnixNano()) / 1e9
	if msg.IssuedAt > nowSec+30 || nowSec >= msg.ExpiresAt {
		return nil, errors.New("响应过期或时钟偏差过大")
	}
	if msg.ExpiresAt-msg.IssuedAt > 300 {
		return nil, errors.New("有效期超过上限")
	}
	return &msg, nil
}

// EffectivePolicy intersects Hub's signed policy with local installation-time ceiling.
// A remote policy can narrow but NEVER expand local grants.
func EffectivePolicy(remote Policy, ceiling LocalCeiling) Policy {
	p := remote
	allowedNS := make(map[string]struct{}, len(ceiling.AutoNamespaces))
	for _, ns := range ceiling.AutoNamespaces {
		allowedNS[ns] = struct{}{}
	}
	var intersected []string
	for _, ns := range remote.Namespaces {
		if _, ok := allowedNS[ns]; ok {
			intersected = append(intersected, ns)
		}
	}
	sort.Strings(intersected)
	p.Namespaces = intersected
	p.PodRestart = remote.PodRestart && ceiling.PodRestart
	p.PVCExpand = remote.PVCExpand && ceiling.PVCExpand
	p.DemoCleanup = remote.DemoCleanup && ceiling.Demo
	p.MemoryResize = remote.MemoryResize && ceiling.MemoryResize
	if ceiling.PVCMaxGiB > 0 && p.PVCMaxGiB > ceiling.PVCMaxGiB {
		p.PVCMaxGiB = ceiling.PVCMaxGiB
	}
	if ceiling.MaxActionsPerDay > 0 && p.MaxActionsPerDay > ceiling.MaxActionsPerDay {
		p.MaxActionsPerDay = ceiling.MaxActionsPerDay
	}
	if ceiling.CooldownSeconds > 0 && p.CooldownSeconds < ceiling.CooldownSeconds {
		p.CooldownSeconds = ceiling.CooldownSeconds
	}
	return p
}
