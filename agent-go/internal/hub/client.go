package hub

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"obserai-agent-go/internal/protocol"
)

// Client maintains a persistent mTLS HTTP connection pool to ObserAI Hub.
type Client struct {
	hubURL string
	token  string
	envID  string
	http   *http.Client
}

func NewClient(hubURL, token, envID, caPath, clientCertPath, clientKeyPath string) (*Client, error) {
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("读取 Hub CA 证书失败: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("解析 Hub CA 证书失败")
	}

	cert, err := tls.LoadX509KeyPair(clientCertPath, clientKeyPath)
	if err != nil {
		return nil, fmt.Errorf("加载客户端 mTLS 证书失败: %w", err)
	}

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      pool,
		Certificates: []tls.Certificate{cert},
	}

	return &Client{
		hubURL: strings.TrimRight(hubURL, "/"),
		token:  token,
		envID:  envID,
		http: &http.Client{
			Timeout: 12 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:     tlsCfg,
				MaxIdleConns:        8,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}, nil
}

// Report sends observations to POST /agent/report and verifies Hub's HMAC-SHA256 signed response.
func (c *Client) Report(ctx context.Context, report *protocol.Report) (*protocol.HubResponseMessage, error) {
	body, err := json.Marshal(report)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.hubURL+"/agent/report", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Hub 返回 HTTP %d: %s", resp.StatusCode, string(raw))
	}

	msg, err := protocol.CheckEnvelope(raw, c.token, time.Now())
	if err != nil {
		return nil, err
	}
	if msg.Environment != c.envID {
		return nil, fmt.Errorf("环境身份不匹配: expected=%s got=%s", c.envID, msg.Environment)
	}
	return msg, nil
}
