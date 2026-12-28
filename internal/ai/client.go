package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Config describes an OpenAI-compatible chat completions endpoint.
// Any provider exposing POST {BaseURL}/chat/completions with an
// Authorization: Bearer header works (DeepSeek, Qwen compatible-mode, Kimi,
// OpenAI, OneAPI/NewAPI gateways, ...).
type Config struct {
	BaseURL string
	APIKey  string
	Model   string
	Timeout time.Duration
}

// DefaultTimeout is used when Config.Timeout is not set.
const DefaultTimeout = 90 * time.Second

// Enabled reports whether the config carries everything needed for a request.
func (c Config) Enabled() bool {
	return strings.TrimSpace(c.BaseURL) != "" &&
		strings.TrimSpace(c.APIKey) != "" &&
		strings.TrimSpace(c.Model) != ""
}

// Endpoint normalizes the user supplied base URL into a chat completions URL.
// "https://api.deepseek.com/v1" -> ".../v1/chat/completions",
// "https://api.deepseek.com"    -> ".../chat/completions",
// a full ".../chat/completions" is kept as-is.
func (c Config) Endpoint() string {
	base := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if base == "" {
		return ""
	}
	if strings.HasSuffix(strings.ToLower(base), "/chat/completions") {
		return base
	}
	return base + "/chat/completions"
}

// Client talks to an OpenAI-compatible chat completions API.
type Client struct {
	cfg  Config
	http *http.Client
}

// New builds a client for the given config.
func New(cfg Config) *Client {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		IdleConnTimeout:       60 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("AI host lookup failed: %s", host)
			}
			for _, ip := range ips {
				if ip.IP.IsLinkLocalUnicast() || ip.IP.IsLinkLocalMulticast() || ip.IP.IsUnspecified() || ip.IP.IsMulticast() {
					return nil, fmt.Errorf("AI endpoint resolved to disallowed address: %s", ip.IP.String())
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}
	return &Client{
		cfg: cfg,
		http: &http.Client{
			Transport: tr,
			Timeout:   timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	Temperature float64       `json:"temperature"`
	Stream      bool          `json:"stream"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content          string `json:"content"`
			ReasoningContent string `json:"reasoning_content"`
		} `json:"message"`
		Text string `json:"text"`
	} `json:"choices"`
	Error *struct {
		Message string          `json:"message"`
		Type    string          `json:"type"`
		Code    json.RawMessage `json:"code"`
	} `json:"error"`
}

// Chat sends one system + one user message and returns the assistant reply.
func (c *Client) Chat(ctx context.Context, system, user string) (string, error) {
	if !c.cfg.Enabled() {
		return "", fmt.Errorf("AI 未配置：请填写接口地址、API Key 与模型名")
	}
	endpoint := c.cfg.Endpoint()
	if endpoint == "" {
		return "", fmt.Errorf("AI 接口地址无效")
	}
	payload, err := json.Marshal(chatRequest{
		Model:       strings.TrimSpace(c.cfg.Model),
		Messages:    []chatMessage{{Role: "system", Content: system}, {Role: "user", Content: user}},
		Temperature: 0.2,
		Stream:      false,
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(c.cfg.APIKey))

	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("AI 接口请求失败: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("读取 AI 响应失败: %w", err)
	}
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("AI 接口返回 HTTP %d", resp.StatusCode)
	}
	var cr chatResponse
	if err := json.Unmarshal(body, &cr); err != nil {
		return "", fmt.Errorf("AI 返回了无法解析的 JSON 响应")
	}
	if cr.Error != nil && cr.Error.Message != "" {
		return "", fmt.Errorf("AI 接口报错: %s", cr.Error.Message)
	}
	content := ""
	if len(cr.Choices) > 0 {
		content = strings.TrimSpace(cr.Choices[0].Message.Content)
		if content == "" {
			content = strings.TrimSpace(cr.Choices[0].Text)
		}
	}
	if content == "" {
		return "", fmt.Errorf("AI 返回内容为空，请检查模型名是否正确")
	}
	return content, nil
}

// Test performs a cheap round-trip to validate the endpoint, key and model.
func Test(ctx context.Context, cfg Config) (string, error) {
	client := New(cfg)
	reply, err := client.Chat(ctx, "你是一个连通性测试助手，只用中文回复。", "请只回复四个字：连接正常")
	if err != nil {
		return "", err
	}
	return reply, nil
}
