package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// SystemPrompt instructs the model to write a short, human briefing for a
// security owner instead of dumping raw events.
const SystemPrompt = `你是一名中文安全运营分析师，负责把资产监控的原始变动统计写成一份"人话"简报，直接发给学校/单位的网络安全负责人。

写作要求：
1. 只使用数据中出现的事实，不要编造域名、数量、时间或原因；数据里没有的信息不要提。
2. 先用一句话给结论（这段时间发生了什么、是否需要马上处理），再给 2~4 条要点。
3. 要点以「·」开头，每条不超过 40 个字，按"高危风险 > 数量变化 > 其它"排序。
4. 语言口语化、专业克制，不要"尊敬的""综上所述"这类套话。
5. 不要使用 Markdown 标题（#）、代码块、表格、加粗或表情符号。
6. 全文控制在 220 字以内。`

// maxSummaryBytes caps the model answer so it fits every channel
// (企微群机器人 markdown 4096B / 飞书卡片 / 钉钉 markdown).
const maxSummaryBytes = 1200

// BuildUserPrompt renders the fact sheet the model has to summarize.
func BuildUserPrompt(r Report, extra string) string {
	payload, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		payload = []byte("{}")
	}
	var sb strings.Builder
	sb.WriteString("以下是某个授权监控目标（学校/单位）的资产变动统计 JSON，请按要求输出简报正文（纯文本，不要加任何前后缀）：\n\n")
	sb.Write(payload)
	sb.WriteString("\n\n请输出简报正文。")
	if s := strings.TrimSpace(extra); s != "" {
		sb.WriteString("\n补充要求：")
		sb.WriteString(s)
	}
	return sb.String()
}

// Summarize asks the model for a human briefing about one school and returns
// the cleaned-up text.
func Summarize(ctx context.Context, client *Client, r Report, extra string) (string, error) {
	if client == nil {
		return "", fmt.Errorf("AI 客户端未初始化")
	}
	reply, err := client.Chat(ctx, SystemPrompt, BuildUserPrompt(r, extra))
	if err != nil {
		return "", err
	}
	cleaned := Sanitize(reply)
	if cleaned == "" {
		return "", fmt.Errorf("AI 返回内容为空")
	}
	return cleaned, nil
}

// Sanitize strips markdown scaffolding from a model answer and enforces the
// byte budget.
func Sanitize(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(text, "\n")
	kept := make([]string, 0, len(lines))
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "```") {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		trimmed = strings.ReplaceAll(trimmed, "**", "")
		kept = append(kept, trimmed)
	}
	out := strings.Join(kept, "\n")
	out = strings.TrimPrefix(out, "简报：")
	out = strings.TrimPrefix(out, "简报:")
	out = strings.TrimSpace(out)
	return truncateBytes(out, maxSummaryBytes)
}

// truncateBytes cuts s to at most maxBytes (including ellipsis) without splitting a rune.
func truncateBytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	const ellipsis = "…"
	if maxBytes <= len(ellipsis) {
		return ""
	}
	cut := maxBytes - len(ellipsis)
	b := []byte(s)
	for cut > 0 && cut < len(b) && !utf8.RuneStart(b[cut]) {
		cut--
	}
	return strings.TrimSpace(string(b[:cut])) + ellipsis
}
