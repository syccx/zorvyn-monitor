package notifier

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"zorvyn-monitor/internal/model"
)

// SendWebhook dispatches formatted Markdown/Card alerts to Feishu, DingTalk, WeCom, or a generic webhook.
func SendWebhook(webhookURL string, target model.Target, events []model.AssetEvent) error {
	if strings.TrimSpace(webhookURL) == "" || len(events) == 0 {
		return nil
	}

	title := fmt.Sprintf("【Zorvyn 监控助手】%s (%s) 发现 %d 条资产变动", target.Name, target.RootDomain, len(events))
	var mdLines []string
	maxShow := 15
	for i, ev := range events {
		if i >= maxShow {
			mdLines = append(mdLines, fmt.Sprintf("> ... 其余 %d 条请在 Web 看板查看", len(events)-maxShow))
			break
		}
		mdLines = append(mdLines, fmt.Sprintf("- **%s** `%s`: %s", ev.EventType, ev.Host, ev.Summary))
	}
	mdBody := strings.Join(mdLines, "\n")

	var payload any
	switch {
	case strings.Contains(webhookURL, "feishu.cn") || strings.Contains(webhookURL, "larksuite.com"):
		payload = map[string]any{
			"msg_type": "interactive",
			"card": map[string]any{
				"header": map[string]any{
					"title":    map[string]string{"tag": "plain_text", "content": title},
					"template": "blue",
				},
				"elements": []any{
					map[string]any{
						"tag": "div",
						"text": map[string]string{
							"tag":     "lark_md",
							"content": mdBody,
						},
					},
				},
			},
		}
	case strings.Contains(webhookURL, "dingtalk.com"):
		payload = map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"title": title,
				"text":  "### " + title + "\n\n" + mdBody,
			},
		}
	case strings.Contains(webhookURL, "qyapi.weixin.qq.com"):
		payload = map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"content": "### " + title + "\n" + mdBody,
			},
		}
	default:
		payload = map[string]any{
			"title":   title,
			"message": mdBody,
			"events":  events,
		}
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(webhookURL, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return nil
}
