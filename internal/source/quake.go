package source

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/pool"
)

// DefaultQuakeAPIURL 实测验证的正确端点：/api/v3/search/{索引名}，服务数据索引为 quake_service。
// 参考 https://github.com/thinkoaa/Deadpool 的 config.toml（/api/v3/search 会 404）。
const DefaultQuakeAPIURL = "https://quake.360.net/api/v3/search/quake_service"

// Quake 360 Quake 测绘源，带每日积分（查询次数）预算保护。
// 配置经 live 快照读取，支持页面热更新（dork/预算/页大小等）。
type Quake struct {
	live  *config.Live
	store *pool.Store
	log   *slog.Logger
}

func NewQuake(live *config.Live, store *pool.Store, log *slog.Logger) *Quake {
	return &Quake{live: live, store: store, log: log}
}

func (q *Quake) Name() string { return "quake" }

func (q *Quake) budgetKey() string {
	return "quake_queries_" + time.Now().Format("20060102")
}

// QueriesUsedToday 供 Admin 展示积分消耗。
func (q *Quake) QueriesUsedToday() int {
	n, _ := q.store.GetMetaInt(q.budgetKey())
	return n
}

type quakeRequest struct {
	Query       string   `json:"query"`
	Start       int      `json:"start"`
	Size        int      `json:"size"`
	Latest      bool     `json:"latest"`
	IgnoreCache bool     `json:"ignore_cache"`
	Include     []string `json:"include"` // 只取需要的字段，减小响应体
}

// quakeCode 兼容字符串("q0000"/"q3005")与数字(0)两种返回形式。
type quakeCode string

func (c *quakeCode) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*c = quakeCode(s)
		return nil
	}
	*c = quakeCode(strings.TrimSpace(string(b)))
	return nil
}

// OK Quake 成功码（实测为数字 0；兼容字符串 q0000）。
func (c quakeCode) OK() bool { return c == "q0000" || c == "0" }

type quakeItem struct {
	IP        string `json:"ip"`
	Port      int    `json:"port"`
	Transport string `json:"transport"`
	Service   struct {
		Name string `json:"name"`
	} `json:"service"`
	Location struct {
		CountryCN  string `json:"country_cn"`
		ProvinceCN string `json:"province_cn"`
		CityCN     string `json:"city_cn"`
	} `json:"location"`
}

type quakeResponse struct {
	Code    quakeCode `json:"code"`
	Message string    `json:"message"`
	// 成功时 data 是数组，错误时是 {} —— 用 RawMessage 延迟到成功后再解析
	Data json.RawMessage `json:"data"`
}

func snippet(b []byte) string {
	s := strings.ReplaceAll(string(b[:min(len(b), 160)]), "\n", " ")
	return s
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (q *Quake) Fetch(ctx context.Context) ([]pool.RawNode, error) {
	cfg := q.live.Get().Sources.Quake
	if cfg.Token == "" {
		return nil, fmt.Errorf("quake token not set (env %s)", cfg.TokenEnv)
	}
	used := q.QueriesUsedToday()
	if used >= cfg.MaxQueriesPerDay {
		return nil, fmt.Errorf("quake daily budget exhausted (%d/%d queries)", used, cfg.MaxQueriesPerDay)
	}

	client := &http.Client{Timeout: 30 * time.Second}
	var out []pool.RawNode
	unmapped := 0
	pageRetry := 0

	for page := 0; page < cfg.MaxPages; page++ {
		if q.QueriesUsedToday() >= cfg.MaxQueriesPerDay {
			q.log.Warn("quake budget reached mid-fetch, stopping", "used", q.QueriesUsedToday())
			break
		}
		body, _ := json.Marshal(quakeRequest{
			Query:   cfg.Query,
			Start:   page * cfg.SizePerPage,
			Size:    cfg.SizePerPage,
			Latest:  true,
			// location 子字段须用点路径（裸 "location" 会 q2001 拒绝，实测确认）
			Include: []string{"ip", "port", "service.name",
				"location.country_cn", "location.province_cn", "location.city_cn"},
		})
		apiURL := cfg.APIURL
		if apiURL == "" {
			apiURL = DefaultQuakeAPIURL
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(body))
		if err != nil {
			return out, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-QuakeToken", cfg.Token)
		req.Header.Set("User-Agent", config.DefaultUA)

		resp, err := client.Do(req)
		if err != nil {
			return out, fmt.Errorf("quake request: %w", err)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if err != nil {
			return out, err
		}
		if resp.StatusCode != http.StatusOK {
			// 非200（如404路由错误）：请求未成功，不计预算
			return out, fmt.Errorf("quake http %d: %s", resp.StatusCode, snippet(raw))
		}
		var qr quakeResponse
		if err := json.Unmarshal(raw, &qr); err != nil {
			return out, fmt.Errorf("quake bad response (http %d): %s", resp.StatusCode, snippet(raw))
		}
		if !qr.Code.OK() {
			// API级错误（限流q3005/查询无效/积分不足等）不消耗积分，不计预算
			if qr.Code == "q3005" && pageRetry == 0 {
				pageRetry++
				q.log.Warn("quake rate limited, retrying page after 3s", "page", page)
				select {
				case <-ctx.Done():
					return out, ctx.Err()
				case <-time.After(3 * time.Second):
				}
				page-- // 重试当前页
				continue
			}
			return out, fmt.Errorf("quake api code=%s message=%s", qr.Code, qr.Message)
		}
		pageRetry = 0
		// 仅查询真正成功（实际消耗积分）才计入每日预算
		used++
		q.store.SetMetaInt(q.budgetKey(), used)
		var items []quakeItem
		if err := json.Unmarshal(qr.Data, &items); err != nil {
			return out, fmt.Errorf("quake success but bad data field: %s", snippet(raw))
		}
		for _, item := range items {
			t := mapType(cfg.ServiceTypeMap, item.Service.Name)
			if t == "" {
				unmapped++
				continue
			}
			out = append(out, pool.RawNode{IP: item.IP, Port: item.Port, Type: t, Source: "quake",
				Country: item.Location.CountryCN, Province: item.Location.ProvinceCN, City: item.Location.CityCN})
		}
		q.log.Info("quake page fetched", "page", page, "items", len(items), "mapped", len(out))
		if len(items) < cfg.SizePerPage {
			break
		}
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		case <-time.After(time.Second): // 页间限速
		}
	}
	if unmapped > 0 {
		q.log.Warn("quake items with unmapped service name skipped", "count", unmapped)
	}
	return out, nil
}

// mapType service.name → 节点类型，规则可配置（包含匹配，忽略大小写）。
func mapType(rules []config.TypeMapRule, serviceName string) string {
	lower := strings.ToLower(serviceName)
	for _, rule := range rules {
		if strings.Contains(lower, strings.ToLower(rule.Match)) {
			return rule.Type
		}
	}
	return ""
}
