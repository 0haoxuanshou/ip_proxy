package config

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"ipproxy/internal/pool"
)

// DefaultUA 与渗透会话统一 UA 规则保持一致（Chrome/157 macOS）。
const DefaultUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36"

// RuntimeConfigKey 运行配置在 SQLite meta 表中的键。
const RuntimeConfigKey = "runtime_config"

// Duration 支持 YAML/JSON 中 "10m" / "8s" 形式的时长。
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = parsed
	return nil
}

func (d Duration) MarshalYAML() (interface{}, error) { return d.String(), nil }

func (d Duration) MarshalJSON() ([]byte, error) { return []byte(`"` + d.String() + `"`), nil }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = parsed
	return nil
}

// ---- 配置分层 ----
//
// config.yaml 只保留启动必需项（监听地址/存储路径/Admin/日志），改后需重启。
// 其余全部为运行配置（Runtime）：存 SQLite meta 表，默认值兜底，页面修改写库即时生效。
// 首次启动若库中无运行配置，从旧版完整 yaml 一次性迁移。

// Config 是模块读取的完整视图（启动项 + 运行项合并）。
type Config struct {
	Proxy      ProxyConfig      `yaml:"proxy" json:"proxy"`
	Maintainer MaintainerConfig `yaml:"maintainer" json:"maintainer"`
	Sources    SourcesConfig    `yaml:"sources" json:"sources"`
	Storage    StorageConfig    `yaml:"storage" json:"storage"`
	Admin      AdminConfig      `yaml:"admin" json:"admin"`
	Log        LogConfig        `yaml:"log" json:"log"`
}

// ProxyConfig 全部为运行项（监听地址支持页面热迁移，2026-12-10）。
type ProxyConfig struct {
	HTTPListen              string          `yaml:"http_listen" json:"http_listen"`
	SOCKSListen             string          `yaml:"socks_listen" json:"socks_listen"`
	Auth                    AuthConfig      `yaml:"auth" json:"auth"`
	Strategy                string          `yaml:"strategy" json:"strategy"`
	Selection               SelectionFilter `yaml:"selection" json:"selection"`
	StickyTTL               Duration        `yaml:"sticky_ttl" json:"sticky_ttl"`
	RotateEvery             int             `yaml:"rotate_every" json:"rotate_every"`
	DialTimeout             Duration        `yaml:"dial_timeout" json:"dial_timeout"`
	Retry                   int             `yaml:"retry" json:"retry"`
	TunnelIdleTimeout       Duration        `yaml:"tunnel_idle_timeout" json:"tunnel_idle_timeout"`
	LogEnabled              bool            `yaml:"log_enabled" json:"log_enabled"`
}

// SelectionFilter 选路候选池过滤器：只从匹配的可用节点中选路。空字段/0=不限。
type SelectionFilter struct {
	Country      string `yaml:"country" json:"country"`
	City         string `yaml:"city" json:"city"`
	Anonymity    string `yaml:"anonymity" json:"anonymity"` // elite | anonymous | transparent | 空
	MaxLatencyMS int    `yaml:"max_latency_ms" json:"max_latency_ms"`
}

func (f SelectionFilter) Empty() bool {
	return f.Country == "" && f.City == "" && f.Anonymity == "" && f.MaxLatencyMS == 0
}

func (f SelectionFilter) Match(n *pool.Node) bool {
	if f.Country != "" && n.Country != f.Country {
		return false
	}
	if f.City != "" && n.City != f.City {
		return false
	}
	if f.Anonymity != "" && n.Anonymity != f.Anonymity {
		return false
	}
	if f.MaxLatencyMS > 0 && (n.LatencyMS <= 0 || n.LatencyMS > int64(f.MaxLatencyMS)) {
		return false
	}
	return true
}

type AuthConfig struct {
	Username string `yaml:"username" json:"username"`
	Password string `yaml:"password" json:"password"`
}

type MaintainerConfig struct {
	RoundInterval        Duration        `yaml:"round_interval" json:"round_interval"`
	AvailableRecheck     Duration        `yaml:"available_recheck" json:"available_recheck"`
	UnavailableRecheck   Duration        `yaml:"unavailable_recheck" json:"unavailable_recheck"`
	UnavailableRetention Duration        `yaml:"unavailable_retention" json:"unavailable_retention"`
	MaxChecksPerRound    int             `yaml:"max_checks_per_round" json:"max_checks_per_round"`
	Validator            ValidatorConfig `yaml:"validator" json:"validator"`
}

type ValidatorConfig struct {
	Concurrency       int        `yaml:"concurrency" json:"concurrency"`
	Timeout           Duration   `yaml:"timeout" json:"timeout"`
	CheckURLs         []CheckURL `yaml:"check_urls" json:"check_urls"`
	AnonymityURL      string     `yaml:"anonymity_url" json:"anonymity_url"`
	RejectTransparent bool       `yaml:"reject_transparent" json:"reject_transparent"`
	UserAgent         string     `yaml:"user_agent" json:"user_agent"`
}

type CheckURL struct {
	URL            string `yaml:"url" json:"url"`
	ExpectStatus   int    `yaml:"expect_status" json:"expect_status"`
	ExpectContains string `yaml:"expect_contains" json:"expect_contains"`
}

type SourcesConfig struct {
	Quake QuakeConfig `yaml:"quake" json:"quake"`
}

type QuakeConfig struct {
	Enabled          bool          `yaml:"enabled" json:"enabled"`
	Token            string        `yaml:"token" json:"token"`
	TokenFromEnv     bool          `yaml:"-" json:"-"` // 启动期 env 兜底解析标记：不自动落库
	TokenEnv         string        `yaml:"token_env" json:"token_env"`
	APIURL           string        `yaml:"api_url" json:"api_url"`
	Query            string        `yaml:"query" json:"query"`
	FetchInterval    Duration      `yaml:"fetch_interval" json:"fetch_interval"`
	SizePerPage      int           `yaml:"size_per_page" json:"size_per_page"`
	MaxPages         int           `yaml:"max_pages" json:"max_pages"`
	MaxQueriesPerDay int           `yaml:"max_queries_per_day" json:"max_queries_per_day"`
	ServiceTypeMap   []TypeMapRule `yaml:"service_type_map" json:"service_type_map"`
}

type TypeMapRule struct {
	Match string `yaml:"match" json:"match"`
	Type  string `yaml:"type" json:"type"`
}

type StorageConfig struct {
	SQLitePath string `yaml:"sqlite_path" json:"sqlite_path"`
}

type AdminConfig struct {
	Listen string `yaml:"listen" json:"listen"`
	Token  string `yaml:"token" json:"token"`
}

type LogConfig struct {
	Level string `yaml:"level" json:"level"`
	File  string `yaml:"file" json:"file"`
}

// ---- 运行配置（数据库持久化部分） ----

type Runtime struct {
	Proxy      ProxyRuntime     `json:"proxy"`
	Maintainer MaintainerConfig `json:"maintainer"`
	Sources    SourcesConfig    `json:"sources"`
	Admin      AdminConfig      `json:"admin"`
}

type ProxyRuntime struct {
	HTTPListen              string          `yaml:"http_listen" json:"http_listen"`
	SOCKSListen             string          `yaml:"socks_listen" json:"socks_listen"`
	Auth                    AuthConfig      `yaml:"auth" json:"auth"`
	Strategy                string          `yaml:"strategy" json:"strategy"`
	Selection               SelectionFilter `yaml:"selection" json:"selection"`
	StickyTTL               Duration        `yaml:"sticky_ttl" json:"sticky_ttl"`
	RotateEvery             int             `yaml:"rotate_every" json:"rotate_every"`
	DialTimeout             Duration        `yaml:"dial_timeout" json:"dial_timeout"`
	Retry                   int             `yaml:"retry" json:"retry"`
	TunnelIdleTimeout       Duration        `yaml:"tunnel_idle_timeout" json:"tunnel_idle_timeout"`
	LogEnabled              bool            `yaml:"log_enabled" json:"log_enabled"`
}

// DefaultRuntime 运行配置默认值（数据库无记录时兜底）。
func DefaultRuntime() Runtime {
	return Runtime{
		Proxy: ProxyRuntime{
			HTTPListen:        "127.0.0.1:28888",
			SOCKSListen:       "127.0.0.1:28080",
			Auth:              AuthConfig{Username: "pool"},
			Strategy:          "round_robin",
			StickyTTL:         Duration{10 * time.Minute},
			DialTimeout:       Duration{8 * time.Second},
			Retry:             2,
			TunnelIdleTimeout: Duration{10 * time.Minute},
			LogEnabled:        true,
		},
		Maintainer: MaintainerConfig{
			RoundInterval:        Duration{60 * time.Second},
			AvailableRecheck:     Duration{10 * time.Minute},
			UnavailableRecheck:   Duration{60 * time.Minute},
			UnavailableRetention: Duration{5 * time.Hour},
			MaxChecksPerRound:    500,
			Validator: ValidatorConfig{
				Concurrency: 50,
				Timeout:     Duration{10 * time.Second},
				CheckURLs: []CheckURL{
					{URL: "https://myip.ipip.net/json", ExpectStatus: 200},
					{URL: "http://httpbin.org/ip", ExpectStatus: 200},
				},
				AnonymityURL:      "http://httpbingo.org/headers",
				RejectTransparent: true,
				UserAgent:         DefaultUA,
			},
		},
		Sources: SourcesConfig{Quake: QuakeConfig{
			Enabled:          true,
			TokenEnv:         "QUAKE_TOKEN",
			Query:            `service:socks5 AND country: "CN" AND response:"No authentication"`,
			FetchInterval:    Duration{24 * time.Hour},
			SizePerPage:      100,
			MaxPages:         5,
			MaxQueriesPerDay: 10,
			ServiceTypeMap: []TypeMapRule{
				{Match: "socks5", Type: "socks5"},
				{Match: "http", Type: "http"},
			},
		}},
		Admin: AdminConfig{Listen: "127.0.0.1:9090"},
	}
}

// RuntimeFrom 提取完整视图中的运行配置部分。
func RuntimeFrom(c *Config) Runtime {
	return Runtime{
		Proxy: ProxyRuntime{
			HTTPListen:              c.Proxy.HTTPListen,
			SOCKSListen:             c.Proxy.SOCKSListen,
			Auth:                    c.Proxy.Auth,
			Strategy:                c.Proxy.Strategy,
			Selection:               c.Proxy.Selection,
			StickyTTL:               c.Proxy.StickyTTL,
			RotateEvery:             c.Proxy.RotateEvery,
			DialTimeout:             c.Proxy.DialTimeout,
			Retry:                   c.Proxy.Retry,
			TunnelIdleTimeout:       c.Proxy.TunnelIdleTimeout,
			LogEnabled:              c.Proxy.LogEnabled,
		},
		Maintainer: c.Maintainer,
		Sources:    c.Sources,
		Admin:      c.Admin,
	}
}

// ApplyTo 把运行配置合并进完整视图（保留启动项）。
func (r Runtime) ApplyTo(c *Config) {
	c.Proxy.HTTPListen = r.Proxy.HTTPListen
	c.Proxy.SOCKSListen = r.Proxy.SOCKSListen
	c.Admin = r.Admin
	c.Proxy.Auth = r.Proxy.Auth
	c.Proxy.Strategy = r.Proxy.Strategy
	c.Proxy.Selection = r.Proxy.Selection
	c.Proxy.StickyTTL = r.Proxy.StickyTTL
	c.Proxy.RotateEvery = r.Proxy.RotateEvery
	c.Proxy.DialTimeout = r.Proxy.DialTimeout
	c.Proxy.Retry = r.Proxy.Retry
	c.Proxy.TunnelIdleTimeout = r.Proxy.TunnelIdleTimeout
	c.Proxy.LogEnabled = r.Proxy.LogEnabled
	c.Maintainer = r.Maintainer
	c.Sources = r.Sources
}

// MetaStore 运行配置持久化所需的最小存储接口（pool.Store 实现）。
type MetaStore interface {
	GetMeta(key string) (string, error)
	SetMeta(key, val string) error
}

// LoadBootstrap 读取 config.yaml 的启动项（其余字段忽略），缺省用默认值。
func LoadBootstrap(path string) (*Config, error) {
	cfg := &Config{}
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
	} else if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	// 只保留启动项（存储/日志），运行项一律由数据库提供（含监听地址，旧yaml自动迁移）
	boot := &Config{
		Storage: cfg.Storage,
		Log:     cfg.Log,
	}
	if boot.Storage.SQLitePath == "" {
		boot.Storage.SQLitePath = "./data/pool.db"
	}
	if boot.Log.Level == "" {
		boot.Log.Level = "info"
	}
	if boot.Log.File == "" {
		boot.Log.File = "./data/ipproxy.log"
	}
	return boot, nil
}

// LoadOrSeedRuntime 加载运行配置：数据库优先；库中无记录时从旧版 yaml 一次性迁移；
// 都没有则用默认值。结果写回数据库，并解析 env token。
func LoadOrSeedRuntime(store MetaStore, yamlPath string) (Runtime, error) {
	rt := DefaultRuntime()
	js, err := store.GetMeta(RuntimeConfigKey)
	if err != nil {
		return rt, err
	}
	if js != "" {
		// JSON 反序列化到预置默认值上：缺失键保持默认，显式值（含 false）覆盖
		if err := json.Unmarshal([]byte(js), &rt); err != nil {
			return rt, fmt.Errorf("runtime config in db corrupt: %w", err)
		}
	} else {
		// 一次性迁移：旧版完整 yaml 的运行项覆盖默认值（yaml 只覆盖出现的字段）
		if data, err := os.ReadFile(yamlPath); err == nil {
			if err := yaml.Unmarshal(data, &rt); err != nil {
				return rt, fmt.Errorf("migrate yaml runtime: %w", err)
			}
		}
		if err := SaveRuntime(store, &Config{Proxy: ProxyConfig{
			Auth: rt.Proxy.Auth, Strategy: rt.Proxy.Strategy, StickyTTL: rt.Proxy.StickyTTL,
			RotateEvery: rt.Proxy.RotateEvery, DialTimeout: rt.Proxy.DialTimeout, Retry: rt.Proxy.Retry,
			TunnelIdleTimeout: rt.Proxy.TunnelIdleTimeout,
		}, Maintainer: rt.Maintainer, Sources: rt.Sources}); err != nil {
			return rt, err
		}
	}
	// 迁移失效默认值：httpbin.org 剥离 Via/XFF 永远测不出；https 回显走 CONNECT 代理无法注入头（2026-12-10）
	if u := rt.Maintainer.Validator.AnonymityURL; u == "http://httpbin.org/headers" || u == "https://httpbin.org/headers" || u == "https://httpbingo.org/headers" {
		rt.Maintainer.Validator.AnonymityURL = "http://httpbingo.org/headers"
		c := &Config{}
		rt.ApplyTo(c)
		if err := SaveRuntime(store, c); err != nil {
			return rt, err
		}
	}
	if rt.Sources.Quake.Token == "" && rt.Sources.Quake.TokenEnv != "" {
		rt.Sources.Quake.Token = os.Getenv(rt.Sources.Quake.TokenEnv)
		rt.Sources.Quake.TokenFromEnv = rt.Sources.Quake.Token != ""
	}
	if err := validateRuntime(rt); err != nil {
		return rt, err
	}
	return rt, nil
}

// SaveRuntime 运行配置写库。页面显式设置的 token 落库（2026-12-10 用户要求）；
// 启动期 env 兜底解析的 token 不自动落库（TokenFromEnv 标记）。
func SaveRuntime(store MetaStore, c *Config) error {
	rt := RuntimeFrom(c)
	if rt.Sources.Quake.TokenFromEnv {
		if envTok := os.Getenv(rt.Sources.Quake.TokenEnv); envTok != "" && rt.Sources.Quake.Token == envTok {
			rt.Sources.Quake.Token = ""
		}
	}
	b, err := json.Marshal(rt)
	if err != nil {
		return err
	}
	return store.SetMeta(RuntimeConfigKey, string(b))
}

func validateRuntime(rt Runtime) error {
	switch rt.Proxy.Strategy {
	case "round_robin", "random", "latency", "sticky":
	default:
		return fmt.Errorf("unknown proxy.strategy %q", rt.Proxy.Strategy)
	}
	for _, t := range rt.Sources.Quake.ServiceTypeMap {
		switch t.Type {
		case "http", "https", "socks5":
		default:
			return fmt.Errorf("invalid service_type_map type %q", t.Type)
		}
	}
	return nil
}

// Masked 返回脱敏副本，用于 API 展示。
func (c *Config) Masked() *Config {
	cp := *c
	if cp.Sources.Quake.Token != "" {
		cp.Sources.Quake.Token = "***masked***"
	}
	if cp.Proxy.Auth.Password != "" {
		cp.Proxy.Auth.Password = "***masked***"
	}
	if cp.Admin.Token != "" {
		cp.Admin.Token = "***masked***"
	}
	return &cp
}
